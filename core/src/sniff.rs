//! 从首包提取 TLS SNI / HTTP Host，补足没有经过本地 DNS 的连接域名。

use std::net::IpAddr;

pub fn sniff_domain(data: &[u8]) -> Option<String> {
    tls_sni(data).or_else(|| http_host(data))
}

/// 首包尚未收全时，判断是否值得在有限预算内再等一个循环。
pub fn looks_like_http(data: &[u8]) -> bool {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|method| data.starts_with(method))
        || METHODS
            .iter()
            .any(|method| method.len() > data.len() && method.starts_with(data))
}

pub(crate) fn looks_like_tls_client_hello(data: &[u8]) -> bool {
    data.first() == Some(&0x16)
        && data.get(1).is_none_or(|version| *version == 3)
        && data.get(5).is_none_or(|kind| *kind == 1)
}

fn clean_host(host: &str) -> Option<String> {
    let mut h = host.trim();
    if h.starts_with('[') {
        // 这里只返回域名；IPv6 字面量不参与域名分流。
        return None;
    }
    if h.matches(':').count() == 1 {
        h = h.split(':').next()?;
    }
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || h.parse::<IpAddr>().is_ok() || !h.contains('.') {
        return None;
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some(h)
}

/// 获取一条 TLS 握手 record 的已到达载荷，以及完整 record 后的剩余字节。
fn handshake_record(data: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let [0x16, 3, _, high, low, rest @ ..] = data else {
        return None;
    };
    let len = u16::from_be_bytes([*high, *low]) as usize;
    if len == 0 {
        return None;
    }
    Some((&rest[..len.min(rest.len())], rest.get(len..)))
}

fn tls_sni(data: &[u8]) -> Option<String> {
    let (first, rest) = handshake_record(data)?;
    if first.first() != Some(&1) {
        return None;
    }
    if let Some(host) = client_hello_sni(first) {
        return Some(host);
    }

    // 首条 record 里的 ClientHello 尚未结束时，拼接已到达的后续握手 record。
    let mut rest = rest?;
    if rest.is_empty() || client_hello_len(first).is_some_and(|end| end <= first.len()) {
        return None;
    }
    let mut hello = first.to_vec();
    while let Some((part, tail)) = handshake_record(rest) {
        hello.extend_from_slice(part);
        if let Some(host) = client_hello_sni(&hello) {
            return Some(host);
        }
        if client_hello_len(&hello).is_some_and(|end| end <= hello.len()) {
            break;
        }
        rest = tail?;
    }
    None
}

pub(crate) fn client_hello_len(data: &[u8]) -> Option<usize> {
    let [1, high, mid, low, ..] = data else {
        return None;
    };
    Some(4 + ((*high as usize) << 16 | (*mid as usize) << 8 | *low as usize))
}

/// 解析 ClientHello（不含记录头）的 extensions，取 server_name。
pub(crate) fn client_hello_sni(hs: &[u8]) -> Option<String> {
    let hello_end = client_hello_len(hs)?;
    let body = hs.get(4..hello_end.min(hs.len()))?;
    let mut pos = 0usize;
    // legacy_version(2) + random(32)
    pos = pos.checked_add(34)?;
    // session_id
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    // compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;
    // extensions
    let ext_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_len)?;
    if ext_end > hello_end - 4 {
        return None;
    }
    let mut p = pos;
    while p + 4 <= ext_end {
        let ty = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]);
        let len = u16::from_be_bytes([*body.get(p + 2)?, *body.get(p + 3)?]) as usize;
        p += 4;
        let end = p.checked_add(len)?;
        if end > ext_end {
            return None;
        }
        let ext = body.get(p..end)?;
        p = end;
        if ty == 0x0000 {
            // server_name_list：长度(2) + 条目(类型1 + 长度2 + 名字)
            let list_len = u16::from_be_bytes([*ext.first()?, *ext.get(1)?]) as usize;
            let list = ext.get(2..2usize.checked_add(list_len)?)?;
            let name_type = *list.first()?;
            let name_len = u16::from_be_bytes([*list.get(1)?, *list.get(2)?]) as usize;
            let name = list.get(3..3usize.checked_add(name_len)?)?;
            if name_type != 0 {
                return None;
            }
            return clean_host(std::str::from_utf8(name).ok()?);
        }
    }
    None
}

/// 只产出以 CRLF 结尾的完整行：首包尾部可能停在半个头字段上
/// （`Host: cdn.exa` 后面还没收到 `mple.com`），半个行不能当识别结果。
fn complete_http_lines(d: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = d;
    std::iter::from_fn(move || {
        let pos = rest.windows(2).position(|w| w == b"\r\n")?;
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        Some(line)
    })
}

fn http_host(d: &[u8]) -> Option<String> {
    // 按字节切行、逐行解码：整段 from_utf8 会让「完整头 + 二进制正文」一起到达时
    // 因为正文不是合法 UTF-8 而整条漏识别。
    let mut lines = complete_http_lines(d);
    let request = std::str::from_utf8(lines.next()?).ok()?;
    let mut parts = request.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH" | "CONNECT"
    ) {
        return None;
    }
    let authority = parts.next();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let value = std::str::from_utf8(&line[5..]).ok()?;
            return clean_host(value.trim());
        }
    }
    if method == "CONNECT" {
        return clean_host(authority?);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_split_across_packets_is_not_a_domain() {
        // 首包停在 Host 值中间（没有 CRLF）：半个字段不能当完整域名。
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: cdn.exa"), None);
        // 收齐后才识别。
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: cdn.example.com\r\n"),
            Some("cdn.example.com".into())
        );
    }

    #[test]
    fn binary_body_does_not_block_host_detection() {
        // 头与二进制正文同包到达：正文不参与 UTF-8 解码，不能因正文非法而漏识别。
        let mut data = b"GET / HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n".to_vec();
        data.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80, 0x9f]);
        assert_eq!(http_host(&data), Some("cdn.example.com".into()));
    }
}
