//! gRPC protobuf 字段级正文改写。
//!
//! gRPC 正文由若干「5 字节帧头 + protobuf 消息」组成：
//! `[compressed flag u8][message length u32 BE][payload]`。
//! 这里不依赖具体 proto schema，按 protobuf wire format 递归解析：
//! - length-delimited 字段若可读为文本，直接套用现有 body 正则规则；
//! - 否则尝试按嵌套消息递归，改写其中的字符串字段；
//! - varint/fixed/未知结构原样保留，压缩消息（flag=1）不碰，避免破坏编码。
//!
//! 这是「字段值级」改写，不改变字段号、wire type、字段顺序或帧边界；
//! 解析失败/输出超限时由调用方回退原始正文。

use super::rewrite::apply_body_rules_limited;
use super::RewriteRule;

const MAX_DEPTH: usize = 24;

/// 三种 gRPC 传输形态的媒体类型。它们的拒绝应答与正文编码都不同：
/// 原生 gRPC 用 HTTP/2 trailers 送 grpc-status；gRPC-Web 把尾字段封在正文里；
/// gRPC-Web-Text 再整体 base64。混为一谈会把 web 客户端打断。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrpcKind {
    Native,
    WebProto,
    WebText,
}

pub fn classify(content_type: &str) -> Option<GrpcKind> {
    let ct = content_type.trim().to_ascii_lowercase();
    if !ct.starts_with("application/grpc") {
        return None;
    }
    if ct.starts_with("application/grpc-web-text") {
        Some(GrpcKind::WebText)
    } else if ct.starts_with("application/grpc-web") {
        Some(GrpcKind::WebProto)
    } else {
        Some(GrpcKind::Native)
    }
}

/// 原生与 web+proto 的正文都是 5 字节帧；web-text 是 base64，逐帧改写不适用。
pub fn framed(kind: GrpcKind) -> bool {
    matches!(kind, GrpcKind::Native | GrpcKind::WebProto)
}

/// 改写 gRPC 正文。返回 `(新正文, 是否有改动)`；
/// 帧结构非法、protobuf 解析失败或输出超过 `limit` 时返回 `None`。
pub fn rewrite_grpc_body(
    body: &[u8],
    rules: &[&RewriteRule],
    limit: usize,
    encoding: &str,
) -> Option<(Vec<u8>, bool)> {
    if body.is_empty() {
        return Some((Vec::new(), false));
    }
    let mut out = Vec::with_capacity(body.len());
    let mut changed = false;
    let mut pos = 0usize;
    while pos < body.len() {
        if body.len() - pos < 5 {
            return None;
        }
        let flags = body[pos];
        let len = u32::from_be_bytes([body[pos + 1], body[pos + 2], body[pos + 3], body[pos + 4]])
            as usize;
        pos += 5;
        if len > body.len() - pos {
            return None;
        }
        let payload = &body[pos..pos + len];
        pos += len;

        // 压缩帧按 grpc-encoding 有界解压后改写、再按同一编码重新封帧；
        // 未知编码或解压失败时保留原帧（不能整体回退，其它帧仍可改）。
        let (new_payload, payload_changed) = if flags & 1 != 0 {
            rewrite_compressed_frame(payload, rules, limit, encoding)?
        } else {
            rewrite_message(payload, rules, limit, 0)?
        };
        changed |= payload_changed;
        out.push(flags);
        out.extend_from_slice(&(new_payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&new_payload);
        if out.len() > limit {
            return None;
        }
    }
    if changed {
        Some((out, true))
    } else {
        Some((body.to_vec(), false))
    }
}

/// 压缩帧：只认 gzip（gRPC 事实标准）。解压有界，改写后重新压回；
/// 任何一步失败都返回原帧，不影响同响应里的其它帧。
fn rewrite_compressed_frame(
    payload: &[u8],
    rules: &[&RewriteRule],
    limit: usize,
    encoding: &str,
) -> Option<(Vec<u8>, bool)> {
    if !encoding.trim().eq_ignore_ascii_case("gzip") {
        return Some((payload.to_vec(), false));
    }
    let Some(plain) = gunzip_limited(payload, limit) else {
        return Some((payload.to_vec(), false));
    };
    let Some((rewritten, changed)) = rewrite_message(&plain, rules, limit, 0) else {
        return Some((payload.to_vec(), false));
    };
    if !changed {
        return Some((payload.to_vec(), false));
    }
    match super::http1::gzip_encode(&rewritten) {
        Ok(gz) if gz.len() <= limit => Some((gz, true)),
        _ => Some((payload.to_vec(), false)),
    }
}

fn gunzip_limited(payload: &[u8], limit: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut reader =
        flate2::read::MultiGzDecoder::new(payload).take(limit.saturating_add(1) as u64);
    reader.read_to_end(&mut out).ok()?;
    if out.len() > limit {
        None
    } else {
        Some(out)
    }
}

struct Field<'a> {
    raw: &'a [u8],
    prefix: Option<&'a [u8]>,
    payload: &'a [u8],
}

/// 解析一条 protobuf 消息；只接受 varint/fixed32/fixed64/length-delimited。
/// group（wire 3/4）或非法 wire type 直接判失败，由上层回退原文。
fn parse_message(data: &[u8]) -> Option<Vec<Field<'_>>> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let start = pos;
        let (tag, tag_len) = read_varint(data, pos)?;
        pos += tag_len;
        if tag >> 3 == 0 {
            return None;
        }
        match tag & 0x07 {
            0 => {
                let (_, n) = read_varint(data, pos)?;
                pos += n;
                fields.push(Field {
                    raw: &data[start..pos],
                    prefix: None,
                    payload: &[],
                });
            }
            1 => {
                if data.len() - pos < 8 {
                    return None;
                }
                pos += 8;
                fields.push(Field {
                    raw: &data[start..pos],
                    prefix: None,
                    payload: &[],
                });
            }
            2 => {
                let tag_end = pos;
                let (len, n) = read_varint(data, pos)?;
                pos += n;
                let len = usize::try_from(len).ok()?;
                if len > data.len() - pos {
                    return None;
                }
                let payload = &data[pos..pos + len];
                pos += len;
                fields.push(Field {
                    raw: &data[start..pos],
                    // prefix 只含字段 tag；长度在改写后重新编码，不能带旧 length。
                    prefix: Some(&data[start..tag_end]),
                    payload,
                });
            }
            5 => {
                if data.len() - pos < 4 {
                    return None;
                }
                pos += 4;
                fields.push(Field {
                    raw: &data[start..pos],
                    prefix: None,
                    payload: &[],
                });
            }
            _ => return None,
        }
    }
    Some(fields)
}

fn rewrite_message(
    data: &[u8],
    rules: &[&RewriteRule],
    limit: usize,
    depth: usize,
) -> Option<(Vec<u8>, bool)> {
    if depth > MAX_DEPTH {
        return Some((data.to_vec(), false));
    }
    let fields = parse_message(data)?;
    let mut out = Vec::with_capacity(data.len());
    let mut changed = false;
    for field in fields {
        let (prefix, payload) = match (field.prefix, field.payload.is_empty()) {
            (Some(prefix), _) => (prefix, field.payload),
            _ => {
                out.extend_from_slice(field.raw);
                continue;
            }
        };
        let (new_payload, payload_changed) = rewrite_length_payload(payload, rules, limit, depth)?;
        if payload_changed {
            changed = true;
            out.extend_from_slice(prefix);
            write_varint(new_payload.len() as u64, &mut out);
            out.extend_from_slice(&new_payload);
        } else {
            out.extend_from_slice(field.raw);
        }
        if out.len() > limit {
            return None;
        }
    }
    if changed {
        Some((out, true))
    } else {
        Some((data.to_vec(), false))
    }
}

/// length-delimited 字段内容：优先当文本套规则，其次当嵌套消息递归。
fn rewrite_length_payload(
    payload: &[u8],
    rules: &[&RewriteRule],
    limit: usize,
    depth: usize,
) -> Option<(Vec<u8>, bool)> {
    if depth >= MAX_DEPTH || payload.is_empty() {
        return Some((payload.to_vec(), false));
    }
    if let Some(text) = textual_payload(payload) {
        return match apply_body_rules_limited(text.as_bytes(), rules, limit) {
            Some(v) => Some(v),
            // 规则替换后超限，按未改处理，由整体路径决定是否回退。
            None => Some((payload.to_vec(), false)),
        };
    }
    match rewrite_message(payload, rules, limit, depth + 1) {
        Some(v) => Some(v),
        None => Some((payload.to_vec(), false)),
    }
}

/// 只有明确像文本的字段才套正文正则：
/// - 2~4 字节的全 ASCII 字母数字串与 packed varint 无法区分（`[97,100]` 就是 "ad"），
///   一律保留原字节；
/// - 能完整解析成一条 protobuf 消息的 payload 优先按嵌套消息递归，不当文本。
fn textual_payload(payload: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(payload).ok()?;
    if !is_textual(text) {
        return None;
    }
    if payload.len() <= 4 && text.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    // 「能完整解析」本身不能证明是嵌套消息：任意 9 字节可打印文本都可能
    // 恰好凑成一个定长字段（如 "ad second" → field12/fixed64）。
    // 只有解出 length-delimited 字段才说明里面真有内层长度前缀——
    // 那时必须走递归，否则文本替换会让内层长度与实际字节数脱节。
    if let Some(fields) = parse_message(payload) {
        if fields.iter().any(|f| f.prefix.is_some()) {
            return None;
        }
    }
    Some(text)
}

fn is_textual(text: &str) -> bool {
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn read_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let start = pos;
    let mut value = 0u64;
    for shift in (0..=63).step_by(7) {
        let byte = *data.get(pos)?;
        pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, pos - start));
        }
        if shift == 63 {
            return None;
        }
    }
    None
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mitm::{RewriteAction, RewriteRule};
    use regex::Regex;

    fn body_rule(pattern: &str, replacement: &str) -> RewriteRule {
        RewriteRule {
            url: Regex::new(r"^https://grpc\.test\.local/ads").unwrap(),
            action: RewriteAction::Body,
            body: Some(regex::bytes::Regex::new(pattern).unwrap()),
            replacement: replacement.to_string(),
            header_field: String::new(),
            identity: None,
        }
    }

    fn varint(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_varint(v, &mut out);
        out
    }

    fn field_str(num: u8, text: &str) -> Vec<u8> {
        let mut out = varint((u64::from(num) << 3) | 2);
        out.extend_from_slice(&varint(text.len() as u64));
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn field_varint(num: u8, value: u64) -> Vec<u8> {
        let mut out = varint(u64::from(num) << 3);
        out.extend_from_slice(&varint(value));
        out
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn decode_str_fields(data: &[u8]) -> Vec<String> {
        let fields = parse_message(data).unwrap();
        let mut out = Vec::new();
        for f in fields {
            if f.prefix.is_some() {
                if let Some(value) = rewrite_length_payload(f.payload, &[], 4096, 0)
                    .and_then(|(v, _)| String::from_utf8(v).ok())
                    .filter(|s| is_textual(s))
                {
                    out.push(value);
                }
            }
        }
        out
    }

    #[test]
    fn rewrites_string_fields_and_nested_messages() {
        let mut inner = Vec::new();
        inner.extend_from_slice(&field_str(1, "inner ad"));
        inner.extend_from_slice(&field_varint(2, 7));
        let mut msg = Vec::new();
        msg.extend_from_slice(&field_str(1, "top ad"));
        let mut nested_field = varint(2u64 << 3 | 2);
        nested_field.extend_from_slice(&varint(inner.len() as u64));
        nested_field.extend_from_slice(&inner);
        msg.extend_from_slice(&nested_field);
        msg.extend_from_slice(&field_varint(3, 42));

        let rule = body_rule("ad", "x");
        let rules = [&rule];
        let body = frame(&msg);
        let (out, changed) = rewrite_grpc_body(&body, &rules, 4096, "gzip").unwrap();
        assert!(changed);
        let payload = &out[5..];
        let fields = parse_message(payload).unwrap();
        assert_eq!(fields.len(), 3);
        assert_eq!(decode_str_fields(payload), vec!["top x"]);
        assert_eq!(
            decode_str_fields(fields[1].payload),
            vec!["inner x"],
            "嵌套消息里的字符串也应被改写"
        );
    }

    #[test]
    fn preserves_compressed_frames_and_lengths() {
        let raw = frame(&field_str(1, "ad"));
        let mut body = vec![1u8];
        body.extend_from_slice(&raw[1..]);
        let rule = body_rule("ad", "x");
        let rules = [&rule];
        let (out, changed) = rewrite_grpc_body(&body, &rules, 4096, "gzip").unwrap();
        assert!(!changed);
        assert_eq!(out, body);
    }

    #[test]
    fn malformed_frame_falls_back() {
        let rule = body_rule("ad", "x");
        let rules = [&rule];
        let bad = vec![0u8, 0, 0, 0, 9, 1];
        assert!(rewrite_grpc_body(&bad, &rules, 4096, "gzip").is_none());
        let mut body = frame(&field_str(1, "ad"));
        body.truncate(body.len() - 1);
        assert!(rewrite_grpc_body(&body, &rules, 4096, "gzip").is_none());
    }

    #[test]
    fn multiple_messages_keep_frame_boundaries() {
        let rule = body_rule("ad", "x");
        let rules = [&rule];
        let mut body = frame(&field_str(1, "ad first"));
        body.extend_from_slice(&frame(&field_str(1, "ad second")));
        let (out, changed) = rewrite_grpc_body(&body, &rules, 4096, "gzip").unwrap();
        assert!(changed);
        let mut pos = 0;
        for i in 0..2 {
            let expect: &[u8] = if i == 0 { b"x first" } else { b"x second" };
            assert_eq!(out[pos], 0);
            let len = u32::from_be_bytes([out[pos + 1], out[pos + 2], out[pos + 3], out[pos + 4]])
                as usize;
            let mut want = vec![10u8, expect.len() as u8];
            want.extend_from_slice(expect);
            assert_eq!(
                &out[pos + 5..pos + 5 + len],
                &want[..],
                "帧边界应保留，字段值应依次改成 x first / x second"
            );
            pos += 5 + len;
        }
        assert_eq!(pos, out.len());
        assert_eq!(out.len(), 14 + 15);
    }

    #[test]
    fn classifies_grpc_transport_flavors() {
        assert_eq!(classify("application/grpc"), Some(GrpcKind::Native));
        assert_eq!(classify("application/grpc+proto"), Some(GrpcKind::Native));
        assert_eq!(
            classify("application/grpc-web+proto"),
            Some(GrpcKind::WebProto)
        );
        assert_eq!(
            classify("application/grpc-web-text"),
            Some(GrpcKind::WebText)
        );
        assert_eq!(classify("text/plain"), None);
    }

    #[test]
    fn packed_varints_are_not_rewritten_as_text() {
        // packed int32 [97,100] 的字节恰好是 "ad"：不能当字符串套正则。
        let rule = body_rule("ad", "x");
        let rules = [&rule];
        let mut msg = Vec::new();
        let mut packed = varint(1u64 << 3 | 2);
        packed.extend_from_slice(&varint(2));
        packed.extend_from_slice(&[97, 100]);
        msg.extend_from_slice(&packed);
        let body = frame(&msg);
        let (out, changed) = rewrite_grpc_body(&body, &rules, 4096, "").unwrap();
        assert!(!changed, "打包整数必须原样保留");
        assert_eq!(out, body);
    }

    #[test]
    fn nested_length_is_recomputed_after_shrink() {
        // 内层 "ad segment"(10) → "x segment"(9)，外层 length-delimited 必须重算。
        let inner = field_str(1, "ad segment");
        let mut outer = varint(2u64 << 3 | 2);
        outer.extend_from_slice(&varint(inner.len() as u64));
        outer.extend_from_slice(&inner);
        let body = frame(&outer);
        let rule = body_rule("ad", "x");
        let (out, changed) = rewrite_grpc_body(&body, &[&rule], 4096, "").unwrap();
        assert!(changed);
        let fields = parse_message(&out[5..]).unwrap();
        assert_eq!(fields.len(), 1);
        // 内层完整字段 = tag + len + "x segment" = 11，外层长度必须跟着变成 11。
        assert_eq!(fields[0].payload.len(), 11, "外层长度应重算为 11");
        let inner2 = parse_message(&fields[0].payload).unwrap();
        assert_eq!(inner2[0].payload, b"x segment");
    }

    #[test]
    fn gzip_compressed_message_is_decoded_rewritten_and_reframed() {
        let plain = field_str(1, "ad segment");
        let gz = super::super::http1::gzip_encode(&plain).unwrap();
        let mut body = vec![1u8];
        body.extend_from_slice(&(gz.len() as u32).to_be_bytes());
        body.extend_from_slice(&gz);
        let rule = body_rule("ad", "x");
        let (out, changed) = rewrite_grpc_body(&body, &[&rule], 1 << 20, "gzip").unwrap();
        assert!(changed);
        assert_eq!(out[0] & 1, 1, "压缩标志保留");
        let len = u32::from_be_bytes([out[1], out[2], out[3], out[4]]) as usize;
        let decoded = gunzip_limited(&out[5..5 + len], 4096).unwrap();
        let fields = parse_message(&decoded).unwrap();
        assert_eq!(fields[0].payload, b"x segment");
    }

    #[test]
    fn gzip_multiple_members_are_all_decoded_and_rewritten() {
        let first = field_str(1, "ad one");
        let second = field_str(1, "ad two");
        let mut gz = super::super::http1::gzip_encode(&first).unwrap();
        gz.extend_from_slice(&super::super::http1::gzip_encode(&second).unwrap());
        let mut body = vec![1u8];
        body.extend_from_slice(&(gz.len() as u32).to_be_bytes());
        body.extend_from_slice(&gz);
        let rule = body_rule("ad", "x");
        let (out, changed) = rewrite_grpc_body(&body, &[&rule], 1 << 20, "gzip").unwrap();
        assert!(changed);
        let len = u32::from_be_bytes([out[1], out[2], out[3], out[4]]) as usize;
        let decoded = gunzip_limited(&out[5..5 + len], 4096).unwrap();
        let text = String::from_utf8_lossy(&decoded);
        assert!(
            text.contains("x one") && text.contains("x two"),
            "两个 gzip 成员都要改写: {text:?}"
        );
    }

    #[test]
    fn rejects_output_over_limit() {
        let rule = body_rule("ad", "a much longer replacement");
        let rules = [&rule];
        assert!(rewrite_grpc_body(&frame(&field_str(1, "ad")), &rules, 8, "gzip").is_none());
    }
}
