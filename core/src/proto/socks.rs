use crate::config::{Node, Target};
use crate::outbound::{
    encode_socks_addr, io_err, tcp_connect, tcp_connect_with_peer, tls_connect, BoxStream,
};
use base64::Engine;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

pub async fn connect_socks5(node: &Node, target: Target) -> io::Result<BoxStream> {
    let mut sock = tcp_connect(&node.server, node.port).await?;
    let user = node.uuid.clone().unwrap_or_default();
    let pass = node.password.clone().unwrap_or_default();
    let need_auth = !user.is_empty();

    if need_auth {
        sock.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        sock.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut rep = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sock.read_exact(&mut rep),
    )
    .await
    .map_err(|_| io_err("SOCKS5 握手超时"))??;
    if rep[0] != 0x05 {
        return Err(io_err("SOCKS5 版本错误"));
    }
    if rep[1] == 0x02 {
        if user.len() > 255 || pass.len() > 255 {
            return Err(io_err("SOCKS5 用户名或密码超过 255 字节"));
        }
        let mut auth = vec![0x01u8, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        sock.write_all(&auth).await?;
        let mut st = [0u8; 2];
        sock.read_exact(&mut st).await?;
        if st[1] != 0 {
            return Err(io_err("SOCKS5 认证失败"));
        }
    } else if rep[1] != 0x00 {
        return Err(io_err("SOCKS5 无可用认证方式"));
    }

    let mut req = vec![0x05u8, 0x01, 0x00];
    encode_socks_addr(&mut req, &target)?;
    sock.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sock.read_exact(&mut hdr),
    )
    .await
    .map_err(|_| io_err("SOCKS5 连接响应超时"))??;
    if hdr[1] != 0x00 {
        return Err(io_err(format!("SOCKS5 连接失败: code {}", hdr[1])));
    }
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            sock.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b).await?;
        }
        _ => return Err(io_err("SOCKS5 地址类型错误")),
    }
    crate::logging::info(
        "socks",
        format!(
            "SOCKS5 已连接 {} -> {}",
            node.label(),
            crate::outbound::display_target(&target)
        ),
    );
    Ok(Box::new(sock))
}

/// SOCKS5 UDP ASSOCIATE：控制连接保活，数据走 UDP relay，每包带 RSV/FRAG + 目标地址。
pub struct Socks5Udp {
    pub control: BoxStream,
    pub socket: UdpSocket,
}

pub async fn udp_associate(node: &Node) -> io::Result<Socks5Udp> {
    // 整个握手包超时：黑洞服务器接受连接后不回数据时，会话任务不能永久挂起。
    tokio::time::timeout(
        std::time::Duration::from_secs(12),
        udp_associate_inner(node),
    )
    .await
    .map_err(|_| io_err("SOCKS5 UDP ASSOCIATE 握手超时"))?
}

async fn udp_associate_inner(node: &Node) -> io::Result<Socks5Udp> {
    // 控制连接与后续 UDP relay 必须指向同一台代理服务器。保留实际 TCP 对端，
    // 代理返回未指定 BND.ADDR 时直接复用，不能重新解析节点域名。
    let (mut sock, tcp_peer) = tcp_connect_with_peer(&node.server, node.port).await?;
    let user = node.uuid.clone().unwrap_or_default();
    let pass = node.password.clone().unwrap_or_default();
    let need_auth = !user.is_empty();

    if need_auth {
        sock.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        sock.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut rep = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sock.read_exact(&mut rep),
    )
    .await
    .map_err(|_| io_err("SOCKS5 握手超时"))??;
    if rep[0] != 0x05 {
        return Err(io_err("SOCKS5 版本错误"));
    }
    if rep[1] == 0x02 {
        if user.len() > 255 || pass.len() > 255 {
            return Err(io_err("SOCKS5 用户名或密码超过 255 字节"));
        }
        let mut auth = vec![0x01u8, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        sock.write_all(&auth).await?;
        let mut st = [0u8; 2];
        sock.read_exact(&mut st).await?;
        if st[1] != 0 {
            return Err(io_err("SOCKS5 认证失败"));
        }
    } else if rep[1] != 0x00 {
        return Err(io_err("SOCKS5 无可用认证方式"));
    }

    // UDP ASSOCIATE，客户端地址留空由代理分配
    let req = [0x05u8, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    sock.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sock.read_exact(&mut hdr),
    )
    .await
    .map_err(|_| io_err("SOCKS5 连接响应超时"))??;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io_err(format!(
            "SOCKS5 UDP ASSOCIATE 失败: code {}",
            hdr[1]
        )));
    }
    let mut raw = vec![hdr[3]];
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            raw.push(l[0]);
            let mut b = vec![0u8; l[0] as usize + 2];
            sock.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        0x04 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        _ => return Err(io_err("SOCKS5 UDP 地址类型错误")),
    }
    let (domain, ip, port, _offset) = crate::outbound::parse_socks_addr_bytes(&raw, 0)?;
    let mut relay_ip = ip;
    if relay_ip.is_unspecified() {
        // 代理没有给出中继地址：用控制连接实际连到的对端 IP。
        // 重新解析 node.server 在多 IP/双栈节点上可能落到另一台服务器，
        // 表现为 TCP 可用但 UDP relay 无回包。
        relay_ip = tcp_peer.ip();
    }
    if let Some(d) = domain {
        if let Ok(a) = crate::outbound::resolve(&d, port).await {
            relay_ip = a.ip();
        }
    }
    if port == 0 {
        return Err(io_err("SOCKS5 UDP relay 端口为 0"));
    }
    let relay = SocketAddr::new(relay_ip, port);
    let bind: SocketAddr = if relay.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(relay).await?;
    crate::logging::info(
        "socks",
        format!("SOCKS5 UDP relay: {} (via {})", relay, node.label()),
    );
    Ok(Socks5Udp {
        control: sock,
        socket,
    })
}

pub async fn connect_http(node: &Node, target: Target) -> io::Result<BoxStream> {
    let use_tls = node.tls.unwrap_or(false);
    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&node.server);
    let mut sock: BoxStream = if use_tls {
        Box::new(tls_connect(&node.server, node.port, sni, node.insecure.unwrap_or(false)).await?)
    } else {
        Box::new(tcp_connect(&node.server, node.port).await?)
    };
    let host = match &target.domain {
        Some(d) => {
            if d.contains(['\r', '\n', '\0']) {
                return Err(io_err("HTTP CONNECT 目标域名包含非法字符"));
            }
            d.clone()
        }
        // IPv6 必须加方括号，否则 CONNECT 2001:db8::1:443 会被代理按
        // “主机 2001 / 端口 db8…” 解析。
        None => match target.ip {
            IpAddr::V6(ip) => format!("[{}]", ip),
            _ => target.ip.to_string(),
        },
    };
    let mut req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: keep-alive\r\n",
        host, target.port, host, target.port
    );
    let user = node.uuid.clone().unwrap_or_default();
    let pass = node.password.clone().unwrap_or_default();
    if !user.is_empty() {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", token));
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes()).await?;

    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    let mut scan_from = 0usize;
    let end = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                return Err(io_err("HTTP 代理被关闭"));
            }
            head.extend_from_slice(&buf[..n]);
            // 增量扫描头部结束位置，避免每读一次全量重扫。
            if let Some(pos) = head[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                break Ok(scan_from + pos + 4);
            }
            scan_from = head.len().saturating_sub(3);
            if head.len() > 8192 {
                return Err(io_err("HTTP 代理响应过长"));
            }
        }
    })
    .await
    .map_err(|_| io_err("HTTP 代理握手超时"))??;
    let text = String::from_utf8_lossy(&head[..end]);
    let status_line = text.lines().next().unwrap_or("");
    // 只解析状态行的状态码，避免误匹配头部其它位置的 " 200 "。
    // HTTP 代理对 CONNECT 返回 204 等其它 2xx 也表示隧道建立成功。
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !status_ok {
        return Err(io_err(format!("HTTP CONNECT 失败: {}", status_line)));
    }
    crate::logging::info(
        "http",
        format!(
            "HTTP 代理已连接 {} -> {}",
            node.label(),
            crate::outbound::display_target(&target)
        ),
    );
    // 与头部一起读到的早到数据必须保留，接在返回流前面，不能丢弃。
    let leftover = head[end..].to_vec();
    if leftover.is_empty() {
        Ok(sock)
    } else {
        Ok(Box::new(crate::outbound::PrefixedStream::new(
            leftover, sock,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_connect_formats_ipv6_and_accepts_any_2xx() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let node = Node {
            kind: "http".into(),
            server: "127.0.0.1".into(),
            port: addr.port(),
            ..Default::default()
        };
        let target = Target {
            ip: "2001:db8::1".parse().unwrap(),
            port: 443,
            domain: None,
        };
        let _stream = connect_http(&node, target)
            .await
            .expect("204 也是 CONNECT 成功");
        let request = rx.await.unwrap();
        assert!(
            request.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"),
            "{}",
            request
        );
        assert!(
            request.contains("Host: [2001:db8::1]:443\r\n"),
            "{}",
            request
        );
    }
}
