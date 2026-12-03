//! TUIC v5 客户端：QUIC + TLS keying-material 认证，认证后在同一 QUIC 连接上
//! 开双向流承载 TCP。
//!
//! 协议依据 TUIC v5（Itsusinn/tuic / rust-proxy/wind）：
//! - 头两字节固定 `VER=5` + `CMD`；认证 `CMD=0`，TCP 连接 `CMD=1`；
//! - 认证走单向流：`[5,0] + UUID(16) + TOKEN(32)`，TOKEN 是当前 TLS 会话的
//!   RFC5705 exporter，label 为 UUID 的 16 字节，context 为明文密码；
//! - TCP 走双向流：`[5,1] + 地址`。地址类型 `0x00` 域名（1 字节长度）、
//!   `0x01` IPv4、`0x02` IPv6，端口 2 字节大端；
//! - ALPN 默认 `h3`，认证失败由服务端直接关闭 QUIC 连接，协议本身没有认证响应帧。
//!
//! 本模块只负责 TCP 出站。TUIC 的 UDP relay（CMD=2/3/4）需要内核 UDP 会话层，
//! 在完成前由 `Node.udp` 和能力矩阵明确标注为不可用，避免 UI 显示支持但实际失败。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{Node, Target};
use crate::outbound::BoxStream;

const VER: u8 = 5;
const CMD_AUTH: u8 = 0;
const CMD_CONNECT: u8 = 1;
const CMD_PACKET: u8 = 2;
const CMD_DISSOCIATE: u8 = 3;
const ALPN: &[u8] = b"h3";

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

/// 解析标准 8-4-4-4-12 UUID，也接受无连字符的 32 位十六进制写法。
/// TUIC 的认证 label 直接用 UUID 的 16 字节，不能把字符串原样当 label。
pub fn parse_uuid(raw: &str) -> Option<[u8; 16]> {
    let hex: Vec<char> = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex[i * 2].to_digit(16)? as u8;
        let lo = hex[i * 2 + 1].to_digit(16)? as u8;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn auth_frame(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + 16 + 32);
    buf.push(VER);
    buf.push(CMD_AUTH);
    buf.extend_from_slice(uuid);
    buf.extend_from_slice(token);
    buf
}

/// TUIC 地址编码：域名优先，保留域名让服务端自行解析（与内核代理路径一致）。
fn encode_address(target: &Target) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    match target.domain.as_deref().filter(|d| !d.is_empty()) {
        Some(domain) => {
            if domain.len() > u8::MAX as usize {
                return Err(io_err("TUIC 目标域名超过 255 字节"));
            }
            buf.push(0x00);
            buf.push(domain.len() as u8);
            buf.extend_from_slice(domain.as_bytes());
            buf.extend_from_slice(&target.port.to_be_bytes());
        }
        None => match target.ip {
            IpAddr::V4(ip) => {
                buf.push(0x01);
                buf.extend_from_slice(&ip.octets());
                buf.extend_from_slice(&target.port.to_be_bytes());
            }
            IpAddr::V6(ip) => {
                buf.push(0x02);
                buf.extend_from_slice(&ip.octets());
                buf.extend_from_slice(&target.port.to_be_bytes());
            }
        },
    }
    Ok(buf)
}

fn connect_frame(target: &Target) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2 + 32);
    buf.push(VER);
    buf.push(CMD_CONNECT);
    buf.extend_from_slice(&encode_address(target)?);
    Ok(buf)
}

struct TuicTcp {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// 连接建立后必须让 endpoint 活着，否则 quinn 会随 endpoint 析构关闭连接。
    _endpoint: Arc<quinn::Endpoint>,
    /// 显式持有连接句柄，避免只依赖流内部的 ConnectionRef 计数。
    _conn: quinn::Connection,
}

impl AsyncRead for TuicTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map(|r| r.map_err(|e| io_err(format!("TUIC 写入失败: {}", e))))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map(|r| r.map_err(|e| io_err(format!("TUIC flush 失败: {}", e))))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map(|r| r.map_err(|e| io_err(format!("TUIC 关闭失败: {}", e))))
    }
}

async fn endpoint_for(server: SocketAddr) -> io::Result<quinn::Endpoint> {
    let bind = match server.ip() {
        IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    quinn::Endpoint::client(bind)
}

async fn authenticate(
    node: &Node,
    endpoint: &mut quinn::Endpoint,
    uuid: &[u8; 16],
    password: &str,
    disable_datagrams: bool,
) -> io::Result<quinn::Connection> {
    let insecure = node.insecure.unwrap_or(false);
    let tls = crate::outbound::tls_config_for_quic(insecure, ALPN);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone())
        .map_err(|e| io_err(format!("TUIC QUIC TLS 配置失败: {}", e)))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // 同 Hysteria2：5s 保活在多连接时持续唤醒 radio，放宽到 15s（idle 30s）。
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .map_err(|_| io_err("TUIC idle timeout 无效"))?,
    ));
    // UDP 走「一条 Packet 一个单向流」的 relay 模式：不向服务端声明 QUIC
    // DATAGRAM 能力，服务端就会按协议回落到单向流，避免 UDP 分片/乱序重组
    // 与 datagram 尺寸协商带来的额外失败面。
    if disable_datagrams {
        transport.datagram_receive_buffer_size(None);
    }
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);

    let server = crate::outbound::resolve(&node.server, node.port).await?;
    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let connecting = endpoint
        .connect(server, sni)
        .map_err(|e| io_err(format!("TUIC QUIC 连接参数失败: {}", e)))?;
    let conn = tokio::time::timeout(Duration::from_secs(12), connecting)
        .await
        .map_err(|_| io_err("TUIC QUIC 握手超时"))?
        .map_err(|e| io_err(format!("TUIC QUIC 握手失败: {}", e)))?;
    crate::logging::info(
        "tuic",
        format!("QUIC 已连接 {}:{} ({})", node.server, node.port, sni),
    );

    // exporter 绑定在已完成的 TLS 会话上；认证命令本身不能走 0-RTT。
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|_| io_err("TUIC 认证 token 导出失败（TLS 会话尚未就绪或输出长度非法）"))?;
    let frame = auth_frame(uuid, &token);

    let mut send = tokio::time::timeout(Duration::from_secs(10), conn.open_uni())
        .await
        .map_err(|_| io_err("TUIC 打开认证流超时"))?
        .map_err(|e| io_err(format!("TUIC 打开认证流失败: {}", e)))?;
    send.write_all(&frame)
        .await
        .map_err(|e| io_err(format!("TUIC 发送认证帧失败: {}", e)))?;
    send.finish()
        .map_err(|e| io_err(format!("TUIC 结束认证流失败: {}", e)))?;
    crate::logging::info("tuic", "认证帧已发送");
    Ok(conn)
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let uuid_raw = node
        .uuid
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("TUIC 缺少 UUID"))?;
    let uuid = parse_uuid(uuid_raw)
        .ok_or_else(|| io_err("TUIC UUID 格式无效，需要 8-4-4-4-12 十六进制"))?;
    let password = node
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("TUIC 缺少密码"))?;

    let server = crate::outbound::resolve(&node.server, node.port).await?;
    let mut endpoint = endpoint_for(server).await?;
    let conn = authenticate(node, &mut endpoint, &uuid, password, false).await?;
    let endpoint = Arc::new(endpoint);

    let (mut send, recv) = tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
        .await
        .map_err(|_| io_err("TUIC 打开流超时"))?
        .map_err(|e| io_err(format!("TUIC 打开流失败: {}", e)))?;

    let frame = connect_frame(&target)?;
    send.write_all(&frame)
        .await
        .map_err(|e| io_err(format!("TUIC 发送 Connect 帧失败: {}", e)))?;

    Ok(Box::new(TuicTcp {
        send,
        recv,
        _endpoint: endpoint,
        _conn: conn,
    }))
}

/// TUIC UDP relay 的一次 association。
///
/// 为了不在 UDP 热路径上做 QUIC DATAGRAM 的分片重组，客户端不声明
/// DATAGRAM 能力，所有报文都按 TUIC `Packet` 命令走独立单向流；服务端在
/// `max_datagram_size() == None` 时同样回落到单向流。每条流只承载一个 UDP
/// 报文，因此不需要在客户端维护跨流分片状态。
pub struct TuicUdp {
    conn: quinn::Connection,
    /// 保持 endpoint 生命周期；quinn 的连接句柄本身不拥有 endpoint。
    _endpoint: Arc<quinn::Endpoint>,
    assoc_id: u16,
    next_pkt_id: AtomicU16,
}

fn packet_frame(
    assoc_id: u16,
    pkt_id: u16,
    target: &Target,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(io_err("TUIC UDP 载荷超过 65535 字节"));
    }
    let mut buf = Vec::with_capacity(2 + 8 + 32 + payload.len());
    buf.push(VER);
    buf.push(CMD_PACKET);
    buf.extend_from_slice(&assoc_id.to_be_bytes());
    buf.extend_from_slice(&pkt_id.to_be_bytes());
    buf.push(1); // frag_total
    buf.push(0); // frag_id
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(&encode_address(target)?);
    buf.extend_from_slice(payload);
    Ok(buf)
}

async fn read_address(recv: &mut quinn::RecvStream) -> io::Result<Target> {
    let mut atyp = [0u8; 1];
    recv.read_exact(&mut atyp)
        .await
        .map_err(|e| io_err(format!("TUIC 读取地址类型失败: {}", e)))?;
    match atyp[0] {
        0x00 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| io_err(format!("TUIC 读取域名长度失败: {}", e)))?;
            let mut domain = vec![0u8; len[0] as usize];
            recv.read_exact(&mut domain)
                .await
                .map_err(|e| io_err(format!("TUIC 读取域名失败: {}", e)))?;
            let domain =
                String::from_utf8(domain).map_err(|_| io_err("TUIC 回包域名不是合法 UTF-8"))?;
            let mut port = [0u8; 2];
            recv.read_exact(&mut port)
                .await
                .map_err(|e| io_err(format!("TUIC 读取端口失败: {}", e)))?;
            Ok(Target {
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: u16::from_be_bytes(port),
                domain: Some(domain),
            })
        }
        0x01 => {
            let mut ip = [0u8; 4];
            recv.read_exact(&mut ip)
                .await
                .map_err(|e| io_err(format!("TUIC 读取 IPv4 失败: {}", e)))?;
            let mut port = [0u8; 2];
            recv.read_exact(&mut port)
                .await
                .map_err(|e| io_err(format!("TUIC 读取端口失败: {}", e)))?;
            Ok(Target {
                ip: IpAddr::V4(Ipv4Addr::from(ip)),
                port: u16::from_be_bytes(port),
                domain: None,
            })
        }
        0x02 => {
            let mut ip = [0u8; 16];
            recv.read_exact(&mut ip)
                .await
                .map_err(|e| io_err(format!("TUIC 读取 IPv6 失败: {}", e)))?;
            let mut port = [0u8; 2];
            recv.read_exact(&mut port)
                .await
                .map_err(|e| io_err(format!("TUIC 读取端口失败: {}", e)))?;
            Ok(Target {
                ip: IpAddr::V6(Ipv6Addr::from(ip)),
                port: u16::from_be_bytes(port),
                domain: None,
            })
        }
        0xff => Err(io_err("TUIC 回包地址为 None（仅分片续片允许）")),
        other => Err(io_err(format!("TUIC 未知地址类型: {other}"))),
    }
}

impl TuicUdp {
    pub async fn send_packet(&self, target: &Target, payload: &[u8]) -> io::Result<()> {
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let frame = packet_frame(self.assoc_id, pkt_id, target, payload)?;
        let mut send = tokio::time::timeout(Duration::from_secs(10), self.conn.open_uni())
            .await
            .map_err(|_| io_err("TUIC UDP 打开 Packet 流超时"))?
            .map_err(|e| io_err(format!("TUIC UDP 打开 Packet 流失败: {}", e)))?;
        send.write_all(&frame)
            .await
            .map_err(|e| io_err(format!("TUIC UDP 写 Packet 帧失败: {}", e)))?;
        send.finish()
            .map_err(|e| io_err(format!("TUIC UDP 结束 Packet 流失败: {}", e)))?;
        Ok(())
    }

    pub async fn recv_packet(&self) -> io::Result<(Target, Vec<u8>)> {
        let mut recv = tokio::time::timeout(Duration::from_secs(30), self.conn.accept_uni())
            .await
            .map_err(|_| io_err("TUIC UDP 等待回包超时"))?
            .map_err(|e| io_err(format!("TUIC UDP 等待回包流失败: {}", e)))?;
        let mut head = [0u8; 2];
        recv.read_exact(&mut head)
            .await
            .map_err(|e| io_err(format!("TUIC UDP 读取回包头失败: {}", e)))?;
        if head != [VER, CMD_PACKET] {
            return Err(io_err(format!("TUIC UDP 回包头不是 [5,2]: {head:?}")));
        }
        let mut cmd = [0u8; 8];
        recv.read_exact(&mut cmd)
            .await
            .map_err(|e| io_err(format!("TUIC UDP 读取回包命令失败: {}", e)))?;
        let assoc_id = u16::from_be_bytes([cmd[0], cmd[1]]);
        let frag_total = cmd[4];
        let frag_id = cmd[5];
        let size = u16::from_be_bytes([cmd[6], cmd[7]]) as usize;
        if assoc_id != self.assoc_id {
            return Err(io_err(format!("TUIC UDP 回包 assoc_id 不匹配: {assoc_id}")));
        }
        if frag_total != 1 || frag_id != 0 {
            return Err(io_err(format!(
                "TUIC UDP 单向流回包不应分片: {frag_id}/{frag_total}"
            )));
        }
        let target = read_address(&mut recv).await?;
        let mut payload = vec![0u8; size];
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| io_err(format!("TUIC UDP 读取回包载荷失败: {}", e)))?;
        Ok((target, payload))
    }

    pub async fn dissociate(&self) -> io::Result<()> {
        let mut frame = Vec::with_capacity(4);
        frame.push(VER);
        frame.push(CMD_DISSOCIATE);
        frame.extend_from_slice(&self.assoc_id.to_be_bytes());
        let mut send = tokio::time::timeout(Duration::from_secs(5), self.conn.open_uni())
            .await
            .map_err(|_| io_err("TUIC UDP Dissociate 打开流超时"))?
            .map_err(|e| io_err(format!("TUIC UDP Dissociate 打开流失败: {}", e)))?;
        send.write_all(&frame)
            .await
            .map_err(|e| io_err(format!("TUIC UDP 写 Dissociate 失败: {}", e)))?;
        send.finish()
            .map_err(|e| io_err(format!("TUIC UDP 结束 Dissociate 流失败: {}", e)))?;
        Ok(())
    }
}

pub async fn connect_udp(node: &Node, assoc_id: u16) -> io::Result<TuicUdp> {
    let uuid_raw = node
        .uuid
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("TUIC 缺少 UUID"))?;
    let uuid = parse_uuid(uuid_raw)
        .ok_or_else(|| io_err("TUIC UUID 格式无效，需要 8-4-4-4-12 十六进制"))?;
    let password = node
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("TUIC 缺少密码"))?;
    let server = crate::outbound::resolve(&node.server, node.port).await?;
    let mut endpoint = endpoint_for(server).await?;
    let conn = authenticate(node, &mut endpoint, &uuid, password, true).await?;
    let endpoint = Arc::new(endpoint);
    Ok(TuicUdp {
        conn,
        _endpoint: endpoint,
        assoc_id,
        next_pkt_id: AtomicU16::new(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_domain() -> Target {
        Target {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 443,
            domain: Some("ab.cd".into()),
        }
    }

    #[test]
    fn uuid_parses_canonical_and_compact_forms() {
        let expected = parse_uuid("123e4567-e89b-12d3-a456-426614174000").unwrap();
        assert_eq!(expected[0], 0x12);
        assert_eq!(expected[15], 0x00);
        assert_eq!(
            parse_uuid("123E4567E89B12D3A456426614174000"),
            Some(expected)
        );
        assert!(parse_uuid("123e4567-e89b-12d3-a456").is_none());
        assert!(parse_uuid("zzze4567-e89b-12d3-a456-426614174000").is_none());
    }

    #[test]
    fn auth_frame_layout_matches_spec() {
        let mut uuid = [0u8; 16];
        uuid[0] = 0xaa;
        let token = [0x11u8; 32];
        let frame = auth_frame(&uuid, &token);
        assert_eq!(frame.len(), 50);
        assert_eq!(&frame[..2], &[5, 0]);
        assert_eq!(&frame[2..18], &uuid);
        assert_eq!(&frame[18..50], &token);
    }

    #[test]
    fn domain_address_layout_matches_spec() {
        let frame = connect_frame(&target_domain()).unwrap();
        assert_eq!(
            &frame[..],
            &[5, 1, 0, 5, b'a', b'b', b'.', b'c', b'd', 0x01, 0xbb]
        );
    }

    #[test]
    fn packet_frame_layout_matches_spec() {
        let frame = packet_frame(7, 258, &target_domain(), b"hi").unwrap();
        assert_eq!(&frame[..2], &[5, 2]);
        assert_eq!(&frame[2..4], &7u16.to_be_bytes());
        assert_eq!(&frame[4..6], &258u16.to_be_bytes());
        assert_eq!(frame[6], 1);
        assert_eq!(frame[7], 0);
        assert_eq!(&frame[8..10], &2u16.to_be_bytes());
        assert_eq!(
            &frame[10..],
            &[0, 5, b'a', b'b', b'.', b'c', b'd', 0x01, 0xbb, b'h', b'i']
        );
    }

    #[test]
    fn ipv4_and_ipv6_addresses_use_big_endian_port() {
        let v4 = connect_frame(&Target {
            ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            port: 80,
            domain: None,
        })
        .unwrap();
        assert_eq!(&v4[..], &[5, 1, 1, 127, 0, 0, 1, 0, 80]);

        let v6 = connect_frame(&Target {
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 8443,
            domain: None,
        })
        .unwrap();
        assert_eq!(v6.len(), 2 + 1 + 16 + 2);
        assert_eq!(v6[2], 2);
        assert_eq!(&v6[3..19], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&v6[19..21], &8443u16.to_be_bytes());
    }
}
