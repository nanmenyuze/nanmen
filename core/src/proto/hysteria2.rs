//! Hysteria2 客户端：QUIC + HTTP/3 认证，认证后在同一 QUIC 连接上开双向流承载 TCP。
//!
//! 协议依据 apernet/hysteria v2：
//! - `POST https://hysteria/auth`，`:host` 必须是字面量 `hysteria`，状态码 233 表示成功；
//! - TCP 请求是新开 QUIC 双向流，首帧 `0x401` + 地址长度 + `host:port` + padding；
//! - 服务端响应首字节 0 表示成功，1 表示失败，随后是 message/padding。
//!
//! TCP 走双向流；UDP 走 QUIC DATAGRAM 的 `UDPMessage`（4B Session ID + 2B Packet ID +
//! 1B Fragment ID + 1B Fragment Count + varint 地址长度 + `host:port` + 载荷），
//! 由 `connect_udp` 与内核 `UdpMode::Hysteria2` 接入。服务端认证响应必须声明
//! `Hysteria-UDP: true`，否则 UDP 建连直接失败，不静默降级。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::config::{Node, Target};
use crate::outbound::BoxStream;

const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
const STATUS_AUTH_OK: u16 = 233;
const AUTH_PADDING_MIN: usize = 256;
const AUTH_PADDING_MAX: usize = 2048;
const TCP_PADDING_MIN: usize = 64;
const TCP_PADDING_MAX: usize = 512;
const MAX_MESSAGE_LEN: u64 = 2048;
const MAX_PADDING_LEN: u64 = 4096;
const UDP_MAX_FRAGMENTS: usize = 255;
const OBFS_SALAMANDER: &str = "salamander";
const OBFS_GECKO: &str = "gecko";
const OBFS_SALT_LEN: usize = 8;
const OBFS_HASH_LEN: usize = 32;
const GECKO_FRAGMENT_FLAG: u8 = 0x80;
const GECKO_MIN_FRAGMENTS: usize = 2;
const GECKO_MAX_FRAGMENTS: usize = 8;
const GECKO_MIN_PACKET_SIZE: usize = 512;
const GECKO_MAX_PACKET_SIZE: usize = 1200;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(30);
const GECKO_MAX_PENDING: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObfsKind {
    Salamander,
    Gecko,
}

struct GeckoBuf {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    created: Instant,
}

/// Gecko 的接收侧重组器。短头包直接透传；长头包按 `(msgID, chunkIdx)` 重组。
pub struct GeckoReassembler {
    pending: HashMap<u8, GeckoBuf>,
    order: Vec<u8>,
}

impl GeckoReassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn gc(&mut self) {
        let now = Instant::now();
        self.order.retain(|msg| {
            let keep = self
                .pending
                .get(msg)
                .map(|b| now.duration_since(b.created) < GECKO_REASSEMBLY_TTL)
                .unwrap_or(false);
            if !keep {
                self.pending.remove(msg);
            }
            keep
        });
        while self.pending.len() > GECKO_MAX_PENDING {
            if let Some(msg) = self.order.first().copied() {
                self.order.remove(0);
                self.pending.remove(&msg);
            } else {
                break;
            }
        }
    }

    /// 传入 Salamander 解混淆后的 UDP 载荷，返回完整 QUIC 包或 `None`（还缺分片）。
    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let Some(first) = packet.first().copied() else {
            return None;
        };
        if first & 0x80 == 0 {
            return Some(packet.to_vec());
        }
        if packet.len() < 5 || first != GECKO_FRAGMENT_FLAG {
            return None;
        }
        let msg_id = packet[1];
        let packed = packet[2];
        // 规范写作 chunkIdx:4 | totalChunks:4，按高 4 位为 chunkIdx 解析；
        // 同时兼容少数实现把两个 nibble 反过来写的情况。
        let high_idx = (packed >> 4) as usize;
        let high_total = (packed & 0x0f) as usize;
        let (chunk_idx, total) = if (GECKO_MIN_FRAGMENTS..=GECKO_MAX_FRAGMENTS)
            .contains(&high_total)
            && high_idx < high_total
        {
            (high_idx, high_total)
        } else {
            let low_idx = (packed & 0x0f) as usize;
            let low_total = (packed >> 4) as usize;
            if !(GECKO_MIN_FRAGMENTS..=GECKO_MAX_FRAGMENTS).contains(&low_total)
                || low_idx >= low_total
            {
                return None;
            }
            (low_idx, low_total)
        };
        let pad_len = u16::from_be_bytes([packet[3], packet[4]]) as usize;
        let chunk_start = 5usize.checked_add(pad_len)?;
        if chunk_start >= packet.len() {
            return None;
        }
        let chunk = packet[chunk_start..].to_vec();

        self.gc();
        if let Some(buf) = self.pending.get(&msg_id) {
            if buf.total as usize != total {
                self.pending.remove(&msg_id);
                self.order.retain(|m| *m != msg_id);
            }
        }
        let entry = self.pending.entry(msg_id).or_insert_with(|| {
            self.order.push(msg_id);
            GeckoBuf {
                total: total as u8,
                parts: vec![None; total],
                created: Instant::now(),
            }
        });
        if entry.parts[chunk_idx].is_none() {
            entry.parts[chunk_idx] = Some(chunk);
        }
        if entry.parts.iter().all(Option::is_some) {
            let parts = self.pending.remove(&msg_id)?;
            self.order.retain(|m| *m != msg_id);
            let mut out = Vec::new();
            for part in parts.parts {
                out.extend_from_slice(&part?);
            }
            return Some(out);
        }
        None
    }
}

impl Default for GeckoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

/// 按 Gecko 规范把单个 QUIC 包切成分片并逐片做 Salamander。
/// 短头包（首字节高位为 0）直接按 Salamander 发出；长头包拆成 2..=8 片。
pub fn gecko_wrap_packet(psk: &[u8], packet: &[u8]) -> Vec<Vec<u8>> {
    if packet.is_empty() || packet[0] & 0x80 == 0 || packet.len() < GECKO_MIN_FRAGMENTS {
        return vec![salamander_wrap(psk, packet)];
    }
    let mut rng = rand::thread_rng();
    let max_frags = GECKO_MAX_FRAGMENTS.min(packet.len());
    let total = rng.gen_range(GECKO_MIN_FRAGMENTS..=max_frags);
    let mut cuts = Vec::with_capacity(total - 1);
    while cuts.len() < total - 1 {
        let cut = rng.gen_range(1..packet.len());
        if !cuts.contains(&cut) {
            cuts.push(cut);
        }
    }
    cuts.sort_unstable();
    let mut frames = Vec::with_capacity(total);
    let msg_id = rng.gen::<u8>();
    let mut start = 0usize;
    for (idx, end) in cuts
        .iter()
        .copied()
        .chain(std::iter::once(packet.len()))
        .enumerate()
    {
        let chunk = &packet[start..end];
        // 与官方实现一致：min/max 约束的是最终 UDP 包（含 Salamander 8B salt）。
        let min_len = OBFS_SALT_LEN + 5 + chunk.len();
        let target_len = if min_len >= GECKO_MAX_PACKET_SIZE {
            min_len
        } else {
            let lo = min_len.max(GECKO_MIN_PACKET_SIZE);
            if lo >= GECKO_MAX_PACKET_SIZE {
                lo
            } else {
                rng.gen_range(lo..=GECKO_MAX_PACKET_SIZE)
            }
        };
        let pad_len = target_len - min_len;
        let frame_len = target_len - OBFS_SALT_LEN;
        let mut frame = Vec::with_capacity(frame_len);
        frame.push(GECKO_FRAGMENT_FLAG);
        frame.push(msg_id);
        frame.push(((idx as u8) << 4) | total as u8);
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        for _ in 0..pad_len {
            frame.push(rng.gen::<u8>());
        }
        frame.extend_from_slice(chunk);
        frames.push(salamander_wrap(psk, &frame));
        start = end;
    }
    frames
}

type Blake2b256 = Blake2b<U32>;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    if v < 64 {
        buf.push(v as u8);
    } else if v < 16384 {
        buf.push(0x40 | (v >> 8) as u8);
        buf.push((v & 0xff) as u8);
    } else if v < 1_073_741_824 {
        buf.push(0x80 | (v >> 24) as u8);
        buf.push((v >> 16) as u8);
        buf.push((v >> 8) as u8);
        buf.push((v & 0xff) as u8);
    } else {
        v &= 0x3fff_ffff_ffff_ffff;
        buf.push(0xc0 | (v >> 56) as u8);
        for shift in [48, 40, 32, 24, 16, 8, 0] {
            buf.push(((v >> shift) & 0xff) as u8);
        }
    }
}

async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut value = (first[0] & 0x3f) as u64;
    for _ in 1..len {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).await?;
        value = (value << 8) | b[0] as u64;
    }
    Ok(value)
}

fn random_padding(min: usize, max: usize) -> Vec<u8> {
    let span = (max - min).max(1);
    let len = min + (rand::thread_rng().next_u32() as usize) % span;
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Hysteria 的认证 padding 是大小写字母+数字，长度 256..2048；用二进制会
/// 被服务端当作非法 header，必须按它自己的字符集生成。
fn random_text(min: usize, max: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let span = (max - min).max(1);
    let len = min + (rand::thread_rng().next_u32() as usize) % span;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = (rand::thread_rng().next_u32() as usize) % CHARS.len();
        out.push(CHARS[idx] as char);
    }
    out
}

fn authority(target: &Target) -> String {
    match &target.domain {
        Some(d) => format!("{}:{}", d, target.port),
        None => match target.ip {
            IpAddr::V4(v4) => format!("{}:{}", v4, target.port),
            IpAddr::V6(v6) => format!("[{}]:{}", v6, target.port),
        },
    }
}

struct HysteriaTcp {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// 连接建立后必须让 endpoint 活着，否则 quinn 会随 endpoint 析构关闭连接。
    _endpoint: Arc<quinn::Endpoint>,
    /// 显式持有连接句柄，避免只依赖流内部的 ConnectionRef 计数。
    _conn: quinn::Connection,
    /// Salamander 中继；drop 时 abort，避免后台 UDP 任务泄漏。
    _relay: Option<ObfsRelay>,
}

impl AsyncRead for HysteriaTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for HysteriaTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map(|r| r.map_err(|e| io_err(format!("Hysteria2 写入失败: {}", e))))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map(|r| r.map_err(|e| io_err(format!("Hysteria2 flush 失败: {}", e))))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map(|r| r.map_err(|e| io_err(format!("Hysteria2 关闭失败: {}", e))))
    }
}

fn salamander_hash(psk: &[u8], salt: &[u8]) -> [u8; OBFS_HASH_LEN] {
    let mut hash = [0u8; OBFS_HASH_LEN];
    let mut h = Blake2b256::new();
    h.update(psk);
    h.update(salt);
    hash.copy_from_slice(&h.finalize());
    hash
}

pub fn salamander_wrap(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; OBFS_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let hash = salamander_hash(psk, &salt);
    let mut out = Vec::with_capacity(OBFS_SALT_LEN + payload.len());
    out.extend_from_slice(&salt);
    out.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ hash[i % OBFS_HASH_LEN]),
    );
    out
}

pub fn salamander_unwrap(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < OBFS_SALT_LEN + 1 {
        return None;
    }
    let salt = &packet[..OBFS_SALT_LEN];
    let hash = salamander_hash(psk, salt);
    Some(
        packet[OBFS_SALT_LEN..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ hash[i % OBFS_HASH_LEN])
            .collect(),
    )
}

/// QUIC 的本地目的地址固定。中继可混淆 UDP，也可在同一 QUIC 会话中轮换外部端口。
pub struct ObfsRelay {
    pub local_addr: SocketAddr,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Drop for ObfsRelay {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn wildcard_addr(ip: IpAddr) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    }
}

async fn connect_relay_socket(server: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(wildcard_addr(server.ip())).await?;
    socket.connect(server).await?;
    Ok(socket)
}

pub async fn start_obfs_relay(
    server: SocketAddr,
    psk: &[u8],
    kind: ObfsKind,
) -> io::Result<ObfsRelay> {
    if psk.is_empty() {
        return Err(io_err("混淆密码为空"));
    }
    start_udp_relay(server, Some((kind, psk.to_vec())), Vec::new(), HOP_INTERVAL).await
}

async fn start_udp_relay(
    mut server: SocketAddr,
    obfs: Option<(ObfsKind, Vec<u8>)>,
    ports: Vec<u16>,
    interval: Duration,
) -> io::Result<ObfsRelay> {
    let loopback = if server.is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    };
    let local = UdpSocket::bind(SocketAddr::new(loopback, 0)).await?;
    let local_addr = local.local_addr()?;
    let mut remote = connect_relay_socket(server).await?;
    let task = tokio::spawn(async move {
        let mut peer: Option<SocketAddr> = None;
        let mut previous: Option<UdpSocket> = None;
        let mut from_local = vec![0u8; 65535];
        let mut from_remote = vec![0u8; 65535];
        let mut from_previous = vec![0u8; 65535];
        let mut gecko = GeckoReassembler::new();
        let hopping = ports.len() > 1;
        let hop = tokio::time::sleep(interval);
        tokio::pin!(hop);
        loop {
            tokio::select! {
                _ = &mut hop, if hopping => {
                    hop.as_mut().reset(tokio::time::Instant::now() + interval);
                    let Some(port) = random_port(&ports, Some(server.port())) else { continue };
                    let mut next = server;
                    next.set_port(port);
                    match connect_relay_socket(next).await {
                        Ok(socket) => {
                            // 旧 socket 多留一轮，让切换期间在途的包仍可抵达 QUIC。
                            previous = Some(std::mem::replace(&mut remote, socket));
                            server = next;
                        }
                        Err(e) => crate::logging::warn("hysteria2", format!("切换 UDP 端口失败: {e}")),
                    }
                }
                r = local.recv_from(&mut from_local) => {
                    let (n, addr) = r?;
                    if n == 0 { continue; }
                    if *peer.get_or_insert(addr) != addr { continue; }
                    let packets = match obfs.as_ref() {
                        Some((ObfsKind::Salamander, psk)) => vec![salamander_wrap(psk, &from_local[..n])],
                        Some((ObfsKind::Gecko, psk)) => gecko_wrap_packet(psk, &from_local[..n]),
                        None => Vec::new(),
                    };
                    if obfs.is_none() {
                        send_relay_packet(&remote, &from_local[..n], hopping).await?;
                    }
                    for packet in packets {
                        send_relay_packet(&remote, &packet, hopping).await?;
                    }
                }
                received = async {
                    tokio::select! {
                        r = remote.recv(&mut from_remote) => r.map(|n| &from_remote[..n]),
                        r = async {
                            match previous.as_ref() {
                                Some(socket) => socket.recv(&mut from_previous).await,
                                None => std::future::pending::<io::Result<usize>>().await,
                            }
                        } => r.map(|n| &from_previous[..n]),
                    }
                } => {
                    let Some(addr) = peer else { continue };
                    let packet = match received {
                        Ok(packet) => packet,
                        Err(e) if hopping && e.kind() == io::ErrorKind::ConnectionRefused => continue,
                        Err(e) => return Err(e),
                    };
                    if let Some((kind, psk)) = obfs.as_ref() {
                        let Some(payload) = salamander_unwrap(psk, packet) else { continue };
                        let payload = match kind {
                            ObfsKind::Salamander => Some(payload),
                            ObfsKind::Gecko => gecko.feed(&payload),
                        };
                        if let Some(payload) = payload {
                            local.send_to(&payload, addr).await?;
                        }
                    } else {
                        local.send_to(packet, addr).await?;
                    }
                }
            }
        }
    });
    Ok(ObfsRelay {
        local_addr,
        task: Some(task),
    })
}

async fn send_relay_packet(socket: &UdpSocket, data: &[u8], hopping: bool) -> io::Result<()> {
    match socket.send(data).await {
        Ok(_) => Ok(()),
        // 当前端口暂时不可达时，保留中继，让 QUIC 有机会在下一轮恢复。
        Err(e) if hopping && e.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Err(e) => Err(e),
    }
}

fn obfs_settings(node: &Node) -> io::Result<Option<(ObfsKind, Vec<u8>)>> {
    let Some(method) = node.method.as_deref().filter(|m| !m.is_empty()) else {
        return Ok(None);
    };
    let kind = if method.eq_ignore_ascii_case(OBFS_SALAMANDER) {
        ObfsKind::Salamander
    } else if method.eq_ignore_ascii_case(OBFS_GECKO) {
        ObfsKind::Gecko
    } else {
        return Err(io_err(format!(
            "Hysteria2 暂不支持混淆类型 {method}（仅支持 Salamander/Gecko）"
        )));
    };
    let psk = node
        .flow
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| io_err("Hysteria2 混淆缺少 obfs-password"))?;
    Ok(Some((kind, psk.as_bytes().to_vec())))
}

async fn endpoint_and_connect_addr(
    node: &Node,
    server: SocketAddr,
    ports: &[u16],
) -> io::Result<(quinn::Endpoint, SocketAddr, Option<ObfsRelay>)> {
    let endpoint = quinn::Endpoint::client(wildcard_addr(server.ip()))?;
    let obfs = obfs_settings(node)?;
    if obfs.is_none() && ports.len() < 2 {
        return Ok((endpoint, server, None));
    }
    let relay = start_udp_relay(server, obfs, ports.to_vec(), HOP_INTERVAL).await?;
    Ok((endpoint, relay.local_addr, Some(relay)))
}

fn timeout_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

fn h3_connection_error(stage: &str, err: h3::error::ConnectionError) -> io::Error {
    let kind = if err.is_h3_no_error() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, format!("Hysteria2 {stage}: {err}"))
}

fn h3_stream_error(stage: &str, err: h3::error::StreamError) -> io::Error {
    let reset = err.is_h3_no_error()
        || matches!(&err, h3::error::StreamError::RemoteTerminate { code, .. }
            if *code == h3::error::Code::H3_NO_ERROR);
    let kind = if reset {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, format!("Hysteria2 {stage}: {err}"))
}

pub(crate) fn parse_cert_pin(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let hex = if value.contains(':') {
        if value.split(':').any(|part| part.len() != 2) {
            return None;
        }
        value.replace(':', "")
    } else {
        value.to_owned()
    };
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
}

async fn authenticate(
    node: &Node,
    endpoint: &mut quinn::Endpoint,
    connect_addr: SocketAddr,
    server: SocketAddr,
) -> io::Result<(quinn::Connection, bool)> {
    let insecure = node.insecure.unwrap_or(false);
    let tls = if let Some(value) = node.pin_sha256.as_deref() {
        let pin = parse_cert_pin(value).ok_or_else(|| io_err("Hysteria2 证书指纹格式无效"))?;
        crate::outbound::tls_config_with_pin(insecure, b"h3", pin)
    } else {
        crate::outbound::tls_config_for_quic(insecure, b"h3")
    };
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone())
        .map_err(|e| io_err(format!("Hysteria2 QUIC TLS 配置失败: {}", e)))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // 后台省电：每条 TCP 连接各占一条 QUIC，20+ 连接时 5s 保活等于每秒数包，
    // radio 无法进入省电。idle timeout 30s，15s 保活仍留 15s 余量。
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .map_err(|_| io_err("Hysteria2 idle timeout 无效"))?,
    ));
    // UDP 走 QUIC DATAGRAM；Hysteria2 认证成功后由 Hysteria-UDP 头决定是否可用。
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);

    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let connecting = endpoint
        .connect(connect_addr, sni)
        .map_err(|e| io_err(format!("Hysteria2 QUIC 连接参数失败: {}", e)))?;
    let conn = tokio::time::timeout(Duration::from_secs(12), connecting)
        .await
        .map_err(|_| timeout_error("Hysteria2 QUIC 握手超时"))?
        .map_err(|e| {
            let kind = io::Error::from(e.clone()).kind();
            io::Error::new(kind, format!("Hysteria2 QUIC 握手失败: {e}"))
        })?;
    crate::logging::info(
        "hysteria2",
        format!("QUIC 已连接 {}:{} ({})", server.ip(), server.port(), sni),
    );

    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) =
        tokio::time::timeout(Duration::from_secs(10), h3::client::new(h3_conn))
            .await
            .map_err(|_| timeout_error("Hysteria2 HTTP/3 初始化超时"))?
            .map_err(|e| h3_connection_error("HTTP/3 初始化失败", e))?;
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });

    let auth = node
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("Hysteria2 缺少认证密码"))?;
    let padding_text = random_text(AUTH_PADDING_MIN, AUTH_PADDING_MAX);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", auth)
        .header("Hysteria-CC-RX", "0")
        .header("Hysteria-Padding", padding_text)
        .body(())
        .map_err(|e| io_err(format!("Hysteria2 认证请求构造失败: {}", e)))?;

    let mut stream = tokio::time::timeout(Duration::from_secs(10), send_request.send_request(req))
        .await
        .map_err(|_| timeout_error("Hysteria2 认证请求发送超时"))?
        .map_err(|e| h3_stream_error("认证请求发送失败", e))?;
    tokio::time::timeout(Duration::from_secs(10), stream.finish())
        .await
        .map_err(|_| timeout_error("Hysteria2 认证请求结束超时"))?
        .map_err(|e| h3_stream_error("认证请求结束失败", e))?;
    let resp = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
        .await
        .map_err(|_| timeout_error("Hysteria2 认证响应超时"))?
        .map_err(|e| h3_stream_error("认证响应失败", e))?;
    let status = resp.status().as_u16();
    if status != STATUS_AUTH_OK {
        return Err(io_err(format!(
            "Hysteria2 认证失败，服务端状态码 {}（需要 233）",
            status
        )));
    }
    let udp_enabled = resp
        .headers()
        .get("Hysteria-UDP")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    crate::logging::info("hysteria2", format!("认证通过，服务端 UDP={}", udp_enabled));

    // HTTP/3 的 SendRequest 一旦 drop 会触发连接关闭；保活任务让它与 QUIC 连接同寿命。
    tokio::spawn(async move {
        let _keep = send_request;
        std::future::pending::<()>().await;
    });

    Ok((conn, udp_enabled))
}

/// Hysteria2 UDP relay：认证后使用 QUIC DATAGRAM 承载 UDPMessage。
///
/// 报文头固定 4B Session ID + 2B Packet ID + 1B Fragment ID + 1B Fragment Count，
/// 随后是 QUIC varint 地址长度、`host:port` 字符串和载荷。超过当前 datagram
/// 上限时按 Fragment 拆分；接收端按 `(Session ID, Packet ID, Addr)` 重组。
pub struct HysteriaUdp {
    conn: quinn::Connection,
    _endpoint: Arc<quinn::Endpoint>,
    _relay: Option<ObfsRelay>,
    session_id: u32,
    next_packet_id: AtomicU16,
    pending: HashMap<(u32, u16, String), FragBuf>,
}

struct FragBuf {
    parts: Vec<Option<Vec<u8>>>,
    created: Instant,
}

struct UdpMessage {
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: String,
    payload: Vec<u8>,
}

fn varint_len(v: u64) -> usize {
    if v < 64 {
        1
    } else if v < 16384 {
        2
    } else if v < 1_073_741_824 {
        4
    } else {
        8
    }
}

fn get_varint(buf: &[u8]) -> io::Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| io_err("Hysteria2 UDP varint 为空"))?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(io_err("Hysteria2 UDP varint 长度不足"));
    }
    let mut value = (first & 0x3f) as u64;
    for b in &buf[1..len] {
        value = (value << 8) | *b as u64;
    }
    Ok((value, len))
}

fn udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 2 + addr.len() + payload.len());
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&packet_id.to_be_bytes());
    buf.push(frag_id);
    buf.push(frag_count);
    put_varint(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn parse_udp_message(buf: &[u8]) -> io::Result<UdpMessage> {
    if buf.len() < 8 {
        return Err(io_err("Hysteria2 UDP 报文头不足 8 字节"));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || frag_id >= frag_count {
        return Err(io_err("Hysteria2 UDP 分片参数无效"));
    }
    let (addr_len, prefix) = get_varint(&buf[8..])?;
    let start = 8 + prefix;
    let end = start
        .checked_add(addr_len as usize)
        .ok_or_else(|| io_err("Hysteria2 UDP 地址长度溢出"))?;
    if end > buf.len() {
        return Err(io_err("Hysteria2 UDP 地址长度超过报文"));
    }
    let addr = String::from_utf8(buf[start..end].to_vec())
        .map_err(|_| io_err("Hysteria2 UDP 地址不是合法 UTF-8"))?;
    Ok(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        payload: buf[end..].to_vec(),
    })
}

fn parse_target(addr: &str) -> io::Result<Target> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(Target {
            ip: sock.ip(),
            port: sock.port(),
            domain: None,
        });
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| io_err(format!("Hysteria2 UDP 地址缺少端口: {addr}")))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io_err(format!("Hysteria2 UDP 端口无效: {addr}")))?;
    if host.is_empty() {
        return Err(io_err(format!("Hysteria2 UDP 地址缺少主机: {addr}")));
    }
    Ok(Target {
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port,
        domain: Some(host.trim_matches(['[', ']']).to_string()),
    })
}

impl HysteriaUdp {
    fn send_fragment(&self, frame: Vec<u8>) -> io::Result<()> {
        self.conn
            .send_datagram(bytes::Bytes::from(frame))
            .map_err(|e| io_err(format!("Hysteria2 UDP 发送 datagram 失败: {}", e)))
    }

    pub fn send_packet(&self, target: &Target, payload: &[u8]) -> io::Result<()> {
        let addr = authority(target);
        let max_datagram = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| io_err("Hysteria2 服务端未协商 QUIC DATAGRAM"))?;
        let fixed = 8 + varint_len(addr.len() as u64) + addr.len();
        let chunk = max_datagram.saturating_sub(fixed).max(1);
        let frag_count = ((payload.len() + chunk - 1) / chunk).max(1);
        if frag_count > UDP_MAX_FRAGMENTS {
            return Err(io_err("Hysteria2 UDP 载荷过大，分片数超过 255"));
        }
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        for frag_id in 0..frag_count {
            let start = frag_id * chunk;
            let end = (start + chunk).min(payload.len());
            let frame = udp_message(
                self.session_id,
                packet_id,
                frag_id as u8,
                frag_count as u8,
                &addr,
                &payload[start..end],
            );
            self.send_fragment(frame)?;
        }
        Ok(())
    }

    pub async fn recv_packet(&mut self) -> io::Result<(Target, Vec<u8>)> {
        loop {
            let datagram = tokio::time::timeout(Duration::from_secs(30), self.conn.read_datagram())
                .await
                .map_err(|_| io_err("Hysteria2 UDP 等待回包超时"))?
                .map_err(|e| io_err(format!("Hysteria2 UDP 读取 datagram 失败: {}", e)))?;
            let msg = parse_udp_message(&datagram)?;
            if msg.session_id != self.session_id {
                continue;
            }
            if msg.frag_count == 1 {
                return Ok((parse_target(&msg.addr)?, msg.payload));
            }
            let key = (msg.session_id, msg.packet_id, msg.addr);
            self.pending
                .retain(|_, v| v.created.elapsed() < Duration::from_secs(30));
            if self.pending.len() > 128 {
                self.pending.clear();
            }
            let entry = self.pending.entry(key.clone()).or_insert_with(|| FragBuf {
                parts: vec![None; msg.frag_count as usize],
                created: Instant::now(),
            });
            if entry.parts.len() != msg.frag_count as usize {
                entry.parts = vec![None; msg.frag_count as usize];
                entry.created = Instant::now();
            }
            if entry.parts[msg.frag_id as usize].is_none() {
                entry.parts[msg.frag_id as usize] = Some(msg.payload);
            }
            if entry.parts.iter().all(Option::is_some) {
                let parts = self.pending.remove(&key).expect("pending entry must exist");
                let mut payload = Vec::new();
                for part in parts.parts {
                    payload.extend_from_slice(&part.expect("fragment must be present"));
                }
                return Ok((parse_target(&key.2)?, payload));
            }
        }
    }
}

/// 展开端口跳跃表达式："20000-30000,50000,40000-40010"。
/// 非法段忽略；池为空时调用方回退到固定 port。
pub fn hop_ports(expr: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in expr.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                if lo >= 1 && hi <= 65535 && lo <= hi {
                    for v in lo..=hi {
                        out.push(v as u16);
                        if out.len() >= 65536 {
                            return out;
                        }
                    }
                }
            }
        } else if let Ok(v) = part.parse::<u32>() {
            if (1..=65535).contains(&v) {
                out.push(v as u16);
            }
        }
    }
    out
}

const HOP_INTERVAL: Duration = Duration::from_secs(30);
const FIRST_DIAL_BUDGET: Duration = Duration::from_secs(5);

fn node_ports(node: &Node) -> Vec<u16> {
    let mut ports = node.port_hop.as_deref().map(hop_ports).unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn random_port(ports: &[u16], exclude: Option<u16>) -> Option<u16> {
    let available = ports.len() - usize::from(exclude.is_some_and(|port| ports.contains(&port)));
    if available == 0 {
        return None;
    }
    let choice = rand::thread_rng().gen_range(0..available);
    ports
        .iter()
        .copied()
        .filter(|port| Some(*port) != exclude)
        .nth(choice)
}

async fn dial_with_retry<T, F, Fut>(node: &Node, ports: &[u16], mut dial: F) -> io::Result<T>
where
    F: FnMut(u16) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let first = random_port(ports, None).unwrap_or(node.port);
    let alternate = random_port(ports, Some(first));
    let result = if alternate.is_some() {
        tokio::time::timeout(FIRST_DIAL_BUDGET, dial(first))
            .await
            .unwrap_or_else(|_| Err(timeout_error("Hysteria2 首个端口建连超时")))
    } else {
        dial(first).await
    };
    match result {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused
            ) =>
        {
            let retry_port = alternate.unwrap_or(first);
            crate::logging::warn(
                "hysteria2",
                format!(
                    "{} UDP 端口 {} 建连失败（{}），重试端口 {}",
                    node.name, first, e, retry_port
                ),
            );
            dial(retry_port).await
        }
        result => result,
    }
}

pub async fn connect_udp(node: &Node) -> io::Result<HysteriaUdp> {
    let pool = node_ports(node);
    let ports = pool.as_slice();
    dial_with_retry(node, ports, |port| connect_udp_once(node, ports, port)).await
}

async fn connect_udp_once(node: &Node, ports: &[u16], port: u16) -> io::Result<HysteriaUdp> {
    let server = crate::outbound::resolve(&node.server, port).await?;
    let (mut endpoint, connect_addr, relay) =
        endpoint_and_connect_addr(node, server, ports).await?;
    let (conn, udp_enabled) = authenticate(node, &mut endpoint, connect_addr, server).await?;
    if !udp_enabled {
        return Err(io_err(
            "Hysteria2 服务端未启用 UDP relay（Hysteria-UDP != true）",
        ));
    }
    if conn.max_datagram_size().is_none() {
        return Err(io_err("Hysteria2 服务端未协商 QUIC DATAGRAM，无法承载 UDP"));
    }
    let endpoint = Arc::new(endpoint);
    Ok(HysteriaUdp {
        conn,
        _endpoint: endpoint,
        _relay: relay,
        session_id: rand::thread_rng().next_u32(),
        next_packet_id: AtomicU16::new(0),
        pending: HashMap::new(),
    })
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let pool = node_ports(node);
    let ports = pool.as_slice();
    let target = &target;
    dial_with_retry(node, ports, |port| connect_once(node, target, ports, port)).await
}

async fn connect_once(
    node: &Node,
    target: &Target,
    ports: &[u16],
    port: u16,
) -> io::Result<BoxStream> {
    let server = crate::outbound::resolve(&node.server, port).await?;
    let (mut endpoint, connect_addr, relay) =
        endpoint_and_connect_addr(node, server, ports).await?;
    let (conn, _udp_enabled) = authenticate(node, &mut endpoint, connect_addr, server).await?;
    let endpoint = Arc::new(endpoint);

    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
        .await
        .map_err(|_| timeout_error("Hysteria2 打开流超时"))?
        .map_err(|e| io_err(format!("Hysteria2 打开流失败: {}", e)))?;

    let addr = authority(target);
    let mut req = Vec::with_capacity(128);
    put_varint(&mut req, FRAME_TYPE_TCP_REQUEST);
    put_varint(&mut req, addr.len() as u64);
    req.extend_from_slice(addr.as_bytes());
    let padding = random_padding(TCP_PADDING_MIN, TCP_PADDING_MAX);
    put_varint(&mut req, padding.len() as u64);
    req.extend_from_slice(&padding);
    send.write_all(&req)
        .await
        .map_err(|e| io_err(format!("Hysteria2 发送 TCP 请求失败: {}", e)))?;

    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| io_err(format!("Hysteria2 读取 TCP 响应失败: {}", e)))?;
    let msg_len = read_varint(&mut recv).await?;
    if msg_len > MAX_MESSAGE_LEN {
        return Err(io_err("Hysteria2 响应 message 过长"));
    }
    let mut msg = vec![0u8; msg_len as usize];
    if msg_len > 0 {
        recv.read_exact(&mut msg)
            .await
            .map_err(|e| io_err(format!("Hysteria2 读取错误信息失败: {}", e)))?;
    }
    let padding_len = read_varint(&mut recv).await?;
    if padding_len > MAX_PADDING_LEN {
        return Err(io_err("Hysteria2 响应 padding 过长"));
    }
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len as usize];
        recv.read_exact(&mut padding)
            .await
            .map_err(|e| io_err(format!("Hysteria2 读取 padding 失败: {}", e)))?;
    }
    if status[0] != 0 {
        let message = String::from_utf8_lossy(&msg).to_string();
        return Err(io_err(format!(
            "Hysteria2 服务端拒绝 TCP 请求：{}",
            if message.is_empty() {
                "无错误信息"
            } else {
                &message
            }
        )));
    }

    crate::logging::info("hysteria2", format!("TCP 出站已建立：{}", addr));
    Ok(Box::new(HysteriaTcp {
        send,
        recv,
        _endpoint: endpoint,
        _conn: conn,
        _relay: relay,
    }))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn timeout_retries_a_different_port() {
        let node = Node::default();
        let mut attempted = Vec::new();
        let used = dial_with_retry(&node, &[20000, 20001], |port| {
            attempted.push(port);
            std::future::ready(if attempted.len() == 1 {
                Err(timeout_error("握手超时"))
            } else {
                Ok(port)
            })
        })
        .await
        .unwrap();
        assert_eq!(attempted.len(), 2);
        assert_ne!(attempted[0], used);
    }

    #[tokio::test]
    async fn relay_switches_ports_without_changing_its_quic_address() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let ports = vec![first_addr.port(), second.local_addr().unwrap().port()];
        let relay = start_udp_relay(first_addr, None, ports, Duration::from_millis(180))
            .await
            .unwrap();
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        app.connect(relay.local_addr).await.unwrap();
        app.send(b"before").await.unwrap();
        let mut received = [0u8; 32];
        let (n, first_peer) =
            tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&received[..n], b"before");

        let second_peer = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                app.send(b"after").await.unwrap();
                tokio::select! {
                    packet = second.recv_from(&mut received) => break packet.unwrap().1,
                    _ = tokio::time::sleep(Duration::from_millis(15)) => {}
                }
            }
        })
        .await
        .unwrap();
        assert_ne!(first_peer, second_peer);
        second.send_to(b"new", second_peer).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), app.recv(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..n], b"new");
    }

    #[test]
    fn port_hop_expression_expands_and_falls_back() {
        assert_eq!(hop_ports("50000"), vec![50000]);
        assert_eq!(
            hop_ports("20000-20003,50000"),
            vec![20000, 20001, 20002, 20003, 50000]
        );
        assert!(hop_ports("").is_empty());
        assert!(hop_ports("abc,0,70000,90-10").is_empty());
        // 范围只取合法段，非法段不影响其余端口
        assert_eq!(hop_ports("abc,24443-24444").len(), 2);
    }

    use super::*;

    #[test]
    fn varint_matches_quic_ranges() {
        let mut b = Vec::new();
        put_varint(&mut b, 0x401);
        assert_eq!(b, vec![0x44, 0x01]);

        b.clear();
        put_varint(&mut b, 0);
        assert_eq!(b, vec![0]);

        b.clear();
        put_varint(&mut b, 63);
        assert_eq!(b, vec![63]);

        b.clear();
        put_varint(&mut b, 16383);
        assert_eq!(b, vec![0x7f, 0xff]);
    }

    #[test]
    fn udp_message_round_trips_with_fragment_fields() {
        let frame = udp_message(0x01020304, 258, 2, 3, "1.2.3.4:5353", b"dns");
        let msg = parse_udp_message(&frame).unwrap();
        assert_eq!(msg.session_id, 0x01020304);
        assert_eq!(msg.packet_id, 258);
        assert_eq!(msg.frag_id, 2);
        assert_eq!(msg.frag_count, 3);
        assert_eq!(msg.addr, "1.2.3.4:5353");
        assert_eq!(msg.payload, b"dns");
        let target = parse_target(&msg.addr).unwrap();
        assert_eq!(target.ip, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(target.port, 5353);
        assert_eq!(target.domain, None);
    }

    #[test]
    fn udp_message_rejects_short_or_bad_fragment() {
        assert!(parse_udp_message(&[0u8; 7]).is_err());
        let frame = udp_message(1, 1, 1, 1, "x:1", b"");
        assert!(parse_udp_message(&frame).is_err());
    }

    #[test]
    fn authority_brackets_ipv6() {
        let target = Target {
            domain: None,
            ip: "2001:db8::1".parse().unwrap(),
            port: 443,
        };
        assert_eq!(authority(&target), "[2001:db8::1]:443");
    }

    #[test]
    fn salamander_round_trip_keeps_payload_and_adds_salt() {
        let psk = b"obfs-pass";
        let payload = b"hysteria-quic-packet";
        let packet = salamander_wrap(psk, payload);
        assert_eq!(packet.len(), payload.len() + OBFS_SALT_LEN);
        assert_ne!(&packet[OBFS_SALT_LEN..], payload);
        assert_eq!(salamander_unwrap(psk, &packet).unwrap(), payload);
    }

    #[test]
    fn salamander_wrong_key_does_not_return_plaintext() {
        let packet = salamander_wrap(b"right-key", b"secret");
        let wrong = salamander_unwrap(b"wrong-key", &packet).unwrap();
        assert_ne!(wrong, b"secret");
        assert!(salamander_unwrap(b"right-key", &packet[..3]).is_none());
    }

    #[test]
    fn obfs_psk_accepts_salamander_and_gecko_but_rejects_unknown() {
        let base = Node {
            name: "hy".into(),
            kind: "hysteria2".into(),
            server: "hy.example.com".into(),
            port: 443,
            method: Some("salamander".into()),
            password: Some("auth".into()),
            uuid: None,
            sni: None,
            insecure: None,
            tls: Some(true),
            ws_path: None,
            ws_host: None,
            flow: None,
            udp: Some(true),
            ..Default::default()
        };
        assert!(obfs_settings(&base).is_err());
        let with_psk = Node {
            flow: Some("obfs-pass".into()),
            ..base.clone()
        };
        let (kind, psk) = obfs_settings(&with_psk).unwrap().unwrap();
        assert_eq!(kind, ObfsKind::Salamander);
        assert_eq!(psk, b"obfs-pass");
        let gecko = Node {
            method: Some("gecko".into()),
            ..with_psk
        };
        assert_eq!(obfs_settings(&gecko).unwrap().unwrap().0, ObfsKind::Gecko);
        let unknown = Node {
            method: Some("shadow".into()),
            ..gecko
        };
        assert!(obfs_settings(&unknown).is_err());
    }

    #[test]
    fn gecko_splits_long_header_and_passes_short_header() {
        let psk = b"obfs-pass";
        let short = [0x40u8; 40];
        let frames = gecko_wrap_packet(psk, &short);
        assert_eq!(frames.len(), 1);
        let plain = salamander_unwrap(psk, &frames[0]).unwrap();
        assert_eq!(plain, short);

        let long = [0x80u8; 400];
        let frames = gecko_wrap_packet(psk, &long);
        assert!((GECKO_MIN_FRAGMENTS..=GECKO_MAX_FRAGMENTS).contains(&frames.len()));
        let mut rx = GeckoReassembler::new();
        let mut done = None;
        for frame in frames.iter().rev() {
            let plain = salamander_unwrap(psk, frame).unwrap();
            if let Some(packet) = rx.feed(&plain) {
                done = Some(packet);
            }
        }
        assert_eq!(done.unwrap(), long);
    }
}
