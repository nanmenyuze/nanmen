//! AnyTLS TCP 客户端：TLS 认证 + 会话层 frame 复用。
//!
//! 认证：TLS 握手后立即发送 `SHA256(password) + padding0 length(u16 BE) + padding0`。
//! 会话：frame 为 `[command u8][streamId u32 BE][data length u16 BE][data]`；
//! 客户端首包发送 `cmdSettings(4)`，随后 `cmdSYN(1)`（不带数据），
//! SOCKS5 目标地址作为该 Stream 的第一条 `cmdPSH(2)` 数据发送（官方 anytls-go 语义），
//! 数据用 `cmdPSH(2)`，关闭用 `cmdFIN(3)`。服务端回包同格式。
//!
//! 本实现每个目标 TCP 连接新建一个 AnyTLS 会话，不做跨连接复用；协议本身
//! 允许多路复用，后续可把空闲会话池加到 outbound 层。

use std::io;
use std::net::IpAddr;

use md5::Md5;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{
    duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};
use tokio_rustls::client::TlsStream;

use crate::config::{Node, Target};
use crate::outbound::{io_err, tls_connect, BoxStream};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;
const AUTH_PADDING: usize = 30;
const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

type AppRead = ReadHalf<DuplexStream>;
type AppWrite = WriteHalf<DuplexStream>;
type TlsRead = ReadHalf<TlsStream<BoxStream>>;
type TlsWrite = WriteHalf<TlsStream<BoxStream>>;

fn put_frame(buf: &mut Vec<u8>, command: u8, stream_id: u32, data: &[u8]) -> io::Result<()> {
    if data.len() > u16::MAX as usize {
        return Err(io_err("AnyTLS frame 数据超过 65535 字节"));
    }
    buf.push(command);
    buf.extend_from_slice(&stream_id.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    command: u8,
    stream_id: u32,
    data: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(7 + data.len());
    put_frame(&mut frame, command, stream_id, data)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| io_err(format!("AnyTLS 写 frame 失败: {}", e)))
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut header = [0u8; 7];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|e| io_err(format!("AnyTLS 读 frame 头失败: {}", e)))?;
    let command = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = u16::from_be_bytes([header[5], header[6]]) as usize;
    let mut data = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut data)
            .await
            .map_err(|e| io_err(format!("AnyTLS 读 frame 数据失败: {}", e)))?;
    }
    Ok((command, stream_id, data))
}

fn encode_socks_addr(target: &Target) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    if let Some(domain) = &target.domain {
        if domain.len() > 255 {
            return Err(io_err("AnyTLS 目标域名超过 255 字节"));
        }
        buf.push(0x03);
        buf.push(domain.len() as u8);
        buf.extend_from_slice(domain.as_bytes());
    } else {
        match target.ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x04);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    Ok(buf)
}

fn padding_md5() -> String {
    format!("{:x}", Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()))
}

async fn reader_loop(
    mut tls: TlsRead,
    mut app: AppWrite,
    heart: tokio::sync::mpsc::Sender<u32>,
) -> io::Result<()> {
    loop {
        let (command, stream_id, data) = read_frame(&mut tls).await?;
        match command {
            CMD_PSH if stream_id == 1 => {
                app.write_all(&data)
                    .await
                    .map_err(|e| io_err(format!("AnyTLS 写应用数据失败: {}", e)))?;
            }
            CMD_FIN if stream_id == 1 => {
                let _ = app.shutdown().await;
                break;
            }
            CMD_ALERT => {
                crate::logging::warn(
                    "anytls",
                    format!("服务端 Alert: {}", String::from_utf8_lossy(&data)),
                );
                let _ = app.shutdown().await;
                break;
            }
            CMD_HEART_REQUEST => {
                // 协议要求收到 HeartRequest 必须回 HeartResponse，否则服务端会断会话。
                let _ = heart.try_send(stream_id);
            }
            CMD_SYNACK if stream_id == 1 && !data.is_empty() => {
                crate::logging::warn(
                    "anytls",
                    format!("服务端拒绝 SYN: {}", String::from_utf8_lossy(&data)),
                );
                let _ = app.shutdown().await;
                break;
            }
            CMD_WASTE | CMD_SETTINGS | CMD_UPDATE_PADDING | CMD_SYNACK | CMD_SERVER_SETTINGS => {}
            _ => {}
        }
    }
    Ok(())
}

async fn writer_loop(
    mut tls: TlsWrite,
    mut app: AppRead,
    mut heart: tokio::sync::mpsc::Receiver<u32>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            sid = heart.recv() => {
                let Some(sid) = sid else { break };
                write_frame(&mut tls, CMD_HEART_RESPONSE, sid, &[]).await?;
                continue;
            }
            r = app.read(&mut buf) => {
                let n = r.map_err(|e| io_err(format!("AnyTLS 读应用数据失败: {}", e)))?;
                if n == 0 {
                    write_frame(&mut tls, CMD_FIN, 1, &[]).await?;
                    let _ = tls.shutdown().await;
                    break;
                }
                for chunk in buf[..n].chunks(u16::MAX as usize) {
                    write_frame(&mut tls, CMD_PSH, 1, chunk).await?;
                }
            }
        }
    }
    Ok(())
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let password = node
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io_err("AnyTLS 缺少密码"))?;
    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str());
    let insecure = node.insecure.unwrap_or(false);
    let mut tls = tls_connect(&node.server, node.port, sni, insecure).await?;

    // 认证和 Settings/SYN/PSH 属于同一次逻辑握手，合成一次 TLS 写。
    // 分开写会在移动网络（TCP_NODELAY）下拆成多个 TCP 段，首包多等一个 RTT。
    let mut first = Sha256::digest(password.as_bytes()).to_vec();
    let mut padding = vec![0u8; AUTH_PADDING];
    rand::thread_rng().fill_bytes(&mut padding);
    first.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    first.extend_from_slice(&padding);

    // 官方 anytls-go：cmdSYN 不携带 data，目标地址是 Stream 的第一份数据（PSH）。
    // 把地址塞进 SYN 会被服务端忽略，随后的应用数据会被当成 SOCKS5 地址解析，
    // 服务端报 `ReadAddrPort: unknown address family` 后断流（本机互操作实测复现）。
    let settings = format!("v=2\nclient=南门DNS/4.3.1\npadding-md5={}", padding_md5());
    let addr = encode_socks_addr(&target)?;
    first.reserve(7 + settings.len() + 7 + 7 + addr.len());
    put_frame(&mut first, CMD_SETTINGS, 0, settings.as_bytes())?;
    put_frame(&mut first, CMD_SYN, 1, &[])?;
    put_frame(&mut first, CMD_PSH, 1, &addr)?;
    tls.write_all(&first)
        .await
        .map_err(|e| io_err(format!("AnyTLS 发送认证/Settings/SYN 失败: {}", e)))?;

    let (app, worker) = duplex(64 * 1024);
    let (app_read, app_write) = tokio::io::split(worker);
    let (tls_read, tls_write) = tokio::io::split(tls);
    let (heart_tx, heart_rx) = tokio::sync::mpsc::channel(64);
    let reader_task = tokio::spawn(async move {
        if let Err(e) = reader_loop(tls_read, app_write, heart_tx).await {
            crate::logging::warn("anytls", format!("会话读循环结束: {}", e));
        }
    });
    let writer_task = tokio::spawn(async move {
        if let Err(e) = writer_loop(tls_write, app_read, heart_rx).await {
            crate::logging::warn("anytls", format!("会话写循环结束: {}", e));
        }
    });
    crate::logging::info(
        "anytls",
        format!("TCP 出站已建立: {}:{}", node.server, node.port),
    );
    struct AnyTlsStream {
        inner: tokio::io::DuplexStream,
        reader: tokio::task::JoinHandle<()>,
        writer: tokio::task::JoinHandle<()>,
    }
    impl Drop for AnyTlsStream {
        fn drop(&mut self) {
            self.reader.abort();
            self.writer.abort();
        }
    }
    impl AsyncRead for AnyTlsStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for AnyTlsStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }
    Ok(Box::new(AnyTlsStream {
        inner: app,
        reader: reader_task,
        writer: writer_task,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn frame_header_matches_protocol() {
        let mut buf = Vec::new();
        put_frame(&mut buf, CMD_SYN, 1, b"abc").unwrap();
        assert_eq!(buf, vec![1, 0, 0, 0, 1, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn socks_addr_uses_atyp_and_big_endian_port() {
        let target = Target {
            ip: Ipv4Addr::new(1, 2, 3, 4).into(),
            port: 443,
            domain: None,
        };
        assert_eq!(
            encode_socks_addr(&target).unwrap(),
            vec![1, 1, 2, 3, 4, 1, 187]
        );
        let domain = Target {
            ip: Ipv4Addr::UNSPECIFIED.into(),
            port: 53,
            domain: Some("example.com".into()),
        };
        assert_eq!(
            encode_socks_addr(&domain).unwrap(),
            vec![3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0, 53]
        );
    }
}
