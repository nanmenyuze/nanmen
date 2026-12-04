//! gRPC 传输（Xray `gun` 模式）。
//!
//! 机场新节点大量走 gRPC：VLESS/VMess 的载荷被塞进一条 HTTP/2 双向流，
//! POST 到 `/<serviceName>/Tun`（或多路复用下的 `/TunMulti`），
//! 每段数据前加 5 字节 gRPC 帧头 `[压缩标志 u8][长度 u32 BE]`。
//!
//! 为什么必须单独实现：gRPC 走的是 h2 data 帧，和 ws 的「升级后裸流」完全不同。
//! 不实现的话订阅解析阶段就会把这类节点整条丢掉（表现是「同一个订阅节点少一截」）。
//!
//! 实现要点：
//! - 双向流：上行把任意长度字节切成 ≤16KB 的 gRPC 帧；下行剥掉帧头还原成字节流。
//! - 帧边界与写入边界无关：上行按 chunk 各自成帧（服务端按帧解），下行必须缓存半帧。
//! - 只做 identity 编码：服务端若回 `grpc-encoding: gzip` 我们不宣称支持，避免解不开。
//! - 流关闭：上行写完发 end_of_stream，下行收到 trailers 即结束。

use super::h2::{ResponseStream, StreamError};
use crate::config::Node;
use crate::logging;
use crate::outbound::{io_err, tls_connect_h2, BoxStream};
use bytes::{Buf, Bytes, BytesMut};
use http::header::{HeaderValue, CONTENT_TYPE, TE};
use http::Request;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, WriteHalf};

/// 单帧载荷上限。Xray 默认 16KB，超过也是合法帧，但机场实现通常按 16KB 切。
const GRPC_CHUNK: usize = 16 * 1024;
/// 下行帧缓存上限：超过说明对端发来畸形长度或长期不读，主动断开避免无限吃内存。
const MAX_DOWN_FRAME: usize = 4 * 1024 * 1024;
/// 本地双工管道容量（与 ws 同档）。
const PIPE_CAP: usize = 128 * 1024;

/// Hunk.data 的 varint 长度前缀（proto3 bytes field 1，tag 0x0A）。
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
}

/// 解 gRPC 消息里的 protobuf data 字段。
///
/// 官方定义（Xray `transport/internet/grpc/encoding/stream.proto`）：
/// ```proto
/// message Hunk      { bytes data = 1; }
/// message MultiHunk { repeated bytes data = 1; }
/// ```
/// 两者在 wire 上都是若干段 `0x0A + varint(len) + bytes`：`Tun` 一条消息一段，
/// `TunMulti` 一条消息可以有多段。**必须多段全收并按顺序拼接**——旧实现要求
/// 「一段且刚好用完整条消息」，遇到 MultiHunk 直接解析失败，调用方退化成
/// 「裸数据」，把 tag 和长度前缀一起交给上层，字节流当场错位。
/// 无法按 data 字段解析时返回 None，调用方按裸数据兼容旧实现。
fn decode_hunk(msg: &[u8]) -> Option<Bytes> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < msg.len() {
        if msg[i] != 0x0A {
            return None;
        }
        i += 1;
        let mut len = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *msg.get(i)?;
            i += 1;
            len |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 28 {
                return None;
            }
        }
        let end = i.checked_add(usize::try_from(len).ok()?)?;
        if end > msg.len() {
            return None;
        }
        if end > i {
            out.get_or_insert_with(Vec::new)
                .extend_from_slice(&msg[i..end]);
        }
        i = end;
    }
    // 空消息也是合法的一条（服务端可能发空 Hunk 探活），按空数据交给上层。
    Some(Bytes::from(out.unwrap_or_default()))
}

/// 建 gRPC 传输：TCP → TLS(ALPN=h2) → h2 → gRPC 双向流。
/// gRPC 必须跑在 TLS 上（服务端按 h2 提供服务），所以这里自己完成握手，
/// 不接收外部 stream —— 避免调用方误把已升级的 ws 流塞进来。
pub async fn connect(node: &Node) -> io::Result<BoxStream> {
    let host = node.server.clone();
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let tls = tls_connect_h2(&host, node.port, &sni, insecure).await?;
    wrap(tls, node).await
}

/// 在已完成 TLS 握手的连接上建 gRPC 双向流。
async fn wrap(
    tls: tokio_rustls::client::TlsStream<BoxStream>,
    node: &Node,
) -> io::Result<BoxStream> {
    let service = node
        .grpc_service_name
        .clone()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let method = if node.grpc_multi_mode.unwrap_or(false) {
        "TunMulti"
    } else {
        "Tun"
    };
    let path = if service.is_empty() {
        format!("/{}", method)
    } else {
        format!("/{}/{}", service, method)
    };
    let authority = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]", node.server)
    } else {
        node.server.clone()
    };

    let (send, conn) = ::h2::client::handshake(tls)
        .await
        .map_err(|e| io_err(format!("gRPC 上游 h2 握手失败: {}", e)))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            // 正常关闭也会走到这里（GOAWAY），按 info 记录，避免污染失败统计。
            logging::info("grpc", format!("h2 连接结束: {}", e));
        }
    });

    let mut send = send
        .ready()
        .await
        .map_err(|e| io_err(format!("gRPC h2 连接不可用: {}", e)))?;

    let uri = format!("https://{}{}", authority, path);
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(uri.as_str())
        .header(CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
        .header(TE, HeaderValue::from_static("trailers"))
        .header("grpc-encoding", HeaderValue::from_static("identity"))
        .header("grpc-accept-encoding", HeaderValue::from_static("identity"))
        .header("user-agent", HeaderValue::from_static("grpc-go/1.58.0"))
        .body(())
        .map_err(|e| io_err(format!("gRPC 请求构造失败: {}", e)))?;

    let (resp_fut, mut body_tx) = send
        .send_request(req, false)
        .map_err(|e| io_err(format!("gRPC 请求发送失败: {}", e)))?;
    // 不在建连路径等响应头：gRPC 服务端（grpc-go / sing-box gun / xray）
    // 要等第一条请求消息才回响应头，而 VLESS 首帧由调用方在我们返回后才写。
    // 先等响应头会与服务端互相等死。响应校验挪到下行任务里做。
    // 一条 duplex 承载双向：`app_side` 交给调用方，`inner` 拆成上下行两半。
    // 拆成两条独立 duplex 时，下行的另一端无人持有，写第一块就 BrokenPipe。
    let (app_side, inner) = tokio::io::duplex(PIPE_CAP);
    let (mut up_r, down_w) = tokio::io::split(inner);

    // 上行：应用字节 → gRPC 帧 → h2 data。
    tokio::spawn(async move {
        let mut buf = vec![0u8; GRPC_CHUNK];
        loop {
            let n = match up_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            // gRPC 消息 = 5 字节帧头 + protobuf Hunk（0x0A + varint len + data）。
            let mut msg = Vec::with_capacity(n + 6);
            msg.push(0x0A);
            put_varint(&mut msg, n as u64);
            msg.extend_from_slice(&buf[..n]);
            let mut frame = Vec::with_capacity(5 + msg.len());
            frame.push(0u8);
            frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            frame.extend_from_slice(&msg);
            if super::h2::send_with_capacity(&mut body_tx, Bytes::from(frame))
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = body_tx.send_data(Bytes::new(), true);
    });

    // 下行错误由应用侧读取，不能把 HTTP 200 下的 RPC 失败当成普通 EOF。
    let error = StreamError::default();
    let worker_error = error.clone();
    let worker = tokio::spawn(async move {
        let mut down = down_w;
        if let Err(err) = receive_response(resp_fut, &mut down).await {
            logging::warn("grpc", format!("传输失败: {err}"));
            worker_error.set(err);
        }
        // 分离出的读端仍被上行任务持有，单独 drop 写端不会通知应用 EOF。
        let _ = down.shutdown().await;
    });

    Ok(Box::new(ResponseStream::new(app_side, error, worker)))
}

fn grpc_status(headers: &http::HeaderMap) -> io::Result<bool> {
    let Some(value) = headers.get("grpc-status") else {
        return Ok(false);
    };
    let code = value
        .to_str()
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|code| code.parse::<u32>().ok())
        .ok_or_else(|| io_err("gRPC 状态码格式无效"))?;
    match code {
        0 => Ok(true),
        7 | 16 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("gRPC 请求被拒: grpc-status {code}"),
        )),
        12 => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "gRPC 服务或方法不存在: grpc-status 12（检查 serviceName）",
        )),
        _ => Err(io_err(format!("gRPC 请求失败: grpc-status {code}"))),
    }
}

async fn receive_response(
    response: ::h2::client::ResponseFuture,
    down: &mut WriteHalf<DuplexStream>,
) -> io::Result<()> {
    let response = response.await.map_err(io_err)?;
    if !response.status().is_success() {
        return Err(io_err(format!(
            "gRPC 握手被拒: HTTP {}（检查 serviceName 与传输路径）",
            response.status().as_u16()
        )));
    }
    // Trailers-Only 响应把 grpc-status 放在第一批响应头中。
    let initial_status = grpc_status(response.headers())?;
    if let Some(enc) = response.headers().get("grpc-encoding") {
        let enc = enc.to_str().unwrap_or("").trim();
        if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
            return Err(io_err(format!(
                "gRPC 服务端要求 {enc} 编码，本实现仅支持 identity"
            )));
        }
    }
    let mut body_rx = response.into_body();
    let mut pending = BytesMut::new();
    while let Some(chunk) = body_rx.data().await {
        let chunk = chunk.map_err(io_err)?;
        if chunk.is_empty() {
            continue;
        }
        // 帧可以比流控窗口大，缓冲到当前消息后先归还接收额度。
        body_rx
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(io_err)?;
        pending.extend_from_slice(&chunk);
        while pending.len() >= 5 {
            let compressed = pending[0];
            let len = u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize;
            if len > MAX_DOWN_FRAME {
                return Err(io_err(format!("gRPC 下行帧长度 {len} 超上限")));
            }
            if pending.len() < 5 + len {
                break;
            }
            if compressed & 1 != 0 {
                return Err(io_err("gRPC 服务端返回压缩帧，本实现不支持"));
            }
            pending.advance(5);
            let msg = pending.split_to(len);
            let payload = decode_hunk(&msg).unwrap_or_else(|| msg.freeze());
            down.write_all(&payload).await?;
        }
    }
    let trailers = body_rx.trailers().await.map_err(io_err)?;
    let final_status = match trailers {
        Some(headers) => grpc_status(&headers)?,
        None => false,
    };
    // 缺 grpc-status 不是错误：VLESS 的 gRPC 传输（gun）只是借用 h2 帧格式，
    // 不是真正的 gRPC 服务，sing-box / Xray 正常结束时不发 trailers。
    // 只有「明确给了状态」才按状态判错（拒绝/不存在/权限等）。
    let _ = (initial_status, final_status);
    if !pending.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "gRPC 下行帧未收完整",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hunk(data: &[u8]) -> Vec<u8> {
        let mut v = vec![0x0A];
        put_varint(&mut v, data.len() as u64);
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn single_hunk_decodes() {
        assert_eq!(decode_hunk(&hunk(b"hello")).as_deref(), Some(&b"hello"[..]));
    }

    /// TunMulti：一条消息带多段 data，必须按顺序拼成一条字节流。
    /// 旧实现只接受「一段且刚好用完整条消息」，MultiHunk 会解析失败，
    /// 调用方回退成裸数据，把 0x0A 和长度前缀一起交给上层（字节流损坏）。
    #[test]
    fn multi_hunk_concatenates_all_segments_in_order() {
        let mut msg = Vec::new();
        msg.extend_from_slice(&hunk(b"GET / HTTP/1.1\r\n"));
        msg.extend_from_slice(&hunk(b"Host: example.com\r\n"));
        msg.extend_from_slice(&hunk(b"\r\n"));
        assert_eq!(
            decode_hunk(&msg).as_deref(),
            Some(&b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..])
        );
    }

    #[test]
    fn multi_hunk_skips_empty_segments() {
        let mut msg = hunk(b"abc");
        msg.extend_from_slice(&hunk(b""));
        msg.extend_from_slice(&hunk(b"def"));
        assert_eq!(decode_hunk(&msg).as_deref(), Some(&b"abcdef"[..]));
    }

    /// 不是 protobuf 的旧式裸数据仍要能被识别为「解析失败」，走兼容分支。
    #[test]
    fn raw_bytes_are_not_mistaken_for_hunk() {
        assert!(
            decode_hunk(b"\x16\x03\x01\x02\x00").is_none(),
            "TLS 首字节不是 field 1"
        );
        // 只有 0x0A 但长度越界
        assert!(decode_hunk(&[0x0A, 0x7F, 0x01]).is_none());
    }

    #[test]
    fn empty_message_decodes_to_empty_payload() {
        assert_eq!(decode_hunk(&[]).as_deref(), Some(&b""[..]));
    }
}
