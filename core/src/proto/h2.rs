//! HTTP/2 传输（Xray / Loon 的 `network: h2`）。
//!
//! 与 gRPC 传输的区别只有两点：请求方法是 `PUT`（不是 POST），
//! body 里直接是裸字节流（没有 gRPC 那层 5 字节帧头）。
//! 两者都跑在 TLS(ALPN=h2) 上，所以必须自己完成握手，不能复用 ws 的裸流路径。
//!
//! 不实现的后果和 gRPC 一样：订阅解析阶段 `net_supported` 会把 h2 节点整条丢掉，
//! 表现是「同一个订阅里节点少一截」。

use crate::config::Node;
use crate::logging;
use crate::outbound::{io_err, tls_connect_h2, BoxStream};
use bytes::Bytes;
use http::{HeaderValue, Request};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};

/// 本地双工管道容量（与 gRPC / ws 同档）。
const PIPE_CAP: usize = 128 * 1024;
/// 单次上行切片，h2 data 帧通常按 16KB 切。
const UP_CHUNK: usize = 16 * 1024;

/// 等到 h2 实际分配对端窗口，再分段发送。每条流只保留一块待发数据。
pub(super) async fn send_with_capacity(
    stream: &mut ::h2::SendStream<Bytes>,
    mut data: Bytes,
) -> io::Result<()> {
    stream.reserve_capacity(data.len());
    while !data.is_empty() {
        let mut capacity = stream.capacity();
        if capacity == 0 {
            capacity = std::future::poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "h2 发送流已关闭"))?
                .map_err(io_err)?;
        }
        let chunk = data.split_to(capacity.min(data.len()));
        stream.send_data(chunk, false).map_err(io_err)?;
    }
    Ok(())
}

/// 建 h2 传输：TCP → TLS(ALPN=h2) → h2 PUT 双向流。
/// 组装 h2 的 `:authority`：`host[:port]`，IPv6 补方括号，443 省略端口。
fn build_authority(host: &str, port: u16) -> String {
    let h = host.trim();
    // 已带方括号：[v6] 或 [v6]:port
    if h.starts_with('[') {
        if h.contains("]:") || port == 443 {
            return h.to_string();
        }
        return format!("{}:{}", h, port);
    }
    // 裸 IPv6 一定是多冒号：不能按最后一个冒号当端口切（::1 会被误判成 host="::"、port=1）
    if h.matches(':').count() > 1 {
        return if port == 443 {
            format!("[{}]", h)
        } else {
            format!("[{}]:{}", h, port)
        };
    }
    let has_port = h
        .rsplit_once(':')
        .map(|(_, p)| p.parse::<u16>().is_ok())
        .unwrap_or(false);
    if has_port || port == 443 {
        return h.to_string();
    }
    format!("{}:{}", h, port)
}

pub async fn connect(node: &Node) -> io::Result<BoxStream> {
    // 兜底：导入层已经拒绝 h2c，这里再拦一次，避免拿明文流去做 TLS 握手。
    if node.tls == Some(false) {
        return Err(io_err("h2 节点未启用 TLS（h2c 未实现）"));
    }
    let host = node.server.clone();
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let tls = tls_connect_h2(&host, node.port, &sni, insecure).await?;
    wrap(tls, node, &sni).await
}

async fn wrap(
    tls: tokio_rustls::client::TlsStream<BoxStream>,
    node: &Node,
    sni: &str,
) -> io::Result<BoxStream> {
    // path 沿用 ws_path（xray 的 h2 也是同一个 `path` 配置项），host 头沿用 ws_host。
    let path = node
        .ws_path
        .clone()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| "/".into());
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{}", path)
    };
    let host_header = node
        .ws_host
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| sni.to_string());
    // `:authority` 决定 h2 的虚拟主机路由，必须用 Host 头的主机名而不是节点地址，
    // 并且要带上非默认端口：少写端口时 CDN / 多域名反代会 421 或直接断流。
    let authority = build_authority(&host_header, node.port);

    let (send, conn) = ::h2::client::handshake(tls)
        .await
        .map_err(|e| io_err(format!("h2 上游握手失败: {}", e)))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            logging::info("h2", format!("h2 连接结束: {}", e));
        }
    });

    let (app_side, inner) = tokio::io::duplex(PIPE_CAP);
    let (mut up, mut down) = tokio::io::split(inner);
    let error = StreamError::default();
    let worker_error = error.clone();
    let worker = tokio::spawn(async move {
        let run = async {
            // 先试 CDN 使用的 host:port。部分 Xray/sing-box 服务端只接受
            // 裸 Host，遇到 HTTP 400 时重放已经读取的开头，且只重试一次。
            let start = |auth: &str| {
                Request::builder()
                    .method(http::Method::PUT)
                    .uri(format!("https://{auth}{path}"))
                    .header(
                        http::header::HOST,
                        HeaderValue::from_str(&host_header).map_err(io_err)?,
                    )
                    .header("user-agent", HeaderValue::from_static("Mozilla/5.0"))
                    .body(())
                    .map_err(io_err)
            };
            let mut sender = send.clone().ready().await.map_err(io_err)?;
            let (response, body) = sender
                .send_request(start(&authority)?, false)
                .map_err(io_err)?;
            let retry = (authority != host_header).then(Vec::new);
            if let Some(prefix) =
                drive_request(response, body, &mut up, &mut down, Vec::new(), retry).await?
            {
                logging::info("h2", "带端口的 authority 被拒，使用裸 Host 重试");
                let mut sender = send.ready().await.map_err(io_err)?;
                let (response, body) = sender
                    .send_request(start(&host_header)?, false)
                    .map_err(io_err)?;
                drive_request(response, body, &mut up, &mut down, prefix, None).await?;
            }
            Ok::<_, io::Error>(())
        };
        if let Err(err) = run.await {
            logging::warn("h2", format!("传输失败: {err}"));
            worker_error.set(err);
        }
    });
    Ok(Box::new(ResponseStream::new(app_side, error, worker)))
}

/// 同时驱动上传和响应头。只有可完整重放已读数据时才在 400 后换 Host。
async fn drive_request(
    response: ::h2::client::ResponseFuture,
    mut body: ::h2::SendStream<Bytes>,
    up: &mut ReadHalf<DuplexStream>,
    down: &mut WriteHalf<DuplexStream>,
    prefix: Vec<u8>,
    mut replay: Option<Vec<u8>>,
) -> io::Result<Option<Vec<u8>>> {
    {
        let upload = async {
            if !prefix.is_empty() {
                send_with_capacity(&mut body, Bytes::from(prefix)).await?;
            }
            let mut buf = vec![0; UP_CHUNK];
            loop {
                let n = up.read(&mut buf).await?;
                if n == 0 {
                    return body.send_data(Bytes::new(), true).map_err(io_err);
                }
                if let Some(saved) = replay.as_mut() {
                    if saved.len() + n <= PIPE_CAP {
                        saved.extend_from_slice(&buf[..n]);
                    } else {
                        replay = None;
                    }
                }
                send_with_capacity(&mut body, Bytes::copy_from_slice(&buf[..n])).await?;
            }
        };
        tokio::pin!(upload);
        let response = tokio::time::timeout(Duration::from_secs(12), response);
        tokio::pin!(response);
        let (reply, sent) = tokio::select! {
            biased;
            reply = &mut response => (reply, false),
            r = &mut upload => {
                r?;
                (response.await, true)
            }
        };
        let reply = reply
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "h2 响应头超时"))?
            .map_err(io_err)?;
        if reply.status().as_u16() != 400 {
            if !reply.status().is_success() {
                return Err(io_err(format!(
                    "h2 传输被拒: HTTP {}",
                    reply.status().as_u16()
                )));
            }
            let receive = download(reply.into_body(), down);
            if sent {
                receive.await?;
            } else {
                // 上行提前关闭时也要把服务端剩余的下行响应交给应用。
                tokio::try_join!(receive, async {
                    let _ = upload.await;
                    Ok(())
                })?;
            }
            return Ok(None);
        }
    }
    replay
        .map(Some)
        .ok_or_else(|| io_err("h2 传输被拒: HTTP 400（检查 path 与 Host）"))
}

async fn download(
    mut body: ::h2::RecvStream,
    down: &mut WriteHalf<DuplexStream>,
) -> io::Result<()> {
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(io_err)?;
        if !chunk.is_empty() {
            down.write_all(&chunk).await?;
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(io_err)?;
        }
    }
    down.shutdown().await
}

/// 响应错误随下行返回给调用方，已缓冲的数据仍可先读完。
#[derive(Clone, Default)]
pub(super) struct StreamError(Arc<Mutex<Option<io::Error>>>);

impl StreamError {
    pub(super) fn set(&self, err: io::Error) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
    }
}

pub(super) struct ResponseStream {
    inner: DuplexStream,
    error: StreamError,
    worker: tokio::task::JoinHandle<()>,
}

impl ResponseStream {
    pub(super) fn new(
        inner: DuplexStream,
        error: StreamError,
        worker: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            inner,
            error,
            worker,
        }
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let can_read = buf.remaining() > 0;
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if can_read && matches!(result, Poll::Ready(Ok(()))) && before == buf.filled().len() {
            if let Some(err) = self
                .error
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Poll::Ready(Err(err));
            }
        }
        result
    }
}

impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_waits_for_peer_window() {
        use tokio::sync::oneshot;
        use tokio::time::{timeout, Duration};

        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let (observed, first_chunk) = oneshot::channel();
        let (resume, wait_for_resume) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = ::h2::server::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (request, _response) = conn.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let read = async {
                let first = body.data().await.unwrap().unwrap();
                observed.send(first.len()).unwrap();
                wait_for_resume.await.unwrap();
                let mut total = first.len();
                body.flow_control().release_capacity(total).unwrap();
                while let Some(data) = body.data().await {
                    let data = data.unwrap();
                    total += data.len();
                    body.flow_control().release_capacity(data.len()).unwrap();
                }
                total
            };
            tokio::select! {
                total = read => total,
                _ = async { while conn.accept().await.is_some() {} } => panic!("h2 连接提前退出"),
            }
        });

        let (sender, conn) = ::h2::client::handshake(client_io).await.unwrap();
        let client = tokio::spawn(conn);
        let mut sender = sender.ready().await.unwrap();
        let (_response, mut stream) = sender
            .send_request(
                Request::put("https://example.test/upload")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let upload = tokio::spawn(async move {
            send_with_capacity(&mut stream, Bytes::from(vec![0; 128 * 1024]))
                .await
                .unwrap();
            stream.send_data(Bytes::new(), true).unwrap();
        });
        assert_eq!(
            timeout(Duration::from_secs(3), first_chunk)
                .await
                .unwrap()
                .unwrap(),
            1024
        );
        assert!(!upload.is_finished(), "窗口耗尽时上传必须等待");
        resume.send(()).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap(),
            128 * 1024
        );
        upload.await.unwrap();
        client.abort();
    }

    /// h2 与 ws 复用同一组字段，路径归一化必须在建连前完成，
    /// 否则 "abc" 会被拼成 `https://hostabc` 这种非法 URI。
    #[test]
    fn authority_uses_host_and_keeps_nondefault_port() {
        assert_eq!(build_authority("cdn.example.com", 443), "cdn.example.com");
        assert_eq!(
            build_authority("cdn.example.com", 8443),
            "cdn.example.com:8443"
        );
        // ws_host 自带端口时不能重复拼接
        assert_eq!(
            build_authority("cdn.example.com:2096", 443),
            "cdn.example.com:2096"
        );
        // 裸 IPv6 需要方括号
        assert_eq!(build_authority("2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(build_authority("2001:db8::1", 443), "[2001:db8::1]");
        assert_eq!(
            build_authority("[2001:db8::1]:8443", 443),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn path_is_normalized_to_absolute() {
        let norm = |p: Option<&str>| {
            let path = p
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/".into());
            if path.starts_with('/') {
                path
            } else {
                format!("/{}", path)
            }
        };
        assert_eq!(norm(None), "/");
        assert_eq!(norm(Some("")), "/");
        assert_eq!(norm(Some("abc")), "/abc");
        assert_eq!(norm(Some("/x/y")), "/x/y");
    }
}
