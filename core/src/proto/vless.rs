use crate::config::{Node, Target};
use crate::logging;
use crate::outbound::{encode_vless_addr, io_err, tls_connect, BoxStream};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// VLESS 命令字：1=TCP，2=UDP。UDP 会话以 [2 字节长度][载荷] 分帧。
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

/// 建传输层：TLS（可关）+ 可选 WebSocket，TCP/UDP 共用。
async fn open_stream(node: &Node) -> io::Result<BoxStream> {
    let host = node.server.clone();
    let port = node.port;
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let use_tls = node.tls.unwrap_or(true);
    let transport = node.transport_kind();

    // gRPC 自带 TLS + h2，必须最先分流：它不能复用下面的裸流升级路径
    // （h2 需要 ALPN 协商，普通 tls_connect 谈的是 h1）。
    // h2 与 gRPC 同属「自带 TLS + ALPN=h2」，不能走下面的裸流升级路径。
    if transport == "h2" {
        if node.reality_public_key.is_some() {
            return Err(io_err("REALITY 暂不支持 h2 传输"));
        }
        return crate::proto::h2::connect(node).await;
    }
    if transport == "grpc" {
        if node.reality_public_key.is_some() {
            return Err(io_err("VLESS REALITY 暂不支持 gRPC 传输"));
        }
        return crate::proto::grpc::connect(node).await;
    }

    let mut stream: BoxStream = if node.reality_public_key.is_some() {
        if transport != "tcp" {
            return Err(io_err(format!("VLESS REALITY 不支持 {} 传输", transport)));
        }
        Box::new(crate::proto::reality::connect(node, Some(&sni)).await?)
    } else if use_tls {
        Box::new(tls_connect(&host, port, &sni, insecure).await?)
    } else {
        Box::new(crate::outbound::tcp_connect(&host, port).await?)
    };

    let path = node.ws_path.clone().unwrap_or_else(|| "/".into());
    let ws_host = node.ws_host.clone().unwrap_or_else(|| sni.clone());
    match transport {
        "ws" => stream = crate::proto::ws::wrap(stream, &path, &ws_host).await?,
        "httpupgrade" => {
            stream = crate::proto::httpupgrade::wrap(stream, &path, &ws_host, &[]).await?
        }
        _ => {}
    }
    Ok(stream)
}

fn build_header(node: &Node, command: u8, target: &Target) -> io::Result<Vec<u8>> {
    let uuid = parse_uuid(node.uuid.as_deref().unwrap_or(""))?;
    let mut header = Vec::with_capacity(48);
    header.push(0u8); // version
    header.extend_from_slice(&uuid);
    // addons 是 protobuf；Vision 的 flow 放在 Addons.Flow(1, string)。
    let flow = if node.kind == "vless" {
        node.flow.as_deref().filter(|f| *f == "xtls-rprx-vision")
    } else {
        None
    };
    let addons = match flow {
        Some(flow) => {
            let mut v = Vec::with_capacity(2 + flow.len());
            v.push(0x0a);
            v.push(flow.len() as u8);
            v.extend_from_slice(flow.as_bytes());
            v
        }
        None => Vec::new(),
    };
    header.push(addons.len() as u8);
    header.extend_from_slice(&addons);
    header.push(command);
    encode_vless_addr(&mut header, target)?;
    Ok(header)
}

/// 读取 VLESS 响应头。黑洞服务器不回数据时必须超时，不能永久挂起任务。
/// 去掉 VLESS 响应头（2B 固定头 + addons），但不阻塞后续数据转发。
/// 旧实现先 `read_exact` 等响应头再启动桥接，服务端若等首个 payload 才回响应头会死等 8 秒。
struct ResponseHeaderStream {
    inner: BoxStream,
    header_left: usize,
    addons_left: usize,
    done: bool,
    pending: Vec<u8>,
    net_buf: [u8; 1024],
}

impl ResponseHeaderStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header_left: 2,
            addons_left: 0,
            done: false,
            pending: Vec::new(),
            net_buf: [0u8; 1024],
        }
    }

    fn take_pending(&mut self, buf: &mut ReadBuf<'_>) {
        let take = self.pending.len().min(buf.remaining());
        buf.put_slice(&self.pending[..take]);
        self.pending.drain(..take);
    }

    fn consume(&mut self, data: &[u8]) {
        let mut start = 0usize;
        if self.header_left > 0 {
            let take = self.header_left.min(data.len());
            if take == 2 || (take == 1 && self.header_left == 2) {
                // 记录第二字节（addons 长度）；首字节版本忽略。
                if take >= 2 {
                    self.addons_left = data[1] as usize;
                }
            } else if take == 1 && self.header_left == 1 {
                self.addons_left = data[0] as usize;
            }
            self.header_left -= take;
            start += take;
        }
        if self.header_left == 0 && self.addons_left > 0 {
            let take = self.addons_left.min(data.len() - start);
            self.addons_left -= take;
            start += take;
        }
        if self.header_left == 0 && self.addons_left == 0 {
            self.done = true;
        }
        if start < data.len() && self.done {
            self.pending.extend_from_slice(&data[start..]);
        }
    }
}

impl AsyncRead for ResponseHeaderStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                this.take_pending(buf);
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut net = ReadBuf::new(&mut this.net_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut net) {
                Poll::Ready(Ok(())) => {
                    let n = net.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let data = net.filled().to_vec();
                    this.consume(&data);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ResponseHeaderStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) async fn read_response_header(stream: &mut BoxStream) -> io::Result<()> {
    read_response_header_with_timeout(stream, std::time::Duration::from_secs(8)).await
}

/// 整个响应头共用一个截止时间：2 字节头 + 后续扩展字段。
/// 旧实现只给前 2 字节套 8s，扩展字段读不到时 UDP 转发和节点健康
/// 会一直悬着，既不出结果也不记失败。
async fn read_response_header_with_timeout(
    stream: &mut BoxStream,
    budget: std::time::Duration,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut hdr = [0u8; 2];
    match tokio::time::timeout_at(deadline, stream.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io_err("VLESS 响应头超时")),
    }
    let addons = hdr[1] as usize;
    if addons > 0 {
        let mut skip = vec![0u8; addons];
        match tokio::time::timeout_at(deadline, stream.read_exact(&mut skip)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io_err("VLESS 响应头超时")),
        }
    }
    Ok(())
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let mut stream = open_stream(node).await?;
    let vision = node.kind == "vless" && node.flow.as_deref() == Some("xtls-rprx-vision");
    let uuid = parse_uuid(node.uuid.as_deref().unwrap_or(""))?;
    stream
        .write_all(&build_header(node, CMD_TCP, &target)?)
        .await?;
    // 响应头由包装器在首次读取时剥离，桥接立即启动，避免服务端等首个 payload 时死等。
    stream = Box::new(ResponseHeaderStream::new(stream));
    if vision {
        stream = crate::proto::vision::wrap(stream, uuid);
    }

    let (pipe_a, pipe_b) = tokio::io::duplex(128 * 1024);
    let error = BridgeError::default();
    let bridge_error = error.clone();
    tokio::spawn(async move {
        bridge_stream(stream, pipe_a, bridge_error).await;
    });

    logging::info(
        "vless",
        format!(
            "已连接 {} -> {}",
            node.label(),
            crate::outbound::display_target(&target)
        ),
    );
    Ok(Box::new(VlessStream {
        inner: pipe_b,
        error,
    }))
}

/// 建立 VLESS UDP 会话：只写请求头（命令 2 + 唯一目标地址），返回裸流。
/// 响应头不在这里读：部分服务端要等第一个 UDP 包才回响应头，先读会死等。
pub async fn udp_associate(node: &Node, target: &Target) -> io::Result<BoxStream> {
    if node.flow.as_deref() == Some("xtls-rprx-vision") {
        return Err(io_err("Vision 只支持 VLESS TCP，不支持 UDP"));
    }
    let mut stream = open_stream(node).await?;
    stream
        .write_all(&build_header(node, CMD_UDP, target)?)
        .await?;
    logging::info(
        "vless",
        format!(
            "UDP 会话 {} -> {}",
            node.label(),
            crate::outbound::display_target(target)
        ),
    );
    Ok(stream)
}

pub fn parse_uuid(s: &str) -> io::Result<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return Err(io_err("VLESS UUID 格式错误"));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_val(clean.as_bytes()[i * 2])?;
        let lo = hex_val(clean.as_bytes()[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io_err("UUID 含非法字符")),
    }
}

/// 桥接层读到的错误要交回应用侧：直接记日志会让调用方看到「正常 EOF」，
/// 上层只能报「未返回数据」（gRPC 拒绝就是典型）。
#[derive(Clone, Default)]
struct BridgeError(Arc<Mutex<Option<io::Error>>>);

impl BridgeError {
    fn set(&self, err: io::Error) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
    }

    fn take(&self) -> Option<io::Error> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

struct VlessStream {
    inner: DuplexStream,
    error: BridgeError,
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let can_read = buf.remaining() > 0;
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if can_read && matches!(result, Poll::Ready(Ok(()))) && before == buf.filled().len() {
            if let Some(err) = self.error.take() {
                return Poll::Ready(Err(err));
            }
        }
        result
    }
}

impl AsyncWrite for VlessStream {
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

/// 半关闭后残余方向的「无进展」上限。
///
/// 一侧结束后另一侧常常再也不会发数据（客户端挂死、服务端不回 FIN），
/// 而没有上限时这条连接会永久停在 closing 状态——`should_reap_idle`
/// 明确跳过 closing 连接，等于每个挂死的半关闭泄漏一对 socket 与一份缓冲。
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(60);

/// 单次读：超过 `idle` 没有任何进展就判死。
///
/// 必须按「每次读/写」计时，不能把整个循环包进 `timeout(60s, loop)`：
/// 那会在第 60 秒取消整个循环，持续有数据的上传也会被拦腰截断。
async fn read_idle<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
    idle: Duration,
) -> io::Result<usize> {
    match tokio::time::timeout(idle, r.read(buf)).await {
        Ok(v) => v,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "半关闭后长时间没有新数据",
        )),
    }
}

/// 单次写：对端不收（窗口关死）同样要能退出。
async fn write_idle<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &[u8],
    idle: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(idle, w.write_all(buf)).await {
        Ok(v) => v,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "半关闭后长时间写不出去",
        )),
    }
}

/// 关写侧本身也可能卡住（h2 需要等流控窗口），一并设上限。
async fn shutdown_idle<S: AsyncWrite + Unpin>(w: &mut S, idle: Duration) -> io::Result<()> {
    match tokio::time::timeout(idle, w.shutdown()).await {
        Ok(v) => v,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "半关闭后长时间关不掉写侧",
        )),
    }
}

async fn bridge_stream(stream: BoxStream, pipe: DuplexStream, error: BridgeError) {
    bridge_stream_with_idle(stream, pipe, error, HALF_CLOSE_IDLE).await
}

/// 单次读的结果。`HalfClosed` 表示对向已经结束、这一轮读被主动取消：
/// 必须重发一次带无进展上限的读，否则半关闭前就挂起的那个读会一直等下去。
enum ReadStep {
    Data(usize),
    Eof,
    HalfClosed,
}

async fn read_step<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
    residual: &Arc<AtomicBool>,
    half: &mut tokio::sync::watch::Receiver<bool>,
    idle: Duration,
) -> io::Result<ReadStep> {
    if residual.load(Ordering::Relaxed) {
        return Ok(match read_idle(r, buf, idle).await? {
            0 => ReadStep::Eof,
            n => ReadStep::Data(n),
        });
    }
    // 半关闭前允许无限期空闲（SSH/IM 的心跳间隔远超上限），但一旦另一侧结束，
    // 立刻取消这次挂起的读并转入带上限的模式——否则「半关闭那一刻正在等的读」
    // 会成为唯一没有上限的读，泄漏依旧。
    tokio::select! {
        r = r.read(buf) => Ok(match r? {
            0 => ReadStep::Eof,
            n => ReadStep::Data(n),
        }),
        _ = half.changed() => Ok(ReadStep::HalfClosed),
    }
}

async fn bridge_stream_with_idle(
    mut stream: BoxStream,
    pipe: DuplexStream,
    error: BridgeError,
    idle: Duration,
) {
    let (mut sr, mut sw) = tokio::io::split(&mut stream);
    let (mut pr, mut pw) = tokio::io::split(pipe);
    // 只有「已经半关闭」的残余方向才计无进展超时：整条活着的连接
    // 允许长时间空闲，不能被误杀。
    let residual = Arc::new(AtomicBool::new(false));
    let (half_tx, half_rx) = tokio::sync::watch::channel(false);

    let residual_read = Arc::clone(&residual);
    let mut read_half = half_rx.clone();
    let read_loop = async {
        let result = async {
            let mut buf = vec![0u8; 16384];
            loop {
                match read_step(&mut sr, &mut buf, &residual_read, &mut read_half, idle).await? {
                    ReadStep::Eof => break,
                    ReadStep::HalfClosed => continue,
                    ReadStep::Data(n) => pw.write_all(&buf[..n]).await?,
                }
            }
            Ok::<(), io::Error>(())
        }
        .await;
        // 下行结束（正常 EOF 或传输错误）都要给应用一个明确的读侧结束：
        // 正常结束是 EOF，错误则靠错误槽在 EOF 时抛出。
        // 但**不能拆桥**：拆掉的话客户端随后上传会直接 BrokenPipe。
        let _ = shutdown_idle(&mut pw, idle).await;
        result
    };
    let residual_write = Arc::clone(&residual);
    let mut write_half = half_rx;
    let write_loop = async {
        let mut buf = vec![0u8; 16384];
        loop {
            match read_step(&mut pr, &mut buf, &residual_write, &mut write_half, idle).await? {
                ReadStep::Eof => break,
                ReadStep::HalfClosed => continue,
                ReadStep::Data(n) => {
                    if residual_write.load(Ordering::Relaxed) {
                        write_idle(&mut sw, &buf[..n], idle).await?;
                    } else {
                        sw.write_all(&buf[..n]).await?;
                    }
                }
            }
        }
        // 客户端写侧结束必须**传到传输层**：h2/gRPC 要看到 END_STREAM 才会
        // 把请求体判为完整，否则服务端一直等剩余字节，双方超时。
        shutdown_idle(&mut sw, idle).await
    };
    tokio::pin!(read_loop);
    tokio::pin!(write_loop);
    // 半关闭语义：写侧先结束（客户端 FIN）时继续读完服务端响应，不能直接丢弃读侧。
    tokio::select! {
        r = &mut read_loop => {
            if let Err(e) = r {
                logging::warn("vless", format!("读失败 {}", e));
                error.set(e);
            }
            // 下行结束不等于上行结束：继续转发客户端的上传，直到它自己关写侧。
            // 从这里开始计无进展超时：对端已明确不再回数据，客户端仍不收尾就是挂死。
            // 先置标志再唤醒：另一个方向可能正挂在一个没有上限的读上。
            residual.store(true, Ordering::Relaxed);
            let _ = half_tx.send(true);
            if let Err(e) = write_loop.await {
                logging::warn("vless", format!("写失败 {}", e));
            }
        }
        r = &mut write_loop => {
            if let Err(e) = r { logging::warn("vless", format!("写失败 {}", e)); }
            residual.store(true, Ordering::Relaxed);
            let _ = half_tx.send(true);
            if let Err(e) = read_loop.await {
                logging::warn("vless", format!("读失败 {}", e));
                error.set(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// 服务端已关下行、客户端永不关上行：残余方向必须在无进展上限内放弃。
    ///
    /// 回归的是「半关闭永久悬挂」——`should_reap_idle` 跳过 closing 连接，
    /// 没有这个上限时每条挂死的半关闭都会永久占住一对 socket。
    #[tokio::test]
    async fn half_closed_residual_gives_up_without_progress() {
        let (app_pipe, mut app) = tokio::io::duplex(64 * 1024);
        let (server, mut peer) = tokio::io::duplex(64 * 1024);
        let idle = Duration::from_millis(150);
        let bridge = tokio::spawn(bridge_stream_with_idle(
            Box::new(server),
            app_pipe,
            BridgeError::default(),
            idle,
        ));
        // 只关服务端写侧：桥接侧读到 EOF，进入「等客户端关写侧」的残余方向。
        peer.shutdown().await.unwrap();
        let started = Instant::now();
        let finished = tokio::time::timeout(Duration::from_secs(3), bridge).await;
        assert!(finished.is_ok(), "半关闭残余方向没有在无进展上限内收尾");
        assert!(
            started.elapsed() >= idle,
            "残余方向在上限之前就被拆掉了，等于误杀"
        );
        // 应用侧读侧此时应当看到 EOF（下行结束已传下去），而不是 BrokenPipe。
        let mut buf = [0u8; 8];
        assert_eq!(app.read(&mut buf).await.unwrap(), 0);
    }

    /// 残余方向持续有数据时必须续期：不能把整个循环套一个绝对 timeout，
    /// 否则总时长超过上限的合法上传会在中途被截断。
    #[tokio::test]
    async fn half_closed_residual_keeps_streaming_upload() {
        let (app_pipe, mut app) = tokio::io::duplex(64 * 1024);
        let (server, mut peer) = tokio::io::duplex(64 * 1024);
        let idle = Duration::from_millis(150);
        let bridge = tokio::spawn(bridge_stream_with_idle(
            Box::new(server),
            app_pipe,
            BridgeError::default(),
            idle,
        ));
        peer.shutdown().await.unwrap();
        // 8 次 × 1KB、间隔 40ms：总时长 280ms，明显超过 150ms 的上限。
        let writer = tokio::spawn(async move {
            for _ in 0..8 {
                app.write_all(&[7u8; 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            app.shutdown().await.unwrap();
        });
        let mut got = 0usize;
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match peer.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(_) => break,
                }
            }
        });
        deadline
            .await
            .expect("上传没有被完整转发（残余方向被整段取消）");
        assert_eq!(got, 8 * 1024, "残余方向只转发了 {} 字节", got);
        writer.await.unwrap();
        assert!(bridge.await.is_ok());
    }
    /// 扩展字段读不到时也必须按整个响应头预算失败，不能只卡前两个字节。
    #[tokio::test]
    async fn response_header_timeout_covers_addons() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            // 头声明 4 字节扩展字段，但只发头不发扩展。
            server.write_all(&[0u8, 4]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut stream: BoxStream = Box::new(client);
        let started = Instant::now();
        let result =
            read_response_header_with_timeout(&mut stream, Duration::from_millis(80)).await;
        assert!(result.is_err(), "扩展字段停住时响应头必须超时");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "响应头预算没有被共用"
        );
        writer.abort();
    }
}
