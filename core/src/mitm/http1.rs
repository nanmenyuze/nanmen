//! MITM 用的最小 HTTP/1.1 解析与组帧：keep-alive、content-length、chunked、
//! gzip/deflate 解码。只服务 MITM 连接，不影响内核其他路径。
//!
//! 设计约束：
//! - 头部上限 64KB；请求体默认流式转发，不再整体读入内存。
//! - 响应体改写上限由 MitmEngine.body_limit 控制；压缩前、解压后和改写后的
//!   输出都受该上限约束，超限时原样透传（保持原始组帧，不做任何解码）。
//! - 解析失败一律返回错误由上层断连/放行，绝不 panic。

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_HEAD: usize = 64 * 1024;
pub const MAX_REQ_BODY: usize = 8 * 1024 * 1024;

pub type Headers = Vec<(String, String)>;

/// 请求体组帧：None 表示无正文；Length 保留 Content-Length；Chunked 原样转发 chunk。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    None,
    Length(u64),
    Chunked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkedRemainder {
    Chunks,
    Trailers,
}

/// 请求头解析结果：正文尚未读取，交给转发层流式搬运。
#[derive(Clone)]
pub struct RequestHead {
    pub method: String,
    pub path: String,
    pub headers: Headers,
    pub keep_alive: bool,
    pub body: BodyKind,
}

pub fn get_header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn set_header(headers: &mut Headers, name: &str, value: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value.to_string()));
}

pub fn remove_header(headers: &mut Headers, name: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

fn io_err(msg: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// 带残留缓冲的流读取器：keep-alive 下同一连接可能粘着下一个请求的字节。
pub struct Buffered<S> {
    pub stream: S,
    pub buf: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Buffered<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 8192];
        let n = self.stream.read(&mut tmp).await?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// 读到 \r\n\r\n 为止，返回完整头部（含终止符）；连接干净关闭返回 None。
    pub async fn read_head(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut scan_from = 0usize;
        loop {
            if let Some(pos) = find_head_end_from(&self.buf, scan_from) {
                let head = self.buf[..pos + 4].to_vec();
                self.buf.drain(..pos + 4);
                return Ok(Some(head));
            }
            // 下次只从“上次末尾回退 3 字节”开始扫，覆盖跨块拼接的 \r\n\r\n。
            scan_from = self.buf.len().saturating_sub(3);
            if self.buf.len() > MAX_HEAD {
                return Err(io_err("HTTP 头部超过 64KB"));
            }
            if self.fill().await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io_err("连接在头部中途关闭"))
                };
            }
        }
    }

    pub async fn read_n(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < n {
            if self.fill().await? == 0 {
                return Err(io_err("连接在正文中途关闭"));
            }
        }
        let out = self.buf[..n].to_vec();
        self.buf.drain(..n);
        Ok(out)
    }

    /// 读到 EOF，最多 limit+1 字节；返回 (数据, 是否超限)。
    pub async fn read_to_end_limit(&mut self, limit: usize) -> io::Result<(Vec<u8>, bool)> {
        while self.buf.len() <= limit {
            if self.fill().await? == 0 {
                let out = std::mem::take(&mut self.buf);
                return Ok((out, false));
            }
        }
        let out = std::mem::take(&mut self.buf);
        Ok((out, true))
    }

    /// 透传恰好 n 字节正文（先消耗残留缓冲，再从流里补齐）。
    pub async fn pipe_n<W: AsyncWrite + Unpin>(&mut self, out: &mut W, n: u64) -> io::Result<()> {
        let from_buf = (self.buf.len() as u64).min(n);
        if from_buf > 0 {
            out.write_all(&self.buf[..from_buf as usize]).await?;
            self.buf.drain(..from_buf as usize);
        }
        let rest = n - from_buf;
        if rest > 0 {
            // tokio::io::copy 把上游提前 EOF 当成正常结束，只返回实际复制
            // 字节数。定长正文少一个字节都不能算成功：否则下游会继续等
            // 剩余正文，上游连接还会被标记为可复用，下一请求直接错位。
            let copied = tokio::io::copy(&mut (&mut self.stream).take(rest), out).await?;
            if copied != rest {
                return Err(io_err(format!(
                    "定长正文提前 EOF：期望 {} 字节，实际 {} 字节",
                    n,
                    from_buf + copied
                )));
            }
        }
        out.flush().await
    }

    async fn read_line_raw(&mut self) -> io::Result<Vec<u8>> {
        let mut from = 0usize;
        loop {
            if let Some(pos) = self.buf[from..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .map(|i| from + i)
            {
                let line = self.buf[..pos + 2].to_vec();
                self.buf.drain(..pos + 2);
                return Ok(line);
            }
            from = self.buf.len().saturating_sub(1);
            if self.buf.len() > MAX_HEAD {
                return Err(io_err("HTTP chunk 行超过 64KB"));
            }
            if self.fill().await? == 0 {
                return Err(io_err("chunked 正文在 chunk 行中途关闭"));
            }
        }
    }

    /// 透传 chunked 正文到终止 chunk（含 trailer），消费完即可复用连接。
    pub async fn pipe_chunked<W: AsyncWrite + Unpin>(&mut self, out: &mut W) -> io::Result<()> {
        loop {
            let line = self.read_line_raw().await?;
            let size = parse_chunk_size(&line)?;
            out.write_all(&line).await?;
            if size == 0 {
                return self.pipe_chunked_trailers(out).await;
            }
            self.pipe_n(out, size).await?;
            self.pipe_n(out, 2).await?; // chunk 末尾 CRLF
        }
    }

    pub async fn pipe_chunked_trailers<W: AsyncWrite + Unpin>(
        &mut self,
        out: &mut W,
    ) -> io::Result<()> {
        loop {
            let trailer = self.read_line_raw().await?;
            out.write_all(&trailer).await?;
            if trailer == b"\r\n" {
                return out.flush().await;
            }
        }
    }

    /// 空的续读状态表示已读到终止分块和全部尾部字段。
    pub async fn read_chunked_raw_limit(
        &mut self,
        limit: usize,
    ) -> io::Result<(Vec<u8>, Option<ChunkedRemainder>)> {
        let mut out = Vec::new();
        loop {
            let mut line = self.read_line_raw().await?;
            let size = parse_chunk_size(&line)?;
            let chunk_len = if size == 0 { 0 } else { size.saturating_add(2) };
            if chunk_len > limit.saturating_sub(out.len().saturating_add(line.len())) as u64
                || out.len().saturating_add(line.len()) > limit
            {
                line.append(&mut self.buf);
                self.buf = line;
                return Ok((out, Some(ChunkedRemainder::Chunks)));
            }
            out.extend_from_slice(&line);
            if size == 0 {
                loop {
                    let mut trailer = self.read_line_raw().await?;
                    if out.len().saturating_add(trailer.len()) > limit {
                        trailer.append(&mut self.buf);
                        self.buf = trailer;
                        return Ok((out, Some(ChunkedRemainder::Trailers)));
                    }
                    out.extend_from_slice(&trailer);
                    if trailer == b"\r\n" {
                        return Ok((out, None));
                    }
                }
            }
            out.extend(self.read_n(chunk_len as usize).await?);
        }
    }

    /// 把残留缓冲 + 剩余流原样写给对端（透传路径）。
    pub async fn pipe_rest<W: AsyncWrite + Unpin>(&mut self, out: &mut W) -> io::Result<()> {
        if !self.buf.is_empty() {
            out.write_all(&self.buf).await?;
            self.buf.clear();
        }
        tokio::io::copy(&mut self.stream, out).await?;
        out.flush().await
    }
}

fn find_head_end_from(buf: &[u8], from: usize) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let start = from.min(buf.len().saturating_sub(3));
    buf[start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| start + i)
}

// ---------------- 请求 ----------------

pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Headers,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

fn parse_headers(raw: &[httparse::Header<'_>]) -> Headers {
    raw.iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            )
        })
        .collect()
}

fn chunked(headers: &Headers) -> bool {
    get_header(headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
}

fn content_length(headers: &Headers) -> Option<u64> {
    get_header(headers, "content-length")?.trim().parse().ok()
}

fn request_body_kind(headers: &Headers) -> io::Result<BodyKind> {
    let mut content_length: Option<u64> = None;
    let mut has_te = false;
    let mut te_chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let raw = value.trim();
            let n: u64 = raw
                .parse()
                .map_err(|_| io_err(format!("非法 Content-Length: {}", raw)))?;
            if let Some(old) = content_length {
                if old != n {
                    return Err(io_err("冲突的 Content-Length"));
                }
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            if value.to_ascii_lowercase().contains("chunked") {
                te_chunked = true;
            }
        }
    }
    if has_te && content_length.is_some() {
        // 同时出现两种长度语义是典型的请求走私入口，直接判错而不是猜一个。
        return Err(io_err("Content-Length 与 Transfer-Encoding 不能同时出现"));
    }
    if has_te {
        if te_chunked {
            return Ok(BodyKind::Chunked);
        }
        return Err(io_err("不支持的 Transfer-Encoding"));
    }
    match content_length {
        Some(0) => Ok(BodyKind::None),
        Some(n) => Ok(BodyKind::Length(n)),
        None => Ok(BodyKind::None),
    }
}

/// 只解析请求头，不读取正文；调用方按 URL 命中规则后再决定拒绝或流式转发。
pub async fn read_request_head<S: AsyncRead + Unpin>(
    io: &mut Buffered<S>,
) -> io::Result<Option<RequestHead>> {
    let Some(head) = io.read_head().await? else {
        return Ok(None);
    };
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut hdrs);
    match req.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(io_err("HTTP 请求解析失败")),
    }
    let method = req.method.unwrap_or("GET").to_string();
    let path = req.path.unwrap_or("/").to_string();
    let headers = parse_headers(req.headers);
    let keep_alive = match get_header(&headers, "connection") {
        Some(v) if v.eq_ignore_ascii_case("close") => false,
        Some(v) if v.eq_ignore_ascii_case("keep-alive") => true,
        _ => true, // HTTP/1.1 默认长连接
    };
    let body = request_body_kind(&headers)?;
    Ok(Some(RequestHead {
        method,
        path,
        headers,
        keep_alive,
        body,
    }))
}

/// 按组帧读取完整请求体并解码 chunked；超过 limit 返回错误，由调用方决定回退。
pub async fn read_body_limited<S: AsyncRead + Unpin>(
    io: &mut Buffered<S>,
    kind: BodyKind,
    limit: usize,
) -> io::Result<Vec<u8>> {
    match kind {
        BodyKind::None => Ok(Vec::new()),
        BodyKind::Length(n) => {
            if n > limit as u64 {
                return Err(io_err("请求体超过改写上限"));
            }
            io.read_n(n as usize).await
        }
        BodyKind::Chunked => read_chunked_body(io, limit).await,
    }
}

/// 兼容旧调用方/测试：解析头并读出完整请求体（仅测试与小请求使用）。
pub async fn read_request<S: AsyncRead + Unpin>(
    io: &mut Buffered<S>,
) -> io::Result<Option<Request>> {
    let Some(head) = read_request_head(io).await? else {
        return Ok(None);
    };
    let RequestHead {
        method,
        path,
        headers,
        keep_alive,
        body: kind,
    } = head;
    let body = match kind {
        BodyKind::None => Vec::new(),
        BodyKind::Chunked => read_chunked_body(io, MAX_REQ_BODY).await?,
        BodyKind::Length(len) => {
            if len > MAX_REQ_BODY as u64 {
                return Err(io_err("请求体超过 8MB"));
            }
            io.read_n(len as usize).await?
        }
    };
    Ok(Some(Request {
        method,
        path,
        headers,
        body,
        keep_alive,
    }))
}

/// 从流里读 chunked 正文并解码（请求体用；响应体透传时不解码）。
async fn read_chunked_body<S: AsyncRead + Unpin>(
    io: &mut Buffered<S>,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        //  chunk-size 行
        let line = read_line(io, 1024).await?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io_err(format!("非法 chunk 长度: {}", size_str)))?;
        if size == 0 {
            // trailer：读到空行为止（可能没有 trailer，直接 \r\n）
            loop {
                let l = read_line(io, MAX_HEAD).await?;
                if l.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if size > limit.saturating_sub(out.len()) {
            return Err(io_err("chunked 正文超过上限"));
        }
        let mut chunk = io.read_n(size).await?;
        out.append(&mut chunk);
        let crlf = io.read_n(2).await?;
        if crlf != b"\r\n" {
            return Err(io_err("chunk 结尾缺少 CRLF"));
        }
    }
}

async fn read_line<S: AsyncRead + Unpin>(io: &mut Buffered<S>, limit: usize) -> io::Result<String> {
    loop {
        if let Some(pos) = io.buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&io.buf[..pos]).to_string();
            io.buf.drain(..pos + 2);
            return Ok(line);
        }
        if io.buf.len() > limit {
            return Err(io_err("行超长"));
        }
        if io.fill().await? == 0 {
            return Err(io_err("连接在行中途关闭"));
        }
    }
}

fn strip_crlf_nul(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

pub fn serialize_request(req: &Request) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + req.body.len());
    let method = strip_crlf_nul(&req.method);
    let path = strip_crlf_nul(&req.path);
    out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, path).as_bytes());
    // Accept-Encoding 不在这里改：需要改写正文时由 forward 显式协商
    // （无交集则保留原值并跳过改写）；不需要改写时更必须原样透传，
    // 否则只接受 br 的客户端会收到它明确拒绝的 identity。
    for (k, v) in &req.headers {
        let sk = strip_crlf_nul(k);
        let sv = strip_crlf_nul(v);
        if !sk.is_empty() {
            out.extend_from_slice(format!("{}: {}\r\n", sk, sv).as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    out
}

/// 只序列化请求头；正文由 forward_request_body 流式写到上游。
pub fn serialize_request_head(req: &RequestHead) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    let method = strip_crlf_nul(&req.method);
    let path = strip_crlf_nul(&req.path);
    out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, path).as_bytes());
    // Accept-Encoding 不在这里改：需要改写正文时由 forward 显式协商
    // （无交集则保留原值并跳过改写）；不需要改写时更必须原样透传，
    // 否则只接受 br 的客户端会收到它明确拒绝的 identity。
    for (k, v) in &req.headers {
        let sk = strip_crlf_nul(k);
        let sv = strip_crlf_nul(v);
        if !sk.is_empty() {
            out.extend_from_slice(format!("{}: {}\r\n", sk, sv).as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// 是否是 HTTP Upgrade 请求（WebSocket 等）。
pub fn is_upgrade_request(headers: &Headers) -> bool {
    get_header(headers, "upgrade").is_some()
        && get_header(headers, "connection")
            .map(|v| {
                v.to_ascii_lowercase()
                    .split(',')
                    .any(|s| s.trim() == "upgrade")
            })
            .unwrap_or(false)
}

/// 请求侧是否真的是 WebSocket 升级：只有 `Upgrade: websocket` 才允许启用
/// WebSocket 帧规则；其他 Upgrade 协议（h2c、自定义协议）字节原样透传。
pub fn is_websocket_upgrade(headers: &Headers) -> bool {
    is_upgrade_request(headers)
        && get_header(headers, "upgrade")
            .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
}

/// 响应侧同样的确认：`101` 只证明切换成功，切换到的必须是 websocket。
pub fn is_websocket_upgrade_response(headers: &Headers) -> bool {
    is_upgrade_response(headers)
        && get_header(headers, "upgrade")
            .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
}

/// 是否是 101 Switching Protocols 响应。
pub fn is_upgrade_response(headers: &Headers) -> bool {
    get_header(headers, "upgrade").is_some()
        && get_header(headers, "connection")
            .map(|v| {
                v.to_ascii_lowercase()
                    .split(',')
                    .any(|s| s.trim() == "upgrade")
            })
            .unwrap_or(false)
}

/// 日志用路径：丢掉 query 的 value（临时签名/token 不进日志），但保留 key。
///
/// 老做法是整个 `?query` 砍掉，于是「URL 带 query」这件事在日志里完全看不出来：
/// 按 `$` 结尾写的 pattern 为什么不匹配，只能靠猜。诊断必须能看见 query 的存在，
/// 又不能把 token 写进报告，折中是 `?k1=&k2=`。
pub fn redact_path(path: &str) -> String {
    let Some((base, query)) = path.split_once('?') else {
        return path.to_string();
    };
    let mut tail = String::new();
    for kv in query.split('&') {
        if kv.is_empty() {
            continue;
        }
        if tail.len() >= 64 {
            tail.push_str("&…");
            break;
        }
        if !tail.is_empty() {
            tail.push('&');
        }
        tail.push_str(kv.split('=').next().unwrap_or(kv));
        tail.push('=');
    }
    format!("{}?{}", base, tail)
}

/// 把请求正文从客户端流式搬到上游；不缓存整个请求体。
pub async fn forward_request_body<S, W>(
    io: &mut Buffered<S>,
    out: &mut W,
    body: BodyKind,
) -> io::Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match body {
        BodyKind::None => Ok(()),
        BodyKind::Length(n) => io.pipe_n(out, n).await,
        BodyKind::Chunked => stream_chunked_body(io, out).await,
    }
}

/// chunked 请求体原样流式转发：chunk 头、数据、结尾和 trailer 都保留。
async fn stream_chunked_body<S, W>(io: &mut Buffered<S>, out: &mut W) -> io::Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line(io, 1024).await?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io_err(format!("非法 chunk 长度: {}", size_str)))?;
        out.write_all(line.as_bytes()).await?;
        out.write_all(b"\r\n").await?;
        if size == 0 {
            loop {
                let trailer = read_line(io, MAX_HEAD).await?;
                out.write_all(trailer.as_bytes()).await?;
                out.write_all(b"\r\n").await?;
                if trailer.is_empty() {
                    return Ok(());
                }
            }
        }
        // 直接按 size 搬运，避免把大 chunk 先读进 Vec。
        io.pipe_n(out, size as u64).await?;
        let crlf = io.read_n(2).await?;
        if crlf != b"\r\n" {
            return Err(io_err("chunk 结尾缺少 CRLF"));
        }
        out.write_all(b"\r\n").await?;
    }
}

// ---------------- 响应 ----------------

pub struct ResponseHead {
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    /// httparse 的版本位：0=HTTP/1.0，1=HTTP/1.1。H1 复用判断必须
    /// 区分协议默认值：1.1 默认长连接，1.0 默认关闭。
    pub version: u8,
}

/// 按响应版本和**全部** `Connection` 头值判断能否回池。
///
/// 旧实现只看第一条 `Connection` 且用 `contains("close")`：
/// - `Connection: keep-alive, close` 会因整串不等于 "close" 被误判为可复用；
/// - 多个 `Connection` 头只看到第一条；
/// - HTTP/1.0 源站没写 keep-alive 时也会被当成默认长连接。
pub fn response_keep_alive(version: u8, headers: &Headers) -> bool {
    let mut close = false;
    let mut keep_alive = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim();
            if token.eq_ignore_ascii_case("close") {
                close = true;
            } else if token.eq_ignore_ascii_case("keep-alive") {
                keep_alive = true;
            }
        }
    }
    if close {
        return false;
    }
    // HTTP/1.0 必须显式 keep-alive；1.1 默认长连接。
    version != 0 || keep_alive
}

#[derive(Debug, PartialEq)]
pub enum Framing {
    Length(u64),
    Chunked,
    Eof,
    None,
}

pub fn validate_response_headers(headers: &Headers) -> io::Result<()> {
    let mut cl: Option<u64> = None;
    let mut has_te = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let raw = value.trim();
            let n: u64 = raw
                .parse()
                .map_err(|_| io_err(format!("非法响应 Content-Length: {}", raw)))?;
            if let Some(old) = cl {
                if old != n {
                    return Err(io_err("响应存在冲突的 Content-Length"));
                }
            }
            cl = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let has_chunked = value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"));
            if !has_chunked {
                return Err(io_err("不支持的响应 Transfer-Encoding"));
            }
        }
    }
    if has_te && cl.is_some() {
        return Err(io_err("响应同时包含 Content-Length 与 Transfer-Encoding"));
    }
    Ok(())
}

pub fn response_framing(head: &ResponseHead, req_method: &str) -> Framing {
    // 204/205/304 与 1xx 一律无正文：205 少判会让下游一直等一个不会来的正文，
    // 复用连接时还会把下一帧当成本响应正文。
    if req_method.eq_ignore_ascii_case("HEAD")
        || super::h1_bodyless(head.status)
        || (100..200).contains(&head.status)
    {
        return Framing::None;
    }
    if chunked(&head.headers) {
        return Framing::Chunked;
    }
    if let Some(len) = content_length(&head.headers) {
        return Framing::Length(len);
    }
    Framing::Eof
}

pub async fn read_response_head<S: AsyncRead + Unpin>(
    io: &mut Buffered<S>,
) -> io::Result<ResponseHead> {
    let head = io
        .read_head()
        .await?
        .ok_or_else(|| io_err("上游未返回响应即关闭"))?;
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut hdrs);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(io_err("HTTP 响应解析失败")),
    }
    Ok(ResponseHead {
        status: resp.code.unwrap_or(200),
        reason: resp.reason.unwrap_or("OK").to_string(),
        headers: parse_headers(resp.headers),
        version: resp.version.unwrap_or(1),
    })
}

fn parse_chunk_size(line: &[u8]) -> io::Result<u64> {
    let text = std::str::from_utf8(line)
        .map_err(|_| io_err("chunk 长度不是 UTF-8"))?
        .trim_end_matches("\r\n");
    let size_text = text.split(';').next().unwrap_or("").trim();
    u64::from_str_radix(size_text, 16)
        .map_err(|_| io_err(format!("非法 chunk 长度: {}", size_text)))
}

/// 从完整 chunked 原始字节里取出尾部字段（不含终止空行）。
/// 解析失败或字段名非法时跳过该字段；调用方只在完整收到 chunked 时使用。
pub fn chunked_trailers(raw: &[u8]) -> Vec<(String, String)> {
    let mut p = 0usize;
    loop {
        let Some(eol) = raw
            .get(p..)
            .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
            .map(|i| p + i)
        else {
            return Vec::new();
        };
        let Ok(line) = std::str::from_utf8(&raw[p..eol]) else {
            return Vec::new();
        };
        let Ok(size) = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
        else {
            return Vec::new();
        };
        p = eol + 2;
        if size == 0 {
            break;
        }
        let Some(next) = size
            .checked_add(2)
            .and_then(|n| p.checked_add(n))
            .filter(|&n| n <= raw.len())
        else {
            return Vec::new();
        };
        p = next;
    }
    let mut out = Vec::new();
    loop {
        let Some(eol) = raw
            .get(p..)
            .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
            .map(|i| p + i)
        else {
            return Vec::new();
        };
        let line = &raw[p..eol];
        p = eol + 2;
        if line.is_empty() {
            return out;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = String::from_utf8_lossy(&line[..colon]).trim().to_string();
        if !valid_trailer_name(&name) {
            continue;
        }
        let value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_string();
        if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            continue;
        }
        out.push((name, value));
    }
}

fn valid_trailer_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// 用新正文重新组一个 chunked 响应，并原样带上保留下来的尾部字段。
pub fn encode_chunked(body: &[u8], trailers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    if !body.is_empty() {
        out.extend_from_slice(format!("{:X}\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    for (name, value) in trailers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// 解码完整接收的 chunked 原始字节（改写路径用；不完整返回 None）。
pub fn decode_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    loop {
        let eol = raw[p..].windows(2).position(|w| w == b"\r\n")? + p;
        let size_str = std::str::from_utf8(&raw[p..eol])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        p = eol + 2;
        if size == 0 {
            return Some(out); // trailer 丢弃
        }
        let Some(end) = size.checked_add(2).and_then(|n| p.checked_add(n)) else {
            return None;
        };
        if end > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[p..p + size]);
        if &raw[p + size..p + size + 2] != b"\r\n" {
            return None;
        }
        p += size + 2;
    }
}

/// 内容编码解码：gzip / deflate / identity；br 等不支持的返回 None（上层透传）。
pub fn decode_content(body: &[u8], encoding: &str) -> Option<Vec<u8>> {
    decode_content_limited(body, encoding, usize::MAX)
}

/// 带解压输出上限的版本：解压后超过 limit 返回 None，调用方原样透传。
pub fn decode_content_limited(body: &[u8], encoding: &str, limit: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    fn read_limited<R: Read>(reader: R, limit: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut capped = reader.take(limit.saturating_add(1) as u64);
        capped.read_to_end(&mut out).ok()?;
        if out.len() > limit {
            None
        } else {
            Some(out)
        }
    }
    let enc = encoding.trim().to_ascii_lowercase();
    match enc.as_str() {
        "" | "identity" => Some(body.to_vec()),
        // 多成员 gzip（CDN 分段预压缩、gzip -c 追加）必须解全部成员，
        // GzDecoder 只读第一个成员，后续成员会被静默丢弃。
        "gzip" => read_limited(flate2::read::MultiGzDecoder::new(body), limit),
        "deflate" => {
            if let Some(out) = read_limited(flate2::read::ZlibDecoder::new(body), limit) {
                return Some(out);
            }
            // 有些服务器发裸 deflate 流；zlib 失败时再试一次。
            read_limited(flate2::read::DeflateDecoder::new(body), limit)
        }
        _ => None,
    }
}

/// h2 专用：区分「真正的解码失败」与「成功解码但超过上限」。
/// 后者保留 limit 前缀并标记 Truncated，由调用方修正响应头，不再原样直通。
#[derive(Debug, PartialEq, Eq)]
pub enum CappedContent {
    Complete(Vec<u8>),
    Truncated(Vec<u8>),
}

pub fn decode_content_capped(
    body: &[u8],
    encoding: &str,
    limit: usize,
) -> Result<CappedContent, ()> {
    use std::io::Read;
    fn read_capped<R: Read>(reader: R, limit: usize) -> std::io::Result<CappedContent> {
        let mut out = Vec::new();
        reader
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut out)?;
        if out.len() > limit {
            out.truncate(limit);
            Ok(CappedContent::Truncated(out))
        } else {
            Ok(CappedContent::Complete(out))
        }
    }
    let enc = encoding.trim().to_ascii_lowercase();
    match enc.as_str() {
        "" | "identity" => {
            if body.len() > limit {
                Ok(CappedContent::Truncated(body[..limit].to_vec()))
            } else {
                Ok(CappedContent::Complete(body.to_vec()))
            }
        }
        "gzip" => read_capped(flate2::read::MultiGzDecoder::new(body), limit).map_err(|_| ()),
        "deflate" => match read_capped(flate2::read::ZlibDecoder::new(body), limit) {
            Ok(out) => Ok(out),
            Err(_) => read_capped(flate2::read::DeflateDecoder::new(body), limit).map_err(|_| ()),
        },
        _ => Err(()),
    }
}

/// 改写后要不要回 gzip：只有客户端明确接受（`gzip` 或 `*` 且 q>0）才重压。
/// 与 h2 的 `accepts_gzip` 同口径：显式 `gzip` 优先于通配符——`gzip;q=0, *;q=1`
/// 按 RFC 9110 表示客户端明确拒绝 gzip（通配符只匹配未显式列出的编码）。
pub fn accepts_gzip_value(value: &str) -> bool {
    let mut gzip: Option<bool> = None;
    let mut wildcard = false;
    for coding in value.split(',') {
        let mut fields = coding.split(';');
        let name = fields.next().unwrap_or("").trim();
        let allowed = fields
            .filter_map(|field| field.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
            .map(|(_, quality)| {
                quality
                    .trim()
                    .parse::<f32>()
                    .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
            .unwrap_or(true);
        if name.eq_ignore_ascii_case("gzip") {
            // 同一个头里 gzip 可出现多次，取交集：任一 q=0 即视为拒绝。
            gzip = Some(gzip.unwrap_or(true) && allowed);
        } else if name == "*" {
            wildcard |= allowed;
        }
    }
    gzip.unwrap_or(wildcard)
}

/// 多行 `Accept-Encoding` 合并后统一判定：逐行 `any()` 会让
/// `gzip;q=0` 与 `*;q=0.5` 分成两行时被后一行放行，与实际协商结果相反。
/// 按 RFC 把同名字段视作逗号拼接的一个列表，再交给 `accepts_gzip_value`。
pub fn accepts_gzip_headers<'a, I>(values: I) -> bool
where
    I: Iterator<Item = &'a str>,
{
    let mut merged = String::new();
    for value in values {
        if !merged.is_empty() {
            merged.push(',');
        }
        merged.push_str(value);
    }
    if merged.is_empty() {
        return false;
    }
    accepts_gzip_value(&merged)
}

/// 从 accept-encoding 里剥掉本引擎解不了的 br/zstd，保留 gzip/deflate/identity
/// 及其 q 值。上游因此回 gzip/deflate，正文可进改写；客户端侧仍按它原始的
/// accept-encoding 重新编码（见 accepts_gzip），不受影响。全部被剥光时回退
/// "gzip, deflate"，确保上游至少回一种可解码的压缩。一次剥离长期生效，
/// 不再因 br/zstd 解码失败而整条直通漏广告。
pub fn strip_unsupported_accept_encoding(value: &str) -> String {
    let kept: Vec<&str> = value
        .split(',')
        .filter(|coding| {
            let name = coding.split(';').next().unwrap_or("").trim();
            !name.eq_ignore_ascii_case("br") && !name.eq_ignore_ascii_case("zstd")
        })
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .collect();
    if kept.is_empty() {
        // 空字段值或只列了 br/zstd：客户端没有声明接受 gzip/deflate，
        // 不能反手替它协商压缩（空 Accept-Encoding 的语义就是「不要压缩」）。
        // identity 按 RFC 9110 §12.5.3 始终可接受，请求它让上游回可读原文。
        "identity".to_string()
    } else {
        kept.join(", ")
    }
}

/// 需要改写正文时重算 Accept-Encoding：只保留客户端接受且内核能处理的编码。
/// 返回 None 表示没有交集（客户端只接受 br/zstd 且显式 `identity;q=0`）——
/// 此时不能替换协商，必须保留原始头并跳过正文改写，让源站按原协商回包。
pub fn rewrite_accept_encoding(value: &str) -> Option<String> {
    let mut kept: Vec<String> = Vec::new();
    // RFC 9110 §12.5.3：`*` 是「未单独列出的编码」的默认 q，identity 只有在
    // 显式列出时才不再受 `*` 影响。`br, *;q=0` 不能回 identity——那会让源站
    // 回明文，而客户端已经明确拒收 identity。
    let mut explicit_identity: Option<bool> = None;
    let mut wildcard_identity = true;
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut fields = part.split(';');
        let name = fields.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = fields
            .filter_map(|field| field.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
            .and_then(|(_, v)| v.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        match name.as_str() {
            "gzip" | "deflate" => {
                if q > 0.0 {
                    kept.push(part.to_string());
                }
            }
            "identity" => {
                explicit_identity = Some(explicit_identity.unwrap_or(true) && q > 0.0);
            }
            "*" => {
                wildcard_identity = wildcard_identity && q > 0.0;
            }
            // br/zstd 等内核解不了的编码：改写路径上不向上游协商。
            _ => {}
        }
    }
    if !kept.is_empty() {
        return Some(kept.join(", "));
    }
    if explicit_identity.unwrap_or(wildcard_identity) {
        Some("identity".to_string())
    } else {
        None
    }
}

/// 标准 base64（带 `=` 补位）：gRPC-Web-Text 的正文就是 base64 后的帧流。
pub fn base64_encode(data: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize]);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize]);
        } else {
            out.push(b'=');
        }
    }
    out
}

pub fn gzip_encode(body: &[u8]) -> io::Result<Vec<u8>> {
    use std::io::Write;
    // 上游 CDN 普遍用高等级预压缩（level 9/zopfli），level 1 在大 JSON 上会大 30–60%：
    // 改写后重压若还用 fast，流量反而比不改写更费。统一用 default(level 6) 追回差距，
    // best(9) 的边际收益只有几个点、CPU 成本高，暂不使用（调用方在 spawn_blocking 里）。
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(body)?;
    e.finish()
}

/// 按 HTTP `deflate` 语义（zlib 包装）重压。客户端只声明 deflate 且
/// `identity;q=0` 时，改写后的正文必须仍以 deflate 发出，不能退回明文。
pub fn deflate_encode(body: &[u8]) -> io::Result<Vec<u8>> {
    use std::io::Write;
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(body)?;
    e.finish()
}

/// 正文改写时是否要摘掉 If-None-Match/If-Modified-Since。
/// 只对读请求成立：写请求上的 If-None-Match 是防覆盖前置条件
/// （RFC 9110 §13.1.2），摘掉会把 412 变成 200 的无条件覆盖。
pub fn strip_cache_validators(method: &str, has_body_rewrite: bool) -> bool {
    has_body_rewrite && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
}

/// 多行 `Accept-Encoding` 合并成一个列表；没有声明时返回 None。
pub fn merged_accept_encoding<'a, I>(values: I) -> Option<String>
where
    I: Iterator<Item = &'a str>,
{
    let mut merged = String::new();
    for value in values {
        if !merged.is_empty() {
            merged.push(',');
        }
        merged.push_str(value);
    }
    if merged.trim().is_empty() {
        None
    } else {
        Some(merged)
    }
}

/// 某个具体编码是否被客户端接受。显式 `name;q=0` 优先于 `*`。
pub fn accepts_encoding_value(value: &str, name: &str) -> bool {
    let mut explicit: Option<bool> = None;
    let mut wildcard = false;
    for coding in value.split(',') {
        let mut fields = coding.split(';');
        let listed = fields.next().unwrap_or("").trim();
        let allowed = fields
            .filter_map(|field| field.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
            .map(|(_, quality)| {
                quality
                    .trim()
                    .parse::<f32>()
                    .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
            .unwrap_or(true);
        if listed.eq_ignore_ascii_case(name) {
            explicit = Some(explicit.unwrap_or(true) && allowed);
        } else if listed == "*" && allowed {
            wildcard = true;
        }
    }
    explicit.unwrap_or(wildcard)
}

/// identity（不压缩）是否可接受：只有显式 `identity;q=0`，或
/// `*;q=0` 且没有单独列出 identity 时才拒绝（RFC 9110 §12.5.3）。
pub fn identity_acceptable(value: &str) -> bool {
    let mut identity: Option<bool> = None;
    let mut wildcard_zero = false;
    for coding in value.split(',') {
        let mut fields = coding.split(';');
        let listed = fields.next().unwrap_or("").trim();
        let q = fields
            .filter_map(|field| field.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
            .and_then(|(_, quality)| quality.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        if listed.eq_ignore_ascii_case("identity") {
            identity = Some(identity.unwrap_or(true) && q > 0.0);
        } else if listed == "*" && q <= 0.0 {
            wildcard_zero = true;
        }
    }
    identity.unwrap_or(!wildcard_zero)
}

/// 改写后的正文该用哪种编码回给客户端。
/// 优先保持源站原编码（客户端也接受时），否则在客户端接受且内核能重压的
/// gzip/deflate 里选；都不行再看 identity 是否可接受。返回 None 表示
/// 无法在不违反协商的前提下重压，调用方应保留源站原始压缩响应。
pub fn choose_reencode(upstream_encoding: &str, accept: Option<&str>) -> Option<&'static str> {
    let enc = upstream_encoding.trim().to_ascii_lowercase();
    let accept = accept.unwrap_or("");
    let upstream = match enc.as_str() {
        "gzip" => Some("gzip"),
        "deflate" => Some("deflate"),
        "" | "identity" => None,
        _ => return Some("identity").filter(|_| identity_acceptable(accept)),
    };
    if let Some(upstream) = upstream {
        if accepts_encoding_value(accept, upstream) {
            return Some(upstream);
        }
        if accepts_encoding_value(accept, "gzip") {
            return Some("gzip");
        }
        if accepts_encoding_value(accept, "deflate") {
            return Some("deflate");
        }
        if identity_acceptable(accept) {
            return Some("identity");
        }
        return None;
    }
    // 源站本来就没压缩：保持明文，不额外压缩（改压缩态会改变客户端看到的字节）。
    Some("identity")
}

pub fn serialize_response(status: u16, reason: &str, headers: &Headers, body: &[u8]) -> Vec<u8> {
    // 兜底：204/205/304 不得带正文。即使某个分支漏了状态码判断，
    // 这里也不会把正文和旧组帧头写出去（RFC 9110 §8.6 / §15.3.5）。
    // 205 显式发 Content-Length: 0：代理停止发正文后，不能让客户端继续
    // 按源站旧长度/分块头等待。
    let bodyless = crate::mitm::h1_bodyless(status);
    let mut out = Vec::with_capacity(256 + if bodyless { 0 } else { body.len() });
    let clean_reason = strip_crlf_nul(reason);
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status, clean_reason).as_bytes());
    for (k, v) in headers {
        let sk = strip_crlf_nul(k);
        if sk.is_empty() {
            continue;
        }
        if bodyless {
            let name = sk.to_ascii_lowercase();
            let framing = name == "content-length"
                || name == "transfer-encoding"
                || name == "content-encoding"
                || name == "trailer";
            let digest = name == "content-digest"
                || name == "digest"
                || name == "content-md5";
            // 205 统一在头部末尾补零长度；其余无正文状态按语义清掉长度/编码。
            if framing || digest {
                continue;
            }
        }
        let sv = strip_crlf_nul(v);
        out.extend_from_slice(format!("{}: {}\r\n", sk, sv).as_bytes());
    }
    if bodyless && status == 205 {
        out.extend_from_slice(b"Content-Length: 0\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !bodyless {
        out.extend_from_slice(body);
    }
    out
}

/// 1x1 透明 GIF（reject-tinygif 用，43 字节标准像素）。
pub const TINY_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decode_basic() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"Wikipedia");
        // 带 trailer 与 chunk 扩展
        let raw2 = b"3;ext=1\r\nabc\r\n0\r\nX-T: v\r\n\r\n";
        assert_eq!(decode_chunked(raw2).unwrap(), b"abc");
        assert!(decode_chunked(b"5\r\nab").is_none());
    }

    #[test]
    fn chunked_trailers_survive_reencoding() {
        let raw = b"3\r\nabc\r\n0\r\nX-T: v\r\nContent-MD5: old\r\n\r\n";
        let trailers = chunked_trailers(raw);
        assert_eq!(
            trailers,
            vec![
                ("X-T".to_string(), "v".to_string()),
                ("Content-MD5".to_string(), "old".to_string())
            ]
        );
        let kept = vec![("X-T".to_string(), "v".to_string())];
        let out = encode_chunked(b"xyz", &kept);
        assert_eq!(decode_chunked(&out).unwrap(), b"xyz");
        assert!(out.ends_with(b"0\r\nX-T: v\r\n\r\n"));
    }

    #[tokio::test]
    async fn fixed_length_pipe_rejects_early_eof() {
        let mut io = Buffered::new(std::io::Cursor::new(b"abc".to_vec()));
        let err = io
            .pipe_n(&mut tokio::io::sink(), 10)
            .await
            .expect_err("只收到 3/10 字节必须报错，不能当成功");
        assert!(err.to_string().contains("提前 EOF"), "{err}");
    }

    #[test]
    fn gzip_roundtrip() {
        let body = br#"{"items":[1,2],"ad_items":[9]}"#;
        let enc = gzip_encode(body).unwrap();
        assert_eq!(decode_content(&enc, "gzip").unwrap(), body);
        assert_eq!(decode_content(body, "identity").unwrap(), body);
        assert!(decode_content(body, "br").is_none());
    }

    #[test]
    fn response_keepalive_honors_version_and_all_tokens() {
        let h = |pairs: &[(&str, &str)]| -> Headers {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert!(response_keep_alive(1, &h(&[])));
        assert!(!response_keep_alive(1, &h(&[("Connection", "close")])));
        assert!(!response_keep_alive(
            1,
            &h(&[("Connection", "keep-alive, close")])
        ));
        assert!(!response_keep_alive(
            1,
            &h(&[
                ("Connection", "keep-alive"),
                ("Connection", "close"),
            ])
        ));
        assert!(!response_keep_alive(0, &h(&[])), "HTTP/1.0 默认关闭");
        assert!(response_keep_alive(
            0,
            &h(&[("Connection", "keep-alive")])
        ));
        assert!(!response_keep_alive(
            0,
            &h(&[("Connection", "keep-alive, close")])
        ));
    }

    #[tokio::test]
    async fn response_parse_preserves_http_version() {
        let raw = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(raw.to_vec()));
        let head = read_response_head(&mut io).await.unwrap();
        assert_eq!(head.version, 0);
        assert!(response_keep_alive(head.version, &head.headers));

        let raw = b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(raw.to_vec()));
        let head = read_response_head(&mut io).await.unwrap();
        assert_eq!(head.version, 1);
        assert!(!response_keep_alive(head.version, &head.headers));
    }

    #[tokio::test]
    async fn request_parse_keepalive_and_leftover() {
        let data = b"GET /a HTTP/1.1\r\nHost: x.com\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: x.com\r\nConnection: close\r\n\r\n";
        let cursor = std::io::Cursor::new(data.to_vec());
        let mut io = Buffered::new(cursor);
        let r1 = read_request(&mut io).await.unwrap().unwrap();
        assert_eq!(r1.path, "/a");
        assert_eq!(r1.body, b"abc");
        assert!(r1.keep_alive);
        let r2 = read_request(&mut io).await.unwrap().unwrap();
        assert_eq!(r2.path, "/b");
        assert!(!r2.keep_alive);
        assert!(read_request(&mut io).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn request_chunked_body() {
        let data = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        let r = read_request(&mut io).await.unwrap().unwrap();
        assert_eq!(r.body, b"abcde");
    }

    #[test]
    fn head_end_scan_can_resume_with_overlap() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let end = find_head_end_from(buf, 0).unwrap();
        assert_eq!(find_head_end_from(buf, end.saturating_sub(3)), Some(end));
        assert_eq!(find_head_end_from(buf, buf.len()), None);
        // 不足 4 字节时不会 panic
        assert_eq!(find_head_end_from(b"abc", 0), None);
    }

    #[test]
    fn framing_rules() {
        let mk = |status: u16, hs: Headers| ResponseHead {
            version: 1,
            status,
            reason: "OK".into(),
            headers: hs,
        };
        assert_eq!(response_framing(&mk(204, vec![]), "GET"), Framing::None);
        assert_eq!(response_framing(&mk(200, vec![]), "HEAD"), Framing::None);
        assert_eq!(
            response_framing(&mk(200, vec![("Content-Length".into(), "5".into())]), "GET"),
            Framing::Length(5)
        );
        assert_eq!(
            response_framing(
                &mk(200, vec![("Transfer-Encoding".into(), "chunked".into())]),
                "GET"
            ),
            Framing::Chunked
        );
        assert_eq!(response_framing(&mk(200, vec![]), "GET"), Framing::Eof);
    }

    #[test]
    fn header_helpers() {
        let mut h: Headers = vec![("Content-Type".into(), "application/json".into())];
        set_header(&mut h, "content-type", "text/plain");
        assert_eq!(h.len(), 1);
        assert_eq!(get_header(&h, "Content-Type"), Some("text/plain"));
        remove_header(&mut h, "CONTENT-TYPE");
        assert!(h.is_empty());
    }

    #[test]
    fn path_log_redacts_query() {
        // query 的 value 必须消失，key 与「有 query」这件事必须留下。
        assert_eq!(
            redact_path("/api/list?token=secret&x=1"),
            "/api/list?token=&x="
        );
        assert_eq!(redact_path("/plain"), "/plain");
        assert_eq!(redact_path("/a?"), "/a?");
        assert_eq!(redact_path("/a?k"), "/a?k=");
        // 长 query 截断，不能把整串签名灌进日志。
        let long = format!("/p?{}", "k=v&".repeat(40));
        assert!(redact_path(&long).ends_with("&…"), "超长 query 必须截断");
    }

    #[tokio::test]
    async fn request_head_accepts_large_content_length_without_reading_body() {
        let data = b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 9000000\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        let head = read_request_head(&mut io).await.unwrap().unwrap();
        assert_eq!(head.body, BodyKind::Length(9_000_000));
        assert!(io.buf.is_empty());
    }

    #[tokio::test]
    async fn request_head_rejects_bad_content_length() {
        let data = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 12x\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        assert!(read_request_head(&mut io).await.is_err());

        let data = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        assert!(read_request_head(&mut io).await.is_err());
    }

    #[tokio::test]
    async fn request_body_streams_length_and_chunked() {
        let data = b"POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        let head = read_request_head(&mut io).await.unwrap().unwrap();
        let mut out = Vec::new();
        forward_request_body(&mut io, &mut out, head.body)
            .await
            .unwrap();
        assert_eq!(out, b"abc");

        let data = b"POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n0\r\nX-T: v\r\n\r\n";
        let mut io = Buffered::new(std::io::Cursor::new(data.to_vec()));
        let head = read_request_head(&mut io).await.unwrap().unwrap();
        let mut out = Vec::new();
        forward_request_body(&mut io, &mut out, head.body)
            .await
            .unwrap();
        assert_eq!(out, b"3;e=1\r\nabc\r\n0\r\nX-T: v\r\n\r\n");
    }

    #[test]
    fn decompress_limit_blocks_bomb() {
        let body = vec![b'a'; 1024 * 1024];
        let enc = gzip_encode(&body).unwrap();
        assert!(decode_content_limited(&enc, "gzip", 4096).is_none());
        assert_eq!(
            decode_content_limited(&enc, "gzip", 2 * 1024 * 1024)
                .unwrap()
                .len(),
            body.len()
        );
    }

    #[test]
    fn capped_decode_distinguishes_overflow_from_failure() {
        let body = b"abcdefgh".repeat(1024);
        let enc = gzip_encode(&body).unwrap();
        assert_eq!(
            decode_content_capped(&enc, "gzip", 4096).unwrap(),
            CappedContent::Truncated(body[..4096].to_vec())
        );
        assert_eq!(
            decode_content_capped(&enc, "gzip", body.len()).unwrap(),
            CappedContent::Complete(body)
        );
        assert!(decode_content_capped(b"not gzip", "gzip", 4096).is_err());
        assert!(decode_content_capped(b"plain", "br", 4096).is_err());
    }

    #[test]
    fn strip_unsupported_accept_encoding_keeps_decodable() {
        // 剥 br/zstd，保留 gzip/deflate 及 q 值。
        assert_eq!(
            strip_unsupported_accept_encoding("gzip, deflate, br, zstd"),
            "gzip, deflate"
        );
        assert_eq!(
            strip_unsupported_accept_encoding("br;q=1.0, gzip;q=0.8, zstd;q=0.9"),
            "gzip;q=0.8"
        );
        // 大小写不敏感。
        assert_eq!(strip_unsupported_accept_encoding("BR, ZSTD, gzip"), "gzip");
        // 全被剥光或原本为空：按客户端口径回 identity，不替它协商压缩。
        assert_eq!(strip_unsupported_accept_encoding("br, zstd"), "identity");
        assert_eq!(strip_unsupported_accept_encoding(""), "identity");
        // 本来就没有 br/zstd：原样保留（含 identity）。
        assert_eq!(
            strip_unsupported_accept_encoding("gzip, identity"),
            "gzip, identity"
        );
    }

    #[test]
    fn rewrite_accept_encoding_honors_wildcard_identity() {
        // `br, *;q=0`：客户端没有可解码编码，且通配 q=0 明确拒绝 identity。
        // 不能回 identity，否则源站回明文，客户端按自己的偏好判 406。
        assert_eq!(rewrite_accept_encoding("br, *;q=0"), None);
        // 显式 identity 优先于通配：`*;q=0` 不能再把 identity 拒掉。
        assert_eq!(
            rewrite_accept_encoding("br, *;q=0, identity;q=1"),
            Some("identity".into())
        );
        // 通配接受 identity，但显式 gzip;q=0 仍不能协商 gzip。
        assert_eq!(
            rewrite_accept_encoding("gzip;q=0, *;q=1"),
            Some("identity".into())
        );
        // 显式 identity;q=0 优先于通配接受。
        assert_eq!(rewrite_accept_encoding("identity;q=0, *;q=1"), None);
        // 有可解码编码时仍保留客户端原始 q 值。
        assert_eq!(
            rewrite_accept_encoding("br, gzip;q=0.8, *;q=0"),
            Some("gzip;q=0.8".into())
        );
        assert_eq!(
            rewrite_accept_encoding("br, *;q=0.5"),
            Some("identity".into())
        );
    }

    #[test]
    fn reencode_follows_client_accept_encoding() {
        // 客户端只接受 deflate、明确拒绝 identity：源站 gzip 也要改压成 deflate。
        assert_eq!(
            choose_reencode("gzip", Some("deflate, identity;q=0")),
            Some("deflate")
        );
        // 客户端同时接受 gzip/deflate：保持源站编码，避免无谓重压。
        assert_eq!(
            choose_reencode("deflate", Some("gzip, deflate")),
            Some("deflate")
        );
        // 只接受 br 且拒绝 identity：没有可重压的编码，保留源站原始压缩响应。
        assert_eq!(choose_reencode("gzip", Some("br, identity;q=0")), None);
        // 只接受 br 但没说拒绝 identity：可以退回明文。
        assert_eq!(choose_reencode("gzip", Some("br")), Some("identity"));
        // 源站本来就未压缩：保持明文。
        assert_eq!(choose_reencode("", Some("gzip")), Some("identity"));
    }

    #[test]
    fn deflate_reencode_roundtrips() {
        let compressed = deflate_encode(b"hello deflate").unwrap();
        assert_eq!(
            decode_content_limited(&compressed, "deflate", 1024).unwrap(),
            b"hello deflate"
        );
    }

    #[test]
    fn cache_validators_only_stripped_for_reads() {
        assert!(strip_cache_validators("GET", true));
        assert!(strip_cache_validators("head", true));
        // 写请求的前置条件必须保留：If-None-Match 在 PUT 上是防覆盖。
        assert!(!strip_cache_validators("PUT", true));
        assert!(!strip_cache_validators("POST", true));
        assert!(!strip_cache_validators("DELETE", true));
        // 不改正文时读请求也保持源站缓存协商。
        assert!(!strip_cache_validators("GET", false));
    }

    #[test]
    fn upgrade_helpers() {
        let h: Headers = vec![
            ("Connection".into(), "keep-alive, Upgrade".into()),
            ("Upgrade".into(), "websocket".into()),
        ];
        assert!(is_upgrade_request(&h));
        assert!(is_upgrade_response(&h));
    }

    #[test]
    fn multi_member_gzip_decodes_every_member() {
        // CDN 分段预压缩 / gzip -c 追加会产生多成员流：只解第一成员会静默丢掉后续内容。
        use std::io::Write;
        let mut stream = Vec::new();
        for part in [b"AAAA".as_slice(), b"BBBB".as_slice(), b"CCCC".as_slice()] {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(part).unwrap();
            stream.extend_from_slice(&enc.finish().unwrap());
        }
        assert_eq!(
            decode_content_limited(&stream, "gzip", 1024).unwrap(),
            b"AAAABBBBCCCC"
        );
        // 累计上限同样要覆盖全部成员：解出 12 字节、限 8 必须返回 None（调用方原样透传）。
        assert!(decode_content_limited(&stream, "gzip", 8).is_none());
        // capped 版本超限时给截断前缀，且必须是所有成员的前缀而不是第一成员。
        match decode_content_capped(&stream, "gzip", 8) {
            Ok(CappedContent::Truncated(prefix)) => assert_eq!(prefix.len(), 8),
            other => panic!("期望截断结果，实际 {other:?}"),
        }
    }

    #[test]
    fn multi_line_accept_encoding_is_merged_before_judging() {
        // gzip;q=0 与 *;q=0.5 分成两行时，逐行 any() 会误判为接受 gzip。
        assert!(!accepts_gzip_headers(["gzip;q=0", "*;q=0.5"].into_iter()));
        assert!(!accepts_gzip_headers(["gzip;q=0, *;q=0.5"].into_iter()));
        assert!(accepts_gzip_headers(["deflate", "gzip"].into_iter()));
        assert!(!accepts_gzip_headers(["br"].into_iter()));
    }

    #[test]
    fn accepts_gzip_value_respects_explicit_q0_over_wildcard() {
        // 评审：`gzip;q=0, *;q=1` 被旧逻辑当成接受 gzip，改写后回 gzip 会被客户端拒收。
        // RFC 9110：显式列出的编码优先于通配符。
        assert!(!accepts_gzip_value("gzip;q=0, *;q=1"));
        assert!(!accepts_gzip_value("gzip; q=0"));
        assert!(!accepts_gzip_value("gzip;q=0.0, *"));
        assert!(accepts_gzip_value("*"));
        assert!(accepts_gzip_value("*;q=1"));
        assert!(accepts_gzip_value("gzip"));
        assert!(accepts_gzip_value("gzip;q=0.5"));
        assert!(accepts_gzip_value("br, *;q=0.9"));
        assert!(!accepts_gzip_value("*;q=0"));
        // 多次出现 gzip 取交集：任一 q=0 即拒绝。
        assert!(!accepts_gzip_value("gzip, gzip;q=0"));
        assert!(!accepts_gzip_value("",));
    }
}
