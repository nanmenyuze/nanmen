//! WebSocket 帧改写（仅 h1 Upgrade）。
//!
//! 只有 URL 真正命中 `[WebSocket Rewrite]` 规则时才进入帧模式；没命中时调用方
//! 继续走 `copy_bidirectional`，不解析任何帧。进入帧模式前会剥掉
//! `Sec-WebSocket-Extensions`，因此 permessage-deflate 等扩展不会被协商，
//! 后续按未压缩帧解析（日志会标明这次降级）。
//!
//! 支持：
//! - `ws-block`：命中 URL 后发 close 1008，随后半关闭；
//! - `ws-text-replace <regex> <replacement>`：全局文本替换；
//! - `ws-text-replace <url-regex> <text-regex> <replacement>`：按 URL 命中后替换。
//!
//! 客户端→上游的帧解 mask 后按需重写，再用随机 mask 重新编码；上游→客户端
//! 保持不掩码。二进制一律透传；文本消息聚合完成后再改写，失败则原帧回放。

use crate::logging;
use regex::bytes::Regex;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

/// 单条聚合消息上限，与 MITM 的 body_limit 对齐。
pub const WS_MESSAGE_LIMIT: usize = 2 * 1024 * 1024;
/// 单帧硬上限，防止异常对端用超大长度拖垮内存；超过按协议错误断开。
pub const WS_FRAME_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum WsAction {
    Block,
    TextReplace { re: Regex, replacement: String },
}

#[derive(Debug, Clone)]
pub struct WsRule {
    pub url: Regex,
    pub action: WsAction,
    /// 原始规则行；D0 归因按它反查模块身份。
    pub raw: String,
}

#[derive(Debug, Clone, Default)]
pub struct WsRules {
    pub rules: Vec<WsRule>,
    pub unsupported: usize,
}

/// 单条连接命中的动作集合。没有命中时 `active == false`，调用方保持零代价透传。
#[derive(Debug, Clone, Default)]
pub struct WsPlan {
    pub active: bool,
    pub block: bool,
    pub replacements: Vec<(Regex, String)>,
}

impl WsPlan {
    pub fn has_replacements(&self) -> bool {
        !self.replacements.is_empty()
    }

    /// 当前 URL 的有效 WebSocket 规则是否完全一致。热重载只更新了无关 HTTP
    /// 规则时，已建立的隧道必须继续搬运，不能因为一次全局 reload 就断开。
    pub fn same_effective(&self, other: &WsPlan) -> bool {
        self.active == other.active
            && self.block == other.block
            && self.replacements.len() == other.replacements.len()
            && self.replacements.iter().zip(other.replacements.iter()).all(
                |((re, replacement), (other_re, other_replacement))| {
                    re.as_str() == other_re.as_str() && replacement == other_replacement
                },
            )
    }
}

impl WsRules {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn plan(&self, host: &str, port: u16, path: &str) -> WsPlan {
        if self.rules.is_empty() {
            return WsPlan::default();
        }
        // 三种 scheme 都试：模块既可能按 https 也可能按 wss/ws 写。
        // URL 统一经 match_url 归一化，端口只在非默认时出现。
        let base = super::match_url(host, port, path);
        let tail = base
            .split_once("://")
            .map(|(_, t)| t.to_string())
            .unwrap_or_default();
        let https = format!("https://{}", tail);
        let wss = format!("wss://{}", tail);
        let ws = format!("ws://{}", tail);
        let mut plan = WsPlan::default();
        for rule in &self.rules {
            if !rule.url.is_match(https.as_bytes())
                && !rule.url.is_match(wss.as_bytes())
                && !rule.url.is_match(ws.as_bytes())
            {
                continue;
            }
            plan.active = true;
            match &rule.action {
                WsAction::Block => plan.block = true,
                WsAction::TextReplace { re, replacement } => {
                    plan.replacements.push((re.clone(), replacement.clone()));
                }
            }
        }
        plan
    }

    /// 解析 `[WebSocket Rewrite]` 的原始行。无法解析的行计入 unsupported。
    pub fn parse(lines: &[String]) -> Self {
        let mut rules = Vec::new();
        let mut unsupported = 0usize;
        for raw in lines {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let tokens = tokenize(line);
            if tokens.is_empty() {
                unsupported += 1;
                continue;
            }
            let action = tokens[0].to_ascii_lowercase();
            match action.as_str() {
                "ws-block" => {
                    // 允许 `ws-block` 单独出现（匹配所有 URL），也允许带 URL 正则。
                    let url = tokens.get(1).cloned().unwrap_or_else(|| ".*".to_string());
                    match Regex::new(&url) {
                        Ok(url) => rules.push(WsRule {
                            url,
                            action: WsAction::Block,
                            raw: line.to_string(),
                        }),
                        Err(_) => unsupported += 1,
                    }
                }
                "ws-text-replace" => {
                    // 2 个参数：全局文本正则 + 替换
                    // 3/4 个参数：URL 正则 + 文本正则 + 替换（替换可含空格）
                    let (url, text_re, replacement) = match tokens.len() {
                        3 => (".*".to_string(), tokens[1].clone(), tokens[2].clone()),
                        4 => (tokens[1].clone(), tokens[2].clone(), tokens[3].clone()),
                        n if n > 4 => (tokens[1].clone(), tokens[2].clone(), tokens[3..].join(" ")),
                        _ => {
                            unsupported += 1;
                            continue;
                        }
                    };
                    let url = match Regex::new(&url) {
                        Ok(r) => r,
                        Err(_) => {
                            unsupported += 1;
                            continue;
                        }
                    };
                    let re = match Regex::new(&text_re) {
                        Ok(r) => r,
                        Err(_) => {
                            unsupported += 1;
                            continue;
                        }
                    };
                    rules.push(WsRule {
                        url,
                        action: WsAction::TextReplace { re, replacement },
                        raw: line.to_string(),
                    });
                }
                _ => unsupported += 1,
            }
        }
        Self { rules, unsupported }
    }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut token_started = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            // 引号内只把 `\"` / `\\` 当转义；`\d+` 这类正则反斜杠必须原样保留。
            if ch == '\\' {
                match chars.peek().copied() {
                    Some(next) if next == q || next == '\\' => {
                        cur.push(next);
                        chars.next();
                    }
                    _ => cur.push('\\'),
                }
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            token_started = true;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                // 空引号 `""` 是一个合法参数，不能因为 cur 为空就丢掉。
                token_started = true;
            }
            c if c.is_whitespace() => {
                if token_started {
                    out.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            '\\' => {
                // 引号外的正则反斜杠同样保留，不能把 `\d+` 变成 `d+`。
                cur.push('\\');
                token_started = true;
            }
            _ => {
                cur.push(ch);
                token_started = true;
            }
        }
    }
    if token_started {
        out.push(cur);
    }
    out
}

#[derive(Debug, Clone)]
struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
    raw: Vec<u8>,
}

fn parse_frame(buf: &[u8]) -> Result<Option<(Frame, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let len7 = (buf[1] & 0x7f) as usize;
    let mut header = 2usize;
    let payload_len = match len7 {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            header = 4;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            header = 10;
            let n = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if n > usize::MAX as u64 {
                return Err("WebSocket 帧长度溢出".to_string());
            }
            n as usize
        }
        n => n,
    };
    if opcode >= 0x8 && (payload_len > 125 || !fin) {
        return Err("WebSocket 控制帧格式非法".to_string());
    }
    if payload_len > WS_FRAME_LIMIT {
        return Err("WebSocket 单帧超过硬上限".to_string());
    }
    let mask = if masked {
        if buf.len() < header + 4 {
            return Ok(None);
        }
        let m = [
            buf[header],
            buf[header + 1],
            buf[header + 2],
            buf[header + 3],
        ];
        header += 4;
        Some(m)
    } else {
        None
    };
    let total = header
        .checked_add(payload_len)
        .ok_or_else(|| "WebSocket 帧长度溢出".to_string())?;
    if buf.len() < total {
        return Ok(None);
    }
    let raw = buf[..total].to_vec();
    let mut payload = buf[header..total].to_vec();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
            raw,
        },
        total,
    )))
}

fn encode_frame(fin: bool, opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(if fin { 0x80 | opcode } else { opcode });
    let mask_bit = if masked { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if masked {
        let key = random_mask();
        out.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ key[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn random_mask() -> [u8; 4] {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    [
        rng.gen::<u8>(),
        rng.gen::<u8>(),
        rng.gen::<u8>(),
        rng.gen::<u8>(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsFlow {
    Continue,
    Closed,
}

/// 把握手读取时残留的首批字节放回读路径最前面。
/// 这样首帧不是「先写完再进监听循环」，而是和后续数据一样经过
/// reload/close 可打断的转发循环；否则客户端暂时不读时，热重载和
/// 关闭期限都会被这批预写数据拖住。
struct PrefixedIo<R> {
    inner: R,
    prefix: Vec<u8>,
    pos: usize,
}

impl<R> PrefixedIo<R> {
    fn new(inner: R, prefix: &[u8]) -> Self {
        Self {
            inner,
            prefix: prefix.to_vec(),
            pos: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedIo<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<R> {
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

struct Message {
    opcode: u8,
    payload: Vec<u8>,
    raws: Vec<Vec<u8>>,
}

struct Relay {
    buf: Vec<u8>,
    msg: Option<Message>,
    /// 超限后只透传，直到当前消息结束。
    passthrough: bool,
    /// 客户端→上游方向需要重新掩码。
    masked: bool,
    /// 是否有文本改写规则；没有时文本帧也可直接透传。
    rewrite: bool,
}

impl Relay {
    fn new(masked: bool, rewrite: bool) -> Self {
        Self {
            buf: Vec::new(),
            msg: None,
            passthrough: false,
            masked,
            rewrite,
        }
    }

    async fn feed<W: AsyncWrite + Unpin>(
        &mut self,
        data: &[u8],
        out: &mut W,
        plan: &WsPlan,
    ) -> io::Result<WsFlow> {
        self.buf.extend_from_slice(data);
        loop {
            let parsed = match parse_frame(&self.buf) {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            };
            let (frame, used) = parsed;
            self.buf.drain(..used);

            if frame.opcode == 0x8 {
                out.write_all(&frame.raw).await?;
                return Ok(WsFlow::Closed);
            }
            if frame.opcode == 0x9 || frame.opcode == 0xA {
                // ping/pong 可随时插入，直接透传。
                out.write_all(&frame.raw).await?;
                continue;
            }
            if self.passthrough {
                out.write_all(&frame.raw).await?;
                if frame.fin {
                    self.passthrough = false;
                }
                continue;
            }
            if frame.opcode == 0x2 || !self.rewrite {
                // 二进制一律透传；没有文本规则时文本也零拷贝透传。
                out.write_all(&frame.raw).await?;
                continue;
            }
            if frame.opcode != 0x1 && frame.opcode != 0x0 {
                // 未知数据 opcode：不猜，原样透传。
                out.write_all(&frame.raw).await?;
                continue;
            }
            if frame.opcode == 0x0 && self.msg.is_none() {
                // 没有起始帧的 continuation：原样透传。
                out.write_all(&frame.raw).await?;
                continue;
            }
            let msg = self.msg.get_or_insert_with(|| Message {
                opcode: 0x1,
                payload: Vec::new(),
                raws: Vec::new(),
            });
            msg.payload.extend_from_slice(&frame.payload);
            msg.raws.push(frame.raw);
            if msg.payload.len() > WS_MESSAGE_LIMIT {
                // 超限：已缓冲的原帧先 flush，之后当前消息剩余帧流式透传。
                for raw in std::mem::take(&mut msg.raws) {
                    out.write_all(&raw).await?;
                }
                self.msg = None;
                // 直通只持续到当前消息的 FIN：超限帧本身就是末帧时必须立即恢复，
                // 否则下一条小消息的首帧还会被当成残留直通，漏掉一次改写。
                self.passthrough = !frame.fin;
                continue;
            }
            if !frame.fin {
                continue;
            }
            let msg = self.msg.take().expect("message checked above");
            let mut text = msg.payload.clone();
            let mut changed = false;
            for (re, replacement) in &plan.replacements {
                let after = re.replace_all(&text, replacement.as_bytes());
                if after != text {
                    text = after.into_owned();
                    changed = true;
                }
            }
            if changed {
                // 同一条消息用单帧发出；对端只关心 FIN/opcode，不依赖原始分片。
                let encoded = encode_frame(true, msg.opcode, &text, self.masked);
                out.write_all(&encoded).await?;
            } else {
                // 没改动就原帧回放，保持原分片与掩码。
                for raw in msg.raws {
                    out.write_all(&raw).await?;
                }
            }
        }
        Ok(WsFlow::Continue)
    }
}

async fn send_close<W: AsyncWrite + Unpin>(
    out: &mut W,
    code: u16,
    masked: bool,
    reason: &[u8],
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason);
    let frame = encode_frame(true, 0x8, &payload, masked);
    out.write_all(&frame).await?;
    out.flush().await?;
    Ok(())
}

/// 关闭握手等待回执的上限：一端发 Close 后，另一端超过这个时间没回就强制收尾。
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// 发送 Close 并把等待回执限制在 CLOSE_TIMEOUT 内：一端不读数据时不能无限挡住退出。
async fn close_bounded<W: AsyncWrite + Unpin>(out: &mut W, masked: bool, reason: &[u8]) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, send_close(out, 1001, masked, reason)).await;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CloseState {
    client: bool,
    upstream: bool,
}

impl CloseState {
    fn any_closed(&self) -> bool {
        self.client || self.upstream
    }
    fn both_closed(&self) -> bool {
        self.client && self.upstream
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Upstream,
}

/// 两个方向共享的关闭进度。任一端发出 Close 后另一端据此设期限，
/// 两端都完成后各自收尾——不再出现「客户端发了 Close 只读到 EOF」。
struct CloseLink {
    tx: watch::Sender<CloseState>,
}

impl CloseLink {
    fn new() -> Self {
        Self {
            tx: watch::Sender::new(CloseState::default()),
        }
    }

    fn mark(&self, side: Side) {
        self.tx.send_modify(|state| match side {
            Side::Client => state.client = true,
            Side::Upstream => state.upstream = true,
        });
    }
}

/// 单方向泵：读自己、写对端。读和写各占一个独立任务，
/// 上行写缓冲满时只回压本方向，不会把另一方向的下行卡住。
#[allow(clippy::too_many_arguments)]
async fn pump<R, W, RL, RF, RP>(
    src: R,
    mut dst: W,
    mut relay: Relay,
    early: &[u8],
    plan: &WsPlan,
    side: Side,
    link: &CloseLink,
    reload: RL,
    replan: RP,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    RL: Fn() -> RF,
    RF: std::future::Future<Output = ()>,
    RP: Fn() -> WsPlan,
{
    // 把握手残留的首批字节放回读端，让它们和正常数据走同一条
    // reload/close 可打断的路径，而不是先阻塞写完第一批再进循环。
    let mut src = PrefixedIo::new(src, early);
    let mut closed_self = false;
    let mut deadline: Option<tokio::time::Instant> = None;
    let mut close_rx = link.tx.subscribe();
    let mut reload_fut = Box::pin(reload());

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let expiry = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            // 规则已热重载：只有当前 URL 的 WS 有效规则真的变了才退场。
            // 只更新无关 HTTP 规则时继续用旧 plan 搬运。
            _ = &mut reload_fut => {
                if plan.same_effective(&replan()) {
                    reload_fut = Box::pin(reload());
                    continue;
                }
                close_bounded(&mut dst, relay.masked, b"rules reloaded").await;
                break;
            }
            changed = close_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let snapshot = *close_rx.borrow_and_update();
                if snapshot.both_closed() {
                    break;
                }
                if snapshot.any_closed() && deadline.is_none() {
                    deadline = Some(tokio::time::Instant::now() + CLOSE_TIMEOUT);
                }
            }
            read = src.read(&mut buf), if !closed_self => {
                match read {
                    Ok(0) => break,
                    Ok(n) => {
                        // 帧写回对端可能被「对端暂时不读数据」卡住：这段写入必须
                        // 可被热重载/对端关闭信号打断，否则退出信号发出后仍会挂住。
                        let mut reloaded = false;
                        let mut peer_gone = false;
                        let mut write_abandoned = false;
                        // 内层块保证 feed 在块结束时析构：写入可能被卡住，
                        // 但退出决策一旦做出就不能再持有 dst/relay 的借用。
                        let flow = {
                            let feed = relay.feed(&buf[..n], &mut dst, plan);
                            tokio::pin!(feed);
                            tokio::select! {
                                r = &mut feed => Some(r?),
                                _ = &mut reload_fut => {
                                    reloaded = true;
                                    // 不能把 Close 写进写了一半的帧：限时等当前帧
                                    // 写完再发 Close；超时说明传输已坏，直接关。
                                    match tokio::time::timeout(CLOSE_TIMEOUT, &mut feed).await {
                                        Ok(r) => Some(r?),
                                        Err(_) => {
                                            write_abandoned = true;
                                            None
                                        }
                                    }
                                }
                                changed = close_rx.changed() => {
                                    peer_gone = true;
                                    let _ = changed;
                                    None
                                }
                            }
                        };
                        if write_abandoned {
                            break;
                        }
                        if reloaded {
                            if plan.same_effective(&replan()) {
                                reload_fut = Box::pin(reload());
                            } else {
                                close_bounded(&mut dst, relay.masked, b"rules reloaded").await;
                                break;
                            }
                        }
                        if peer_gone {
                            break;
                        }
                        if matches!(flow, Some(WsFlow::Closed)) {
                            closed_self = true;
                            link.mark(side);
                            if deadline.is_none() {
                                deadline = Some(tokio::time::Instant::now() + CLOSE_TIMEOUT);
                            }
                            let _ = tokio::time::timeout(CLOSE_TIMEOUT, dst.flush()).await;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => break,
                    Err(e) => return Err(e),
                }
            }
            _ = expiry, if deadline.is_some() => {
                // 对端迟迟不回 Close：补一发 1001 再收尾，避免连接悬着。
                close_bounded(&mut dst, relay.masked, b"close timeout").await;
                break;
            }
        }
    }
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, dst.flush()).await;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, dst.shutdown()).await;
    Ok(())
}

/// 进入帧模式后的双向 relay。
///
/// `early_client` / `early_upstream` 是握手读取时残留在 Buffered 里的字节，
/// 必须先从对应方向喂给解析器，否则首帧会被丢掉。
#[allow(clippy::too_many_arguments)]
pub async fn relay<C, U, RL, RF, RP>(
    client: &mut C,
    upstream: &mut U,
    early_client: &[u8],
    early_upstream: &[u8],
    plan: WsPlan,
    reload: RL,
    replan: RP,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    RL: Fn() -> RF,
    RF: std::future::Future<Output = ()>,
    RP: Fn() -> WsPlan,
{
    if plan.block {
        // 拦截时的关闭握手同样要有限时：对端不读数据不能把连接卡死。
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            send_close(client, 1008, false, b"blocked by WebSocket rule"),
        )
        .await;
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            send_close(upstream, 1008, true, b"blocked by WebSocket rule"),
        )
        .await;
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, client.shutdown()).await;
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, upstream.shutdown()).await;
        return Ok(());
    }

    let link = CloseLink::new();
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let c2s = pump(
        cr,
        uw,
        Relay::new(true, plan.has_replacements()),
        early_client,
        &plan,
        Side::Client,
        &link,
        &reload,
        &replan,
    );
    let s2c = pump(
        ur,
        cw,
        Relay::new(false, plan.has_replacements()),
        early_upstream,
        &plan,
        Side::Upstream,
        &link,
        &reload,
        &replan,
    );
    let (c2s_res, s2c_res) = tokio::join!(c2s, s2c);
    c2s_res?;
    s2c_res?;
    Ok(())
}

/// 纯透传 WebSocket：没有帧改写规则，但仍要跟随热重载。
///
/// 已建立的隧道在规则变化后不会自动变成改写/拦截，客户端还以为旧规则有效。
/// 这里持续监听热重载：当该 URL 的有效形态（透传 ↔ 改写/拦截）变化时，
/// 用有限时的关闭握手结束旧隧道，让客户端重连后按新规则重新协商。
pub async fn relay_passthrough<C, U, RL, RF, RP>(
    client: &mut C,
    upstream: &mut U,
    early_client: &[u8],
    early_upstream: &[u8],
    plan: WsPlan,
    reload: RL,
    replan: RP,
    websocket_confirmed: bool,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    RL: Fn() -> RF,
    RF: std::future::Future<Output = ()>,
    RP: Fn() -> WsPlan,
{
    // 握手残留的首批字节必须由 copy_bidirectional 自己的读写循环搬运。
    // 若在这里先写一遍，客户端暂时不读时会在进入 reload 监听前卡住，
    // 首批帧就绕过了热重载/关闭期限。
    let mut client = PrefixedIo::new(client, early_client);
    let mut upstream = PrefixedIo::new(upstream, early_upstream);
    // 当前生效形态：透传=false/block=false；只要它变成改写或拦截，就必须断开重来。
    let mut current = plan;
    // 复制 future 必须跨 reload 保留：每次 reload 重建 copy 会把已读进内部缓冲、
    // 还没写出的字节丢掉，表现为「无关热重载也丢字节」。
    let close_ws = {
        let mut copy = Box::pin(tokio::io::copy_bidirectional(&mut client, &mut upstream));
        let mut wait = Box::pin(reload());
        loop {
            let mut reloaded = false;
            tokio::select! {
                _ = &mut copy => return Ok(()),
                _ = &mut wait => reloaded = true,
            }
            if !reloaded {
                continue;
            }
            let next = replan();
            if current.same_effective(&next) {
                current = next;
                wait = Box::pin(reload());
                continue;
            }
            logging::info(
                "mitm",
                "WebSocket 透传连接的有效规则已变化，关闭旧隧道等待客户端重连",
            );
            // 普通 HTTP Upgrade（h2c 等）不是 WebSocket，绝不能给它写 WS Close 帧。
            break websocket_confirmed;
        }
    };
    if close_ws {
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            send_close(&mut client, 1001, false, b"rules reloaded"),
        )
        .await;
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            send_close(&mut upstream, 1001, true, b"rules reloaded"),
        )
        .await;
    }
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, client.shutdown()).await;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, upstream.shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct VecWriter(std::sync::Arc<Mutex<Vec<u8>>>);

    impl AsyncWrite for VecWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 先收 2 字节、挂起 50ms 再收剩余：用来复现「帧写到一半遇到热重载」。
    struct SlowWriter {
        data: std::sync::Arc<Mutex<Vec<u8>>>,
        sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
        started: bool,
        released: bool,
    }

    impl SlowWriter {
        fn new() -> (Self, std::sync::Arc<Mutex<Vec<u8>>>) {
            let data = std::sync::Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    data: data.clone(),
                    sleep: Box::pin(tokio::time::sleep(std::time::Duration::from_millis(50))),
                    started: false,
                    released: false,
                },
                data,
            )
        }
    }

    impl AsyncWrite for SlowWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.data.lock().unwrap().len() >= 2 && !this.released {
                if !this.started {
                    this.started = true;
                    this.sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + std::time::Duration::from_millis(50));
                }
                match std::future::Future::poll(this.sleep.as_mut(), cx) {
                    std::task::Poll::Ready(()) => this.released = true,
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            let room = if this.released { buf.len() } else { 2 };
            let n = buf.len().min(room);
            this.data.lock().unwrap().extend_from_slice(&buf[..n]);
            std::task::Poll::Ready(Ok(n))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn frame(fin: bool, opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
        encode_frame(fin, opcode, payload, masked)
    }

    fn decode_all(bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while let Some((f, used)) = parse_frame(rest).unwrap() {
            rest = &rest[used..];
            out.push(f);
        }
        out
    }

    #[test]
    fn parses_fragments_and_control_frames() {
        let mut buf = frame(false, 0x1, b"hel", true);
        buf.extend_from_slice(&frame(true, 0x9, b"ping", true));
        buf.extend(frame(true, 0x0, b"lo", true));
        let frames = decode_all(&buf);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].payload, b"hel");
        assert_eq!(frames[1].opcode, 0x9);
        assert_eq!(frames[2].payload, b"lo");
    }

    #[tokio::test]
    async fn rewrites_text_message_and_remasks_client_frames() {
        let rules = WsRules::parse(&["ws-text-replace https://example.com/ws foo bar".into()]);
        let plan = rules.plan("example.com", 443, "/ws");
        assert!(plan.active);
        let mut out = VecWriter::default();
        let mut c2s = Relay::new(true, true);
        let mut input = frame(false, 0x1, b"foo-", true);
        input.extend(frame(true, 0x0, b"foo", true));
        c2s.feed(&input, &mut out, &plan).await.unwrap();
        let frames = decode_all(&out.0.lock().unwrap());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"bar-bar");
        // 解码成功即说明客户端→上游帧的 mask 合法。
        assert_eq!(frames[0].opcode, 0x1);
    }

    #[tokio::test]
    async fn binary_and_ping_pass_through_unchanged() {
        let rules = WsRules::parse(&["ws-text-replace foo bar".into()]);
        let plan = rules.plan("example.com", 443, "/ws");
        let mut out = VecWriter::default();
        let mut s2c = Relay::new(false, true);
        let mut input = frame(true, 0x2, b"foo", false);
        input.extend(frame(true, 0x9, b"x", false));
        s2c.feed(&input, &mut out, &plan).await.unwrap();
        let bytes = out.0.lock().unwrap().clone();
        assert_eq!(bytes, input);
    }

    #[tokio::test]
    async fn oversized_message_flushes_original_frames_then_streams() {
        let rules = WsRules::parse(&["ws-text-replace foo bar".into()]);
        let plan = rules.plan("example.com", 443, "/ws");
        let mut out = VecWriter::default();
        let mut c2s = Relay::new(true, true);
        let big = vec![b'a'; WS_MESSAGE_LIMIT + 1];
        let input = frame(true, 0x1, &big, true);
        c2s.feed(&input, &mut out, &plan).await.unwrap();
        let bytes = out.0.lock().unwrap().clone();
        assert_eq!(bytes, input, "超限必须原帧透传");
    }

    #[tokio::test]
    async fn rewrites_64k_text_frame_and_upstream_frame_is_unmasked() {
        let rules = WsRules::parse(&["ws-text-replace foo bar".into()]);
        let plan = rules.plan("example.com", 443, "/ws");
        let mut out = VecWriter::default();
        let mut s2c = Relay::new(false, true);
        let payload = vec![b'f'; 64 * 1024];
        let input = frame(true, 0x1, &payload, false);
        s2c.feed(&input, &mut out, &plan).await.unwrap();
        let bytes = out.0.lock().unwrap().clone();
        assert_eq!(bytes[1] & 0x80, 0, "上游→客户端帧不得掩码");
        let frames = decode_all(&bytes);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload.len(), 64 * 1024);
    }

    #[tokio::test]
    async fn close_codes_are_passed_through_unchanged() {
        for code in [1000u16, 1001u16] {
            let mut out = VecWriter::default();
            let mut c2s = Relay::new(true, true);
            let plan = WsPlan::default();
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend_from_slice(b"bye");
            let input = frame(true, 0x8, &payload, true);
            let flow = c2s.feed(&input, &mut out, &plan).await.unwrap();
            assert_eq!(flow, WsFlow::Closed);
            assert_eq!(*out.0.lock().unwrap(), input);
        }
    }

    #[tokio::test]
    async fn block_sends_close_1008() {
        let rules = WsRules::parse(&["ws-block https://example.com/blocked".into()]);
        let plan = rules.plan("example.com", 443, "/blocked");
        assert!(plan.block);
        let mut out = VecWriter::default();
        send_close(&mut out, 1008, false, b"blocked").await.unwrap();
        let frames = decode_all(&out.0.lock().unwrap());
        assert_eq!(frames[0].opcode, 0x8);
        assert_eq!(&frames[0].payload[..2], &1008u16.to_be_bytes());
    }

    #[tokio::test]
    async fn client_close_gets_peer_close_forwarded_back() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, mut server) = tokio::io::duplex(64 * 1024);
        let plan = WsPlan {
            active: true,
            ..WsPlan::default()
        };
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay(
                &mut c,
                &mut u,
                &[],
                &[],
                plan,
                || std::future::pending::<()>(),
                || WsPlan::default(),
            )
            .await
        });

        let close = encode_frame(true, 0x8, &1000u16.to_be_bytes(), true);
        client.write_all(&close).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let n = server.read(&mut buf).await.unwrap();
        let (frame, _) = parse_frame(&buf[..n]).unwrap().unwrap();
        assert_eq!(frame.opcode, 0x8);
        assert_eq!(&frame.payload[..2], &1000u16.to_be_bytes());

        let echo = encode_frame(true, 0x8, &1000u16.to_be_bytes(), false);
        server.write_all(&echo).await.unwrap();

        // 关键：客户端拿到的是 Close 回执，而不是直接 EOF。
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("client should receive close receipt")
            .unwrap();
        assert!(n > 0, "client saw EOF instead of close frame");
        let (frame, _) = parse_frame(&buf[..n]).unwrap().unwrap();
        assert_eq!(frame.opcode, 0x8);
        assert_eq!(&frame.payload[..2], &1000u16.to_be_bytes());

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn upstream_write_backpressure_does_not_stall_downlink() {
        let (client_io, proxy_c) = tokio::io::duplex(8 * 1024);
        let (proxy_u, server_io) = tokio::io::duplex(8 * 1024);
        let mut plan = WsPlan {
            active: true,
            ..WsPlan::default()
        };
        plan.replacements
            .push((Regex::new("x").unwrap(), "y".to_string()));

        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay(
                &mut c,
                &mut u,
                &[],
                &[],
                plan,
                || std::future::pending::<()>(),
                || WsPlan::default(),
            )
            .await
        });

        let (mut cr, mut cw) = tokio::io::split(client_io);
        let (mut sr, mut sw) = tokio::io::split(server_io);

        // 上行塞一条 200 KiB 文本消息：c2s 写上游会被 8 KiB 缓冲卡住（server 故意不读）。
        let writer = tokio::spawn(async move {
            let payload = vec![b'x'; 200 * 1024];
            let frame = encode_frame(true, 0x1, &payload, true);
            let _ = cw.write_all(&frame).await;
            let _ = cw.flush().await;
            cw
        });
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;

        // 上行堵着时，下行必须仍能到达客户端。
        let down = encode_frame(true, 0x1, b"downlink", false);
        sw.write_all(&down).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), cr.read(&mut buf))
            .await
            .expect("downlink stalled behind uplink backpressure")
            .unwrap();
        let (frame, _) = parse_frame(&buf[..n]).unwrap().unwrap();
        assert_eq!(frame.opcode, 0x1);
        assert_eq!(frame.payload, b"downlink");

        drop(sr);
        let _ = writer.await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn rule_reload_closes_upgraded_connection() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, _server) = tokio::io::duplex(64 * 1024);
        let plan = WsPlan {
            active: true,
            ..WsPlan::default()
        };
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay(
                &mut c,
                &mut u,
                &[],
                &[],
                plan,
                || {
                    let notify = trigger.clone();
                    async move { notify.notified().await }
                },
                || WsPlan::default(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        notify.notify_waiters();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("reload should close the upgraded connection")
            .unwrap();
        let (frame, _) = parse_frame(&buf[..n]).unwrap().unwrap();
        assert_eq!(frame.opcode, 0x8);
        assert_eq!(&frame.payload[..2], &1001u16.to_be_bytes());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }

    #[test]
    fn tokenize_keeps_empty_quoted_arg_and_regex_backslash() {
        assert_eq!(
            tokenize("ws-text-replace \"\\d+\" \"\""),
            vec![
                "ws-text-replace".to_string(),
                "\\d+".to_string(),
                String::new()
            ]
        );
        assert_eq!(
            tokenize("ws-text-replace '' x"),
            vec![
                "ws-text-replace".to_string(),
                String::new(),
                "x".to_string()
            ]
        );
        assert_eq!(
            tokenize("ws-text-replace 'a b' 'c d'"),
            vec![
                "ws-text-replace".to_string(),
                "a b".to_string(),
                "c d".to_string()
            ]
        );
    }

    #[test]
    fn plan_comparison_tracks_replacements_not_just_shape() {
        let a = WsPlan {
            active: true,
            replacements: vec![(Regex::new("foo").unwrap(), "bar".to_string())],
            ..WsPlan::default()
        };
        let mut b = a.clone();
        assert!(a.same_effective(&b));
        b.replacements[0].1 = "baz".to_string();
        assert!(!a.same_effective(&b));
        b.replacements[0].1 = "bar".to_string();
        b.active = false;
        assert!(!a.same_effective(&b));
    }

    #[tokio::test]
    async fn passthrough_reload_does_not_drop_buffered_bytes() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, mut server) = tokio::io::duplex(64 * 1024);
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay_passthrough(
                &mut c,
                &mut u,
                &[],
                &[],
                WsPlan::default(),
                || {
                    let notify = trigger.clone();
                    async move { notify.notified().await }
                },
                || WsPlan::default(),
                true,
            )
            .await
        });

        client.write_all(b"first").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // 无关重载：WS 规则形态没变，隧道必须继续搬运，不能断开或丢已读字节。
        notify.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        client.write_all(b"second").await.unwrap();

        let mut got = vec![0u8; 11];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.read_exact(&mut got),
        )
        .await
        .expect("reload must not drop buffered bytes")
        .unwrap();
        assert_eq!(&got, b"firstsecond");
        handle.abort();
    }

    #[tokio::test]
    async fn non_websocket_upgrade_never_receives_ws_close() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, _server) = tokio::io::duplex(64 * 1024);
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay_passthrough(
                &mut c,
                &mut u,
                &[],
                &[],
                WsPlan::default(),
                || {
                    let notify = trigger.clone();
                    async move { notify.notified().await }
                },
                || WsPlan {
                    active: true,
                    ..WsPlan::default()
                },
                false,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        notify.notify_one();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("non-WS upgrade should close")
            .unwrap();
        assert_eq!(n, 0, "非 WebSocket 升级不能收到 WS Close 帧");
        handle.abort();
    }

    #[tokio::test]
    async fn unrelated_reload_keeps_rewriting_connection() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, mut server) = tokio::io::duplex(64 * 1024);
        let rules = WsRules::parse(&["ws-text-replace foo bar".into()]);
        let plan = rules.plan("example.com", 443, "/ws");
        assert!(plan.active);
        let replan = plan.clone();
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay(
                &mut c,
                &mut u,
                &[],
                &[],
                plan,
                || {
                    let notify = trigger.clone();
                    async move { notify.notified().await }
                },
                move || replan.clone(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        // 只更新无关 HTTP 规则：当前 URL 的 WS plan 不变，连接必须继续改写。
        notify.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let input = encode_frame(true, 0x1, b"foo", true);
        client.write_all(&input).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), server.read(&mut buf))
            .await
            .expect("unrelated reload must not close ws")
            .unwrap();
        let (frame, _) = parse_frame(&buf[..n]).unwrap().unwrap();
        assert_eq!(frame.opcode, 0x1);
        assert_eq!(frame.payload, b"bar");
        handle.abort();
    }

    #[tokio::test]
    async fn reload_waits_for_in_flight_frame_before_close() {
        let (src, mut peer) = tokio::io::duplex(64 * 1024);
        let (dst, data) = SlowWriter::new();
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        let plan = WsPlan {
            active: true,
            replacements: vec![(Regex::new("foo").unwrap(), "bar".to_string())],
            ..WsPlan::default()
        };
        let changed = WsPlan {
            active: true,
            replacements: vec![(Regex::new("foo").unwrap(), "baz".to_string())],
            ..WsPlan::default()
        };
        let link = CloseLink::new();
        let handle = tokio::spawn(async move {
            pump(
                src,
                dst,
                Relay::new(false, true),
                &[],
                &plan,
                Side::Upstream,
                &link,
                || {
                    let notify = trigger.clone();
                    async move { notify.notified().await }
                },
                || changed.clone(),
            )
            .await
        });

        peer.write_all(&frame(true, 0x1, b"foo", false))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        notify.notify_one();

        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("reload should finish after current frame");
        let bytes = data.lock().unwrap().clone();
        let frames = decode_all(&bytes);
        assert_eq!(frames.len(), 2, "必须先写完整帧再写 Close: {:?}", bytes);
        assert_eq!(frames[0].opcode, 0x1);
        assert_eq!(frames[0].payload, b"bar");
        assert_eq!(frames[1].opcode, 0x8);
    }

    #[tokio::test]
    async fn early_handshake_frame_goes_through_pump() {
        let (_peer, src) = tokio::io::duplex(64 * 1024);
        let dst = VecWriter::default();
        let data = dst.0.clone();
        let early = encode_frame(true, 0x1, b"hello", false);
        let plan = WsPlan::default();
        let link = CloseLink::new();
        let handle = tokio::spawn(async move {
            pump(
                src,
                dst,
                Relay::new(false, false),
                &early,
                &plan,
                Side::Upstream,
                &link,
                || std::future::pending::<()>(),
                || WsPlan::default(),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if !data.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("handshake 首批帧必须进入转发循环");
        handle.abort();
        let bytes = data.lock().unwrap().clone();
        let frames = decode_all(&bytes);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"hello");
    }

    #[tokio::test]
    async fn passthrough_forwards_early_bytes_in_both_directions() {
        let (mut client, proxy_c) = tokio::io::duplex(64 * 1024);
        let (proxy_u, mut server) = tokio::io::duplex(64 * 1024);
        let handle = tokio::spawn(async move {
            let mut c = proxy_c;
            let mut u = proxy_u;
            relay_passthrough(
                &mut c,
                &mut u,
                b"early-client",
                b"early-server",
                WsPlan::default(),
                || std::future::pending::<()>(),
                || WsPlan::default(),
                true,
            )
            .await
        });
        let mut to_client = [0u8; 12];
        client.read_exact(&mut to_client).await.unwrap();
        assert_eq!(&to_client, b"early-server");
        let mut to_server = [0u8; 12];
        server.read_exact(&mut to_server).await.unwrap();
        assert_eq!(&to_server, b"early-client");
        handle.abort();
    }
}
