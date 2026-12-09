//! HTTP/2 MITM：ALPN 协商到 h2 后，按 stream 解析请求头/URL；
//! 命中拒绝规则时用 HTTP/2 trailers 的 `grpc-status` 拒绝 gRPC，
//! 其余请求转发到真实服务器的 h2 连接。请求体与响应体按 stream 流式搬运。

use super::http1::{BodyKind, RequestHead};
use super::loon::{self, BodyOp, HeaderOp};
use super::{ConnTrace, MitmState, RewriteAction, RewriteRule, ScriptMessage, ScriptPhase};
use crate::config::Target;
use crate::logging;
use crate::netstack::{Ctx, MitmRoute};
use crate::outbound;
use ::h2::server::SendResponse;
use ::h2::{RecvStream, SendStream};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Version};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;

const H2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 同批建连失败结果共享窗口：避免首页并发请求逐个重拨同一坏地址。
const H2_CONNECT_FAILURE_COOLDOWN: Duration = Duration::from_millis(500);
/// 响应正文预读截止时间：源站发一半停住时不能无限占着改写额度和内核缓冲。
/// 超时后按原编码转发已读前缀 + 剩余流，并立刻释放额度。
const H2_BODY_PREREAD_TIMEOUT: Duration = Duration::from_secs(3);
/// 请求正文预读窗口：双向流客户端发一段就等回包，不能等正文收齐。
const H2_REQUEST_PREVIEW_WAIT: Duration = Duration::from_millis(250);
/// 给已在收尾的改写流一个短暂释放缓冲的机会，超时后继续透传。
const H2_REWRITE_BUDGET_WAIT: Duration = Duration::from_millis(100);
/// 客户端 h2 preface 等待：App 连接池常预热多条 TLS 但延迟启用，给足空闲窗口（真实服务器 60s+）。
const H2_CLIENT_PREFACE_TIMEOUT: Duration = Duration::from_secs(60);
const H2_STREAM_TIMEOUT: Duration = Duration::from_secs(300);
const H2_SEND_CHUNK: usize = 16 * 1024;

/// 判断请求是否 gRPC：content-type 以 application/grpc 开头。
pub fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.trim()
                .to_ascii_lowercase()
                .starts_with("application/grpc")
        })
        .unwrap_or(false)
}

/// h2 stream 错误是否只是客户端提前取消。`unexpected frame type` 来自 h2
/// 状态机：stream 已被对端 RST/关闭后我们再发响应头就会报它，属于弃流而非协议错。
/// 上游侧错误的统一前缀。上游连接重置/EOF 与我们往客户端送响应失败会产出
/// 一样的底层错误串，只按字符串匹配会把「上游断连」误记成「客户端弃流」并
/// 跳过 502 分支，所以这里给上游错误加显式来源标记。
const UPSTREAM_ERROR: &str = "upstream/";

fn is_client_cancel(msg: &str) -> bool {
    if msg.starts_with(UPSTREAM_ERROR) {
        return false;
    }
    let m = msg.to_ascii_lowercase();
    const KEYS: [&str; 9] = [
        "unexpected frame type",
        "close_notify",
        "unexpected eof",
        "unexpected-eof",
        "broken pipe",
        "connection reset",
        "connection aborted",
        "stream closed",
        "reset by peer",
    ];
    KEYS.iter().any(|k| m.contains(k))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "expect"
    )
}

/// HTTP/2 规范只允许 `te: trailers`；其余 te 值会被上游拒绝。
/// 多个值中只要包含 trailers 就只保留 `te: trailers`，否则整段删除。
fn sanitize_te(headers: &mut HeaderMap) {
    let has_trailers = headers.get_all("te").iter().any(|v| {
        v.to_str()
            .ok()
            .map(|s| {
                s.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            })
            .unwrap_or(false)
    });
    headers.remove("te");
    if has_trailers {
        headers.insert("te", HeaderValue::from_static("trailers"));
    }
}

/// 每条流自己的 `:authority`（h2 语义里它才是请求目标，连接只是传输载体）。
fn stream_authority(req: &Request<RecvStream>) -> Option<(String, Option<u16>)> {
    let authority = req.uri().authority()?;
    let host = authority.host().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, authority.port_u16()))
}

fn is_ip_literal(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// 流的目标是否落在连接建立时协商的域名/端口内。
/// 同一条连接出现**别的域名**时不能沿用连接域名套规则：
/// 那会让 A 域名的 REJECT 命中 B 的请求，或把 B 的正文按 A 的规则改写。
/// IP 字面量 authority 视为同一目标（客户端用 IP 直连、TLS SNI 仍是连接域名）。
fn authority_within_connection(
    conn_host: &str,
    conn_port: u16,
    authority: &(String, Option<u16>),
) -> bool {
    let (host, stream_port) = authority;
    if is_ip_literal(host) {
        return match stream_port {
            Some(port) => *port == conn_port || (*port == 443 && conn_port == 443),
            None => true,
        };
    }
    if host != &conn_host.trim_end_matches('.').to_ascii_lowercase() {
        return false;
    }
    // 未显式写端口时按连接端口执行（TLS 的隐式端口就是连接端口）；
    // 只有显式声明了别的端口才算越界。
    match stream_port {
        Some(port) => *port == conn_port || (*port == 443 && conn_port == 443),
        None => true,
    }
}

fn url_for(host: &str, port: u16, req: &Request<RecvStream>) -> String {
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| !p.is_empty())
        .unwrap_or("/");
    super::match_url(host, port, path)
}

/// 按当前可用流控窗口发送 DATA：不能等窗口攒够整块再写，
/// 否则对端窗口小于 `H2_SEND_CHUNK` 时会互相等待（已有额度也用不上）。
/// 每次只发当前 `capacity` 允许的部分，发完再补充下一段预留额度。
async fn send_chunked(send: &mut SendStream<Bytes>, data: Bytes) -> Result<(), String> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let capacity = send.capacity();
        if capacity == 0 {
            let want = remaining.len().min(H2_SEND_CHUNK);
            send.reserve_capacity(want);
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(format!("h2 发送流控失败: {}", e)),
                None => return Err("h2 发送流已关闭".into()),
            }
        }
        let n = capacity.min(remaining.len());
        send.send_data(remaining.slice(..n), false)
            .map_err(|e| format!("h2 DATA 发送失败: {}", e))?;
        remaining = remaining.slice(n..);
    }
    Ok(())
}

/// 建立一条 h2 上游连接；返回的 SendRequest 可克隆给同一连接上的多个 stream。
async fn connect_upstream(
    host: &str,
    target: &Target,
    ctx: &Arc<Ctx>,
    route: &crate::netstack::MitmRouteSnapshot,
    state: &Arc<MitmState>,
    conn_id: u64,
) -> Result<Arc<super::pool::H2Entry>, io::Error> {
    let candidate_filter =
        crate::netstack::candidate_filter_for(ctx, Some(host), target.port, None, true);
    let routed = outbound::connect_routed_with_filter(
        &route.action,
        &route.nodes,
        route.selected.as_deref(),
        target.clone(),
        Some(&ctx.dns()),
        Some(candidate_filter),
        Vec::new(),
    )
    .await?;
    let tls = outbound::tls_wrap_h2(routed.stream, host, state.engine.upstream_insecure).await?;
    // HTTP/2 握手结束时，对端 SETTINGS 可能还未到。让 h2 库和连接池从同一个
    // 初始配额开始，避免驱动的首次 poll 把库的默认无限值当成实际配额写回池。
    let max = if state.pool.enabled() { 1 } else { usize::MAX };
    let (send, conn) = ::h2::client::Builder::new()
        .initial_max_send_streams(max)
        .handshake(tls)
        .await
        .map_err(|e| outbound::io_err(format!("h2 上游握手失败: {}", e)))?;
    let entry = Arc::new(super::pool::H2Entry::new_with_route(send, max, routed.node));
    // 驱动任务只拿容量与关闭句柄，不拿 H2Entry / SendRequest：
    // 否则任务自己的引用会让 send 永远活着，连接无法在空闲回收时退出。
    let close = entry.close_signal();
    let capacity = entry.capacity_handle();
    let capacity_changed = entry.capacity_changed();
    tokio::spawn(async move {
        // 空闲回收时直接丢掉连接任务（socket 随之关闭），不等所有 Arc 归零：
        // 本地连接槽还持有条目时，仅靠引用计数会挂到下游断开才释放。
        tokio::pin!(conn);
        // 不再用 100ms 定时器轮询：每次 poll 连接 future（包括协议帧到达后
        // 返回 Pending 的那次）都同步一次对端流配额，SETTINGS 变更即时生效，
        // 空闲时也不会周期性唤醒事件循环。
        let mut conn_done = std::future::poll_fn(|cx| {
            let result = conn.as_mut().poll(cx);
            let max_streams = conn.as_ref().get_ref().max_concurrent_send_streams();
            if capacity.load(Ordering::Relaxed) != max_streams {
                capacity.store(max_streams, Ordering::Release);
                capacity_changed.notify_waiters();
            }
            result
        });
        tokio::select! {
            result = &mut conn_done => {
                close.close();
                capacity_changed.notify_waiters();
                if let Err(e) = result {
                    logging::warn("mitm", format!("#{} h2 上游连接结束: {}", conn_id, e));
                }
            }
            _ = close.wait() => {
                logging::info(
                    "mitm",
                    format!("#{} h2 上游连接按空闲回收关闭", conn_id),
                );
            }
        }
    });
    Ok(entry)
}

struct UpstreamSlot {
    entry: Option<(Arc<super::pool::H2Entry>, u64)>,
    generation: u64,
    key: Option<String>,
    /// 每次发起建连都分配新序号。拨号返回时必须确认槽仍属于本次请求，
    /// 否则切节点后旧拨号结果会覆盖新出口。
    request_seq: u64,
    connecting_id: u64,
    /// 同一 key 的建连单飞：后来流共享同一个 watch 结果，不再各自拿锁重拨。
    connecting: Option<tokio::sync::watch::Receiver<Option<Arc<ConnectOutcome>>>>,
    /// 短期失败缓存：同批请求在冷却期内直接拿到同一个失败，不再逐个重拨。
    failure: Option<(std::time::Instant, String)>,
}

fn slot_accepts(slot_key: Option<&str>, connecting_id: u64, key: &str, request_id: u64) -> bool {
    slot_key == Some(key) && connecting_id == request_id
}

#[derive(Clone)]
struct ConnectOutcome {
    entry: Result<Arc<super::pool::H2Entry>, String>,
    generation: u64,
}

/// 每条下游 h2 连接共享的上游连接槽：首个非拒绝流惰性建连，
/// 同批流共享一次建连结果（含短期失败），等待有总时限。
struct UpstreamHandle {
    slot: Arc<tokio::sync::Mutex<UpstreamSlot>>,
    target: Target,
    route: Arc<MitmRoute>,
}

impl UpstreamHandle {
    fn target(&self) -> &Target {
        &self.target
    }

    fn new(target: Target, route: Arc<MitmRoute>) -> Self {
        Self {
            slot: Arc::new(tokio::sync::Mutex::new(UpstreamSlot {
                entry: None,
                generation: 0,
                key: None,
                request_seq: 0,
                connecting_id: 0,
                connecting: None,
                failure: None,
            })),
            target,
            route,
        }
    }

    async fn get(
        &self,
        host: &str,
        ctx: &Arc<Ctx>,
        state: &Arc<MitmState>,
        conn_id: u64,
    ) -> Result<(super::pool::H2Lease, u64), String> {
        enum Step {
            Leader(tokio::sync::watch::Sender<Option<Arc<ConnectOutcome>>>, u64),
            Wait(
                tokio::sync::watch::Receiver<Option<Arc<ConnectOutcome>>>,
                u64,
            ),
            InitialCapacity(Arc<super::pool::H2Entry>, std::time::Instant),
        }
        // 同一批请求里已有流拿满配额时，最多让一条等待流重新发起一次建连；
        // 仍拿不到容量就在明确期限内等租约归还，绝不改拿 unbounded 租约。
        let mut quota_retries = 0u8;
        loop {
            let route = ctx.mitm_route_snapshot(&self.route);
            let key = super::pool::h2_key(
                host,
                &self.target,
                &route.action,
                state.engine.upstream_insecure,
                route.generation,
            );
            let step = {
                let mut slot = self.slot.lock().await;
                if slot.key.as_deref() != Some(key.as_str()) {
                    // 已持有租约的流继续完成。新流从当前出口重新取连接。
                    slot.entry = None;
                    slot.key = Some(key.clone());
                    slot.connecting = None;
                    slot.connecting_id = 0;
                    slot.failure = None;
                }
                if let Some((entry, generation)) = slot.entry.as_ref() {
                    if let Some(lease) = entry.reserve() {
                        ctx.stats
                            .mitm_pool_h2_local_hit
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok((lease, *generation));
                    }
                    // 当前连接流配额已满：池化模式允许再建一条，旧连接继续服务已有流。
                    if !state.pool.enabled() {
                        // 非池化保持既有行为：由 h2 客户端内部排队/报错，不主动拆连接。
                        if let Some(lease) = entry.reserve_unbounded() {
                            ctx.stats
                                .mitm_pool_h2_local_hit
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok((lease, *generation));
                        }
                    }
                }
                if let Some((at, message)) = slot.failure.as_ref() {
                    if at.elapsed() < H2_CONNECT_FAILURE_COOLDOWN {
                        return Err(message.clone());
                    }
                    slot.failure = None;
                }
                if state.pool.enabled() {
                    if let Some(lease) = state.pool.take_h2(&key) {
                        let generation = slot.generation.wrapping_add(1);
                        slot.generation = generation;
                        slot.entry = Some((lease.entry.clone(), generation));
                        return Ok((lease, generation));
                    }
                }
                if let Some(rx) = slot.connecting.as_ref() {
                    Step::Wait(rx.clone(), slot.connecting_id)
                } else if let Some((entry, deadline)) =
                    slot.entry.as_ref().and_then(|(entry, _)| {
                        entry
                            .initial_capacity_deadline()
                            .map(|deadline| (entry.clone(), deadline))
                    })
                {
                    Step::InitialCapacity(entry, deadline)
                } else {
                    let request_id = slot.request_seq.wrapping_add(1);
                    slot.request_seq = request_id;
                    slot.connecting_id = request_id;
                    let (tx, rx) = tokio::sync::watch::channel::<Option<Arc<ConnectOutcome>>>(None);
                    slot.connecting = Some(rx);
                    Step::Leader(tx, request_id)
                }
            };
            match step {
                Step::InitialCapacity(entry, deadline) => {
                    entry.wait_for_initial_capacity(deadline).await;
                }
                Step::Wait(mut rx, wait_id) => {
                    // 总时限必须盖住 leader 的两次拨号 + TLS + 150ms 退避；
                    // 超时或 leader 发送端异常关闭后立即退出，绝不在死通道上空转重试。
                    let wait = H2_CONNECT_TIMEOUT + Duration::from_secs(1);
                    match tokio::time::timeout(wait, rx.changed()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            let mut slot = self.slot.lock().await;
                            if slot.connecting_id == wait_id
                                && slot
                                    .connecting
                                    .as_ref()
                                    .is_some_and(|cur| cur.has_changed().is_err())
                            {
                                slot.connecting = None;
                                slot.connecting_id = 0;
                            }
                            return Err("h2 同批建连已取消".into());
                        }
                        Err(_) => {
                            return Err("h2 等待同批建连结果超时".into());
                        }
                    }
                    let outcome = rx.borrow().clone();
                    let Some(outcome) = outcome else {
                        continue;
                    };
                    match &outcome.entry {
                        Ok(entry) => {
                            if let Some(lease) = entry.reserve() {
                                ctx.stats
                                    .mitm_pool_h2_local_hit
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok((lease, outcome.generation));
                            }
                            if !state.pool.enabled() {
                                // 非池化保持既有行为：由 h2 客户端内部排队。
                                if let Some(lease) = entry.reserve_unbounded() {
                                    ctx.stats
                                        .mitm_pool_h2_local_hit
                                        .fetch_add(1, Ordering::Relaxed);
                                    return Ok((lease, outcome.generation));
                                }
                                return Err("h2 新连接无可用流配额".into());
                            }
                            if quota_retries == 0 {
                                quota_retries += 1;
                                // 回到槽顶重新看：先试同键池中其他连接，没有
                                // 就由本流发起一条新连接，不再绕过并发配额。
                                continue;
                            }
                            if let Some(lease) = entry.reserve_wait(H2_CONNECT_TIMEOUT).await {
                                ctx.stats
                                    .mitm_pool_h2_local_hit
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok((lease, outcome.generation));
                            }
                            return Err("h2 并发流配额等待超时".into());
                        }
                        Err(message) => return Err(message.clone()),
                    }
                }
                Step::Leader(tx, request_id) => {
                    return self
                        .connect_leader(host, ctx, state, conn_id, key, route, tx, request_id)
                        .await;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_leader(
        &self,
        host: &str,
        ctx: &Arc<Ctx>,
        state: &Arc<MitmState>,
        conn_id: u64,
        key: String,
        route: crate::netstack::MitmRouteSnapshot,
        tx: tokio::sync::watch::Sender<Option<Arc<ConnectOutcome>>>,
        request_id: u64,
    ) -> Result<(super::pool::H2Lease, u64), String> {
        struct LeaderGuard {
            slot: Arc<tokio::sync::Mutex<UpstreamSlot>>,
            tx: Option<tokio::sync::watch::Sender<Option<Arc<ConnectOutcome>>>>,
            request_id: u64,
            armed: bool,
        }
        impl Drop for LeaderGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                // 先释放 Sender，确保 has_changed().is_err() 立即成立并唤醒所有等待者。
                self.tx.take();
                if let Ok(mut slot) = self.slot.try_lock() {
                    // 只清理自己这一轮建连；新请求已经换了 key/序号时，
                    // 不能把新的 connecting 清掉。
                    if slot.connecting_id == self.request_id
                        && slot
                            .connecting
                            .as_ref()
                            .is_some_and(|cur| cur.has_changed().is_err())
                    {
                        slot.connecting = None;
                        slot.connecting_id = 0;
                    }
                } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let slot = self.slot.clone();
                    let request_id = self.request_id;
                    handle.spawn(async move {
                        let mut s = slot.lock().await;
                        if s.connecting_id == request_id
                            && s.connecting
                                .as_ref()
                                .is_some_and(|cur| cur.has_changed().is_err())
                        {
                            s.connecting = None;
                            s.connecting_id = 0;
                        }
                    });
                }
            }
        }
        let mut leader_guard = LeaderGuard {
            slot: self.slot.clone(),
            tx: Some(tx),
            request_id,
            armed: true,
        };
        let started = std::time::Instant::now();
        let mut last_error = String::new();
        let mut success: Option<Arc<super::pool::H2Entry>> = None;
        for attempt in 0..2 {
            let remaining = H2_CONNECT_TIMEOUT.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                last_error = "连接总时限已到".to_string();
                break;
            }
            let result = tokio::time::timeout(
                remaining,
                connect_upstream(host, &self.target, ctx, &route, state, conn_id),
            )
            .await;
            match result {
                Ok(Ok(entry)) => {
                    success = Some(entry);
                    break;
                }
                Ok(Err(e)) => last_error = e.to_string(),
                Err(_) => last_error = "连接超时".to_string(),
            }
            if attempt == 0 {
                let remaining = H2_CONNECT_TIMEOUT.saturating_sub(started.elapsed());
                if remaining > Duration::from_millis(150) {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
        let Some(entry) = success else {
            let message = format!("h2 上游连接失败（已重试 1 次）: {}", last_error);
            {
                let mut slot = self.slot.lock().await;
                // 失败也只写回仍在等本轮结果的槽：旧出口拨号失败不能
                // 挂到已经切到新出口的 slot 上，更不能污染新 key。
                if slot_accepts(slot.key.as_deref(), slot.connecting_id, &key, request_id) {
                    slot.connecting = None;
                    slot.connecting_id = 0;
                    slot.failure = Some((std::time::Instant::now(), message.clone()));
                }
            }
            leader_guard.armed = false;
            if let Some(tx) = leader_guard.tx.take() {
                let _ = tx.send(Some(Arc::new(ConnectOutcome {
                    entry: Err(message.clone()),
                    generation: 0,
                })));
            }
            return Err(message);
        };
        let pooled = state.pool.enabled();
        let (generation, lease) = {
            let mut slot = self.slot.lock().await;
            if !slot_accepts(slot.key.as_deref(), slot.connecting_id, &key, request_id) {
                (None, None)
            } else {
                // 先给发起建连的流占住租约，再公布条目给后来流。
                let lease = if pooled {
                    entry.reserve()
                } else {
                    entry.reserve_unbounded()
                };
                slot.generation = slot.generation.wrapping_add(1);
                let generation = slot.generation;
                slot.entry = Some((entry.clone(), generation));
                slot.connecting = None;
                slot.connecting_id = 0;
                slot.failure = None;
                (Some(generation), lease)
            }
        };
        let Some(generation) = generation else {
            // 拨号期间出口/节点已切走：丢弃旧结果，不能把它装进新槽，
            // 也不能改写实时连接里的出口显示。
            entry.mark_closed();
            let message = "h2 建连结果已过期（出口已切换）".to_string();
            leader_guard.armed = false;
            if let Some(tx) = leader_guard.tx.take() {
                let _ = tx.send(Some(Arc::new(ConnectOutcome {
                    entry: Err(message.clone()),
                    generation: 0,
                })));
            }
            return Err(message);
        };
        let lease = if pooled {
            state.pool.offer_h2(key, entry.clone());
            lease
        } else {
            Some(lease.ok_or_else(|| "h2 新连接无可用流配额".to_string())?)
        };
        if let Some(actual) = entry.route_node() {
            let (label, _, _, _) =
                ctx.describe_route(&route.action, crate::ConnKind::Tcp, Some(host));
            ctx.conns
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .update_route(conn_id, label, actual, None);
        }
        let outcome = Arc::new(ConnectOutcome {
            entry: Ok(entry.clone()),
            generation,
        });
        leader_guard.armed = false;
        if let Some(tx) = leader_guard.tx.take() {
            let _ = tx.send(Some(outcome.clone()));
        }
        let lease = match lease {
            Some(lease) => lease,
            None => match entry.reserve_wait(H2_CONNECT_TIMEOUT).await {
                Some(lease) => lease,
                None => return Err("h2 并发流配额等待超时".into()),
            },
        };
        Ok((lease, generation))
    }

    async fn invalidate(&self, generation: u64) {
        let mut slot = self.slot.lock().await;
        if slot.entry.as_ref().map(|(_, g)| *g) == Some(generation) {
            if let Some((entry, _)) = slot.entry.take() {
                entry.mark_closed();
            }
        }
    }
}

struct Responder {
    inner: SendResponse<Bytes>,
    sent: bool,
}

impl Responder {
    fn new(inner: SendResponse<Bytes>) -> Self {
        Self { inner, sent: false }
    }

    fn send(
        &mut self,
        response: Response<()>,
        end_of_stream: bool,
    ) -> Result<SendStream<Bytes>, String> {
        self.sent = true;
        self.inner
            .send_response(response, end_of_stream)
            .map_err(|e| format!("h2 响应头发送失败: {}", e))
    }

    fn reset(&mut self, reason: ::h2::Reason) {
        self.inner.send_reset(reason);
    }

    /// 等下游客户端重置本条流。只在 `send_response` 之前有效；
    /// 客户端退出/连续刷新时用它停止继续等上游，释放上游流配额与改写内存。
    async fn wait_reset(&mut self) -> Result<::h2::Reason, String> {
        std::future::poll_fn(|cx| self.inner.poll_reset(cx))
            .await
            .map_err(|e| format!("h2 下游连接已断开: {}", e))
    }
}

fn log_downstream_cancel(
    conn_id: u64,
    host: &str,
    stage: &str,
    result: Result<::h2::Reason, String>,
) {
    match result {
        Ok(reason) => logging::info(
            "mitm",
            format!(
                "#{} {} 客户端取消 h2 流，停止等待上游（{}，reason={:?}）",
                conn_id, host, stage, reason
            ),
        ),
        Err(e) => logging::info(
            "mitm",
            format!(
                "#{} {} 客户端断开 h2 连接，停止等待上游（{}）: {}",
                conn_id, host, stage, e
            ),
        ),
    }
}

/// 服务端入口：TLS 已协商 h2，逐 stream 处理；每条 stream 独立任务，允许并发。
pub async fn serve<S>(
    tls: TlsStream<S>,
    host: String,
    target: Target,
    route: MitmRoute,
    ctx: Arc<Ctx>,
    state: Arc<MitmState>,
    conn_id: u64,
    trace: Arc<ConnTrace>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_with_preface_timeout(
        tls,
        host,
        target,
        route,
        ctx,
        state,
        conn_id,
        trace,
        H2_CLIENT_PREFACE_TIMEOUT,
    )
    .await
}

/// 可指定客户端 preface 等待时长的入口（测试用短超时；生产 serve 用 60s）。
pub async fn serve_with_preface_timeout<S>(
    tls: TlsStream<S>,
    host: String,
    target: Target,
    route: impl Into<MitmRoute> + Send,
    ctx: Arc<Ctx>,
    state: Arc<MitmState>,
    conn_id: u64,
    trace: Arc<ConnTrace>,
    preface_timeout: Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = match tokio::time::timeout(preface_timeout, ::h2::server::handshake(tls)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            // 客户端在 h2 preface 前直接断开：多为连接池预热/弃用（cronet 等）。
            // 这不算 MITM 失败，按空闲回收记 info，避免 mitmFailed/告警被噪声污染。
            let msg = e.to_string();
            if msg.contains("close_notify") || msg.contains("unexpected eof") {
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} h2 客户端提前断开（连接池弃连），按回收处理",
                        conn_id, host
                    ),
                );
                return Ok(());
            }
            return Err(outbound::io_err(format!("h2 服务端握手失败: {}", e)));
        }
        Err(_) => {
            // 客户端完成 TLS 但迟迟未发 h2 preface：多为连接池预热/备用连接。
            // 按空闲连接安静回收，不当错误 warn（避免日志噪声与误报）。
            logging::info(
                "mitm",
                format!("#{} {} h2 空闲连接未启用，回收", conn_id, host),
            );
            return Ok(());
        }
    };

    let port = target.port;
    let upstream = Arc::new(UpstreamHandle::new(target, Arc::new(route.into())));

    let reload = ctx.wait_for_mitm_reload(&state);
    tokio::pin!(reload);
    let mut draining = false;
    loop {
        let next = tokio::select! {
            biased;
            _ = &mut reload, if !draining => {
                conn.graceful_shutdown();
                draining = true;
                logging::info("mitm", format!("#{} {} h2 旧规则连接开始退场", conn_id, host));
                continue;
            }
            next = conn.accept() => next,
        };
        let Some(next) = next else { break };
        let (req, mut respond) = match next {
            Ok(v) => v,
            Err(e) => {
                logging::warn(
                    "mitm",
                    format!("#{} {} h2 stream 接收失败: {}", conn_id, host, e),
                );
                continue;
            }
        };
        // GOAWAY 传播期间仍可能收到新流。它尚未发往上游，可以让客户端在新连接重试。
        if draining {
            respond.send_reset(::h2::Reason::REFUSED_STREAM);
            continue;
        }
        let path = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let host = host.clone();
        let ctx = ctx.clone();
        let state = state.clone();
        let upstream = upstream.clone();
        let trace = trace.clone();
        tokio::spawn(async move {
            let mut responder = Responder::new(respond);
            if let Err(e) = handle_stream(
                req,
                &mut responder,
                &host,
                port,
                &ctx,
                &state,
                upstream,
                conn_id,
                trace,
            )
            .await
            {
                if is_client_cancel(&e) {
                    // 客户端在改写送达前就 RST/弃流（splash、feed 这类紧超时接口常见）。
                    // 不是我们协议出错，不计失败、不刷 warn，单独计数便于定位真实漏改。
                    ctx.stats.mitm_canceled.fetch_add(1, Ordering::Relaxed);
                    super::host_stats::record(&host, super::host_stats::Metric::Canceled);
                    logging::info(
                        "mitm",
                        format!(
                            "#{} {}{} 客户端在响应送达前取消（弃流），改写未送达",
                            conn_id,
                            host,
                            http1_redact(&path)
                        ),
                    );
                    return;
                }
                super::host_stats::record(&host, super::host_stats::Metric::StreamFailed);
                logging::warn(
                    "mitm",
                    format!("#{} {} h2 stream 失败: {}", conn_id, host, e),
                );
                if !responder.sent {
                    let _ = send_status(&mut responder, 502);
                } else {
                    responder.reset(::h2::Reason::INTERNAL_ERROR);
                }
            }
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    req: Request<RecvStream>,
    responder: &mut Responder,
    host: &str,
    port: u16,
    ctx: &Arc<Ctx>,
    state: &Arc<MitmState>,
    upstream_handle: Arc<UpstreamHandle>,
    conn_id: u64,
    trace: Arc<ConnTrace>,
) -> Result<(), String> {
    // 先校验本条流的 :authority：超出连接允许范围时按 RFC 9110 §15.5.20 回 421，
    // 让客户端换连接重试，绝不能让本条流的请求落到连接域名的规则里。
    //
    // 但如果这条越界的 authority 本身判定为拦截，就没必要让客户端再建一次连接：
    // 直接按拦截应答（合成响应）。连接合并多见于广告域被塞进正常域名的连接，
    // 回 421 只会白付一轮握手 + 弃连，然后客户端重连再被 BLOCK。
    if let Some(authority) = stream_authority(&req) {
        if !authority_within_connection(host, port, &authority) {
            let authority_host = &authority.0;
            let authority_url = url_for(authority_host, port, &req);
            let blocked = state
                .engine
                .rules_for(&authority_url)
                .into_iter()
                .find(|r| {
                    matches!(
                        r.action,
                        RewriteAction::Reject | RewriteAction::Reject200 | RewriteAction::RejectTinyGif
                    )
                })
                .map(|r| r.action.clone());
            if let Some(action) = blocked {
                let grpc_kind = super::grpc::classify(
                    req.headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or(""),
                );
                match grpc_kind {
                    Some(super::grpc::GrpcKind::Native) => send_grpc_reject(responder)?,
                    Some(kind @ (super::grpc::GrpcKind::WebProto | super::grpc::GrpcKind::WebText)) => {
                        send_grpc_web_reject(responder, kind)?
                    }
                    None => send_http_reject(responder, &action)?,
                }
                ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} h2 :authority 越界（{}）→ 直接拦截，不再 421",
                        conn_id, host, authority_host
                    ),
                );
                let body = req.into_body();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(5), drain(body)).await;
                });
                return Ok(());
            }
            logging::warn(
                "mitm",
                format!(
                    "#{} {} h2 :authority 越界（{}），返回 421",
                    conn_id, host, authority_host
                ),
            );
            let body = req.into_body();
            let _ = send_status(responder, 421);
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), drain(body)).await;
            });
            return Ok(());
        }
    }
    // 规则按每条流自己的域名匹配（IP authority 回退到连接域名），
    // 避免同一条连接上的第二条流借用第一条的域名命中拦截。
    let stream_host = stream_authority(&req)
        .filter(|(value, _)| !is_ip_literal(value))
        .map(|(value, _)| value)
        .unwrap_or_else(|| host.to_string());
    let url = url_for(&stream_host, port, &req);
    let hits = state.engine.rules_for(&url);
    let is_head = req.method() == http::Method::HEAD;
    let client_accept_encoding = super::http1::merged_accept_encoding(
        req.headers()
            .get_all(http::header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );
    let path_for_log = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    if let Some(rule) = hits.iter().find(|r| {
        matches!(
            r.action,
            RewriteAction::Reject | RewriteAction::Reject200 | RewriteAction::RejectTinyGif
        )
    }) {
        // 三种 gRPC 形态的拒绝应答不同：原生走 trailers，web 把尾字段封进正文，
        // web-text 再 base64。按同一个原生应答回复会把 web 客户端打断。
        let grpc_kind = super::grpc::classify(
            req.headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        );
        let grpc = grpc_kind.is_some();
        let action = rule.action.clone();
        let path = http1_redact(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        );
        let body = req.into_body();
        match grpc_kind {
            Some(super::grpc::GrpcKind::Native) => send_grpc_reject(responder)?,
            Some(kind @ (super::grpc::GrpcKind::WebProto | super::grpc::GrpcKind::WebText)) => {
                send_grpc_web_reject(responder, kind)?
            }
            None => send_http_reject(responder, &action)?,
        }
        ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
        logging::info(
            "mitm",
            format!(
                "#{} MITM {} {} -> h2 REJECT{}",
                conn_id,
                host,
                path,
                if grpc { " (grpc trailers)" } else { "" }
            ),
        );
        // 拒绝后客户端可能还在发请求体；异步排空，避免连接流控窗口被占住。
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), drain(body)).await;
        });
        return Ok(());
    }

    // 先按原始 URL 取一份，Loon 改址/脚本改址后会按最终 URL 重新筛选。
    let mut body_rules: Vec<&RewriteRule> = hits
        .iter()
        .filter(|r| r.action == RewriteAction::Body)
        .copied()
        .collect();

    let mut rh = RequestHead {
        method: req.method().to_string(),
        path: req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string(),
        headers: req
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect(),
        keep_alive: true,
        // 此处仅标识是否还有待接收的数据，实际 HTTP/2 组帧由 RecvStream 负责。
        body: if req.body().is_end_stream() {
            BodyKind::None
        } else {
            BodyKind::Chunked
        },
    };
    for r in hits.iter().filter(|r| r.action == RewriteAction::Header) {
        super::http1::set_header(&mut rh.headers, &r.header_field, &r.replacement);
    }
    let loon_hits = state.engine.loon_rules_for(&url);
    let loon_all = state.engine.all_loon_rules();
    // 与 H1 同一套语义：候选必须是全量 Loon 规则。只看旧 URL 的命中，
    // 改址后新路径上的请求头/响应头规则就不会执行（直接访问目标却正常）。
    let original = super::loon_request_before_preview(&loon_all, &rh);
    let mut request_body = req.into_body();
    let end = request_body.is_end_stream();
    let mut plan = super::plan_loon_request(
        &loon_all,
        host,
        upstream_handle.target(),
        &mut rh,
        end.then_some(&[][..]),
    );
    let mut preview_body = None;
    let mut prefetched_upload = Vec::new();
    // `is_end_stream` 在「DATA 与 END_STREAM 同帧到达」时也会为 true：
    // 此时正文仍在 RecvStream 缓冲里，不能据此把请求当成空正文。预读只要
    // 看到字节却没读完整（超限/超时），就必须继续按流式上传，不能走 END_STREAM。
    let mut body_preview_truncated = false;
    if let Some(original) = original.filter(|_| plan.needs_request_body) {
        let limit = state.engine.body_limit.min(super::BODY_PASSTHROUGH_LIMIT);
        let content_length = super::http1::get_header(&original.headers, "content-length")
            .and_then(|value| value.trim().parse::<u64>().ok());
        if !super::request_body_is_encoded(&original.headers)
            && content_length.is_none_or(|length| length <= limit as u64)
        {
            let (body, overflow, complete) =
                read_h2_request_prefix_until(&mut request_body, limit, H2_REQUEST_PREVIEW_WAIT)
                    .await?;
            if let Some(chunk) = overflow {
                if !body.is_empty() {
                    prefetched_upload.push(Bytes::from(body));
                }
                prefetched_upload.push(chunk);
                body_preview_truncated = true;
            } else if complete {
                rh = original;
                plan = super::plan_loon_request(
                    &loon_all,
                    host,
                    upstream_handle.target(),
                    &mut rh,
                    Some(&body),
                );
                preview_body = Some(body);
            } else {
                // 双向流：正文迟迟收不齐，按「正文未读取」重算规则（依赖正文的条件跳过），
                // 已读前缀交给流式转发，不等上传结束就能读响应。
                logging::info(
                    "mitm",
                    format!("#{} {} h2 请求体未在窗口内收齐，按流式转发", conn_id, host),
                );
                if !body.is_empty() {
                    prefetched_upload.push(Bytes::from(body));
                }
                body_preview_truncated = true;
                rh = original;
                plan = super::plan_loon_request(
                    &loon_all,
                    host,
                    upstream_handle.target(),
                    &mut rh,
                    None,
                );
            }
        }
    }
    // Surge [Header Rewrite] 默认语义是响应头；请求侧 set_header 已执行，
    // 这里再把同一条规则追加到响应侧，保持现有模块靠它改请求头的兼容行为。
    for r in hits.iter().filter(|r| r.action == RewriteAction::Header) {
        plan.response_headers.push(HeaderOp::Replace {
            name: r.header_field.clone(),
            value: r.replacement.clone(),
        });
    }
    // Loon 改址后按最终 URL 重新筛选 Surge 正文规则：旧路径的替换规则
    // 不能落到新路径返回的正文上；缓存预判与正文阶段共用这份结果。
    let plan_url = super::match_url(&plan.host, plan.target.port, &rh.path);
    body_rules = super::surge_body_rules(&state.engine, &plan_url);
    let script_url = plan_url.clone();
    // 第 4 参不能传「存在正文规则」：规则进了 hits 只说明 URL 命中，正文条件
    // 可能明确为假。预先禁用会把纯头脚本一起挡掉（H2 二进制/压缩响应尤其明显）。
    // 真正的互斥放到正文阶段按本次是否真的改了正文决定。
    let (script_disabled_req, script_disabled_resp) = super::script_disable_flags(
        plan.terminal.is_some(),
        plan.request_mock.is_some(),
        !plan.request_body_ops.is_empty(),
        false,
    );
    let request_scripts = !script_disabled_req
        && state
            .engine
            .scripts
            .has_phase(&script_url, ScriptPhase::Request);
    let script_needs_body = request_scripts
        && state
            .engine
            .scripts
            .request_needs_body(&script_url, &rh.method, &rh.headers);
    trace.reqs.fetch_add(1, Ordering::Relaxed);
    ctx.stats.mitm_reqs.fetch_add(1, Ordering::Relaxed);
    super::host_stats::record(host, super::host_stats::Metric::Request);
    // 响应阶段的规则/脚本同样算命中：B 站首页这类改写全在响应体阶段，
    // 只看请求阶段会把「改写成功」误报成「无规则」，诊断口径必须两阶段一起算。
    let response_scripts = !script_disabled_resp
        && state
            .engine
            .scripts
            .has_phase(&script_url, ScriptPhase::Response);
    let matched = !hits.is_empty()
        || !loon_hits.is_empty()
        || request_scripts
        || response_scripts
        || !plan.response_headers.is_empty()
        || !plan.response_rules.is_empty()
        || plan.request_mock.is_some()
        || plan.terminal.is_some();
    if !matched {
        trace.no_rule.fetch_add(1, Ordering::Relaxed);
        ctx.stats.mitm_no_rule.fetch_add(1, Ordering::Relaxed);
        super::host_stats::record(host, super::host_stats::Metric::NoRule);
        let logged_path = http1_redact(&path_for_log);
        if trace.note_path(&logged_path) {
            let has_candidate = state
                .engine
                .scripts
                .has_phase(&script_url, ScriptPhase::Request)
                || state
                    .engine
                    .scripts
                    .has_phase(&script_url, ScriptPhase::Response);
            logging::info(
                "mitm",
                format!(
                    "#{} {} {}: {}",
                    conn_id,
                    host,
                    if has_candidate {
                        "有候选脚本但条件未满足，未改写"
                    } else {
                        "无候选规则，未改写"
                    },
                    logged_path
                ),
            );
        }
    }
    if let Some(term) = &plan.terminal {
        send_terminal(responder, term, &plan, &rh, &state.engine.mock_base_dir)?;
        ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
        logging::info(
            "mitm",
            format!(
                "#{} MITM {} {} -> h2 Loon 本地响应",
                conn_id,
                host,
                http1_redact(&path_for_log)
            ),
        );
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), drain(request_body)).await;
        });
        return Ok(());
    }

    // 复制请求头，剔除 HTTP/2 禁止的连接级头；Surge/Loon 头部规则已写入 rh.headers。
    // 必须 append 而不是 insert：HTTP/2 允许把 Cookie 拆成多行（RFC 9113 §8.2.3），
    // 同名多值用 insert 只剩最后一个，已登录的请求会被当成未登录。
    let mut headers = HeaderMap::new();
    for (name, value) in &rh.headers {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(value) = HeaderValue::from_str(value) else {
            continue;
        };
        headers.append(name, value);
    }
    headers.remove(http::header::HOST);
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "expect",
    ] {
        headers.remove(name);
    }
    sanitize_te(&mut headers);
    // 缓存策略不在这里判定：请求脚本稍后会用脚本视图整体覆盖请求头，
    // 提前剥掉的 If-None-Match 会被脚本原样带回来（304 又变 200 全量重传）。
    // 统一放到最终上游请求形成之后，见下方「缓存校验头」段。

    let encoded_request = super::request_body_is_encoded(&rh.headers);
    // 响应阶段的条件若要读请求正文，转发这趟就得把正文留下（与 h1 同口径）。
    let response_needs_request_body = plan.response_rules.iter().any(|(rule, _)| {
        rule.cond
            .as_ref()
            .map(|c| c.needs_request_body())
            .unwrap_or(false)
    }) || state.engine.scripts.needs_request_body_for_response(
        &script_url,
        &rh.method,
        &rh.headers,
    );
    // 压缩请求体保留原样，只有 mock 可以整体替换。
    let wants_body_work = preview_body.is_some()
        || plan.request_mock.is_some()
        || !plan.request_body_ops.is_empty()
        || script_needs_body
        || response_needs_request_body;
    let mut request_trailers = None;
    // mock 与 Loon 请求体改写必须拿完整正文；只有请求脚本需要正文时可以限时预读，
    // 否则 requires_body 脚本会把双向流卡到上传结束。
    // 只有「必须完整正文才能正确改写」的路径才无限等上传：mock 与 Loon 正文改写。
    // 响应条件/响应脚本要读请求正文时只做有界采集——单条响应规则不该把双向流卡住。
    let needs_full_body =
        preview_body.is_some() || plan.request_mock.is_some() || !plan.request_body_ops.is_empty();
    let pre_body = if wants_body_work
        && prefetched_upload.is_empty()
        && !(preview_body.is_none() && encoded_request && plan.request_mock.is_none())
    {
        let limit = state.engine.body_limit;
        let original = if let Some(body) = preview_body {
            body
        } else if needs_full_body {
            match read_h2_request_prefix(&mut request_body, limit).await {
                Ok((body, None)) => body,
                Ok((body, Some(chunk))) => {
                    // 超过改写上限：不能回 413 拒绝正常上传。已读前缀加上超出的
                    // 那一块按序交给流式转发，只跳过这次改写。
                    logging::info(
                        "mitm",
                        format!(
                            "#{} {} h2 请求体超过改写上限，按原始上传转发",
                            conn_id, host
                        ),
                    );
                    if !body.is_empty() {
                        prefetched_upload.push(Bytes::from(body));
                    }
                    prefetched_upload.push(chunk);
                    body_preview_truncated = true;
                    Vec::new()
                }
                Err(error) => return Err(error),
            }
        } else {
            match read_h2_request_prefix_until(&mut request_body, limit, H2_REQUEST_PREVIEW_WAIT)
                .await
            {
                Ok((body, None, true)) => body,
                Ok((body, None, false)) => {
                    // 超时：已读前缀交给流式转发，依赖完整正文的脚本按「未读取」跳过，
                    // 客户端不必结束上传就能收到响应。
                    logging::info(
                        "mitm",
                        format!(
                            "#{} {} h2 请求脚本正文未在窗口内收齐，按流式转发",
                            conn_id, host
                        ),
                    );
                    if !body.is_empty() {
                        prefetched_upload.push(Bytes::from(body));
                    }
                    body_preview_truncated = true;
                    Vec::new()
                }
                Ok((body, Some(chunk), _)) => {
                    // 超过读取上限：不做改写（本来也没有改写需求），把已读部分按序交给
                    // 流式转发继续上传，不让正常大文件上传收到 413。
                    logging::info(
                        "mitm",
                        format!("#{} {} h2 请求正文超过采集上限，按流式转发", conn_id, host),
                    );
                    if !body.is_empty() {
                        prefetched_upload.push(Bytes::from(body));
                    }
                    prefetched_upload.push(chunk);
                    body_preview_truncated = true;
                    Vec::new()
                }
                Err(error) => return Err(error),
            }
        };
        if !end && !body_preview_truncated {
            request_trailers = request_body
                .trailers()
                .await
                .map_err(|e| format!("h2 请求 trailers 读取失败: {}", e))?;
        }
        if body_preview_truncated {
            None
        } else {
            let (body, changed) = if let Some(mock) = &plan.request_mock {
                // 与 h1 同口径：data-path/file 型请求 mock 在运行时读文件；
                // 读不到就保留原始上传，不能把解析阶段的空正文发给源站。
                match super::read_mock_file(mock, &state.engine.mock_base_dir) {
                    Ok(loaded) => {
                        headers.insert(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_str(&mock.content_type).map_err(|e| e.to_string())?,
                        );
                        (loaded, true)
                    }
                    Err(e) => {
                        logging::warn(
                            "mitm",
                            format!(
                                "#{} h2 请求体 mock 文件读取失败，保留原始上传: {}",
                                conn_id, e
                            ),
                        );
                        (original, false)
                    }
                }
            } else {
                let refs: Vec<&BodyOp> = plan.request_body_ops.iter().collect();
                loon::apply_body_ops(&original, &refs, limit).unwrap_or((original, false))
            };
            if changed {
                request_trailers = None;
                headers.remove(http::header::CONTENT_ENCODING);
                headers.remove(http::header::CONTENT_LENGTH);
                headers.insert(
                    http::header::CONTENT_LENGTH,
                    HeaderValue::from_str(&body.len().to_string()).map_err(|e| e.to_string())?,
                );
                // 上传字节已变：旧摘要失效，源站按摘要校验会判定不一致。
                for name in ["content-digest", "digest", "content-md5"] {
                    headers.remove(name);
                }
            }
            Some(body)
        }
    } else {
        if encoded_request && !plan.request_body_ops.is_empty() {
            logging::info(
                "mitm",
                format!(
                    "#{} {} h2 请求体带压缩编码，跳过 Loon 请求体改写",
                    conn_id, host
                ),
            );
        }
        None
    };
    let mut pre_body = pre_body;
    if request_scripts {
        let body_available = end || pre_body.is_some();
        let body_now = pre_body.as_deref().unwrap_or(&[]);
        let msg_in = super::request_script_message(&script_url, &rh, body_now);
        let batch = state
            .run_scripts_with_context(
                ScriptPhase::Request,
                &script_url,
                &msg_in,
                None,
                body_available,
                body_available,
            )
            .await;
        if !batch.errors.is_empty() {
            logging::warn(
                "mitm",
                format!(
                    "#{} h2 请求脚本 {} 条，问题: {}",
                    conn_id,
                    batch.matched,
                    batch.errors.join("; ")
                ),
            );
        }
        if batch.aborted {
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} 请求脚本 $done() 放弃请求，h2 流断开",
                    conn_id,
                    host,
                    http1_redact(&path_for_log)
                ),
            );
            ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if batch.short_circuit {
            send_script_h2(responder, &batch.message, is_head).await?;
            ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
            super::host_stats::record(host, super::host_stats::Metric::Rewritten);
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} -> h2 脚本本地响应 {}",
                    conn_id,
                    host,
                    http1_redact(&path_for_log),
                    batch.message.status
                ),
            );
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(10), drain(request_body)).await;
            });
            return Ok(());
        }
        let mut rh_try = rh.clone();
        match super::apply_request_script(
            &mut rh_try,
            &batch.message,
            &plan.host,
            &script_url,
            body_available,
        ) {
            Ok(changed) => {
                rh = rh_try;
                if changed {
                    let body_replaced = body_available && batch.message.body_bytes() != body_now;
                    if body_available {
                        if body_replaced {
                            request_trailers = None;
                        }
                        pre_body = Some(batch.message.body_bytes().to_vec());
                    }
                    headers.clear();
                    for (name, value) in &rh.headers {
                        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
                            continue;
                        };
                        let Ok(value) = HeaderValue::from_str(value) else {
                            continue;
                        };
                        // 同 RFC 9113：Cookie 可拆多行，append 才能保留全部值。
                        headers.append(name, value);
                    }
                    headers.remove(http::header::HOST);
                    for name in [
                        "connection",
                        "keep-alive",
                        "proxy-connection",
                        "transfer-encoding",
                        "upgrade",
                        "expect",
                    ] {
                        headers.remove(name);
                    }
                    sanitize_te(&mut headers);
                    if body_replaced {
                        // 上传字节已变：源站摘要描述的是旧正文，必须清掉，
                        // 否则源站按 Content-Digest 校验会判定不一致。
                        for name in ["content-digest", "digest", "content-md5"] {
                            headers.remove(name);
                        }
                    }
                    ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
                    super::host_stats::record(host, super::host_stats::Metric::Rewritten);
                    logging::info(
                        "mitm",
                        format!(
                            "#{} MITM {} {} -> 请求脚本已修改",
                            conn_id,
                            host,
                            http1_redact(&path_for_log)
                        ),
                    );
                }
            }
            Err(e) => {
                logging::warn("mitm", format!("#{} h2 请求脚本结果丢弃: {}", conn_id, e));
            }
        }
    }
    // 请求脚本可能改了 URL：此后所有「响应侧」判定（缓存预判、响应脚本匹配、
    // Loon 响应头规则、Surge 正文规则）必须共用这份最终 URL。请求阶段动作不再重跑。
    let script_url = super::match_url(&plan.host, plan.target.port, &rh.path);
    if script_url != plan_url {
        super::refresh_response_rules(&mut plan, &loon_all, &script_url);
        body_rules = super::surge_body_rules(&state.engine, &script_url);
    }
    // 改址后目标 URL 的响应规则可能要读 $request.body：旧 URL 判定不需要
    // 正文时这趟没有预读，必须在写上游前补一次有界预览（超时/超限仍按
    // 流式上传继续，不因为读不完卡住双向流）。
    let final_needs_body = plan.response_rules.iter().any(|(rule, _)| {
        rule.cond
            .as_ref()
            .map(|c| c.needs_request_body())
            .unwrap_or(false)
    }) || state.engine.scripts.needs_request_body_for_response(
        &script_url,
        &rh.method,
        &rh.headers,
    );
    if final_needs_body
        && pre_body.is_none()
        && !body_preview_truncated
        && prefetched_upload.is_empty()
    {
        let limit = state.engine.body_limit;
        match read_h2_request_prefix_until(&mut request_body, limit, H2_REQUEST_PREVIEW_WAIT).await
        {
            Ok((body, None, true)) => {
                pre_body = Some(body);
                // 补读把正文读到了 EOF：尾字段必须在这里一起取走，
                // 否则后面按「正文完整」直接 END_STREAM，源站收不到校验尾字段。
                if request_trailers.is_none() {
                    request_trailers = request_body
                        .trailers()
                        .await
                        .map_err(|e| format!("h2 请求 trailers 读取失败: {}", e))?;
                }
            }
            Ok((body, None, false)) => {
                if !body.is_empty() {
                    prefetched_upload.push(Bytes::from(body));
                }
                body_preview_truncated = true;
            }
            Ok((body, Some(chunk), _)) => {
                if !body.is_empty() {
                    prefetched_upload.push(Bytes::from(body));
                }
                prefetched_upload.push(chunk);
                body_preview_truncated = true;
            }
            Err(error) => return Err(error),
        }
    }
    // 不再凭 `is_end_stream()` 预判 END_STREAM：DATA 与 END_STREAM 同帧到达时
    // 正文可能仍在 RecvStream 缓冲里。只有正文已完整缓冲（pre_body）才由本地
    // 直接收尾；其余一律交给流式转发任务读到真正的 EOF。
    let wire_end = false;

    // URL 改写后必须以 plan.host + 最终端口 + 改写后的 path 为准；不能继续复用
    // 客户端原始 :scheme/:authority，否则跨域改写只改了本地变量、线上仍打旧域名。
    // 同域改端口时 URL 匹配仍按协议约定不带端口，但真正发出去的 :authority
    // 必须带端口，否则源站按 443 解释，和拨号目标不一致。
    let authority = super::host_authority(&plan.host, plan.target.port);
    let uri: http::Uri = format!("https://{}{}", authority, rh.path)
        .parse()
        .map_err(|e| format!("h2 请求 URI 构造失败: {}", e))?;
    let method = http::Method::from_bytes(rh.method.as_bytes())
        .map_err(|e| format!("h2 请求方法非法: {}", e))?;

    // 缓存校验头：必须在构造最终上游请求之前处理。
    // 旧顺序是先按 headers 建好 builder 再删，源站仍收到旧校验头，304 照样命中。
    // 规则/脚本明确不可能改写正文时保留 304；只要可能拿正文，才绕开缓存校验。
    let final_request_headers: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    // 响应条件/脚本必须看到「最终发往源站」的请求头（含 mock 替换后的
    // Content-Type/Length/Encoding），不能继续拿脚本改写前的旧快照。
    rh.headers = final_request_headers.clone();
    // 已缓冲的请求正文要真实带给预判：脚本条件可能看 $request.body 决定是否改响应。
    // 未读到正文时第 5 参标记为「未知」，不能把「没读到」当成「确认空」。
    let cache_probe_body = pre_body.as_deref().unwrap_or(&[]);
    let cache_probe_known = pre_body.is_some() || rh.body == super::http1::BodyKind::None;
    let method_takes_body = !rh.method.eq_ignore_ascii_case("HEAD");
    let mut has_body_rewrite = method_takes_body
        && (!body_rules.is_empty()
            || plan.response_rules_need_body_for(&rh.method)
            || state.engine.scripts.response_body_possible(
                &script_url,
                &rh.method,
                &final_request_headers,
                cache_probe_body,
                cache_probe_known,
            ));
    // 正文改写要解压：只协商内核能处理的编码。客户端只接受 br/zstd 且
    // `identity;q=0` 时没有交集——保留原协商、跳过正文改写，避免源站 406。
    // 多行同名字段按 RFC 合并成一个列表再协商；只取第一行会让
    // `br, gzip` 与 `identity;q=0` 拆行时得出相反结论。
    let upstream_accept_encoding = super::http1::merged_accept_encoding(
        headers
            .get_all(http::header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );
    let mut body_encoding_skip = false;
    let mut accept_override = if has_body_rewrite {
        match upstream_accept_encoding.as_deref() {
            Some(raw) => match super::http1::rewrite_accept_encoding(raw) {
                Some(value) => Some(value),
                None => {
                    has_body_rewrite = false;
                    body_encoding_skip = true;
                    None
                }
            },
            // 客户端没声明压缩：保持不带 Accept-Encoding（identity 默认）。
            None => None,
        }
    } else {
        None
    };
    // 只有以「读」为目的的方法才把校验头当缓存协商摘掉；PUT/PATCH/DELETE
    // 上的 If-None-Match 是防覆盖前置条件（RFC 9110 §13.1.2），摘掉会把
    // 412 变成 200，条件写变成无条件覆盖。
    if super::http1::strip_cache_validators(method.as_str(), has_body_rewrite) {
        headers.remove("if-none-match");
        headers.remove("if-modified-since");
    }
    // 协商结果只写一次：先删掉所有原始 Accept-Encoding 行，再把单行结果
    // 放回 headers；否则 builder 会按原始行数重复写同一个值。
    if let Some(text) = accept_override.take() {
        headers.remove(http::header::ACCEPT_ENCODING);
        if !text.is_empty() {
            if let Ok(value) = HeaderValue::from_str(&text) {
                headers.insert(http::header::ACCEPT_ENCODING, value);
            }
        }
    }

    // 请求体动作可能改了 Content-Type/Content-Length，必须在读取后再构造上游请求头；
    // 校验头已在上一步删掉，这里遍历到的就是真正发给源站的最终头。
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_2);
    for (name, value) in headers.iter() {
        if is_hop_by_hop(name.as_str()) || name == http::header::HOST {
            continue;
        }
        if name == http::header::ACCEPT_ENCODING {
            // 无正文改写时透传原始协商（br/identity;q=0 的语义不能被改）；
            // 需要改写时只保留客户端接受且内核解得了的编码。
            match &accept_override {
                Some(text) if text.is_empty() => {}
                Some(text) => {
                    builder = builder.header(name, text.as_str());
                }
                None => {
                    builder = builder.header(name, value);
                }
            }
            continue;
        }
        builder = builder.header(name, value);
    }

    let out_req = builder
        .body(())
        .map_err(|e| format!("h2 上游请求构造失败: {}", e))?;

    let effective_handle = if plan.host != host || plan.target.port != upstream_handle.target().port
    {
        Arc::new(UpstreamHandle::new(
            plan.target.clone(),
            upstream_handle.route.clone(),
        ))
    } else {
        upstream_handle.clone()
    };
    let (upstream_lease, mut upstream_generation) =
        match effective_handle.get(&plan.host, ctx, state, conn_id).await {
            Ok(v) => v,
            Err(e) => {
                logging::warn(
                    "mitm",
                    format!("#{} {} h2 上游不可用: {}", conn_id, host, e),
                );
                send_status(responder, 502)?;
                tokio::spawn(async move {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(10), drain(request_body)).await;
                });
                return Ok(());
            }
        };

    let retry_req = out_req.clone();
    // 首次发送和重试都持有流租约，直到上传、响应及改写处理结束。
    let (response_future, mut upstream_body, _stream_lease) =
        match upstream_lease.send().send_request(out_req, wire_end) {
            Ok((response, body)) => (response, body, upstream_lease),
            Err(e) => {
                logging::warn(
                    "mitm",
                    format!("#{} {} h2 上游请求失败，重连后重试: {}", conn_id, host, e),
                );
                state.pool.evict_h2(&upstream_lease.entry);
                effective_handle.invalidate(upstream_generation).await;
                drop(upstream_lease);
                let (retry_lease, retry_generation) = effective_handle
                    .get(&plan.host, ctx, state, conn_id)
                    .await?;
                upstream_generation = retry_generation;
                let (response, body) = retry_lease
                    .send()
                    .send_request(retry_req, wire_end)
                    .map_err(|e2| format!("h2 上游请求重试失败: {}", e2))?;
                (response, body, retry_lease)
            }
        };

    // 请求上传与上游响应必须并发：半双工客户端/双向 gRPC 可能先发一条消息，
    // 等服务端回话后才继续发送；若先等上传结束再读响应，两边会互相等待。
    // 请求体已被 Loon 改写时正文已在内存里，直接写完再读响应即可。
    // 请求正文是否完整已知：已整体缓冲（含改写后），或确认流已结束且没有
    // 任何待转发字节。仅凭 `is_end_stream()` 不能代表正文已读空。
    let request_body_known = pre_body.is_some() || (end && !body_preview_truncated);
    let pre_body = pre_body.map(Bytes::from);
    // 已完整缓冲的请求正文：响应脚本的 $request.body 和 Loon 响应条件共用。
    let request_script_body = pre_body.clone();
    // 已完整缓冲的请求正文也不能在等待响应前顺序写完：源站可能提前回 413
    // 并停止读正文，顺序写会卡在流控上。统一放进 upload task，与 response 并发。
    let body_known = request_body_known;
    let mut upload_done = false;
    // 上传进度：每成功写出一段 DATA 就加一。响应头未到、上传又拿不到
    // 发送窗口时，用它判断整条流是否真的「无进展」，而不是只在上传结束后
    // 才开始算响应超时。
    let upload_progress = Arc::new(AtomicU64::new(0));
    let upload_progress_task = upload_progress.clone();
    let mut upload_task = Some(tokio::spawn(async move {
        if let Some(body) = pre_body {
            if !body.is_empty() {
                send_chunked_upload(&mut upstream_body, body, &upload_progress_task).await?;
            }
            if let Some(trailers) = request_trailers {
                upstream_body
                    .send_trailers(trailers)
                    .map_err(|e| classify_upload_error(e, "h2 请求 trailers 发送失败"))?;
            } else if !wire_end {
                upstream_body
                    .send_data(Bytes::new(), true)
                    .map_err(|e| classify_upload_error(e, "h2 请求体结束失败"))?;
            }
            Ok(())
        } else {
            // 即使 `end` 为 true 也必须转发：END_STREAM 可能和 DATA 同帧到达，
            // 正文还留在 RecvStream 里；由转发任务读到 EOF 后再结束上游流。
            forward_request_body(
                request_body,
                upstream_body,
                prefetched_upload,
                upload_progress_task,
            )
            .await
        }
    }));
    let response = {
        tokio::pin!(response_future);
        // 上传与响应共用一个「无进展」期限：上传写出、收到窗口、收到响应
        // 任一发生都算进展；两边同时停住时才结束当前流，不拆整个 H2 连接。
        let mut stall_tick = tokio::time::interval(Duration::from_secs(1));
        stall_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        stall_tick.tick().await;
        let mut last_upload_bytes = upload_progress.load(Ordering::Relaxed);
        let mut last_progress_at = std::time::Instant::now();
        loop {
            if upload_done {
                let waited = tokio::select! {
                    reset = responder.wait_reset() => {
                        log_downstream_cancel(conn_id, host, "等上游响应头", reset);
                        return Ok(());
                    }
                    waited = tokio::time::timeout(H2_STREAM_TIMEOUT, &mut response_future) => waited,
                };
                break match waited {
                    Ok(Ok(response)) => response,
                    Ok(Err(e)) => return Err(format!("{}h2 上游响应失败: {}", UPSTREAM_ERROR, e)),
                    Err(_) => return Err(format!("{}h2 上游响应超时", UPSTREAM_ERROR)),
                };
            }
            let task = upload_task
                .as_mut()
                .ok_or_else(|| "h2 请求体转发任务丢失".to_string())?;
            tokio::select! {
                _ = stall_tick.tick() => {
                    let now_bytes = upload_progress.load(Ordering::Relaxed);
                    if now_bytes != last_upload_bytes {
                        last_upload_bytes = now_bytes;
                        last_progress_at = std::time::Instant::now();
                    } else if last_progress_at.elapsed() >= H2_STREAM_TIMEOUT {
                        if let Some(t) = upload_task.take() {
                            t.abort();
                        }
                        return Err(format!(
                            "{}h2 上传与响应无进展超时",
                            UPSTREAM_ERROR
                        ));
                    }
                }
                reset = responder.wait_reset() => {
                    if let Some(t) = upload_task.take() {
                        t.abort();
                    }
                    log_downstream_cancel(conn_id, host, "等上游响应头", reset);
                    return Ok(());
                }
                result = &mut response_future => {
                    match result {
                        Ok(response) => break response,
                        Err(e) => {
                            if let Some(t) = upload_task.take() {
                                t.abort();
                            }
                            return Err(format!("{}h2 上游响应失败: {}", UPSTREAM_ERROR, e));
                        }
                    }
                }
                joined = task => {
                    upload_done = true;
                    match joined {
                        Ok(Ok(())) => continue,
                        Ok(Err(ForwardBodyError::Canceled)) => {
                            logging::info(
                                "mitm",
                                format!("#{} {} 客户端取消上传，保留共享上游连接", conn_id, host),
                            );
                            return Ok(());
                        }
                        Ok(Err(ForwardBodyError::Stream(e))) => {
                            // 单个上传流被对端 RESET：只结束当前流，保留共享连接。
                            // 继续等 response_future，让下游拿到该流的真实响应/错误；
                            // 这里若 invalidate，会把同连接上其他首页请求一起掐断。
                            logging::info(
                                "mitm",
                                format!(
                                    "#{} {} 上传流被上游结束，保留共享连接: {}",
                                    conn_id, host, e
                                ),
                            );
                            upload_done = true;
                            continue;
                        }
                        Ok(Err(ForwardBodyError::Fatal(e))) => {
                            effective_handle.invalidate(upstream_generation).await;
                            return Err(e);
                        }
                        Err(e) => {
                            effective_handle.invalidate(upstream_generation).await;
                            return Err(format!("{}h2 请求体转发任务失败: {}", UPSTREAM_ERROR, e));
                        }
                    }
                }
            }
        }
    };

    let copy_result = copy_response(
        response,
        responder,
        state,
        &body_rules,
        &plan,
        &rh,
        request_script_body.as_deref().unwrap_or_default(),
        request_body_known,
        rh.method.eq_ignore_ascii_case("HEAD"),
        is_head,
        client_accept_encoding.as_deref(),
        host,
        &path_for_log,
        &script_url,
        !script_disabled_resp,
        conn_id,
        ctx,
        &trace,
        // 「还在上传」= 正文未知且 upload task 尚未完成；已完整缓冲的正文
        // 即使 task 还在写也不能误判成双向流。
        !body_known && !upload_done,
        body_encoding_skip,
        has_body_rewrite,
    )
    .await;
    // 响应已结束（客户端可能还在上传）：停止继续向已结束的请求流写数据。
    if let Some(task) = upload_task.take() {
        task.abort();
    }
    copy_result?;
    Ok(())
}

#[derive(Debug)]
enum ForwardBodyError {
    Canceled,
    /// 当前流被对端 RESET/关闭：只结束这一条流，共享上游连接继续服务其他请求。
    Stream(String),
    /// 连接级错误：必须淘汰整条共享连接。
    Fatal(String),
}

fn classify_upload_error(e: ::h2::Error, what: &str) -> ForwardBodyError {
    if e.is_reset()
        || matches!(
            e.reason(),
            Some(::h2::Reason::CANCEL)
                | Some(::h2::Reason::NO_ERROR)
                | Some(::h2::Reason::REFUSED_STREAM)
        )
    {
        ForwardBodyError::Stream(format!("{what}: {e}"))
    } else {
        ForwardBodyError::Fatal(format!("{what}: {e}"))
    }
}

/// 上传专用发送循环：保留 `h2::Error` 的协议类型，流级错误不升级成连接级。
async fn send_chunked_upload(
    send: &mut SendStream<Bytes>,
    data: Bytes,
    progress: &AtomicU64,
) -> Result<(), ForwardBodyError> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let capacity = send.capacity();
        if capacity == 0 {
            let want = remaining.len().min(H2_SEND_CHUNK);
            send.reserve_capacity(want);
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => {
                    return Err(classify_upload_error(e, "h2 上传流控失败"));
                }
                None => return Err(ForwardBodyError::Stream("h2 上传流已关闭".into())),
            }
        }
        let n = capacity.min(remaining.len());
        send.send_data(remaining.slice(..n), false)
            .map_err(|e| classify_upload_error(e, "h2 上传 DATA 发送失败"))?;
        progress.fetch_add(n as u64, Ordering::Relaxed);
        remaining = remaining.slice(n..);
    }
    Ok(())
}

fn forward_body_read_error(e: ::h2::Error) -> ForwardBodyError {
    if e.is_reset() || matches!(e.reason(), Some(::h2::Reason::CANCEL)) {
        ForwardBodyError::Canceled
    } else {
        ForwardBodyError::Fatal(format!("h2 请求体读取失败: {}", e))
    }
}

async fn forward_request_body(
    mut body: RecvStream,
    mut send: SendStream<Bytes>,
    prefetched: Vec<Bytes>,
    progress: Arc<AtomicU64>,
) -> Result<(), ForwardBodyError> {
    for chunk in prefetched {
        send_chunked_upload(&mut send, chunk, &progress).await?;
    }
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(forward_body_read_error)?;
        let len = chunk.len();
        send_chunked_upload(&mut send, chunk, &progress).await?;
        body.flow_control()
            .release_capacity(len)
            .map_err(|e| ForwardBodyError::Fatal(format!("h2 请求体流控失败: {}", e)))?;
    }
    if let Some(trailers) = body.trailers().await.map_err(forward_body_read_error)? {
        send.send_trailers(trailers)
            .map_err(|e| classify_upload_error(e, "h2 请求 trailers 发送失败"))?;
    } else {
        send.send_data(Bytes::new(), true)
            .map_err(|e| classify_upload_error(e, "h2 请求体结束失败"))?;
    }
    Ok(())
}

async fn copy_response(
    response: Response<RecvStream>,
    responder: &mut Responder,
    state: &Arc<MitmState>,
    body_rules: &[&RewriteRule],
    plan: &super::LoonRequestPlan<'_>,
    req: &RequestHead,
    request_script_body: &[u8],
    request_body_known: bool,
    // 上游最终方法（脚本可能把 GET 改成 HEAD）；与客户端原始 HEAD 分开看。
    upstream_head: bool,
    is_head: bool,
    client_accept_encoding: Option<&str>,
    host: &str,
    path: &str,
    script_url: &str,
    // 请求阶段被 Mock/终端响应禁用响应脚本时，这里必须为 false；
    // 旧实现只在统计命中时用了 script_disable_flags，实际处理仍按 URL 执行。
    response_scripts_enabled: bool,
    conn_id: u64,
    ctx: &Arc<Ctx>,
    trace: &Arc<ConnTrace>,
    request_still_uploading: bool,
    // 编码无交集：正文不能解码，所有正文改写与读正文的脚本都必须跳过。
    body_encoding_skip: bool,
    // 本次请求是否真的启用了正文改写：只有改写路径才需要替客户端
    // 拒绝源站违规返回的 identity 明文。
    body_rewrite_active: bool,
) -> Result<(), String> {
    let (mut parts, mut body) = response.into_parts();
    // 脚本把客户端 GET 改成上游 HEAD 时，源站只回长度和空正文；下游仍是
    // GET，必须按实际发出的空正文重建组帧，否则 h2 客户端会报 PROTOCOL_ERROR。
    if upstream_head && !is_head {
        for name in [
            http::header::CONTENT_LENGTH,
            http::header::TRANSFER_ENCODING,
            http::header::CONTENT_ENCODING,
            http::header::CONTENT_RANGE,
        ] {
            parts.headers.remove(name);
        }
        parts
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    // 下游仍是 GET，但源站响应按 HEAD 无正文：后续发送一律走「只发头」
    // 分支，源站若多推了 DATA 也只能排空，不能透给客户端。
    let is_head = is_head || (upstream_head && !is_head);
    // 客户端拒绝 identity 时，源站忽略协商回明文也不能下发：按最终响应
    // 重新核对原始偏好，直接 406 并排空上游。
    let client_rejects_identity = client_accept_encoding
        .map(|value| !super::http1::identity_acceptable(value))
        .unwrap_or(false);
    let response_plain = parts
        .headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().is_empty() || value.eq_ignore_ascii_case("identity"))
        .unwrap_or(true);
    if body_rewrite_active
        && client_rejects_identity
        && response_plain
        && !is_head
        && !super::h1_bodyless(parts.status.as_u16())
    {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        send_final(
            responder,
            http::StatusCode::NOT_ACCEPTABLE,
            &headers,
            true,
            None,
            Some(body),
            None,
        )
        .await?;
        return Ok(());
    }
    let input_headers = header_values(&parts.headers);
    // 响应条件里的 $request.body：已缓冲的请求正文（含空正文）才算已知。
    let request_body_for_rules = if request_body_known {
        Some(request_script_body)
    } else {
        None
    };
    let encoding = header_str(&parts.headers, "content-encoding")
        .unwrap_or("")
        .trim()
        .to_string();
    // gRPC 的逐消息压缩由 grpc-encoding 声明，与 content-encoding 无关。
    let grpc_encoding = header_str(&parts.headers, "grpc-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let content_length =
        header_str(&parts.headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
    let (header_ops, mut response_body_ops, deferred_rules) = plan.response_ops(
        req,
        parts.status.as_u16(),
        &input_headers,
        request_body_for_rules,
        None,
    );
    // 流式判定必须用源站原始媒体类型：头规则可以把 SSE 的
    // text/event-stream 改成 text/plain/JSON，改写后的头只能下发，
    // 不能反过来把实时事件流当成可整包缓冲的普通正文。
    let origin_ctype = header_str(&parts.headers, "content-type")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !header_ops.is_empty() {
        let mut headers = input_headers.clone();
        loon::apply_header_ops(&mut headers, &header_ops);
        parts.headers = header_map(headers);
    }
    let limit = state.engine.body_limit;
    let ctype = header_str(&parts.headers, "content-type")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    // gRPC 正文是二进制帧，不能按文本 Content-Type 判断；gRPC-Web 是另一套
    // 分帧/编码，先排除，避免误把 base64 或 web 帧当 protobuf。
    let grpc_body =
        ctype.starts_with("application/grpc") && !ctype.starts_with("application/grpc-web");
    // gRPC 的 HTTP 外层压缩（content-encoding）和消息级压缩（grpc-encoding）
    // 必须分开：逐帧改写只认识帧内压缩，不处理外层 gzip/br。外层压缩存在时
    // 若仍删 content-encoding 再写原始压缩正文，下游就解不开。
    let grpc_outer_encoding =
        grpc_body && !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity");
    let streaming = !grpc_body && super::is_streaming_content_type(&origin_ctype);
    let text_like = !streaming
        && !grpc_body
        && (ctype.is_empty()
            || ["json", "text", "html", "xml", "javascript"]
                .iter()
                .any(|t| ctype.contains(t)));
    // gRPC 只接受 Surge 的 protobuf 字段改写；Loon 的文本/JSON 动作不碰二进制帧。
    let binary_response_scripts = state
        .engine
        .scripts
        .has_binary_phase(script_url, ScriptPhase::Response);
    // 响应是否允许带正文：204/205/304 没有正文，任何依赖正文的处理都必须跳过。
    let body_permitted = !matches!(parts.status.as_u16(), 204 | 205 | 304);
    let allow_loon_body = !grpc_body && body_permitted;
    // 脚本正文可用性 ≠ Loon 文本规则资格：gRPC 下文本规则不读正文，但
    // binary-body-mode 脚本本身就是处理 protobuf 帧的，不能被一并跳过。
    // 但 204/205/304 连正文都没有，二进制脚本同样必须跳过——正文允许在前，
    // 脚本能不能读在后，两级判断不能合并成一条。
    let script_body_known = body_permitted && (allow_loon_body || binary_response_scripts);
    let body_rules =
        if body_encoding_skip || grpc_outer_encoding || super::h1_bodyless(parts.status.as_u16()) {
            &[]
        } else {
            body_rules
        };
    if !allow_loon_body || body_encoding_skip || grpc_outer_encoding {
        response_body_ops.clear();
    }
    let response_body_rewrite = !body_rules.is_empty() || !response_body_ops.is_empty();
    // 头脚本只看「这个 URL 有没有响应脚本」；能不能读正文是另一回事：
    // gRPC 只有 binary-body-mode 脚本能读二进制帧，文本脚本读不了。
    // 头脚本不读正文：压缩协商回退只关正文处理，头脚本继续走无正文路径。
    let scripts_for_url = response_scripts_enabled
        && state
            .engine
            .scripts
            .has_phase(script_url, ScriptPhase::Response);
    let script_can_read_body = if grpc_body {
        binary_response_scripts
    } else {
        allow_loon_body
    };
    // 发响应头之前就能用状态码/方法/请求头排除确定不命中的脚本：
    // 只在 404 命中的脚本遇到源站 200 时，不能因为 URL 上有脚本就
    // 把响应头压到正文收完才发。只有仍可能命中的脚本才值得等正文。
    let response_header_values = header_values(&parts.headers);
    let response_scripts_need_body = scripts_for_url
        && state.engine.scripts.response_body_possible_head(
            script_url,
            &req.method,
            &req.headers,
            request_body_for_rules.unwrap_or(&[]),
            request_body_known,
            parts.status.as_u16(),
            &response_header_values,
        );
    let response_scripts_possible = scripts_for_url
        && state.engine.scripts.response_scripts_possible_head(
            script_url,
            &req.method,
            &req.headers,
            request_body_for_rules.unwrap_or(&[]),
            request_body_known,
            parts.status.as_u16(),
            &response_header_values,
        );
    let response_scripts = !body_encoding_skip
        && !grpc_outer_encoding
        && !response_body_rewrite
        && scripts_for_url
        && script_can_read_body
        && response_scripts_possible;
    let defer_until_body =
        !body_encoding_skip && !grpc_outer_encoding && deferred_rules && allow_loon_body;
    // 206 的正文与 Content-Range 绑定（脚本改字节数会让分段/续传拼错）：
    // 正文一律不进改写，响应头脚本仍照常执行。
    let partial_content = parts.status.as_u16() == 206;
    // gRPC 双向流：请求体还在上传时不能为「读完整个响应」而卡住，
    // 否则客户端发完首帧等返回、MITM 等响应结束，双边互等直到上传结束。
    // 这类连接先放行响应头与首帧，依赖完整正文的脚本退化为只改头。
    let grpc_bidi = grpc_body && request_still_uploading;
    let wants_rewrite = (response_body_rewrite || response_scripts_need_body || defer_until_body)
        && !streaming
        && !is_head
        && !partial_content
        && !grpc_bidi;
    let bypass = |reason| {
        ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
        logging::info(
            "mitm",
            format!(
                "#{} {} {} h2 正文直通（{}）",
                conn_id,
                host,
                http1_redact(path),
                reason
            ),
        );
    };
    // gRPC 逐条消息流式：纯字段改写（不需要正文的脚本可以在发头前跑完）、
    // 无 Loon 响应规则时，按「收一条完整消息就改写下发」处理。
    // 收齐再改会让「源站先发首条、再等客户端信号」的双向流互相等死；
    // 双向流（请求体仍在上传）同样适用——逐帧不依赖响应结束。
    // 声明 content-length 的响应长度固定，改写后头要写回新长度，仍走收齐路径。
    // 别用「URL 上有规则要正文」一刀切：只匹配 POST、或只在别的状态码下
    // 命中的脚本，不该让 GET 流也退化成整包缓冲。请求方法、头、正文与
    // 已到达的状态码都按实际值先排除确定不命中的脚本。
    let grpc_streamable = grpc_body
        && !grpc_outer_encoding
        && content_length.is_none()
        && !body_rules.is_empty()
        && !response_scripts_need_body
        && plan.response_rules_allow_streaming()
        && !is_head
        // 206 正文与 Content-Range 绑定，gRPC 逐帧改写也会改变字节数；
        // 这类响应只能原样透传，头脚本仍可单独执行。
        && !partial_content
        && !super::h1_bodyless(parts.status.as_u16());
    if grpc_streamable {
        let mut headers = parts.headers.clone();
        let mut status = parts.status;
        // 头规则在进入本函数时已经对 `parts.headers` 应用过一次；这里只跑
        // 响应头脚本，不能再次 apply response_ops，否则同一个
        // response-header-add 会落成两个同名同值字段。
        let mut hs = header_values(&headers);
        if scripts_for_url {
            let outcome = state
                .run_response_header_scripts(
                    script_url,
                    &req.method,
                    status.as_u16(),
                    &mut hs,
                    req,
                    request_body_for_rules,
                )
                .await;
            if outcome.aborted() {
                responder.reset(h2::Reason::CANCEL);
                return Ok(());
            }
            if let Some(s) = outcome.status() {
                if let Ok(s) = http::StatusCode::from_u16(s) {
                    status = s;
                }
            }
        }
        headers = header_map(hs);
        // 头脚本可能把状态改成 204/205/304：发头前先按最终状态码重新判定
        // 是否允许发正文。否则逐帧路径仍会下发 DATA，客户端收到 204+正文。
        if is_head || super::h1_bodyless(status.as_u16()) {
            headers.remove("content-length");
            headers.remove("content-encoding");
            for name in ["content-digest", "digest", "content-md5"] {
                headers.remove(name);
            }
            responder.send(response_head(status, &headers)?, true)?;
            // 已经按最终状态码结束本流；上游可能还在长流上传，不能在这里
            // 等它自然结束（双向流会互等）。后台限时排空，释放流控即可。
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), drain(body)).await;
            });
            return Ok(());
        }
        // 正文会被逐帧改写，长度与摘要必然失效；压缩在消息级（grpc-encoding），
        // 不需要动 content-encoding，但 content-length 必须删掉。
        for name in [
            "content-length",
            "content-digest",
            "digest",
            "content-md5",
            "etag",
            "last-modified",
            "content-encoding",
        ] {
            headers.remove(name);
        }
        return stream_grpc_frames(
            responder,
            status,
            &headers,
            body,
            body_rules,
            limit,
            &grpc_encoding,
            &state.rewrite_budget,
        )
        .await;
    }

    let rewrite_permit = if wants_rewrite {
        match super::body_bypass_reason(
            text_like || grpc_body,
            response_scripts && binary_response_scripts,
            content_length,
            limit,
        ) {
            Some(super::BodyBypass::NonText) => {
                bypass("非文本");
                None
            }
            Some(super::BodyBypass::TooLarge) => {
                bypass("原始正文超限");
                None
            }
            Some(super::BodyBypass::EventStream) => {
                bypass("事件流");
                None
            }
            Some(super::BodyBypass::PartialContent) => {
                bypass("206 分段");
                None
            }
            None => {
                let reservation = if grpc_body {
                    limit.saturating_mul(super::REWRITE_BUFFER_COPIES)
                } else {
                    rewrite_reservation(content_length, &encoding, limit)
                };
                let permit = state
                    .rewrite_budget
                    .acquire_within(reservation, H2_REWRITE_BUDGET_WAIT)
                    .await;
                if permit.is_none() {
                    bypass("并行改写内存预算不足");
                }
                permit
            }
        }
    } else {
        None
    };
    let Some(rewrite_permit) = rewrite_permit else {
        // 正文不进脚本（304 / 二进制 / 超限 / 预算不足），但「只改头」的响应脚本
        // 仍要跑：它不看正文，跳过会让整条规则在刷新或大响应上失效。
        let mut headers = parts.headers.clone();
        let mut status = parts.status;
        if scripts_for_url {
            let mut hs = header_values(&headers);
            let outcome = state
                .run_response_header_scripts(
                    script_url,
                    &req.method,
                    parts.status.as_u16(),
                    &mut hs,
                    req,
                    request_body_for_rules,
                )
                .await;
            if outcome.aborted() {
                responder.reset(h2::Reason::CANCEL);
                return Ok(());
            }
            headers = header_map(hs);
            if let Some(s) = outcome.status() {
                if let Ok(s) = http::StatusCode::from_u16(s) {
                    status = s;
                }
            }
        }
        send_final(responder, status, &headers, is_head, None, Some(body), None).await?;
        return Ok(());
    };
    let limit = limit.min(super::BODY_PASSTHROUGH_LIMIT);

    // DATA 帧重组：只对命中 body 规则的小响应缓冲，超过 limit 立即
    // 回退为「已收原始字节 + 剩余流式转发」，不把正文读进无界内存。
    let mut raw = Vec::new();
    let mut overflow = false;
    let mut stalled = false;
    let preread_deadline = tokio::time::Instant::now() + H2_BODY_PREREAD_TIMEOUT;
    loop {
        let read = tokio::select! {
            reset = responder.wait_reset() => {
                log_downstream_cancel(conn_id, host, "收上游正文", reset);
                return Ok(());
            }
            read = tokio::time::timeout_at(preread_deadline, body.data()) => read,
        };
        let chunk = match read {
            Err(_) => {
                stalled = true;
                break;
            }
            Ok(None) => break,
            Ok(Some(Ok(chunk))) => chunk,
            Ok(Some(Err(e))) => {
                return Err(format!("{}h2 响应体读取失败: {}", UPSTREAM_ERROR, e));
            }
        };
        let len = chunk.len();
        let next = raw.len().saturating_add(len);
        raw.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(len)
            .map_err(|e| format!("{}h2 响应体流控失败: {}", UPSTREAM_ERROR, e))?;
        if next > limit {
            overflow = true;
            break;
        }
    }
    if overflow || stalled {
        // 已决定回退流式透传，立即释放改写额度，别让长响应占着预算。
        drop(rewrite_permit);
        bypass(if overflow {
            "原始正文超限"
        } else {
            "正文预读超时"
        });
        let mut headers = parts.headers.clone();
        let mut status = parts.status;
        if scripts_for_url {
            let mut hs = header_values(&headers);
            let outcome = state
                .run_response_header_scripts(
                    script_url,
                    &req.method,
                    parts.status.as_u16(),
                    &mut hs,
                    req,
                    request_body_for_rules,
                )
                .await;
            if outcome.aborted() {
                responder.reset(h2::Reason::CANCEL);
                return Ok(());
            }
            headers = header_map(hs);
            if let Some(s) = outcome.status() {
                if let Ok(s) = http::StatusCode::from_u16(s) {
                    status = s;
                }
            }
        }
        send_final(
            responder,
            status,
            &headers,
            is_head,
            Some(Bytes::from(raw)),
            Some(body),
            None,
        )
        .await?;
        return Ok(());
    }

    let trailers = tokio::select! {
        reset = responder.wait_reset() => {
            log_downstream_cancel(conn_id, host, "收上游正文尾", reset);
            return Ok(());
        }
        trailers = body.trailers() => trailers,
    };
    let mut trailers =
        trailers.map_err(|e| format!("{}h2 响应 trailers 读取失败: {}", UPSTREAM_ERROR, e))?;
    let (mut new_body, mut changed, grpc_rewrite) = if grpc_body {
        // gRPC：帧头 + protobuf wire format 递归改写字符串字段；压缩帧不碰。
        match super::grpc::rewrite_grpc_body(&raw, body_rules, limit, &grpc_encoding) {
            Some((body, changed)) => (body, changed, true),
            None => {
                drop(rewrite_permit);
                bypass("无法改写 gRPC 帧或改写后超限");
                let (headers, status, aborted) = headers_only_scripts(
                    state,
                    scripts_for_url,
                    script_url,
                    req,
                    parts.status,
                    &parts.headers,
                    request_body_for_rules,
                )
                .await;
                if aborted {
                    responder.reset(h2::Reason::CANCEL);
                    return Ok(());
                }
                send_final(
                    responder,
                    status,
                    &headers,
                    is_head,
                    Some(Bytes::from(raw)),
                    None,
                    trailers,
                )
                .await?;
                return Ok(());
            }
        }
    } else {
        // 普通文本响应：真正解码失败才原样透传；成功解压但超限时保留前缀，
        // 去掉/重建内容编码并写入实际 Content-Length，不再把完整原文直通。
        let (plain, truncated) = match super::http1::decode_content_capped(&raw, &encoding, limit) {
            Ok(super::http1::CappedContent::Complete(body)) => (body, false),
            Ok(super::http1::CappedContent::Truncated(body)) => (body, true),
            Err(()) => {
                drop(rewrite_permit);
                bypass(&format!(
                    "无法解码正文 encoding={} 压缩字节={}",
                    if encoding.is_empty() {
                        "identity"
                    } else {
                        &encoding
                    },
                    raw.len()
                ));
                let (headers, status, aborted) = headers_only_scripts(
                    state,
                    scripts_for_url,
                    script_url,
                    req,
                    parts.status,
                    &parts.headers,
                    request_body_for_rules,
                )
                .await;
                if aborted {
                    responder.reset(h2::Reason::CANCEL);
                    return Ok(());
                }
                send_final(
                    responder,
                    status,
                    &headers,
                    is_head,
                    Some(Bytes::from(raw)),
                    None,
                    trailers,
                )
                .await?;
                return Ok(());
            }
        };
        if truncated {
            // 解压后超限但压缩正文本身在上限内：截断会把 JSON/HTML 弄成语法不完整
            // 的「成功响应」，客户端能解压却解析失败。这里跳过改写，把完整的原始
            // 压缩字节按原头有界转发（raw 已受 limit 约束，不会无界缓存）。
            drop(rewrite_permit);
            bypass(&format!("解压后正文超过 {} 字节", limit));
            let (headers, status, aborted) = headers_only_scripts(
                state,
                scripts_for_url,
                script_url,
                req,
                parts.status,
                &parts.headers,
                request_body_for_rules,
            )
            .await;
            if aborted {
                responder.reset(h2::Reason::CANCEL);
                return Ok(());
            }
            send_final(
                responder,
                status,
                &headers,
                is_head,
                Some(Bytes::from(raw)),
                None,
                trailers,
            )
            .await?;
            return Ok(());
        }
        if defer_until_body {
            let (ops, body_ops, _) = plan.response_ops(
                req,
                parts.status.as_u16(),
                &input_headers,
                request_body_for_rules,
                Some(&plain),
            );
            if !ops.is_empty() {
                let mut headers = input_headers;
                loon::apply_header_ops(&mut headers, &ops);
                parts.headers = header_map(headers);
            }
            response_body_ops = body_ops;
        }
        let Some((new_body, changed)) =
            super::rewrite_response_body(plain, body_rules, &response_body_ops, limit)
        else {
            drop(rewrite_permit);
            bypass("改写后正文超限");
            let (headers, status, aborted) = headers_only_scripts(
                state,
                scripts_for_url,
                script_url,
                req,
                parts.status,
                &parts.headers,
                request_body_for_rules,
            )
            .await;
            if aborted {
                responder.reset(h2::Reason::CANCEL);
                return Ok(());
            }
            send_final(
                responder,
                status,
                &headers,
                is_head,
                Some(Bytes::from(raw)),
                None,
                trailers,
            )
            .await?;
            return Ok(());
        };
        (new_body, changed, false)
    };
    let mut status_out = parts.status;
    // 正文是否真的变过：只有变过才需要丢掉原 ETag/Last-Modified。
    let mut body_changed = changed;
    let mut script_headers = parts.headers.clone();
    // 与 H1 对齐：互斥只看「正文是否真的变了」，不看「有没有正文规则」。
    // 正文正则没匹配到内容时 changed=false，此时纯改头/改状态的脚本必须接手；
    // 反过来正文已改时不再让脚本二次覆盖。
    if scripts_for_url && !body_changed {
        let msg_in = super::response_script_message(
            script_url,
            &req.method,
            status_out.as_u16(),
            &header_values(&script_headers),
            &new_body,
        );
        let request = super::request_script_message(script_url, req, request_script_body);
        let batch = state
            .run_scripts_with_context(
                ScriptPhase::Response,
                script_url,
                &msg_in,
                Some(request),
                // 请求正文是否真的读到：由请求阶段的实际读取结果带过来，
                // 空正文也算已知（不能再用「非空」推断）。
                request_body_known,
                // 无正文档位不执行依赖正文的脚本；gRPC 则放行二进制脚本。
                script_body_known,
            )
            .await;
        if !batch.errors.is_empty() {
            logging::warn(
                "mitm",
                format!(
                    "#{} h2 响应脚本命中 {} / 进入 {} / 执行 {} 条，问题: {}",
                    conn_id,
                    batch.matched,
                    batch.entered,
                    batch.executed,
                    batch.errors.join("; ")
                ),
            );
        }
        if batch.aborted {
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} 响应脚本 $done() 放弃响应，h2 流断开",
                    conn_id,
                    host,
                    http1_redact(path)
                ),
            );
            return Ok(());
        }
        if batch.executed > 0 && batch.message.body_len() <= limit {
            let body_bytes = batch.message.body_bytes().to_vec();
            let body_same = body_bytes == new_body;
            if !body_same {
                new_body = body_bytes;
                changed = true;
                body_changed = true;
            }
            let mut status_same = true;
            if let Some(code) = super::script_final_status(batch.message.status) {
                if let Ok(st) = http::StatusCode::from_u16(code) {
                    if st != status_out {
                        status_out = st;
                        changed = true;
                        status_same = false;
                    }
                }
            }
            // 脚本头是键值视图，同名多值会被折叠：只写脚本真正改过的字段，
            // 没动的 Set-Cookie 等保留源站全部条目。
            let mut hm = HeaderMap::new();
            for (k, v) in
                super::merge_script_headers(&header_values(&script_headers), &batch.message.headers)
            {
                let Ok(n) = HeaderName::from_bytes(k.as_bytes()) else {
                    continue;
                };
                let Ok(v) = HeaderValue::from_str(&v) else {
                    continue;
                };
                hm.append(n, v);
            }
            let headers_same = hm == script_headers;
            if !headers_same {
                script_headers = hm;
                changed = true;
            }
            // 诊断第三类：脚本确实执行了，但正文/状态/头都没变。
            // 这类接口以前既不计 no_rule 也不留日志，看起来像「什么也没发生」。
            let logged_path = http1_redact(path);
            if body_same && status_same && headers_same && trace.note_path(&logged_path) {
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} 响应脚本已执行但最终内容未变（命中 {} / 进入 {} / 执行 {}，正文变化={}）: {}",
                        conn_id,
                        host,
                        batch.matched,
                        batch.entered,
                        batch.executed,
                        batch.body_changed,
                        logged_path
                    ),
                );
            }
        } else if batch.executed > 0 {
            logging::warn(
                "mitm",
                format!(
                    "#{} 响应脚本输出 {} 字节超过上限，丢弃脚本结果",
                    conn_id,
                    batch.message.body_len()
                ),
            );
        } else if batch.matched > 0 {
            // 条件命中但排队超时/输入超限，脚本从未进入工作线程；不能记成
            // 「已执行但内容未变」，否则会把跳过误判成执行确认。
            logging::info(
                "mitm",
                format!(
                    "#{} 响应脚本命中 {} 条但未执行（进入工作线程 {} 条），未改写: {}",
                    conn_id,
                    batch.matched,
                    batch.entered,
                    http1_redact(path)
                ),
            );
        } else {
            // 诊断第二类：URL 有候选脚本，但运行时条件（method/status/header/body）
            // 不满足，脚本没有执行。旧口径把它算成「命中」，日志里完全看不到。
            let logged_path = http1_redact(path);
            if state
                .engine
                .scripts
                .has_phase(&script_url, ScriptPhase::Response)
                && trace.note_path(&logged_path)
            {
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} 有候选脚本但条件未满足，未改写: {}",
                        conn_id, host, logged_path
                    ),
                );
            }
        }
    }
    if !changed {
        drop(rewrite_permit);
        send_final(
            responder,
            status_out,
            &parts.headers,
            is_head,
            Some(Bytes::from(raw)),
            None,
            trailers,
        )
        .await?;
        return Ok(());
    }

    let mut headers = script_headers;
    // 正文字节已变：尾部里的摘要描述的是源站原始字节，原样转发会被做完整性
    // 校验的客户端拒收；只清摘要字段，其余尾部保留。
    if body_changed {
        if let Some(t) = trailers.as_mut() {
            for name in ["content-digest", "digest", "content-md5"] {
                t.remove(name);
            }
        }
    }
    // 脚本把状态改成 204/304 时按 RFC 不得带正文，长度与校验头一并清掉；
    // 与 h1 共用同一条判断，避免两种协议一边清一边发。
    let bodyless = super::h1_bodyless(status_out.as_u16());
    let (new_body, recoded) = if bodyless {
        new_body.clear();
        for name in ["content-length", "transfer-encoding", "content-encoding"] {
            headers.remove(name);
        }
        // 即使脚本只改状态、没改正文，无正文响应也不能再带旧正文摘要。
        // ETag/Last-Modified 必须保留：304 需要它们做缓存校验。
        for name in ["content-digest", "digest", "content-md5"] {
            headers.remove(name);
        }
        // trailers 属于原正文，204/304 已结束流，不能再发送。
        trailers = None;
        (new_body, None)
    } else {
        let (body, recoded) = encode_rewritten_response(
            &mut headers,
            new_body,
            &raw,
            &encoding,
            client_accept_encoding,
            grpc_rewrite,
            body_changed,
        )
        .await?;
        if body_changed {
            headers.remove("etag");
            headers.remove("last-modified");
            // 源站摘要描述原始字节，重压/改写后必然对不上。
            headers.remove("content-digest");
            headers.remove("digest");
            headers.remove("content-md5");
        }
        (body, recoded)
    };
    let rewritten_len = new_body.len();
    if bodyless {
        // 204/304 的最终响应头即结束流；源站 trailers 属于原正文，
        // 正文已被清空后再发 Content-Digest 等字段只会让客户端报错。
        drop(rewrite_permit);
        send_final(
            responder,
            status_out,
            &headers,
            is_head,
            Some(Bytes::new()),
            None,
            None,
        )
        .await?;
    } else {
        let head = response_head(status_out, &headers)?;
        let mut send = responder.send(head, false)?;
        send_buffered(&mut send, Bytes::from(new_body), trailers).await?;
    }
    ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
    super::host_stats::record(host, super::host_stats::Metric::Rewritten);
    logging::info(
        "mitm",
        format!(
            "#{} MITM {} {} -> {} 改写 {} {}→{} 字节",
            conn_id,
            host,
            http1_redact(path),
            status_out.as_u16(),
            if grpc_rewrite {
                "gRPC body"
            } else {
                match recoded {
                    Some("gzip") => "h2/gzip",
                    Some("deflate") => "h2/deflate",
                    Some("original") => "h2/保留原压缩",
                    Some("headers") => "h2/仅改头",
                    _ => "h2",
                }
            },
            raw.len(),
            rewritten_len
        ),
    );
    Ok(())
}

#[cfg(test)]
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut gzip = None;
    let mut wildcard = false;
    for value in headers.get_all(http::header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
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
                gzip = Some(gzip.unwrap_or(true) && allowed);
            } else if name == "*" {
                wildcard |= allowed;
            }
        }
    }
    gzip.unwrap_or(wildcard)
}

async fn encode_rewritten_response(
    headers: &mut HeaderMap,
    mut body: Vec<u8>,
    original: &[u8],
    upstream_encoding: &str,
    client_accept_encoding: Option<&str>,
    grpc: bool,
    body_changed: bool,
) -> Result<(Vec<u8>, Option<&'static str>), String> {
    let mut recoded = None;
    // gRPC 封包压缩已由 protobuf 路径处理，此处只更新整个 HTTP/2 正文长度。
    if !grpc {
        headers.remove(http::header::CONTENT_ENCODING);
        if !body_changed {
            // 只改响应头/状态、正文没动：保留源站原始字节与编码，
            // 重压会让 Content-Digest 与客户端缓存校验一起失真。
            body = original.to_vec();
            if !upstream_encoding.trim().is_empty() {
                if let Ok(value) = HeaderValue::from_str(upstream_encoding) {
                    headers.insert(http::header::CONTENT_ENCODING, value);
                }
            }
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string())
                    .map_err(|e| format!("h2 改写后 Content-Length 非法: {e}"))?,
            );
            return Ok((body, Some("headers")));
        }
        if !body.is_empty() {
            match super::http1::choose_reencode(upstream_encoding, client_accept_encoding) {
                Some("identity") => {}
                Some(target @ ("gzip" | "deflate")) => {
                    let src = body.clone();
                    let joined = tokio::task::spawn_blocking(move || {
                        if target == "gzip" {
                            super::http1::gzip_encode(&src)
                        } else {
                            super::http1::deflate_encode(&src)
                        }
                    })
                    .await;
                    match joined {
                        Ok(Ok(encoded)) => {
                            body = encoded;
                            headers.insert(
                                http::header::CONTENT_ENCODING,
                                HeaderValue::from_static(if target == "gzip" {
                                    "gzip"
                                } else {
                                    "deflate"
                                }),
                            );
                            recoded = Some(target);
                        }
                        _ => {
                            // 重压失败：原样回源站压缩字节，不能把 identity 发给
                            // 明确拒绝明文的客户端。
                            body = original.to_vec();
                            if !upstream_encoding.trim().is_empty() {
                                if let Ok(value) = HeaderValue::from_str(upstream_encoding) {
                                    headers.insert(http::header::CONTENT_ENCODING, value);
                                }
                            }
                            recoded = Some("original");
                        }
                    }
                }
                _ => {
                    // 客户端既不接受源站编码、也不接受可重压的编码，且拒绝 identity：
                    // 保留源站原始压缩响应，避免发出客户端声明拒绝的明文。
                    body = original.to_vec();
                    if !upstream_encoding.trim().is_empty() {
                        if let Ok(value) = HeaderValue::from_str(upstream_encoding) {
                            headers.insert(http::header::CONTENT_ENCODING, value);
                        }
                    }
                    recoded = Some("original");
                }
            }
        }
    }
    headers.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string())
            .map_err(|e| format!("h2 改写后 Content-Length 非法: {e}"))?,
    );
    Ok((body, recoded))
}

/// 一条流改写期间最坏占用三份正文缓冲（原文、解压结果、改写结果）。
/// 已知未压缩长度时按实际长度的三倍预留，允许更多小响应并行；
/// 压缩响应/未知长度按 `body_limit` 的三倍预留，避免解压膨胀突破预算。
fn rewrite_reservation(content_length: Option<usize>, encoding: &str, limit: usize) -> usize {
    let full = limit.saturating_mul(super::REWRITE_BUFFER_COPIES);
    let identity = encoding.trim().is_empty() || encoding.trim().eq_ignore_ascii_case("identity");
    if identity {
        content_length
            .filter(|n| *n > 0)
            .map(|n| n.saturating_mul(super::REWRITE_BUFFER_COPIES).min(full))
            .unwrap_or(full)
    } else {
        full
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn response_head(status: http::StatusCode, headers: &HeaderMap) -> Result<Response<()>, String> {
    // RFC 9110：204/304 不得带正文，长度/分块/编码头必须一并去掉，
    // 否则客户端会等一个永远不会来的正文（或把下一帧当正文）。
    let bodyless = super::h1_bodyless(status.as_u16());
    let mut builder = Response::builder().status(status).version(Version::HTTP_2);
    for (name, value) in headers.iter() {
        if is_hop_by_hop(name.as_str()) {
            continue;
        }
        if bodyless
            && (name.as_str().eq_ignore_ascii_case("content-length")
                || name.as_str().eq_ignore_ascii_case("transfer-encoding")
                || name.as_str().eq_ignore_ascii_case("content-encoding")
                || name.as_str().eq_ignore_ascii_case("content-digest")
                || name.as_str().eq_ignore_ascii_case("digest")
                || name.as_str().eq_ignore_ascii_case("content-md5"))
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(())
        .map_err(|e| format!("h2 客户端响应构造失败: {}", e))
}

fn header_values(headers: &HeaderMap) -> super::http1::Headers {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect()
}

/// 正文不进脚本的旁路分支（解压超限 / 无法解码 / 改写超限 / gRPC 失败 / 预算不足）
/// 仍要跑「只改头」脚本：它不看正文，跳过会让整条规则在这些响应上失效。
async fn headers_only_scripts(
    state: &std::sync::Arc<super::MitmState>,
    scripts_for_url: bool,
    script_url: &str,
    req: &RequestHead,
    status: http::StatusCode,
    headers: &HeaderMap,
    request_body: Option<&[u8]>,
) -> (HeaderMap, http::StatusCode, bool) {
    if !scripts_for_url {
        return (headers.clone(), status, false);
    }
    let mut hs = header_values(headers);
    let outcome = state
        .run_response_header_scripts(
            script_url,
            &req.method,
            status.as_u16(),
            &mut hs,
            req,
            request_body,
        )
        .await;
    if outcome.aborted() {
        return (header_map(hs), status, true);
    }
    // 直通/二进制分支也必须应用脚本的合法状态码，否则头改了、状态码还是源站的。
    let applied = outcome
        .status()
        .and_then(|s| http::StatusCode::from_u16(s).ok())
        .filter(|s| (200..=599).contains(&s.as_u16()))
        .unwrap_or(status);
    (header_map(hs), applied, false)
}

fn header_map(headers: super::http1::Headers) -> HeaderMap {
    let mut result = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            result.append(name, value);
        }
    }
    result
}

async fn send_buffered(
    send: &mut SendStream<Bytes>,
    data: Bytes,
    trailers: Option<HeaderMap>,
) -> Result<(), String> {
    send_chunked(send, data).await?;
    if let Some(trailers) = trailers {
        send.send_trailers(trailers)
            .map_err(|e| format!("h2 响应 trailers 发送失败: {}", e))?;
    } else {
        send.send_data(Bytes::new(), true)
            .map_err(|e| format!("h2 响应体结束失败: {}", e))?;
    }
    Ok(())
}

async fn stream_response_body(
    mut body: RecvStream,
    send: &mut SendStream<Bytes>,
) -> Result<(), String> {
    loop {
        let next = tokio::select! {
            reset = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
                match reset {
                    Ok(reason) => logging::info(
                        "mitm",
                        format!("客户端取消 h2 响应流，停止读取上游并释放流（reason={:?}）", reason),
                    ),
                    Err(e) => logging::info(
                        "mitm",
                        format!("客户端断开 h2 响应连接，停止读取上游并释放流: {}", e),
                    ),
                }
                // 响应头已发出后，poll_reset 是唯一还能观察下游 CANCEL 的入口。
                // 直接返回让 RecvStream/lease 一起释放；若上传任务仍在跑，
                // handle_stream 会在 copy_response 返回后立即 abort。
                return Ok(());
            }
            chunk = body.data() => chunk,
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|e| format!("{}h2 响应体读取失败: {}", UPSTREAM_ERROR, e))?;
        let len = chunk.len();
        send_chunked(send, chunk).await?;
        body.flow_control()
            .release_capacity(len)
            .map_err(|e| format!("{}h2 响应体流控失败: {}", UPSTREAM_ERROR, e))?;
    }
    let trailers = tokio::select! {
        reset = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
            match reset {
                Ok(reason) => logging::info(
                    "mitm",
                    format!("客户端在 h2 响应 trailers 前取消，停止读取上游（reason={:?}）", reason),
                ),
                Err(e) => logging::info(
                    "mitm",
                    format!("客户端在 h2 响应 trailers 前断开连接: {}", e),
                ),
            }
            return Ok(());
        }
        trailers = body.trailers() => trailers,
    };
    let trailers =
        trailers.map_err(|e| format!("{}h2 响应 trailers 读取失败: {}", UPSTREAM_ERROR, e))?;
    send_buffered(send, Bytes::new(), trailers).await
}

async fn drain(mut body: RecvStream) {
    while let Some(Ok(chunk)) = body.data().await {
        let len = chunk.len();
        let _ = body.flow_control().release_capacity(len);
    }
}

/// 应用最终状态码后统一决定组帧。
/// 204/205/304 与 HEAD 一律不带正文：已收的字节丢弃、未读完的上游数据排空，
/// 下游立即 END_STREAM。否则「直通 + 只改头脚本把状态改成 204」会发出
/// 204 + Content-Length: 3 + 3 字节正文，客户端按 RFC 解析即错位。
/// gRPC 响应逐帧改写：每凑够一条完整消息（flags + u32 长度 + 正文）就改写并下发，
/// 不等 END_STREAM。超限/无法改写的帧原样发送，之后全程透传，避免破坏帧边界。
async fn stream_grpc_frames(
    responder: &mut Responder,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    mut body: RecvStream,
    body_rules: &[&RewriteRule],
    limit: usize,
    grpc_encoding: &str,
    budget: &std::sync::Arc<super::RewriteBudget>,
) -> Result<(), String> {
    let mut send = responder.send(response_head(status, headers)?, false)?;
    let mut pending: Vec<u8> = Vec::new();
    let mut give_up = false;
    // 超限消息按帧头声明长度流式透传时，剩余还要发多少字节。
    // 消费完整帧后必须恢复逐帧解析：一条大消息不能让后续小消息也失去改写。
    let mut skip_remaining = 0usize;
    let mut rewritten_any = false;
    loop {
        let next = tokio::select! {
            reset = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
                match reset {
                    Ok(reason) => logging::info(
                        "mitm",
                        format!("客户端取消 h2 gRPC 响应流，停止读取上游（reason={:?}）", reason),
                    ),
                    Err(e) => logging::info(
                        "mitm",
                        format!("客户端断开 h2 gRPC 响应连接，停止读取上游: {}", e),
                    ),
                }
                // gRPC 也是响应头先发、正文逐帧转发；同样要在发送侧监听
                // RST_STREAM。返回后 body 与流租约一起释放，上传任务由调用方 abort。
                return Ok(());
            }
            chunk = body.data() => chunk,
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk =
            chunk.map_err(|e| format!("{}h2 gRPC 响应体读取失败: {}", UPSTREAM_ERROR, e))?;
        let len = chunk.len();
        pending.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(len)
            .map_err(|e| format!("{}h2 gRPC 响应体流控失败: {}", UPSTREAM_ERROR, e))?;
        if skip_remaining > 0 {
            let take = skip_remaining.min(pending.len());
            let bytes: Vec<u8> = pending.drain(..take).collect();
            send_chunked(&mut send, Bytes::from(bytes)).await?;
            skip_remaining -= take;
            if skip_remaining > 0 {
                continue;
            }
        }
        if give_up {
            send_chunked(&mut send, Bytes::from(std::mem::take(&mut pending))).await?;
            continue;
        }
        loop {
            if pending.len() < 5 {
                break;
            }
            let declared =
                u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize;
            let Some(total) = 5usize.checked_add(declared) else {
                give_up = true;
                break;
            };
            if total > limit {
                // 单条消息超过可改写上限：按帧头声明的长度把这一条整体透传，
                // 不攒进内存、也不放弃后续帧；消费完恢复改写。
                let take = total.min(pending.len());
                let bytes: Vec<u8> = pending.drain(..take).collect();
                send_chunked(&mut send, Bytes::from(bytes)).await?;
                skip_remaining = total - take;
                if skip_remaining > 0 {
                    break;
                }
                continue;
            }
            if pending.len() < total {
                break;
            }
            let frame: Vec<u8> = pending.drain(..total).collect();
            // 逐帧申请、发完即释放：长流不再从开始到结束占着整份额度，
            // 普通请求不会因为两条 gRPC 长流而拿不到预算被原样放行。
            let need = frame.len().saturating_mul(super::REWRITE_BUFFER_COPIES);
            let permit = if need == 0 {
                None
            } else {
                budget.try_acquire(need)
            };
            let rewritten = if need > 0 && permit.is_none() {
                // 预算被其他流占满：这一帧原样发，不能为了改写把流卡住。
                None
            } else {
                super::grpc::rewrite_grpc_body(&frame, body_rules, limit, grpc_encoding)
            };
            drop(permit);
            match rewritten {
                Some((out, changed)) => {
                    rewritten_any |= changed;
                    send_chunked(&mut send, Bytes::from(out)).await?
                }
                None => {
                    // 单帧改写失败或预算不足：原样发出这一帧，后续继续按帧处理。
                    send_chunked(&mut send, Bytes::from(frame)).await?;
                }
            }
        }
        if pending.len() > limit {
            // 帧头声明的长度不超过上限却始终凑不齐，说明流已错位：
            // 整体透传并放弃改写，绝不让 pending 无界增长。
            give_up = true;
            send_chunked(&mut send, Bytes::from(std::mem::take(&mut pending))).await?;
        }
    }
    if !pending.is_empty() {
        send_chunked(&mut send, Bytes::from(std::mem::take(&mut pending))).await?;
    }
    let trailers = tokio::select! {
        reset = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
            match reset {
                Ok(reason) => logging::info(
                    "mitm",
                    format!("客户端在 h2 gRPC trailers 前取消（reason={:?}）", reason),
                ),
                Err(e) => logging::info(
                    "mitm",
                    format!("客户端在 h2 gRPC trailers 前断开连接: {}", e),
                ),
            }
            return Ok(());
        }
        trailers = body.trailers() => trailers,
    };
    let mut trailers =
        trailers.map_err(|e| format!("{}h2 响应 trailers 读取失败: {}", UPSTREAM_ERROR, e))?;
    if rewritten_any {
        // 帧内容已被替换：尾部摘要描述的是改写前的字节，必须移除；
        // grpc-status / grpc-message 等业务字段原样保留。
        if let Some(t) = trailers.as_mut() {
            for name in ["content-digest", "digest", "content-md5"] {
                t.remove(name);
            }
        }
    }
    if let Some(trailers) = trailers {
        send.send_trailers(trailers)
            .map_err(|e| format!("{}h2 gRPC trailers 发送失败: {}", UPSTREAM_ERROR, e))?;
    } else {
        send.send_data(Bytes::new(), true)
            .map_err(|e| format!("{}h2 gRPC 响应结束失败: {}", UPSTREAM_ERROR, e))?;
    }
    Ok(())
}

async fn send_final(
    responder: &mut Responder,
    status: http::StatusCode,
    headers: &HeaderMap,
    is_head: bool,
    buffered: Option<Bytes>,
    body: Option<RecvStream>,
    trailers: Option<HeaderMap>,
) -> Result<(), String> {
    let head = response_head(status, headers)?;
    if is_head || super::h1_bodyless(status.as_u16()) {
        // 204/304/HEAD 的最终响应头就是终点：先结束下游流，再后台限时排空
        // 上游。源站持续推送时，客户端不必等到源站结束才拿到 204。
        responder.send(head, true)?;
        if let Some(body) = body {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), drain(body)).await;
            });
        }
        return Ok(());
    }
    let mut send = responder.send(head, false)?;
    match body {
        Some(body) => {
            if let Some(buffered) = buffered {
                if !buffered.is_empty() {
                    send_chunked(&mut send, buffered).await?;
                }
            }
            stream_response_body(body, &mut send).await
        }
        None => send_buffered(&mut send, buffered.unwrap_or_default(), trailers).await,
    }
}

fn send_terminal(
    responder: &mut Responder,
    term: &super::Terminal,
    plan: &super::LoonRequestPlan<'_>,
    req: &RequestHead,
    mock_base_dir: &str,
) -> Result<(), String> {
    if matches!(term, super::Terminal::Reject(super::RejectKind::Drop)) {
        // Loon reject 只关闭当前 h2 流。
        responder.reset(h2::Reason::CANCEL);
        return Ok(());
    }
    let (status, _, headers, body) =
        super::terminal_response(term, plan, req, false, mock_base_dir);
    let status = http::StatusCode::from_u16(status).map_err(|e| e.to_string())?;
    let bodyless = req.method == "HEAD" || matches!(status.as_u16(), 204 | 205 | 304);
    let mut headers = header_map(headers);
    if matches!(status.as_u16(), 204 | 205 | 304) {
        headers.remove("content-length");
    }
    let response = response_head(status, &headers)?;
    let body = if bodyless { Vec::new() } else { body };
    let mut send = responder.send(response, body.is_empty())?;
    if !body.is_empty() {
        send.send_data(Bytes::from(body), true)
            .map_err(|e| format!("h2 本地响应体发送失败: {}", e))?;
    }
    Ok(())
}

/// Return the complete body, or a bounded prefix with the first frame that exceeded the cap.
async fn read_h2_request_prefix(
    body: &mut RecvStream,
    limit: usize,
) -> Result<(Vec<u8>, Option<Bytes>), String> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("h2 请求体读取失败: {}", e))?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|e| format!("h2 请求体流控失败: {}", e))?;
        if chunk.len() > limit.saturating_sub(out.len()) {
            return Ok((out, Some(chunk)));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, None))
}

/// 带截止时间的预读：双向流客户端发完一段就等回包，不能无限等正文收齐。
/// 超时返回已读到的字节与 `complete=false`，调用方把前缀转给流式转发任务，
/// 依赖完整正文的规则按「未收齐」跳过。取消点只落在 `data()`，不会丢掉已读块。
async fn read_h2_request_prefix_until(
    body: &mut RecvStream,
    limit: usize,
    wait: Duration,
) -> Result<(Vec<u8>, Option<Bytes>, bool), String> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut out = Vec::new();
    loop {
        let chunk = match tokio::time::timeout_at(deadline, body.data()).await {
            Err(_) => return Ok((out, None, false)),
            Ok(None) => return Ok((out, None, true)),
            Ok(Some(Ok(chunk))) => chunk,
            Ok(Some(Err(e))) => return Err(format!("h2 请求体读取失败: {}", e)),
        };
        if chunk.len() > limit.saturating_sub(out.len()) {
            // 这块数据不再进入预读缓冲，转交流式转发，容量只需归还一次：
            // 重复归还会让 h2 报 release capacity too big，不归还则客户端上传窗口卡死。
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(|e| format!("h2 请求体流控失败: {}", e))?;
            return Ok((out, Some(chunk), false));
        }
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|e| format!("h2 请求体流控失败: {}", e))?;
        out.extend_from_slice(&chunk);
    }
}

fn send_grpc_reject(responder: &mut Responder) -> Result<(), String> {
    let response = Response::builder()
        .status(200)
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("cache-control", "no-store")
        .body(())
        .map_err(|e| format!("h2 gRPC 拒绝头构造失败: {}", e))?;
    let mut send = responder.send(response, false)?;
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("7"));
    trailers.insert(
        "grpc-message",
        HeaderValue::from_static("blocked by NamuDNS"),
    );
    send.send_trailers(trailers)
        .map_err(|e| format!("h2 gRPC trailers 发送失败: {}", e))?;
    Ok(())
}

/// gRPC-Web 拒绝：HTTP 200 + 正文里的 trailer 帧（0x80 + 长度 + 文本尾字段），
/// web-text 再整体 base64。客户端按同一套 gRPC-Web 语义解析，不会当成坏帧。
fn send_grpc_web_reject(
    responder: &mut Responder,
    kind: super::grpc::GrpcKind,
) -> Result<(), String> {
    let text = kind == super::grpc::GrpcKind::WebText;
    let trailers = b"grpc-status: 7\r\ngrpc-message: blocked by NamuDNS\r\n";
    let mut framed = Vec::with_capacity(trailers.len() + 5);
    framed.push(0x80);
    framed.extend_from_slice(&(trailers.len() as u32).to_be_bytes());
    framed.extend_from_slice(trailers);
    let body = if text {
        super::http1::base64_encode(&framed)
    } else {
        framed
    };
    let ctype = if text {
        "application/grpc-web-text+proto"
    } else {
        "application/grpc-web+proto"
    };
    let response = Response::builder()
        .status(200)
        .version(Version::HTTP_2)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .header("content-length", body.len().to_string())
        .body(())
        .map_err(|e| format!("h2 gRPC-Web 拒绝头构造失败: {}", e))?;
    let mut send = responder.send(response, true)?;
    if !body.is_empty() {
        send.send_data(Bytes::from(body), true)
            .map_err(|e| format!("h2 gRPC-Web 拒绝正文发送失败: {}", e))?;
    }
    Ok(())
}

fn send_http_reject(responder: &mut Responder, action: &RewriteAction) -> Result<(), String> {
    let (status, ctype, body): (u16, Option<&str>, &[u8]) = match action {
        RewriteAction::Reject => (204, None, &[]),
        RewriteAction::Reject200 => (200, None, &[]),
        RewriteAction::RejectTinyGif => (200, Some("image/gif"), super::http1::TINY_GIF),
        _ => (204, None, &[]),
    };
    let mut builder = Response::builder()
        .status(status)
        .version(Version::HTTP_2)
        .header("cache-control", "no-store");
    if let Some(ct) = ctype {
        builder = builder.header("content-type", ct);
    }
    if !body.is_empty() {
        builder = builder.header("content-length", body.len().to_string());
    }
    let response = builder
        .body(())
        .map_err(|e| format!("h2 拒绝头构造失败: {}", e))?;
    let end = body.is_empty();
    let mut send = responder.send(response, end)?;
    if !end {
        send.send_data(Bytes::copy_from_slice(body), true)
            .map_err(|e| format!("h2 拒绝体发送失败: {}", e))?;
    }
    Ok(())
}

/// 脚本本地响应的正文：必须走原始字节。`msg.body` 是 lossy 文本镜像，
/// 非 UTF-8 字节会变成 U+FFFD（实测 4 字节变 8 字节）；HEAD/204/205/304 无正文。
fn script_local_body(msg: &ScriptMessage, status: u16, is_head: bool) -> Vec<u8> {
    if is_head || matches!(status, 204 | 205 | 304) {
        Vec::new()
    } else {
        msg.body_bytes().to_vec()
    }
}

async fn send_script_h2(
    responder: &mut Responder,
    msg: &ScriptMessage,
    is_head: bool,
) -> Result<(), String> {
    let status = super::script_final_status(msg.status).unwrap_or(200);
    let body = script_local_body(msg, status, is_head);
    let mut headers = HeaderMap::new();
    for (name, value) in &msg.headers {
        let Ok(n) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        if is_hop_by_hop(n.as_str()) {
            continue;
        }
        let Ok(v) = HeaderValue::from_str(value) else {
            continue;
        };
        headers.append(n, v);
    }
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    let bodyless = is_head || matches!(status, 204 | 205 | 304);
    if bodyless {
        // 本地 204/304 也不允许脚本夹带旧正文摘要。
        for name in ["content-length", "content-digest", "digest", "content-md5"] {
            headers.remove(name);
        }
    } else {
        headers.insert(
            "content-length",
            HeaderValue::from_str(&body.len().to_string()).map_err(|e| e.to_string())?,
        );
    }
    let mut builder = Response::builder().status(status).version(Version::HTTP_2);
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    let response = builder
        .body(())
        .map_err(|e| format!("h2 脚本响应头构造失败: {}", e))?;
    let end = body.is_empty();
    let mut send = responder.send(response, end)?;
    if !end {
        send_chunked(&mut send, Bytes::from(body)).await?;
        send.send_data(Bytes::new(), true)
            .map_err(|e| format!("h2 脚本响应体结束失败: {}", e))?;
    }
    Ok(())
}

fn send_status(responder: &mut Responder, status: u16) -> Result<(), String> {
    let response = Response::builder()
        .status(status)
        .version(Version::HTTP_2)
        .body(())
        .map_err(|e| format!("h2 状态响应构造失败: {}", e))?;
    responder.send(response, true)?;
    Ok(())
}

fn http1_redact(path: &str) -> String {
    super::http1::redact_path(path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn script_local_body_preserves_non_utf8_bytes() {
        let mut msg = super::ScriptMessage {
            status: 200,
            ..Default::default()
        };
        msg.set_body_bytes(vec![0xff, 0x00, 0xfe, 0x01]);
        let body = super::script_local_body(&msg, 200, false);
        assert_eq!(
            body,
            vec![0xff, 0x00, 0xfe, 0x01],
            "H2 不能把二进制替换成 U+FFFD"
        );
        assert_eq!(super::script_local_body(&msg, 204, false), Vec::<u8>::new());
        assert_eq!(super::script_local_body(&msg, 200, true), Vec::<u8>::new());
    }

    use super::*;

    /// 客户端 RST 后再发响应头会得到 unexpected frame type，属弃流不是协议错。
    #[test]
    fn gzip_accept_encoding_respects_explicit_refusal() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_gzip(&headers));
        headers.append(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, *;q=0.4"),
        );
        assert!(accepts_gzip(&headers));
        headers.append(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("GZip; q=0"),
        );
        assert!(!accepts_gzip(&headers));
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.5"),
        );
        assert!(accepts_gzip(&headers));
    }

    #[tokio::test]
    async fn rewritten_compressed_http_body_matches_its_headers() {
        let original = b"rewritten JSON test".repeat(12000);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("deflate"),
        );
        let (wire, recoded) = encode_rewritten_response(
            &mut headers,
            original.clone(),
            &original,
            "deflate",
            Some("gzip"),
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(recoded, Some("gzip"));
        assert_eq!(headers[http::header::CONTENT_ENCODING], "gzip");
        assert_eq!(
            headers[http::header::CONTENT_LENGTH],
            wire.len().to_string()
        );
        assert!(wire.len() < original.len());
        assert_eq!(
            super::super::http1::decode_content(&wire, "gzip").unwrap(),
            original
        );

        let (plain, recoded) = encode_rewritten_response(
            &mut headers,
            original.clone(),
            &original,
            "gzip",
            Some("identity"),
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(recoded, None);
        assert!(!headers.contains_key(http::header::CONTENT_ENCODING));
        assert_eq!(
            headers[http::header::CONTENT_LENGTH],
            plain.len().to_string()
        );
        assert_eq!(plain, original);
    }

    #[tokio::test]
    async fn rewritten_grpc_keeps_its_existing_encoding() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-encoding", HeaderValue::from_static("gzip"));
        let frame = vec![1, 0, 0, 0, 1, 5];
        let (body, recoded) = encode_rewritten_response(
            &mut headers,
            frame.clone(),
            &frame,
            "",
            Some("gzip"),
            true,
            true,
        )
        .await
        .unwrap();
        assert_eq!(body, frame);
        assert_eq!(recoded, None);
        assert_eq!(headers["grpc-encoding"], "gzip");
        assert!(!headers.contains_key(http::header::CONTENT_ENCODING));
        assert_eq!(headers[http::header::CONTENT_LENGTH], "6");
    }

    #[tokio::test]
    async fn truncated_compressed_body_gets_matching_headers() {
        let body = b"splash payload".repeat(4096);
        let compressed = super::super::http1::gzip_encode(&body).unwrap();
        let plain =
            match super::super::http1::decode_content_capped(&compressed, "gzip", 8192).unwrap() {
                super::super::http1::CappedContent::Truncated(p) => p,
                other => panic!("应识别为截断: {:?}", other),
            };
        assert_eq!(plain, body[..8192]);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_static("999999"),
        );
        let (wire, _) = encode_rewritten_response(
            &mut headers,
            plain.clone(),
            &plain,
            "gzip",
            Some("identity"),
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(wire, plain);
        assert!(!headers.contains_key(http::header::CONTENT_ENCODING));
        assert_eq!(headers[http::header::CONTENT_LENGTH], "8192");
    }

    #[test]
    fn client_cancel_classification() {
        for m in [
            "h2 响应头发送失败: user error: unexpected frame type",
            "h2 响应体结束失败: broken pipe",
            "peer closed connection without sending TLS close_notify",
        ] {
            assert!(is_client_cancel(m), "应判为客户端取消: {}", m);
        }
        for m in [
            "h2 上游连接失败（已重试 1 次）: 连接超时",
            "h2 响应体读取失败: invalid frame",
            // 上游连接被重置：底层错误串和客户端弃流一模一样，必须靠来源标记区分。
            "upstream/h2 响应体读取失败: connection reset by peer",
            "upstream/h2 响应 trailers 读取失败: unexpected eof",
            // 等响应头阶段的上游错误（R9）：不标来源会被误记成客户端弃流。
            "upstream/h2 上游响应失败: unexpected eof",
            "upstream/h2 上游响应超时",
        ] {
            assert!(!is_client_cancel(m), "不应判为取消: {}", m);
        }
    }

    fn grpc_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
        h
    }

    #[test]
    fn upload_reset_is_stream_scoped_not_fatal() {
        let stream_error = ::h2::Error::from(::h2::Reason::CANCEL);
        assert!(
            matches!(
                classify_upload_error(stream_error, "test"),
                ForwardBodyError::Stream(_)
            ),
            "RST_STREAM/CANCEL 只能结束当前流，不能淘汰共享连接"
        );
        // 连接级 io 错误没有公开构造器；分类分支本身保持 reset 之外的错误为 Fatal。
    }

    #[test]
    fn detects_grpc_content_type() {
        assert!(is_grpc(&grpc_headers()));
        let mut h = HeaderMap::new();
        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc+proto"),
        );
        assert!(is_grpc(&h));
        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(!is_grpc(&h));
    }

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        assert!(is_hop_by_hop("Connection"));
        assert!(is_hop_by_hop("Transfer-Encoding"));
        assert!(!is_hop_by_hop("content-type"));
        assert!(!is_hop_by_hop("te"));
    }

    #[test]
    fn te_header_only_keeps_trailers() {
        let mut h = HeaderMap::new();
        h.insert("te", HeaderValue::from_static("gzip"));
        sanitize_te(&mut h);
        assert!(h.get("te").is_none());

        h.insert("te", HeaderValue::from_static("gzip, trailers"));
        sanitize_te(&mut h);
        assert_eq!(h.get("te").unwrap(), "trailers");

        h.insert("te", HeaderValue::from_static("Trailers"));
        sanitize_te(&mut h);
        assert_eq!(h.get("te").unwrap(), "trailers");
    }

    #[test]
    fn h2_stale_dial_result_is_rejected() {
        assert!(slot_accepts(Some("node-a"), 7, "node-a", 7));
        assert!(
            !slot_accepts(Some("node-a"), 7, "node-b", 7),
            "切节点后旧结果必须丢弃"
        );
        assert!(
            !slot_accepts(Some("node-a"), 7, "node-a", 8),
            "新一轮建连后旧结果必须丢弃"
        );
        assert!(!slot_accepts(None, 0, "node-a", 1));
    }
}
