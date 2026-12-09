//! MITM 上游连接池（灰度，默认关闭）。
//!
//! h1：每条池化连接是独占租约，借用期间不能被第二个请求复用；响应完整读完后
//! 才按 keep-alive 条件放回。连接键包含 host/port/scheme/ALPN/SNI/insecure 与
//! 已解析的 target/action，避免配置热更后把请求复用到错误的线路。
//!
//! h2：同键连接可被多条下游流共享；容量由对端 SETTINGS_MAX_CONCURRENT_STREAMS
//! 决定（见 `h2.rs` 的池化入口），GOAWAY/发送失败时立即从池中摘除。
//! 只有显式打开 `mitm.poolEnabled` 才启用，关闭时行为与 2.9 之前一致。

use crate::config::Target;
use crate::engine::Action;
use crate::mitm::http1::Buffered;
use crate::outbound::BoxStream;
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_H1_IDLE: usize = 64;
/// h2 全池条目上限：单键 4 条只限同域，跨域仍可能累积；全池按最旧空闲淘汰。
const MAX_H2_IDLE: usize = 128;
/// 同一条刚建连的 h2 连接只共享这一段等待窗口。
const H2_INITIAL_CAPACITY_GRACE: Duration = Duration::from_millis(200);

/// 池键包含实际拨号配置的代际，防止相同 PROXY 或节点名称串用旧出口。
pub fn h1_key(
    host: &str,
    target: &Target,
    action: &Action,
    insecure: bool,
    route_generation: u64,
) -> String {
    let route = match action {
        Action::Direct => "direct".to_string(),
        Action::Proxy => "proxy".to_string(),
        Action::Block => "block".to_string(),
        Action::Node(n) => format!("node:{}", n),
        Action::Group(g) => format!("group:{}", g),
        Action::Missing(m) => format!("missing:{}", m),
    };
    format!(
        "h1|{}|{}|{}|{}|{}|{}|{}|{}",
        host.trim_end_matches('.').to_ascii_lowercase(),
        target.port,
        target.domain.as_deref().unwrap_or(""),
        target.ip,
        route,
        insecure,
        "https+http/1.1",
        route_generation,
    )
}

pub struct H1Conn {
    pub up: Buffered<BoxStream>,
    last_used: Instant,
    /// 已经确认关闭（读到 EOF / 复位 / 写失败）：绝不再放回池，也不参与复用。
    closed: bool,
    /// 建连时实际拨号到的叶子节点；回退说明与首选策略链分开保留。
    route_node: Option<String>,
    route_note: Option<String>,
}

impl H1Conn {
    pub fn new(up: Buffered<BoxStream>) -> Self {
        Self::new_with_route(up, None, None)
    }

    pub fn new_with_route(
        up: Buffered<BoxStream>,
        route_node: Option<String>,
        route_note: Option<String>,
    ) -> Self {
        Self {
            up,
            last_used: Instant::now(),
            closed: false,
            route_node,
            route_note,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// 交换失败后标记：这条 socket 已被对端关闭/复位，不能再当成可复用空闲连接。
    pub fn mark_closed(&mut self) {
        self.closed = true;
    }
}

/// h1 取连接失败的原因：区分「首连」「空闲过期」「并发抢占」，
/// 否则只看命中率无法判断该不该调大池容量或 idle。
#[derive(Clone, Copy)]
enum MissKind {
    New,
    Idle,
    Busy,
}

pub struct MitmPool {
    enabled: bool,
    idle_secs: u64,
    h1: Mutex<HashMap<String, Vec<H1Conn>>>,
    /// 已借出但尚未归还的 h1 租约数。列表为空并不等于「从没建过」：
    /// 连接被并发请求借走时列表也为空，没有这份计数会把 Busy 误记成 New。
    h1_in_use: Mutex<HashMap<String, usize>>,
    h2: Mutex<HashMap<String, Vec<Arc<H2Entry>>>>,
    stats: Option<Arc<crate::stats::Stats>>,
}

impl MitmPool {
    pub fn new(enabled: bool, idle_secs: u64, stats: Option<Arc<crate::stats::Stats>>) -> Self {
        Self {
            enabled,
            idle_secs: idle_secs.max(5),
            h1: Mutex::new(HashMap::new()),
            h1_in_use: Mutex::new(HashMap::new()),
            h2: Mutex::new(HashMap::new()),
            stats,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn idle(&self) -> Duration {
        Duration::from_secs(self.idle_secs)
    }

    /// 周期回收超过空闲期限的连接。
    ///
    /// 之前 h1 只在 `take_h1` 命中同键时才丢过期连接：某个键后面不再有请求，
    /// socket 就一直挂到空闲期之后（甚至到下次查池），h2 同理。这里按池全量扫，
    /// 有活跃流的 h2 条目不会被 `evict_if_expired` 判定为过期，保留。
    pub fn sweep_idle(&self) {
        if !self.enabled {
            return;
        }
        let idle = self.idle();
        let mut h1_evicted = 0usize;
        let mut h2_evicted = 0usize;
        let mut h2_idle_evicted = 0usize;
        {
            let mut g = self.h1.lock().unwrap_or_else(|p| p.into_inner());
            let in_use = self.h1_in_use.lock().unwrap_or_else(|p| p.into_inner());
            g.retain(|key, list| {
                let before = list.len();
                list.retain(|c| c.last_used.elapsed() <= idle);
                h1_evicted += before - list.len();
                // 借出期间列表为空但租约仍活着：保留 key，让后续查池继续
                // 归因为 Busy，而不是误删后变成 New。
                !list.is_empty() || in_use.get(key).copied().unwrap_or(0) > 0
            });
        }
        {
            let mut g = self.h2.lock().unwrap_or_else(|p| p.into_inner());
            g.retain(|_, list| {
                list.retain(|e| match e.evict_if_expired(idle) {
                    Some(reason) => {
                        h2_evicted += 1;
                        if matches!(reason, H2Eviction::Idle) {
                            h2_idle_evicted += 1;
                        }
                        false
                    }
                    None => true,
                });
                !list.is_empty()
            });
        }
        for _ in 0..h1_evicted {
            self.bump_evict();
        }
        for _ in 0..h2_evicted {
            self.bump_h2_evict();
        }
        if let Some(st) = &self.stats {
            for _ in 0..h2_idle_evicted {
                st.mitm_pool_h2_evict_idle.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 取一条可复用的 h1 连接；取不到返回 None，由调用方新建并走 miss 计数。
    pub fn take_h1(&self, key: &str) -> Option<H1Conn> {
        if !self.enabled {
            return None;
        }
        let mut g = self.h1.lock().unwrap_or_else(|p| p.into_inner());
        let in_use = self.h1_in_use.lock().unwrap_or_else(|p| p.into_inner());
        let Some(list) = g.get_mut(key) else {
            self.bump_miss(if in_use.get(key).copied().unwrap_or(0) > 0 {
                MissKind::Busy
            } else {
                MissKind::New
            });
            return None;
        };
        // 列表为空但 key 还在：连接已被并发请求取走，重新建连不可避免。
        if list.is_empty() {
            if in_use.get(key).copied().unwrap_or(0) > 0 {
                self.bump_miss(MissKind::Busy);
                return None;
            }
            g.remove(key);
            self.bump_miss(MissKind::New);
            return None;
        }
        while let Some(conn) = list.pop() {
            if conn.is_closed() {
                self.bump_evict();
                continue;
            }
            if conn.last_used.elapsed() <= self.idle() {
                if let Some(st) = &self.stats {
                    st.mitm_pool_h1_hit.fetch_add(1, Ordering::Relaxed);
                }
                return Some(conn);
            }
            self.bump_evict();
        }
        if in_use.get(key).copied().unwrap_or(0) > 0 {
            self.bump_miss(MissKind::Idle);
            return None;
        }
        g.remove(key);
        self.bump_miss(MissKind::Idle);
        None
    }

    fn begin_h1_use(&self, key: &str) {
        let mut g = self.h1_in_use.lock().unwrap_or_else(|p| p.into_inner());
        *g.entry(key.to_string()).or_insert(0) += 1;
    }

    fn end_h1_use(&self, key: &str) {
        let mut g = self.h1_in_use.lock().unwrap_or_else(|p| p.into_inner());
        let Some(count) = g.get_mut(key) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            g.remove(key);
        }
    }

    /// 完整消费响应后放回；调用方必须在确认可复用时才调用。
    pub fn release_h1(&self, key: String, mut conn: H1Conn) {
        if !self.enabled || conn.is_closed() {
            return;
        }
        conn.last_used = Instant::now();
        let mut g = self.h1.lock().unwrap_or_else(|p| p.into_inner());
        let exists = g.contains_key(&key);
        if g.len() >= MAX_H1_IDLE && !exists {
            if let Some(old) = g.keys().next().cloned() {
                g.remove(&old);
                self.bump_evict();
            }
        }
        let list = g.entry(key).or_default();
        if !list.is_empty() {
            list.clear();
            self.bump_evict();
        }
        if let Some(st) = &self.stats {
            st.mitm_pool_h1_reuse.fetch_add(1, Ordering::Relaxed);
        }
        list.push(conn);
    }

    fn bump_miss(&self, kind: MissKind) {
        let Some(st) = &self.stats else { return };
        st.mitm_pool_h1_miss.fetch_add(1, Ordering::Relaxed);
        match kind {
            MissKind::New => st.mitm_pool_h1_miss_new.fetch_add(1, Ordering::Relaxed),
            MissKind::Idle => st.mitm_pool_h1_miss_idle.fetch_add(1, Ordering::Relaxed),
            MissKind::Busy => st.mitm_pool_h1_miss_busy.fetch_add(1, Ordering::Relaxed),
        };
    }

    fn bump_evict(&self) {
        if let Some(st) = &self.stats {
            st.mitm_pool_h1_evict.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 热重载替换池时让旧池显式退场：空闲 h2 立即关闭，活跃 h2 退租后关闭。
    /// 只依赖当前池的 sweep 不会扫到旧池；旧池的驱动任务还持有条目 Arc，
    /// 不发关闭信号会一直挂到下游连接断开。
    pub fn retire_all(&self) {
        self.h1.lock().unwrap_or_else(|p| p.into_inner()).clear();
        let entries: Vec<Arc<H2Entry>> = self
            .h2
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain()
            .flat_map(|(_, list)| list)
            .collect();
        for entry in entries {
            entry.close_if_idle();
        }
    }
}

impl Drop for MitmPool {
    fn drop(&mut self) {
        self.retire_all();
    }
}

struct H2State {
    active: usize,
    closed: bool,
    /// 已从池中摘下、等活跃流退租后关闭；避免把正在服务的连接直接掐断。
    retire: bool,
    idle_since: Instant,
}

enum H2Eviction {
    Closed,
    Idle,
}

pub struct H2Entry {
    pub send: ::h2::client::SendRequest<Bytes>,
    /// 对端当前允许的并发流上限。h2 握手返回时对端 SETTINGS 往往还没到，
    /// 初始值按 1 保守处理；连接任务会把 `Connection::max_concurrent_send_streams`
    /// 的实时值写回来，避免按「无限」把短请求排到长流后面。0 是合法值：
    /// 对端明确关闭并发流后，本地不能把它抬成 1。
    max_streams: Arc<AtomicUsize>,
    opened_at: Instant,
    capacity_changed: Arc<tokio::sync::Notify>,
    /// 建连时实际拨到的叶子节点（池化后同一连接上的所有流共享）。
    route_node: Option<String>,
    state: Mutex<H2State>,
    /// 关闭信号：上游连接任务 select 它。只把条目从池里摘掉时，
    /// 本地连接槽还持有同一个 Arc，引用计数不会归零，连接会一直挂到下游断开；
    /// 有了这个信号，确认空闲的条目可以立刻关掉真正的上游连接。
    close: Arc<H2Close>,
}

/// 可重复读取的 H2 关闭通知。`Notify::notify_waiters()` 不保存许可：
/// 驱动任务还没执行到 `notified()` 时发出的关闭信号会直接丢掉。这里用
/// `AtomicBool` 记录状态，并用 `notify_one()` 保存一次许可，确保先关后等也能醒。
pub struct H2Close {
    closed: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl H2Close {
    fn new() -> Self {
        Self {
            closed: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub async fn wait(&self) {
        loop {
            if self.is_closed() {
                return;
            }
            self.notify.notified().await;
        }
    }
}

impl H2Entry {
    pub fn route_node(&self) -> Option<String> {
        self.route_node.clone()
    }

    pub fn new(send: ::h2::client::SendRequest<Bytes>, max_streams: usize) -> Self {
        Self::new_with_route(send, max_streams, None)
    }

    pub fn new_with_route(
        send: ::h2::client::SendRequest<Bytes>,
        max_streams: usize,
        route_node: Option<String>,
    ) -> Self {
        Self {
            send,
            max_streams: Arc::new(AtomicUsize::new(max_streams.max(1))),
            opened_at: Instant::now(),
            capacity_changed: Arc::new(tokio::sync::Notify::new()),
            route_node,
            state: Mutex::new(H2State {
                active: 0,
                closed: false,
                retire: false,
                idle_since: Instant::now(),
            }),
            close: Arc::new(H2Close::new()),
        }
    }

    /// 上游连接任务只持有容量与关闭句柄，不再持有整个 H2Entry。
    /// 否则驱动任务自己的 Arc 会让 `send` 永远活着，下游释放连接槽后
    /// `conn` future 也不会因引用归零而退出。
    pub fn close_signal(&self) -> Arc<H2Close> {
        self.close.clone()
    }

    pub fn capacity_handle(&self) -> Arc<AtomicUsize> {
        self.max_streams.clone()
    }

    pub fn capacity_changed(&self) -> Arc<tokio::sync::Notify> {
        self.capacity_changed.clone()
    }

    pub fn initial_capacity_deadline(&self) -> Option<Instant> {
        let deadline = self.opened_at + H2_INITIAL_CAPACITY_GRACE;
        if Instant::now() < deadline
            && self.max_streams.load(Ordering::Acquire) == 1
            && !self.is_closed()
        {
            Some(deadline)
        } else {
            None
        }
    }

    pub async fn wait_for_initial_capacity(&self, deadline: Instant) {
        let changed = self.capacity_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let still_full = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let limit = self.max_streams.load(Ordering::Acquire);
            !state.closed && !self.close.is_closed() && limit == 1 && state.active >= limit
        };
        if still_full {
            let _ = tokio::time::timeout_at(deadline.into(), changed).await;
        }
    }

    fn signal_close(&self) {
        self.close.close();
        self.capacity_changed.notify_waiters();
    }

    pub fn mark_closed(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).closed = true;
        self.signal_close();
    }

    pub fn is_closed(&self) -> bool {
        self.close.is_closed() || self.state.lock().unwrap_or_else(|p| p.into_inner()).closed
    }

    pub fn reserve_unbounded(self: &Arc<Self>) -> Option<H2Lease> {
        self.reserve_with_limit(usize::MAX)
    }

    pub fn reserve(self: &Arc<Self>) -> Option<H2Lease> {
        let limit = self.max_streams.load(Ordering::Relaxed);
        self.reserve_with_limit(limit)
    }

    /// 满流时在明确期限内等一个租约归还。只用于池化模式：非池化路径
    /// 仍由 h2 客户端自己排队，不能在这里无限占住请求。
    pub async fn reserve_wait(self: &Arc<Self>, timeout: Duration) -> Option<H2Lease> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(lease) = self.reserve() {
                return Some(lease);
            }
            if self.is_closed() || Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// 连接任务把对端最新的 SETTINGS_MAX_CONCURRENT_STREAMS 写回来。
    pub fn set_capacity(&self, limit: usize) {
        // 不能 `.max(1)`：对端 SETTINGS 明确给 0 时，抬成 1 会让同批
        // 请求绕过并发配额挤进这条连接。
        self.max_streams.store(limit, Ordering::Release);
        self.capacity_changed.notify_waiters();
    }

    fn reserve_with_limit(self: &Arc<Self>, limit: usize) -> Option<H2Lease> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || self.close.is_closed() || state.active >= limit {
            return None;
        }
        state.active += 1;
        Some(H2Lease {
            entry: self.clone(),
        })
    }

    fn evict_if_expired(&self, idle: Duration) -> Option<H2Eviction> {
        let eviction = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.closed || self.close.is_closed() {
                state.closed = true;
                Some(H2Eviction::Closed)
            } else if state.active == 0 && state.idle_since.elapsed() > idle {
                state.closed = true;
                Some(H2Eviction::Idle)
            } else {
                None
            }
        };
        // 确认空闲（active==0）才发关闭信号，不打断正在服务的流。
        if eviction.is_some() {
            self.signal_close();
        }
        eviction
    }

    fn eviction_priority(&self) -> (bool, Instant) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (state.active != 0 && !state.closed, state.idle_since)
    }

    fn close_if_idle(&self) {
        let close = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.retire = true;
            if state.active == 0 {
                state.closed = true;
                true
            } else {
                false
            }
        };
        if close {
            self.signal_close();
        }
    }
}

pub struct H2Lease {
    pub entry: Arc<H2Entry>,
}

impl H2Lease {
    pub fn send(&self) -> ::h2::client::SendRequest<Bytes> {
        self.entry.send.clone()
    }
}

impl Drop for H2Lease {
    fn drop(&mut self) {
        let close = {
            let mut state = self.entry.state.lock().unwrap_or_else(|p| p.into_inner());
            state.active -= 1;
            if state.active == 0 {
                state.idle_since = Instant::now();
                if state.retire && !state.closed {
                    state.closed = true;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if close {
            self.entry.signal_close();
        } else {
            self.entry.capacity_changed.notify_waiters();
        }
    }
}

impl Drop for H2Entry {
    fn drop(&mut self) {
        // 最后一个 Arc（池、连接槽、租约）都释放后，让驱动任务立即退出，
        // 不再等 conn future 因 send 句柄归零而自行结束。
        self.signal_close();
    }
}

impl MitmPool {
    /// 取一条有 SETTINGS 容量的 h2 连接；返回的 lease 在请求结束前持有流配额。
    pub fn take_h2(&self, key: &str) -> Option<H2Lease> {
        if !self.enabled {
            return None;
        }
        let mut g = self.h2.lock().unwrap_or_else(|p| p.into_inner());
        let Some(list) = g.get_mut(key) else {
            self.bump_h2_miss();
            return None;
        };
        // 不能只看列表尾：尾连接满了不代表同键前面的连接也满。全部扫一遍，
        // 满的连接留在池里继续服务已有流，只有真的没有一条能 reserve 才新建。
        let mut entries = std::mem::take(list);
        let mut kept = Vec::with_capacity(entries.len());
        let mut lease = None;
        for entry in entries.drain(..) {
            if let Some(reason) = entry.evict_if_expired(self.idle()) {
                self.bump_h2_evict();
                if matches!(reason, H2Eviction::Idle) {
                    if let Some(st) = &self.stats {
                        st.mitm_pool_h2_evict_idle.fetch_add(1, Ordering::Relaxed);
                    }
                }
                continue;
            }
            if lease.is_none() {
                if let Some(l) = entry.reserve() {
                    lease = Some(l);
                    kept.push(entry);
                    continue;
                }
            }
            kept.push(entry);
        }
        let empty = kept.is_empty();
        *list = kept;
        if empty {
            g.remove(key);
        }
        if let Some(lease) = lease {
            if let Some(st) = &self.stats {
                st.mitm_pool_h2_hit.fetch_add(1, Ordering::Relaxed);
            }
            return Some(lease);
        }
        self.bump_h2_miss();
        None
    }

    pub fn offer_h2(&self, key: String, entry: Arc<H2Entry>) {
        if !self.enabled {
            return;
        }
        let mut g = self.h2.lock().unwrap_or_else(|p| p.into_inner());
        // 全池上限：优先摘除空闲连接。满载只能摘除活跃条目时保留它的本地复用能力。
        while h2_total(&g) >= MAX_H2_IDLE {
            if !evict_oldest_h2(&mut g, self.stats.as_ref()) {
                return;
            }
        }
        let list = g.entry(key).or_default();
        if list.len() >= 4 {
            if let Some((idx, _)) = list
                .iter()
                .enumerate()
                .min_by_key(|(_, item)| item.eviction_priority())
            {
                let removed = list.remove(idx);
                // 同键淘汰也必须发关闭信号：只摘池引用不会让连接任务退出，
                // 空闲连接会一直挂到下游断开。活跃连接由 lease drop 退租后关闭。
                removed.close_if_idle();
                self.bump_h2_evict();
            }
        }
        if let Some(st) = &self.stats {
            st.mitm_pool_h2_reuse.fetch_add(1, Ordering::Relaxed);
        }
        list.push(entry);
    }

    pub fn evict_h2(&self, entry: &Arc<H2Entry>) {
        entry.mark_closed();
        if !self.enabled {
            return;
        }
        let mut pool = self.h2.lock().unwrap_or_else(|p| p.into_inner());
        let mut removed = false;
        pool.retain(|_, list| {
            let len = list.len();
            list.retain(|candidate| !Arc::ptr_eq(candidate, entry));
            removed |= list.len() != len;
            !list.is_empty()
        });
        if removed {
            self.bump_h2_evict();
        }
    }

    fn bump_h2_miss(&self) {
        if let Some(st) = &self.stats {
            st.mitm_pool_h2_miss.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn bump_h2_evict(&self) {
        if let Some(st) = &self.stats {
            st.mitm_pool_h2_evict.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn h2_total(g: &HashMap<String, Vec<Arc<H2Entry>>>) -> usize {
    g.values().map(Vec::len).sum()
}

/// 跨键压力下优先摘除空闲条目，繁忙时只摘共享池中的引用。
fn evict_oldest_h2(
    pool: &mut HashMap<String, Vec<Arc<H2Entry>>>,
    stats: Option<&Arc<crate::stats::Stats>>,
) -> bool {
    let Some((key, idx, _)) = pool
        .iter()
        .flat_map(|(key, entries)| {
            entries
                .iter()
                .enumerate()
                .map(move |(idx, entry)| (key, idx, entry))
        })
        .min_by_key(|(_, _, entry)| entry.eviction_priority())
    else {
        return false;
    };
    let key = key.clone();
    let entries = pool.get_mut(&key).expect("h2 池在同一把锁下选中条目");
    entries.remove(idx).close_if_idle();
    if entries.is_empty() {
        pool.remove(&key);
    }
    if let Some(st) = stats {
        st.mitm_pool_h2_evict.fetch_add(1, Ordering::Relaxed);
    }
    true
}

pub fn h2_key(
    host: &str,
    target: &Target,
    action: &Action,
    insecure: bool,
    route_generation: u64,
) -> String {
    h1_key(host, target, action, insecure, route_generation)
        .replacen("h1|", "h2|", 1)
        .replace("https+http/1.1", "https+h2")
}

/// 独占 h1 租约：Drop 时把完整消费且声明可复用的连接放回池。
pub struct H1Lease {
    pool: Arc<MitmPool>,
    key: String,
    up: Option<H1Conn>,
    reusable: bool,
}

impl H1Lease {
    pub fn new(pool: Arc<MitmPool>, key: String, conn: H1Conn) -> Self {
        pool.begin_h1_use(&key);
        Self {
            pool,
            key,
            up: Some(conn),
            reusable: false,
        }
    }

    pub fn up(&mut self) -> &mut Buffered<BoxStream> {
        &mut self.up.as_mut().expect("h1 lease 已释放").up
    }

    /// 这条上游连接实际拨到的节点；从池里复用时沿用建连时记录，不会退回首选。
    pub fn route_node(&self) -> Option<String> {
        self.up.as_ref().and_then(|c| c.route_node.clone())
    }

    pub fn route_note(&self) -> Option<String> {
        self.up.as_ref().and_then(|c| c.route_note.clone())
    }

    pub fn mark_reusable(&mut self) {
        self.reusable = true;
    }

    /// 交换失败：这条连接已确认不可用，Drop 时不得再放回池。
    pub fn mark_closed(&mut self) {
        if let Some(conn) = self.up.as_mut() {
            conn.mark_closed();
        }
        self.reusable = false;
    }
}

impl Drop for H1Lease {
    fn drop(&mut self) {
        let key = std::mem::take(&mut self.key);
        if self.reusable {
            if let Some(conn) = self.up.take() {
                self.pool.release_h1(key.clone(), conn);
            }
        }
        self.pool.end_h1_use(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Action;

    fn target() -> Target {
        Target {
            ip: "127.0.0.1".parse().unwrap(),
            port: 443,
            domain: Some("api.example.com".into()),
        }
    }

    #[test]
    fn pool_key_separates_route_and_security() {
        let a = h1_key("api.example.com", &target(), &Action::Direct, false, 0);
        let b = h1_key(
            "api.example.com",
            &target(),
            &Action::Node("hk".into()),
            false,
            1,
        );
        let c = h1_key("api.example.com", &target(), &Action::Direct, true, 0);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(
            a,
            h1_key("API.EXAMPLE.COM.", &target(), &Action::Direct, false, 0)
        );
    }

    /// 同一目的 IP 上的不同域名不能共用上游连接键：池子是按域名分的，
    /// 不是按 IP 分的，否则 A 域的连接会被 B 域（可能是广告域）复用。
    #[test]
    fn pool_key_separates_hosts_on_shared_ip() {
        let t = target();
        let a = h1_key("api.example.com", &t, &Action::Direct, false, 0);
        let b = h1_key("ad.example.com", &t, &Action::Direct, false, 0);
        assert_ne!(a, b, "同 IP 不同域名共用了上游连接键");
        assert!(a.starts_with("h1|api.example.com|"), "键首段必须是域名: {a}");
        assert_ne!(
            h2_key("api.example.com", &t, &Action::Direct, false, 0),
            h2_key("ad.example.com", &t, &Action::Direct, false, 0)
        );
    }

    #[test]
    fn pool_keys_separate_proxy_route_generations() {
        let t = target();
        for key in [h1_key, h2_key] {
            let before = key("api.example.com", &t, &Action::Proxy, false, 11);
            let after = key("api.example.com", &t, &Action::Proxy, false, 12);
            assert_ne!(before, after);
        }
    }

    #[tokio::test]
    async fn disabled_pool_never_reuses_h1() {
        let pool = MitmPool::new(false, 30, None);
        let stream = Box::new(tokio::io::duplex(16).0) as BoxStream;
        pool.release_h1("k".into(), H1Conn::new(Buffered::new(stream)));
        assert!(pool.take_h1("k").is_none());
    }

    #[tokio::test]
    async fn h1_miss_is_attributed() {
        let stats = Arc::new(crate::stats::Stats::new());
        let pool = Arc::new(MitmPool::new(true, 30, Some(stats.clone())));
        // 未建过连接：首连
        assert!(pool.take_h1("k1").is_none());
        assert_eq!(stats.mitm_pool_h1_miss_new.load(Ordering::Relaxed), 1);
        // 放回后被借走：列表为空但租约还在，归为并发而不是首连。
        let stream = Box::new(tokio::io::duplex(16).0) as BoxStream;
        pool.release_h1("k1".into(), H1Conn::new(Buffered::new(stream)));
        let conn = pool.take_h1("k1").expect("池中应有一条空闲连接");
        let mut lease = H1Lease::new(pool.clone(), "k1".into(), conn);
        assert!(pool.take_h1("k1").is_none());
        assert_eq!(stats.mitm_pool_h1_miss_busy.load(Ordering::Relaxed), 1);
        assert_eq!(stats.mitm_pool_h1_miss_new.load(Ordering::Relaxed), 1);
        lease.mark_reusable();
    }

    #[tokio::test]
    async fn h1_busy_key_survives_idle_sweep() {
        let stats = Arc::new(crate::stats::Stats::new());
        let pool = Arc::new(MitmPool::new(true, 30, Some(stats.clone())));
        let stream = Box::new(tokio::io::duplex(16).0) as BoxStream;
        pool.release_h1("k1".into(), H1Conn::new(Buffered::new(stream)));
        let conn = pool.take_h1("k1").unwrap();
        let lease = H1Lease::new(pool.clone(), "k1".into(), conn);
        // 借出期间列表为空；sweep 不能把 key 删掉，否则下一次查询
        // 会把并发占用误记成首连。
        pool.sweep_idle();
        assert!(pool.take_h1("k1").is_none());
        assert_eq!(stats.mitm_pool_h1_miss_busy.load(Ordering::Relaxed), 1);
        drop(lease);
    }

    async fn h2_entry() -> Arc<H2Entry> {
        let (client, _server) = tokio::io::duplex(1024);
        let (send, _connection) = ::h2::client::handshake(client).await.unwrap();
        Arc::new(H2Entry::new(send, 2))
    }

    #[tokio::test]
    async fn h2_active_stream_is_not_evicted_by_idle_budget() {
        let stats = Arc::new(crate::stats::Stats::new());
        let pool = MitmPool::new(true, 30, Some(stats.clone()));
        let entry = h2_entry().await;
        let first = entry.reserve().unwrap();
        entry.state.lock().unwrap().idle_since = Instant::now() - Duration::from_secs(60);
        pool.offer_h2("k".into(), entry.clone());

        let second = pool
            .take_h2("k")
            .expect("长流仍在使用，另一流可以复用这条连接");
        assert!(Arc::ptr_eq(&entry, &second.entry));
        assert!(pool.take_h2("k").is_none(), "满流只返回未命中");
        assert_eq!(stats.mitm_pool_h2_evict.load(Ordering::Relaxed), 0);
        drop(first);
        assert!(pool.take_h2("k").is_some());
    }

    #[tokio::test]
    async fn h2_idle_budget_starts_after_last_stream_releases() {
        let stats = Arc::new(crate::stats::Stats::new());
        let pool = MitmPool::new(true, 30, Some(stats.clone()));
        let entry = h2_entry().await;
        let first = entry.reserve().unwrap();
        let second = entry.reserve().unwrap();
        let before = Instant::now() - Duration::from_secs(60);
        entry.state.lock().unwrap().idle_since = before;
        pool.offer_h2("k".into(), entry.clone());

        drop(first);
        assert_eq!(entry.state.lock().unwrap().idle_since, before);
        drop(second);
        assert!(
            pool.take_h2("k").is_some(),
            "长流结束后应重新获得完整空闲窗口"
        );

        entry.state.lock().unwrap().idle_since = before;
        assert!(pool.take_h2("k").is_none(), "真正空闲超时才关闭");
        assert!(entry.reserve().is_none());
        assert_eq!(stats.mitm_pool_h2_evict.load(Ordering::Relaxed), 1);
        assert_eq!(stats.mitm_pool_h2_evict_idle.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn h2_pool_capacity_preserves_active_local_handle() {
        let active = h2_entry().await;
        let idle = h2_entry().await;
        let held = active.reserve().unwrap();
        let mut pool = HashMap::from([
            ("active".to_owned(), vec![active.clone()]),
            ("idle".to_owned(), vec![idle.clone()]),
        ]);

        assert!(evict_oldest_h2(&mut pool, None));
        assert!(!pool.contains_key("idle"));
        assert!(pool.contains_key("active"));
        assert!(idle.reserve().is_none());
        assert!(evict_oldest_h2(&mut pool, None));
        assert!(pool.is_empty());
        assert!(
            active.reserve().is_some(),
            "活跃连接摘池后仍可被原 slot 借用"
        );
        drop(held);
    }

    #[tokio::test]
    async fn h2_zero_peer_capacity_is_not_raised() {
        let entry = h2_entry().await;
        entry.set_capacity(0);
        assert!(entry.reserve().is_none(), "对端 0 配额必须保持 0");
        entry.set_capacity(1);
        assert!(entry.reserve().is_some(), "SETTINGS 放宽后才能取流");
    }

    #[tokio::test]
    async fn h2_reserve_wait_gets_released_quota() {
        let entry = h2_entry().await;
        entry.set_capacity(1);
        let first = entry.reserve().expect("容量 1");
        let release = entry.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(first);
            let _ = release;
        });
        let lease = entry
            .reserve_wait(Duration::from_millis(500))
            .await
            .expect("租约归还后应拿到配额");
        drop(lease);
    }

    #[tokio::test]
    async fn fresh_capacity_wait_wakes_on_capacity_release_or_driver_close() {
        for close_driver in [false, true] {
            let entry = h2_entry().await;
            entry.set_capacity(1);
            let held = entry.reserve().unwrap();
            let deadline = entry.initial_capacity_deadline().unwrap();
            let progress = async {
                tokio::time::sleep(Duration::from_millis(15)).await;
                if close_driver {
                    entry.close_signal().close();
                    entry.capacity_changed().notify_waiters();
                    Some(held)
                } else {
                    drop(held);
                    None
                }
            };
            let held_after = tokio::time::timeout(Duration::from_millis(100), async {
                let ((), held_after) =
                    tokio::join!(entry.wait_for_initial_capacity(deadline), progress);
                held_after
            })
            .await
            .unwrap();
            assert_eq!(entry.reserve().is_none(), close_driver);
            drop(held_after);
        }
    }

    #[tokio::test]
    async fn fresh_capacity_wait_shares_the_open_deadline_and_excludes_real_zero() {
        let entry = h2_entry().await;
        entry.set_capacity(1);
        let held = entry.reserve().unwrap();
        let deadline = entry.initial_capacity_deadline().unwrap();
        assert_eq!(entry.initial_capacity_deadline(), Some(deadline));
        entry.set_capacity(0);
        assert!(entry.initial_capacity_deadline().is_none());
        assert!(entry.reserve().is_none());
        drop(held);
        assert!(entry.reserve().is_none());
    }

    #[tokio::test]
    async fn h2_close_signal_remains_readable_after_close() {
        let entry = h2_entry().await;
        let close = entry.close_signal();
        entry.mark_closed();
        assert!(close.is_closed());
        tokio::time::timeout(Duration::from_millis(50), close.wait())
            .await
            .expect("先关后等不能丢信号");
    }

    #[tokio::test]
    async fn h2_capacity_follows_peer_settings_updates() {
        // 建连时对端 SETTINGS 还没到，容量按 1 保守入池；连接任务把真实上限
        // 写回后，同一条连接才允许并发第二条流。旧实现把「无限」写死，
        // 第二条普通请求会排到长流后面。
        let entry = h2_entry().await;
        entry.set_capacity(1);
        let first = entry.reserve().expect("容量 1 时可取第一条");
        assert!(entry.reserve().is_none(), "满流不能再取");
        entry.set_capacity(2);
        let second = entry.reserve().expect("对端放宽后应能取第二条");
        drop(first);
        drop(second);
        entry.set_capacity(1);
        assert!(entry.reserve().is_some());
    }

    #[tokio::test]
    async fn dropping_replaced_pool_retires_idle_and_active_h2() {
        let pool = MitmPool::new(true, 30, None);
        let idle = h2_entry().await;
        let active = h2_entry().await;
        let lease = active.reserve().unwrap();
        pool.offer_h2("idle".into(), idle.clone());
        pool.offer_h2("active".into(), active.clone());

        // 热重载替换池：旧池 Drop 必须显式退场，不能只靠当前池的 sweep。
        drop(pool);
        assert!(idle.is_closed(), "空闲旧连接应立即关闭");
        assert!(!active.is_closed(), "活跃旧连接不能打断当前请求");
        drop(lease);
        assert!(active.is_closed(), "活跃请求结束后旧连接必须关闭");
    }

    #[tokio::test]
    async fn closed_h1_is_not_released_back_to_pool() {
        let pool = MitmPool::new(true, 30, None);
        let stream = Box::new(tokio::io::duplex(16).0) as BoxStream;
        let mut conn = H1Conn::new(Buffered::new(stream));
        conn.mark_closed();
        pool.release_h1("dead".into(), conn);
        assert!(
            pool.take_h1("dead").is_none(),
            "已确认关闭的连接不能再被复用"
        );
    }

    #[tokio::test]
    async fn enabled_pool_reuses_h1_once() {
        let stats = Arc::new(crate::stats::Stats::new());
        let pool = MitmPool::new(true, 30, Some(stats.clone()));
        let stream = Box::new(tokio::io::duplex(16).0) as BoxStream;
        pool.release_h1("k".into(), H1Conn::new(Buffered::new(stream)));
        assert!(pool.take_h1("k").is_some());
        assert_eq!(stats.mitm_pool_h1_reuse.load(Ordering::Relaxed), 1);
        assert_eq!(stats.mitm_pool_h1_hit.load(Ordering::Relaxed), 1);
        assert!(pool.take_h1("k").is_none());
    }
}
