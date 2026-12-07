use crate::config::{Config, Node, Target};
use crate::dns::DnsEngine;
use crate::engine::{
    connection_filter_overlay_for_mode, Action, ConnKind, RuleEngine,
};
use crate::logging;
use crate::outbound::{self, BoxStream};
use crate::stats::Stats;
use crate::strategy::{HealthRegistry, NoNodePolicy, StrategySet, Transport};
use crate::udp::{ReplySender, UdpMode, UdpReply};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp, AnySocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, Ipv6Address, Ipv6Packet, TcpPacket, UdpPacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, watch, Notify, Semaphore};

pub struct Ctx {
    /// 运行配置可热更：nativeReloadRules 会整体替换，
    /// netstack 一律通过下面的快照方法读取，不再持有旧值。
    pub cfg: std::sync::RwLock<Config>,
    pub rules: Arc<std::sync::RwLock<Arc<RuleEngine>>>,
    pub dns: Arc<std::sync::RwLock<Arc<DnsEngine>>>,
    pub stats: Arc<Stats>,
    pub shutdown: Arc<AtomicBool>,
    pub nodes: Arc<std::sync::RwLock<Arc<Vec<Node>>>>,
    pub selected: Arc<std::sync::RwLock<Option<String>>>,
    /// M3 策略组快照；热重载整体替换，已有连接继续使用旧解析结果。
    pub strategy: Arc<std::sync::RwLock<Arc<StrategySet>>>,
    /// TCP/UDP 分开记录的健康状态。
    pub health: Arc<HealthRegistry>,
    /// 配置热更与“新连接决策”共用的读写锁：保证规则/策略组/节点/选中项是一次完整快照。
    /// 已有连接不持有它，热更不会中断它们。
    pub decision: Arc<std::sync::RwLock<()>>,
    /// MITM 去广告状态（引擎 + CA），热重载整体替换。
    pub mitm: Arc<std::sync::RwLock<Arc<crate::mitm::MitmState>>>,
    pub mitm_changed: watch::Sender<()>,
    /// 每次 MITM 状态替换递增。长连接循环用它推进「已观察版本」，
    /// 避免拿连接建立时的旧状态反复判断，导致无关热重载后空转。
    pub mitm_reload_version: AtomicU64,
    pub mitm_route_generation: AtomicU64,
    /// 规则/策略组/节点选择成功提交后的 UDP 路由代次。与 MITM 代次分开：
    /// 改 FINAL 或换组不能复用旧五元组的出口，但也不该扰动 MITM 长连接。
    pub udp_route_generation: AtomicU64,
    /// 五元组 → 归属 UID。由壳层用 root 读 socket 表后整表下发；
    /// 没有 root 时由壳层按连接调用 getConnectionOwnerUid 补精确条目。
    pub uid_map: Arc<std::sync::RwLock<crate::uidmap::UidMap>>,
    /// 查不到归属的新连接（协议 + 五元组）。无 root 时壳层拿这份清单
    /// 逐条调用 getConnectionOwnerUid，再把结果作为覆盖层回传。
    pub uid_pending: Arc<Mutex<VecDeque<UidPendingFlow>>>,
    /// 按流合并的归属等待：同一条流的多个包共用同一个截止时间；
    /// 超时后进入短期负缓存，后续包不再逐包等待（否则一个 4 包突发
    /// 会被串行拖成 4 个预算，主循环跟着停摆）。
    pub uid_waits: Arc<Mutex<HashMap<String, UidWaitEntry>>>,
    /// 壳层下发/更新归属表后唤醒主循环：UDP 待查报文不再靠 20ms 轮询，
    /// 归属一到就立刻按序放行，主循环可以安心睡到截止时间。
    pub uid_wake: Arc<Notify>,
    /// 活跃 TCP 连接快照，供壳层「实时连接」页轮询。
    pub conns: Arc<std::sync::RwLock<crate::conns::ConnTable>>,
    /// 壳层切网（蜂窝↔Wi-Fi）时置位：主循环下一轮清空 QUIC 黑洞判定。
    /// 旧网络上的「UDP 假活」结论不能带到新网络，否则新链路会被误压制 10 分钟。
    pub quic_clear: Arc<AtomicBool>,
}

/// 查不到归属的新连接（协议 + 五元组），供无 root 设备按连接反查。
#[derive(Debug, Clone)]
pub struct UidPendingFlow {
    pub proto: crate::uidmap::UidProto,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
}

impl UidPendingFlow {
    fn same(&self, other: &Self) -> bool {
        self.proto == other.proto
            && self.client_ip == other.client_ip
            && self.client_port == other.client_port
            && self.server_ip == other.server_ip
            && self.server_port == other.server_port
    }
}

/// 等待表的键：协议 + 五元组。客户端 IP 在 TUN 里是 VPN 地址，
/// 同一应用可能用不同源端口，所以端口必须进键。
fn uid_flow_key(flow: &UidPendingFlow) -> String {
    format!(
        "{:?}|{}:{}|{}:{}",
        flow.proto, flow.client_ip, flow.client_port, flow.server_ip, flow.server_port
    )
}

/// 待解析清单上限：壳层分小批轮询，128 条覆盖新连接突发；
/// 队列满时优先淘汰已经不等首包的流，仍在等首包的连接最后才丢。
pub const UID_PENDING_CAP: usize = 128;

/// 同一条流的归属等待状态。截止时间在首个包到达时确定，
/// 后续包只等剩余时间，不再各自续一个完整预算。
#[derive(Debug, Clone, Copy)]
pub struct UidWaitEntry {
    deadline: Instant,
    /// 超时后的负缓存截止：期间同流包直接按未知处理，
    /// 避免每个包都再阻塞一轮。
    unknown_until: Option<Instant>,
}

pub const UID_UNKNOWN_TTL: Duration = Duration::from_millis(3_000);
const UID_WAITS_CAP: usize = 512;

pub(crate) struct MitmRouteSnapshot {
    pub action: Action,
    pub nodes: Arc<Vec<Node>>,
    pub selected: Option<String>,
    pub generation: u64,
}

pub struct MitmRoute(MitmRouteKind);

enum MitmRouteKind {
    Fixed(Action),
    Group(MitmGroupRoute),
}

struct MitmGroupRoute {
    name: String,
    target: String,
    /// (策略快照, 健康修订, 已解析 Action)。健康变化不一定换策略 Arc，
    /// 只比较指针会把自动组已切到 B 的连接继续路由回 A。
    selection: Mutex<(Arc<StrategySet>, u64, Action)>,
}

impl From<Action> for MitmRoute {
    fn from(action: Action) -> Self {
        Self(MitmRouteKind::Fixed(action))
    }
}

impl MitmRoute {
    pub fn for_group(
        name: String,
        target: String,
        strategy: Arc<StrategySet>,
        action: Action,
    ) -> Self {
        Self(MitmRouteKind::Group(MitmGroupRoute {
            name,
            target,
            selection: Mutex::new((strategy, 0, action)),
        }))
    }
}

/// 新流归属查询的等待预算：只在该流真的依赖 UID（有 UID 规则、按 App MITM
/// 或金融保护）且当前未知时使用。壳层待查询通道 200ms 一轮，预算覆盖一轮多一点。
const UID_WAIT_TCP: Duration = Duration::from_millis(260);
/// 未知 UDP 流暂存上限：按流 32 包、总流 128 条封顶。UID 等待只有 200ms，
/// 正常突发远小于此；超限直接按未知放行，绝不为了等归属把流量无限堆在内存里。
const UDP_UID_STASH_PER_FLOW: usize = 32;
const UDP_UID_STASH_BYTES_PER_FLOW: usize = 64 * 1024;
const UDP_UID_STASH_FLOWS: usize = 128;
const UID_WAIT_UDP: Duration = Duration::from_millis(200);
const UID_WAIT_STEP: Duration = Duration::from_millis(20);

impl Ctx {
    /// 选路是否依赖归属：只有编译后的 UID 规则会改变本次选路。
    /// 按 App MITM/金融保护属于连接级判定，不能把所有新连接都拖进 UID 等待；
    /// 见 [Ctx::mitm_uid_needed] 与 MITM 分支的按域名等待。
    pub fn uid_needed(&self) -> bool {
        self.rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .has_uid_rules()
    }

    /// 当前 MITM 配置是否可能因 UID 改变「是否解密」。
    /// 全量接管且未启用金融保护时不需要归属；按 App 名单或金融 UID 才需要。
    pub fn mitm_uid_needed(&self) -> bool {
        if !crate::UID_DEMAND.load(Ordering::Relaxed) {
            return false;
        }
        let mitm = self.mitm();
        mitm.active() && mitm.engine.uid_could_change_mitm()
    }

    /// 连接页只展示归属，不参与选路。它不能把新流拖进 UID 等待队列。
    pub fn uid_ui_demand(&self) -> bool {
        crate::UID_UI_DEMAND.load(Ordering::Relaxed)
    }

    /// 新流首次选路/决定 MITM 前的限时归属查询。
    /// 已有归属直接返回；未知时把该流排进待查询清单，最多等 [budget]：
    /// 壳层用 getConnectionOwnerUid 反查后经覆盖层回传，命中即返回。
    /// 同一条流的多个包共用首个包确定的截止时间，超时后进入短期负缓存，
    /// 不再逐包重复等待（4 包突发不会串成 4 个预算）。
    /// 超时返回 None，由调用方走明确的「归属未知」分支，绝不猜 UID 0。
    #[allow(clippy::too_many_arguments)]
    pub async fn lookup_uid_wait(
        &self,
        proto: crate::uidmap::UidProto,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
        budget: Duration,
    ) -> Option<u32> {
        if !self.uid_needed() {
            return None;
        }
        self.wait_uid_impl(
            proto,
            client_ip,
            client_port,
            server_ip,
            server_port,
            budget,
        )
        .await
    }

    /// MITM 域名已知后，只有 UID 会改变解密结果时才补一次等待。
    /// 与选路 UID 规则分开：普通 HTTP 连接不再被按 App 解密的全局开关拖住。
    #[allow(clippy::too_many_arguments)]
    pub async fn wait_uid_for_mitm(
        &self,
        proto: crate::uidmap::UidProto,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
    ) -> Option<u32> {
        self.wait_uid_impl(
            proto,
            client_ip,
            client_port,
            server_ip,
            server_port,
            UID_WAIT_TCP,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_uid_impl(
        &self,
        proto: crate::uidmap::UidProto,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
        budget: Duration,
    ) -> Option<u32> {
        if let Some(uid) = self.peek_uid(proto, client_ip, client_port, server_ip, server_port) {
            return Some(uid);
        }
        let flow = UidPendingFlow {
            proto,
            client_ip,
            client_port,
            server_ip,
            server_port,
        };
        let key = uid_flow_key(&flow);
        let now = Instant::now();
        let deadline = {
            let mut waits = self.uid_waits.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = waits.get(&key) {
                if entry.unknown_until.is_some_and(|until| until > now) {
                    return None;
                }
                if entry.deadline > now {
                    entry.deadline
                } else {
                    let d = now + budget;
                    waits.insert(
                        key.clone(),
                        UidWaitEntry {
                            deadline: d,
                            unknown_until: None,
                        },
                    );
                    d
                }
            } else {
                if waits.len() >= UID_WAITS_CAP {
                    waits.retain(|_, e| {
                        e.deadline > now || e.unknown_until.is_some_and(|u| u > now)
                    });
                }
                let d = now + budget;
                waits.insert(
                    key.clone(),
                    UidWaitEntry {
                        deadline: d,
                        unknown_until: None,
                    },
                );
                d
            }
        };
        self.note_uid_pending(flow);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(UID_WAIT_STEP.min(left)).await;
            if let Some(uid) = self.peek_uid(proto, client_ip, client_port, server_ip, server_port)
            {
                if let Ok(mut waits) = self.uid_waits.lock() {
                    waits.remove(&key);
                }
                return Some(uid);
            }
        }
        // 超时：同一会话内给这条流 3 秒负缓存，后续包按未知直接放行判定，
        // 既不猜 UID 0，也不会让每个包都再停住主循环。
        if let Ok(mut waits) = self.uid_waits.lock() {
            waits.insert(
                key,
                UidWaitEntry {
                    deadline,
                    unknown_until: Some(Instant::now() + UID_UNKNOWN_TTL),
                },
            );
        }
        self.stats
            .uid_wait_timeout
            .fetch_add(1, Ordering::Relaxed);
        None
    }

    /// UDP 批量入口：把本批所有未知归属的流一次性登记并**并发**等待，
    /// 整批只承受一个预算，而不是每条新流各等一次。
    /// 结束后已解析的直接命中，未解析的统一写 3 秒负缓存，后续逐包查询不再停顿。
    pub async fn prime_uid_waits(&self, flows: &[UidPendingFlow]) {
        if flows.is_empty() || !self.uid_needed() {
            return;
        }
        let now = Instant::now();
        let deadline = now + UID_WAIT_UDP;
        let mut pending: Vec<UidPendingFlow> = Vec::new();
        {
            let mut waits = self.uid_waits.lock().unwrap_or_else(|p| p.into_inner());
            if waits.len() >= UID_WAITS_CAP {
                waits.retain(|_, e| e.deadline > now || e.unknown_until.is_some_and(|u| u > now));
            }
            for flow in flows {
                if self
                    .peek_uid(
                        flow.proto,
                        flow.client_ip,
                        flow.client_port,
                        flow.server_ip,
                        flow.server_port,
                    )
                    .is_some()
                {
                    continue;
                }
                let key = uid_flow_key(flow);
                if waits
                    .get(&key)
                    .is_some_and(|e| e.unknown_until.is_some_and(|u| u > now))
                {
                    continue;
                }
                waits.insert(
                    key,
                    UidWaitEntry {
                        deadline,
                        unknown_until: None,
                    },
                );
                pending.push(flow.clone());
            }
        }
        if pending.is_empty() {
            return;
        }
        for flow in &pending {
            self.note_uid_pending(flow.clone());
        }
        loop {
            let all_known = pending.iter().all(|flow| {
                self.peek_uid(
                    flow.proto,
                    flow.client_ip,
                    flow.client_port,
                    flow.server_ip,
                    flow.server_port,
                )
                .is_some()
            });
            if all_known {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(UID_WAIT_STEP.min(left)).await;
        }
        let mut waits = self.uid_waits.lock().unwrap_or_else(|p| p.into_inner());
        let mut timed_out = 0u64;
        for flow in &pending {
            let key = uid_flow_key(flow);
            let known = self
                .peek_uid(
                    flow.proto,
                    flow.client_ip,
                    flow.client_port,
                    flow.server_ip,
                    flow.server_port,
                )
                .is_some();
            if known {
                waits.remove(&key);
            } else {
                timed_out += 1;
                waits.insert(
                    key,
                    UidWaitEntry {
                        deadline,
                        unknown_until: Some(Instant::now() + UID_UNKNOWN_TTL),
                    },
                );
            }
        }
        if timed_out > 0 {
            self.stats
                .uid_wait_timeout
                .fetch_add(timed_out, Ordering::Relaxed);
        }
    }

    /// 同步预览归属，不触发等待。UDP 批量处理用它把「已识别」的包排到前面，
    /// 未知流的等待就不会把同批已识别流量堵在队首。
    pub fn peek_uid(
        &self,
        proto: crate::uidmap::UidProto,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
    ) -> Option<u32> {
        self.uid_map
            .read()
            .ok()
            .and_then(|m| m.lookup_flow(proto, client_ip, client_port, server_ip, server_port))
    }

    /// 记录一条「查不到归属」的新连接。无 root 的设备由壳层拿这份清单
    /// 逐条调用 `ConnectivityManager.getConnectionOwnerUid()` 补齐。
    pub fn note_uid_pending(&self, flow: UidPendingFlow) {
        let now = Instant::now();
        let mut q = self.uid_pending.lock().unwrap_or_else(|p| p.into_inner());
        if q.iter().any(|f| f.same(&flow)) {
            return;
        }
        if q.len() >= UID_PENDING_CAP {
            // 已经超时/不再等首包的流先淘汰；所有流都在等时才丢最早一条。
            let waiting = self.uid_waits.lock().unwrap_or_else(|p| p.into_inner());
            let drop_at = q.iter().position(|f| {
                !waiting
                    .get(&uid_flow_key(f))
                    .is_some_and(|e| e.deadline > now && e.unknown_until.is_none())
            });
            match drop_at {
                Some(index) => {
                    q.remove(index);
                }
                None => {
                    q.pop_front();
                }
            }
            self.stats
                .uid_queue_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(flow);
    }

    /// 取走待解析清单：每条新连接只让壳层查一次，查不到就保持未知。
    /// 仍在首包预算内的流排在最前，壳层即使只来得及处理一小批也能先救正在阻塞的连接。
    pub fn take_uid_pending(&self) -> Vec<UidPendingFlow> {
        let now = Instant::now();
        let mut q = self.uid_pending.lock().unwrap_or_else(|p| p.into_inner());
        let waits = self.uid_waits.lock().unwrap_or_else(|p| p.into_inner());
        let mut flows: Vec<_> = q.drain(..).collect();
        flows.sort_by_key(|f| {
            if waits
                .get(&uid_flow_key(f))
                .is_some_and(|e| e.deadline > now && e.unknown_until.is_none())
            {
                0
            } else {
                1
            }
        });
        flows
    }

    pub(crate) fn mitm_route_snapshot(&self, route: &MitmRoute) -> MitmRouteSnapshot {
        let _decision = self.decision.read().unwrap_or_else(|p| p.into_inner());
        let action = match &route.0 {
            MitmRouteKind::Fixed(action) => action.clone(),
            MitmRouteKind::Group(group) => {
                let strategy = self.strategy_snapshot();
                let health_revision = self.health.revision();
                let mut selection = group.selection.lock().unwrap_or_else(|p| p.into_inner());
                if !Arc::ptr_eq(&strategy, &selection.0) || health_revision != selection.1 {
                    let action =
                        resolve_group_action(self, &group.name, ConnKind::Tcp, Some(&group.target));
                    *selection = (strategy, health_revision, action);
                }
                selection.2.clone()
            }
        };
        MitmRouteSnapshot {
            nodes: self.nodes_snapshot(),
            selected: self.selected_snapshot(),
            generation: if matches!(action, Action::Direct) {
                // 直连复用键必须跟 DNS/Host 配置代次走：同域名/同 Fake-IP
                // 在 Host 映射或 DNS 上游变更后不能继续复用旧上游。
                self.dns().generation()
            } else {
                self.mitm_route_generation.load(Ordering::Relaxed)
            },
            action,
        }
    }

    pub fn dns(&self) -> Arc<DnsEngine> {
        self.dns.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
    pub fn mode(&self) -> String {
        self.cfg
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .mode
            .clone()
    }
    pub fn block_dot(&self) -> bool {
        self.cfg.read().unwrap_or_else(|p| p.into_inner()).block_dot
    }
    pub fn sniff(&self) -> bool {
        self.cfg.read().unwrap_or_else(|p| p.into_inner()).sniff
    }
    pub fn block_when_no_node(&self) -> bool {
        self.cfg
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .block_when_no_node
    }
    pub fn nodes_snapshot(&self) -> Arc<Vec<Node>> {
        self.nodes.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
    pub fn selected_snapshot(&self) -> Option<String> {
        self.selected
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 把规则动作展开成「实际出站 + 解析链 + 原因」，供实时连接与日志展示。
    /// 规则测试展示的是拟选节点；这里必须与真正 dial 的解析路径一致。
    pub(crate) fn describe_route(
        &self,
        action: &Action,
        kind: ConnKind,
        target: Option<&str>,
    ) -> (String, String, String, String) {
        let transport = match kind {
            ConnKind::Tcp => Transport::Tcp,
            ConnKind::Udp => Transport::Udp,
        };
        match action {
            Action::Group(name) => {
                let strategy = self
                    .strategy
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                match strategy.resolve_group_with_target(name, transport, &self.health, target) {
                    Ok(r) => {
                        let chain = r.chain.join(" → ");
                        (
                            r.node.clone(),
                            r.node,
                            chain.clone(),
                            format!("策略组 {} 解析：{}", name, chain),
                        )
                    }
                    Err(e) => {
                        let policy = e.policy.chosen(self.block_when_no_node());
                        let label = match policy {
                            NoNodePolicy::Direct => "DIRECT",
                            _ => "BLOCK",
                        };
                        let chain = e.chain.join(" → ");
                        (
                            label.to_string(),
                            label.to_string(),
                            chain.clone(),
                            format!(
                                "策略组 {} 解析失败：{}；链：{}；回退 {}",
                                name,
                                e.message,
                                if chain.is_empty() {
                                    "无".into()
                                } else {
                                    chain
                                },
                                label
                            ),
                        )
                    }
                }
            }
            Action::Node(n) => (n.clone(), n.clone(), String::new(), "规则指定节点".into()),
            Action::Proxy => match self.selected_snapshot() {
                Some(id) => {
                    let display = self
                        .nodes_snapshot()
                        .iter()
                        .find(|node| node.node_id == id || node.name == id)
                        .map(|node| node.name.clone())
                        .unwrap_or_else(|| id.clone());
                    (
                        display.clone(),
                        display,
                        String::new(),
                        "跟随当前选中节点".into(),
                    )
                }
                None => (
                    "BLOCK".into(),
                    "BLOCK".into(),
                    String::new(),
                    "代理动作但没有选中节点，按 BLOCK 处理".into(),
                ),
            },
            Action::Missing(n) => (
                "BLOCK".into(),
                "BLOCK".into(),
                format!("MISSING:{}", n),
                format!("引用失效：{} 不存在，按 BLOCK 处理", n),
            ),
            Action::Direct => (
                "DIRECT".into(),
                "DIRECT".into(),
                String::new(),
                "规则直连".into(),
            ),
            Action::Block => (
                "BLOCK".into(),
                "BLOCK".into(),
                String::new(),
                "规则拦截".into(),
            ),
        }
    }
    pub fn strategy_snapshot(&self) -> Arc<StrategySet> {
        self.strategy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub fn mitm(&self) -> Arc<crate::mitm::MitmState> {
        self.mitm.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn replace_mitm(&self, state: Arc<crate::mitm::MitmState>) {
        let old = {
            let mut current = self.mitm.write().unwrap_or_else(|p| p.into_inner());
            if Arc::ptr_eq(&current, &state) {
                return;
            }
            std::mem::replace(&mut *current, state)
        };
        // 旧 MitmState 可能仍被在途请求/任务持有，仅替换 Arc 不会触发 Drop，
        // 旧池也收不到新池的 sweep。显式让旧池退场：空闲 h2 立即关，
        // 活跃 h2 退租后关闭，h1 空闲连接清空。
        old.pool.retire_all();
        drop(old);
        self.mitm_reload_version.fetch_add(1, Ordering::AcqRel);
        self.mitm_changed.send_replace(());
    }

    pub(crate) async fn wait_for_mitm_reload(&self, state: &Arc<crate::mitm::MitmState>) {
        let mut changes = self.mitm_changed.subscribe();
        while Arc::ptr_eq(&self.mitm(), state) {
            // The sender lives in this same Ctx for the entire wait.
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// 等待「下一次」MITM 热重载，而不是等待某个旧状态退场。
    /// WebSocket 长连接会反复调用；命中一次后自动推进到新版本，不能拿
    /// 握手时的旧状态反复返回，否则一次无关重载会让转发循环空转。
    pub async fn wait_for_next_mitm_reload(&self) {
        let observed = self.mitm_reload_version.load(Ordering::Acquire);
        let mut changes = self.mitm_changed.subscribe();
        while self.mitm_reload_version.load(Ordering::Acquire) == observed {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }
}

struct TunDevice {
    rx: VecDeque<Vec<u8>>,
    tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    rx_pool: Arc<Mutex<Vec<Vec<u8>>>>,
    tx_pool: Arc<Mutex<Vec<Vec<u8>>>>,
    mtu: usize,
    queue_cap: usize,
    pending_cap: usize,
    write_burst: usize,
    stats: Arc<Stats>,
    /// 收包校验和验收开关（配置 tun_rx_checksum_verify，A/B 对照用）。
    rx_verify: bool,
}

/// smoltcp 的延迟 ACK 时长。默认 10ms 会让下行 ACK 回填慢半拍，
/// 在高带宽链路上一旦窗口被 ACK 节奏卡住，表现就是瞬时速率上不去、抖动变大。
/// 5ms 是「少发几个纯 ACK 包」和「窗口不断流」之间的折中。
const ACK_DELAY_MS: u64 = 5;
/// 1500 档的包数上限参考值（测试与默认口径）；运行时按实际 MTU 由 queue_caps 换算。
#[cfg(test)]
const MAX_TX_QUEUE: usize = 512;
/// 1500 档参考值（测试口径）；运行时上限见 queue_caps / device.pending_cap。
#[cfg(test)]
const MAX_PENDING_OUT: usize = 512;
/// TUN tx 队列 / pending_out 的字节预算（≈1MB）：按实际 MTU 换算成包数上限，
/// 背压口径不随巨帧漂移（1500 档仍 512 包，9000 档约 116 包，字节总量不变）。
/// 1MB 在 100Mbps 满载的理论排队时延约 85ms，但队列只在瞬时突发时堆积，
/// 稳态由写 TUN 的消费速度决定；多余的长期积压仍由 TCP 窗口流控回压，不丢包。
const TUN_QUEUE_BYTES: usize = 1024 * 1024;
/// 由字节预算按 MTU 换算的包数上限三元组：(tx 队列, pending_out, 单轮写 burst)。
/// 写 burst 与 pending_out 同档：一轮可清空整个队列，单轮写入是 memcpy 级，
/// 仍远低于旧逻辑「一口气 + 慢写」导致的几十 ms 饿死区间。
fn queue_caps(mtu: usize) -> (usize, usize, usize) {
    let per = (TUN_QUEUE_BYTES / mtu.max(1)).clamp(64, 512);
    (per, per, per)
}
/// QUIC 假活探测窗口：客户端发了 443/UDP 包，这么久没有任何回包就判定该目标
/// UDP 不可用（蜂窝网上的 QUIC 黑洞），之后对同一目标丢弃 QUIC 让客户端回退 TCP。
const QUIC_PROBE_WAIT_MS: u64 = 2500;
/// 握手无回包判黑洞的窗口：比 QUIC_PROBE_WAIT_MS 长，覆盖 Initial 丢包后
/// PTO 重传的正常握手耗时（2.5s 会把加载期/弱网握手误判成黑洞）。
/// 只对「从未见过下行」的流生效；见过下行=握手已完成，豁免判死。
const QUIC_HANDSHAKE_WAIT_MS: u64 = 5000;
/// 判定为 UDP 黑洞后的压制时长；到期会重新试探，避免网络恢复后一直走 TCP。
const QUIC_BLACKHOLE_TTL_SECS: u64 = 600;
/// 直连拨号熔断：首次失败容忍（瞬时抖动），第 2 次连续失败起冷却 10s，
/// 之后翻倍、封顶 60s。冷却期内同目标新连接直接 RST，不发 SYN 白等 2s。
const DIAL_BREAKER_BASE_SECS: u64 = 10;
const DIAL_BREAKER_CAP_SECS: u64 = 60;
/// 新连接等待首包（SNI/HTTP 探测判定）的上限。180ms 会把「连上就不发数据」
/// 的延迟探测类连接每条凭空加 180ms；60ms 足够覆盖正常 TLS ClientHello 到达。
const SNI_WAIT_MS: u64 = 60;

/// TCP 建连后 UID 查询的阶段。必须显式区分「未开始 / 等待中 / 已完成」：
/// 旧逻辑用 `Option<Instant>` 表示等待，超时置 None 后下一轮又被当成「未开始」
/// 重新排队，同一条连接会反复等 260ms、重复记 UID 超时。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UidPhase {
    /// 还没查过归属。
    Fresh,
    /// 已登记查询，等到这个时刻为止。
    Waiting(Instant),
    /// SNI 已确定、且 UID 会改变 MITM 结果，等归属但不拖住主循环。
    MitmWaiting(Instant),
    /// MITM 的 UID 等待已经结束（拿到或超时），不再重复排队。
    MitmDone,
    /// 查询已结束（拿到归属，或到期确认未知）。不再重新发起。
    Done,
}

/// 应用层最近的截止时间。主循环兜底等待必须取「协议截止」与这里的最小值：
/// smoltcp 的 poll_delay 只覆盖重传/握手/keepalive，看不到半开连接还在等
/// ClientHello 嗅探——ESTABLISHED 且对端未发数据时它给不出截止时间，
/// 只看它就会把首包拖到兜底上限（2s）。
fn app_deadline_in(
    pending_accept: &[(IpAddress, u16, SocketHandle, Instant, Instant, UidPhase)],
    now: Instant,
) -> Option<Duration> {
    let window = Duration::from_millis(SNI_WAIT_MS);
    pending_accept
        .iter()
        .filter_map(|(_, _, _, _, sniff_at, uid_phase)| {
            // 还在等 UID 的连接不消耗 SNI 预算：主循环按 20ms 一步醒来查看
            // 归属是否回来，归属回来后才重新开始 SNI 计时。
            // Fresh 也要尽快醒一次去登记查询，不能先睡满 60ms 嗅探窗口。
            let remain = match uid_phase {
                UidPhase::Waiting(deadline) | UidPhase::MitmWaiting(deadline) => {
                    deadline.saturating_duration_since(now).min(UID_WAIT_STEP)
                }
                UidPhase::Fresh => UID_WAIT_STEP,
                UidPhase::Done | UidPhase::MitmDone => {
                    window.saturating_sub(now.duration_since(*sniff_at))
                }
            };
            if remain.is_zero() {
                None
            } else {
                Some(remain)
            }
        })
        .min()
}
const TLS_SNI_PEEK_MAX: usize = 8192;
const DEFAULT_SNI_PEEK_MAX: usize = 2048;

fn wait_for_sniff_payload(
    first: &[u8],
    dns_could_match: bool,
    https_could_intercept: bool,
) -> bool {
    let may_be_tls = crate::sniff::looks_like_tls_client_hello(first);
    (https_could_intercept && (first.is_empty() || may_be_tls))
        || (dns_could_match
            && (first.is_empty() || may_be_tls || crate::sniff::looks_like_http(first)))
}
/// 每轮主循环从 TUN 连续读取的包数上限。
/// 64 档在跑量时读侧先见底：RX 一停，ACK 回填就慢，反过来把下行窗口压住。
/// 抬到 512 与写侧对齐；读取是非阻塞的，读到 WouldBlock 立刻停，不会长时间占住单轮。
const MAX_RX_BURST: usize = 512;
/// 每轮主循环从 relay 通道搬入 pending 的最大块数（128×16K≈2MB/轮，实际受 pending 字节上限约束）。
/// 太小会把单连接吞吐压成「块数 × 块大小 / 轮询间隔」，太大则单连接 pending 占内存。
const RELAY_DRAIN_BURST: usize = 128;
/// 非空闲时的兜底轮询间隔。出站数据由 Notify 事件唤醒，兜底只管「万一漏唤醒」，
/// 因此保持 20ms：挂着的空闲长连接不该被更密的定时器反复空转，那是纯耗电。
const IDLE_SAFETY_WAIT_MS: u64 = 20;
/// 有会话但无背压时的最长兜底等待：协议截止时间（重传/握手/keepalive）
/// 由 smoltcp 的 poll_delay 精确给出，这里只防漏唤醒。
const MAX_PROTO_WAIT_MS: u64 = 2000;
/// 收发缓冲池上限；每个缓冲最多 MAX_TUN_PACKET 字节（巨帧档 9216）。
/// 512 档换更少的每包分配（虚拟 worst-case 约 9MB，物理按实际写入增长）。
const MAX_POOL: usize = 512;
/// TUN 单包上限：必须 ≥ 壳 setMtu 的最大档（9000）+ 余量，否则巨帧包在读侧被截断。
/// 池缓冲走惰性零页，物理内存按真实写入增长，虚拟worst-case 128×9216×2≈2.3MB。
const MAX_TUN_PACKET: usize = 9216;
/// 每条 TCP 连接在 smoltcp 内的收发缓冲（每方向 512K）。
/// 关键不只是缓冲大小：smoltcp 0.11 的接收窗口缩放 shift = log2(rx_cap) - 16，
/// 512K 时 shift=3、通告窗口 ~512K，单流上限从「128K / RTT」抬到「512K / RTT」：
/// RTT 40ms 时 128K 档只有 ~25Mbps，512K 档能到 ~100Mbps——这就是「单流慢、
/// RTT 抖一下下载就掉」的主因，只放宽 TUN 队列治不了它（积压只是从 pending
/// 挪回 socket 缓冲，窗口该关的时候照样关）。
const TCP_SOCKET_BUFFER: usize = 512 * 1024;
/// 大档发送方向（smoltcp→App，本机腿）与接收同档 512K。
/// 旧值 256K 的理由是「本机腿 RTT 亚毫秒」，但 ACK 也要等主循环读 TUN 才回填：
/// 调度尖刺（实测单轮峰值 9ms）会把有效 RTT 拉到毫秒级，256K/9ms≈28MB/s
/// 正好压住单流极限。512K 把尖刺吸收翻倍；空闲连接不填 tx 缓冲，
/// 惰性零页下 PSS 只随真实流量涨，最坏虚拟口径仍在水位守卫预算内。
const TCP_SOCKET_BUFFER_TX: usize = 512 * 1024;
/// 内存水位降级档：活跃 TCP socket 超过 `TCP_BUFFER_HIGH_TIER_MAX` 后新建的用 128K。
/// 不设这条守卫，1024 条连接每条双向 1MB，最坏会顶到 1GB，VPN 进程会被 LMK 直接杀。
const TCP_SOCKET_BUFFER_MIN: usize = 128 * 1024;
/// 用大档的「当前并发」socket 数量上限（不是历史前 128 条）：
/// 大档名额随 socket 关闭立刻释放，新连接可以补位——否则开机早期的推送/IM 长连接
/// 会把大档占满，后面真正跑量的下载只能拿 128K。
/// 名额按真实大档占用（BIG_TIER_IN_USE）判定，不再用 socket 总数代理：
/// 总数含 listener/降级档/关闭中，代理口径会把名额虚占满、也会骗诊断仪表。
/// 内存口径：vec![0u8; N] 走 alloc_zeroed→calloc 的惰性零页，物理页按真实写入增长，
/// 所以纸面 worst-case 是虚拟口径，PSS 只随真实流量涨，LMK 风险比纸面小。
const TCP_BUFFER_HIGH_TIER_MAX: usize = 128;
/// 判别仪表的采样节拍（毫秒），计数按「条件成立期间累计 ms」记。
const METER_TICK_MS: u64 = 500;
/// 活跃 smoltcp TCP socket 数（listener 与已建连接共用同一个 socket，只算一次）。
/// 只用于决定新 socket 用哪一档缓冲；漏减只会让后续连接降级，不会造成内存越界。
static TCP_SOCKETS: AtomicUsize = AtomicUsize::new(0);
/// 真实大档占用数：add_listener 拿大档时 +1，release_tcp_socket 按 recv 容量判档 -1。
/// 既是名额判定依据，也是诊断 bigTierInUse 的唯一口径（不再 min(总数,128) 代理）。
static BIG_TIER_IN_USE: AtomicUsize = AtomicUsize::new(0);

/// 返回 (接收缓冲字节, 是否因水位降级)。降级要记进 `tcpBufferDenied`，
/// 否则「守卫悄悄把大档收走了」在诊断里完全看不出来。
fn next_tcp_buffer_bytes() -> (usize, bool) {
    if BIG_TIER_IN_USE.load(Ordering::Relaxed) < TCP_BUFFER_HIGH_TIER_MAX {
        (TCP_SOCKET_BUFFER, false)
    } else {
        (TCP_SOCKET_BUFFER_MIN, true)
    }
}

/// 当前线程累计 CPU 时间（纳秒）。CLOCK_THREAD_CPUTIME_ID 走 vDSO，
/// 每轮两次的开销是纳秒级，不构成负担。
fn thread_cpu_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64)
}

fn current_tid() -> i64 {
    unsafe { libc::gettid() as i64 }
}

/// 半开入场分档阈值：已 accept 但还没完成首包判定的连接堆到这个数，
/// 新建 listener 一律小档。512 条半开 × 大档(recv 512K+tx 512K) 最坏 ~512MB
/// 纯「还没发一个字节」的占用；分档后压到 512×256K=128MB 封顶。
/// smoltcp 缓冲建后不可扩，所以只能在入场时定档——复用大档名额耗尽的
/// 同一套降级机制（本机腿亚毫秒 RTT，128K 窗口不构成实际吞吐瓶颈）。
const TCP_HALFOPEN_SMALL_TIER_AT: usize = 128;

/// 半开连接可占用的大档名额预算。建连风暴（B 站回前台等）里先到的半开会把
/// 128 个大档名额几乎占满（实测 124/128），真实下载反而拿不到大档、还被
/// 连带降档。半开最多占 32 个大档，超出的一律小档入场；真实传输始终保有
/// 96 个大档名额。内存上限仍由 BIG_TIER_IN_USE 全局守卫兜底。
const TCP_HALFOPEN_BIG_TIER_MAX: usize = 32;

/// 大档名额紧张时的半开快清时限：accept 后超过这么久仍未完成握手/首包判定
/// 的半开直接回收。SNI 等待只有 60ms，正常连接早已离开 pending； linger 到
/// 5s 的基本是客户端已放弃的预连/弃连。只在名额紧张（≥3/4）时启用，
/// 名额宽裕时仍走 180s 超时，避免误杀正常慢首包连接。
const TCP_HALFOPEN_REAP_SECS: u64 = 5;

/// 无进展告警阈值：未确认队列既不缩短、上行字节也不增长持续这么久，
/// 记一条 warn（ACK 丢失/重传黑洞/对端静默——零窗口告警覆盖不了这些）。
/// 20s 远大于正常 RTO 退避的单轮间隔，又远早于 180s 判死，能在判死前留下证据。
const TCP_UNACKED_WARN_SECS: u64 = 20;

/// 无进展判据（B6）：队列缩短（ACK 前进）或上行字节增长任一成立即有进展。
/// sq==0 视为无积压；「队列变长但上行也在涨」说明数据在流动，不算停滞。
fn unacked_progressed(
    sq: usize,
    prev_sq: usize,
    up: u64,
    prev_up: u64,
    down: u64,
    prev_down: u64,
) -> bool {
    sq == 0 || sq < prev_sq || up > prev_up || down > prev_down
}

/// 慢连接 top5 快照（诊断用）：(id, 停滞毫秒, 下行积压字节, 未确认字节)。
static TOP_SLOW: Mutex<Vec<(u64, u64, u64, u64)>> = Mutex::new(Vec::new());

pub fn top_slow_json() -> serde_json::Value {
    let g = TOP_SLOW.lock().unwrap_or_else(|p| p.into_inner());
    serde_json::Value::Array(
        g.iter()
            .map(|(id, stall, pending, unacked)| {
                serde_json::json!({
                    "id": id,
                    "stallMs": stall,
                    "pendingBytes": pending,
                    "unackedBytes": unacked,
                })
            })
            .collect(),
    )
}

/// 所有 TCP socket 的销毁都必须走这里：abort + remove + 归还计数。
fn release_tcp_socket(sockets: &mut SocketSet<'_>, handle: SocketHandle) {
    // 先读容量判档再 remove：大档 recv=512K、降级档 recv=128K，可区分。
    let big = sockets.get::<tcp::Socket>(handle).recv_capacity() == TCP_SOCKET_BUFFER;
    sockets.get_mut::<tcp::Socket>(handle).abort();
    let _ = sockets.remove(handle);
    TCP_SOCKETS.fetch_sub(1, Ordering::Relaxed);
    if big {
        BIG_TIER_IN_USE.fetch_sub(1, Ordering::Relaxed);
    }
}
/// MITM 本地双工管道容量；DNS TCP 管道同档 64K。
const MITM_DUPLEX_CAP: usize = 128 * 1024;
const DNS_TCP_DUPLEX_CAP: usize = 64 * 1024;
/// 每个 UDP 目的端点的单方向缓冲。QUIC 包约 1400 字节，巨帧档 App 可能发更大的
/// UDP 数据报；64K 能容纳约 46 个 QUIC 包或 8 个 8K 巨帧，且不像 256K 那样在
/// 目标表变大时把容量上限推到几百 MiB（虚拟内存，物理仍按实际包增长）。
const UDP_DST_BUF: usize = 64 * 1024;
/// metadata 槽位必须跟缓冲容量匹配：槽位先耗尽会提前丢包，缓冲再大也没用。
const UDP_META_SLOTS: usize = 256;
/// 普通/DNS 动态目标统一上限：两张表共用同一预算，避免一边 1024、一边 256
/// 各自都能长，合计无界。按 64K+64K 收发缓冲算，256 个目标容量上限 32MiB
/// （物理页懒提交，真实 RSS 随流量增长）；查找表也随之减半。
/// 4.0：从 512/90s 收紧到 256/25s——诊断里 UDP 缓冲近 15MB 而绝大部分目标
/// 早已静默，缩容同时降内存和遍历成本。
const MAX_UDP_TARGETS: usize = 256;
/// 空闲目标回收阈值；有活动会话的目标不按时间踢。
/// 25s 覆盖 QUIC 心跳/保活间隔，静默更久的目标回收后由新绑定重建（generation 校验
/// 保证迟到回包只会被丢弃并计入 dnsStaleReply，不会错投到复用槽位）。
const UDP_TARGET_IDLE_SECS: u64 = 25;
/// 每次动态绑定递增，DNS 异步回包前用它确认 socket 槽位没有被复用。
static UDP_TARGET_GEN: AtomicU64 = AtomicU64::new(1);
static UDP_SESSION_GEN: AtomicU64 = AtomicU64::new(1);

/// TCP keep-alive 探测间隔。运营商 NAT / 家用路由器的空闲映射通常 3~5 分钟就被静默清掉，
/// 不主动探测的话长连接会「看着还连着、实际已经死了」：推送延迟、消息半天不到、游戏掉线。
/// 60s 一次 ACK 探测足以把 NAT 映射续住，又不像 15s 那样频繁唤醒射频。
const TCP_KEEPALIVE_SECS: u64 = 60;
/// smoltcp 连接超时。keep-alive 探测或在途数据连续 180s 没有任何回应即判死并发 RST：
/// 切网/上游静默死亡后连接不会无限重传，也不会一直占着 1024 名额。
const TCP_DEAD_TIMEOUT_SECS: u64 = 180;
/// 长时间零业务数据的兜底回收。keepalive 仍在跑，有心跳/推送的长连接（微信等）不受影响；
/// 这里只清「对端已经消失、但恰好被中间盒吞掉 RST/FIN」的僵尸连接。
const TCP_IDLE_REAP_SECS: u64 = 2 * 60 * 60;
/// 并发连接硬上限。满了先淘汰最久没有业务数据的连接，绝不直接拒绝新连接——
/// 旧逻辑「达到上限就拒绝」会让所有 APP 一起断网，只能重启内核。
const MAX_TCP_CONNS: usize = 1024;
/// accept 之后等待 SNI/首包/探测判定的连接上限。每个连接带 256K 收发缓冲，
/// 不封顶的话半开连接就能把内存吃光。
const MAX_PENDING_ACCEPT: usize = 512;
/// 单连接下行 pending 字节上限。客户端收不动（零窗口/进程冻结/暂停下载）时，
/// smoltcp 发送缓冲塞满后若继续无脑从 relay 通道搬运，pending 会无界增长，
/// 一条卡住的大下载就能吃几百 MB，最终 LMK 杀进程表现为「随机全断」。
/// 达到上限即停止搬运 → 通道填满 → relay 暂停读上游 → 真实 TCP 窗口自然收紧。
/// 取 2MB（4 倍 recv 缓冲 / 8 倍 tx 缓冲）：512K 旧档恰等于一个 smoltcp 缓冲，
/// 高 BDP 单流一次 RTT 抖动就填满 pending→停搬→上游暂停→吞吐反复触顶；
/// 2MB 给出足够的突发吸收。停搬带滞回（≥2MB 暂停、≤1MB 恢复，见 TCP_PENDING_RESUME），
/// 单阈值会在门槛处开/关振荡（2.3.12 滞回修复的同款教训）。
/// 内存守卫：pending 是真实字节（非惰性零页），但每流封顶 2MB × 活跃流数，
/// 另有 1024 连接上限与空闲回收兜底，风险可控。
const TCP_PENDING_CAP: usize = 2 * 1024 * 1024;
/// 滞回恢复水位：暂停后必须排空到 ≤1MB 才恢复搬运，避免阈值处振荡。
const TCP_PENDING_RESUME: usize = 1024 * 1024;
/// 全部连接暂存合计预算：单流 2MB 封顶只约束一条流，1024 条慢连接理论上
/// 能叠出 2GB。合计 ≥32MB 全局停搬（所有通道填满 → 上游窗口集体收紧），
/// ≤24MB 恢复；滞回防振荡，与单流同口径。
const TCP_PENDING_TOTAL_CAP: usize = 32 * 1024 * 1024;
const TCP_PENDING_TOTAL_RESUME: usize = 24 * 1024 * 1024;
/// 单轮搬运配额（块数，16KB/块）：**每连接独立**，不是全局共享。
/// 全局共享会饿死后面的连接——11 条并发时前 4 条各吃满 128 块就耗光 512，
/// 其余连接整轮拿不到一个块，极限下载速度直接掉一个档。
/// 每连接 128 块（≈2MB/轮）已足够限制重流量连接拉长单轮。
const ROUND_DRAIN_PER_CONN: usize = 128;
/// 全局软上限（块数，≈32MB/轮）：只在连接数极多时兜底，
/// 正常十几条连接不会触发，避免它变成实际的逐连接配额。
const ROUND_DRAIN_TOTAL: usize = 2048;

struct TunRxToken {
    data: Option<Vec<u8>>,
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
}
struct TunTxToken {
    tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
    cap: usize,
    pkt_cap: usize,
    stats: Arc<Stats>,
}

/// 池未命中（不得不新分配）的次数：rx/tx 分开，先定位是读侧还是写侧在新鲜分配。
static POOL_MISS_RX: AtomicUsize = AtomicUsize::new(0);
static POOL_MISS_TX: AtomicUsize = AtomicUsize::new(0);

/// 供诊断输出读取池未命中次数（总量 + rx/tx 分量）。
pub fn pool_misses() -> (usize, usize, usize) {
    let rx = POOL_MISS_RX.load(Ordering::Relaxed);
    let tx = POOL_MISS_TX.load(Ordering::Relaxed);
    (rx + tx, rx, tx)
}

fn pool_take(pool: &Mutex<Vec<Vec<u8>>>, capacity: usize, rx: bool) -> Vec<u8> {
    let mut g = match pool.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match g.pop() {
        Some(b) => b,
        None => {
            if rx {
                POOL_MISS_RX.fetch_add(1, Ordering::Relaxed);
            } else {
                POOL_MISS_TX.fetch_add(1, Ordering::Relaxed);
            }
            Vec::with_capacity(capacity)
        }
    }
}

fn pool_put(pool: &Mutex<Vec<Vec<u8>>>, buf: Vec<u8>) {
    if buf.capacity() > MAX_TUN_PACKET {
        return;
    }
    let mut g = match pool.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if g.len() < MAX_POOL {
        g.push(buf);
    }
}

impl TunDevice {
    fn new(mtu: usize, stats: Arc<Stats>, rx_verify: bool) -> Self {
        let (queue_cap, pending_cap, write_burst) = queue_caps(mtu);
        Self {
            rx: VecDeque::with_capacity(MAX_RX_BURST),
            tx: Arc::new(Mutex::new(VecDeque::with_capacity(queue_cap))),
            rx_pool: Arc::new(Mutex::new(Vec::with_capacity(MAX_POOL))),
            tx_pool: Arc::new(Mutex::new(Vec::with_capacity(MAX_POOL))),
            mtu,
            queue_cap,
            pending_cap,
            write_burst,
            stats,
            rx_verify,
        }
    }

    /// 从池里取一个缓冲直接读 TUN；读满后 set_len，避免每包分配和清零。
    fn read_rx(&mut self, fd: RawFd) -> io::Result<Option<Vec<u8>>> {
        // 缓冲容量随实际 MTU（+32 余量），不再写死 9216：1500 档每缓冲 1532 而非 9216。
        // 上限仍夹在 MAX_TUN_PACKET，巨帧档不溢出；读长度与容量同值，杜绝越界写。
        let pkt_cap = (self.mtu + 32).clamp(1532, MAX_TUN_PACKET);
        let mut buf = pool_take(&self.rx_pool, pkt_cap, true);
        buf.clear();
        if buf.capacity() < pkt_cap {
            buf.reserve(pkt_cap - buf.capacity());
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, pkt_cap) };
        if n < 0 {
            let err = io::Error::last_os_error();
            pool_put(&self.rx_pool, buf);
            return Err(err);
        }
        if n == 0 {
            pool_put(&self.rx_pool, buf);
            return Ok(None);
        }
        // 内核刚刚写满了 n 字节，set_len 后这段内存已初始化。
        unsafe { buf.set_len(n as usize) };
        Ok(Some(buf))
    }

    fn drain_tx_into(&self, pending: &mut VecDeque<Vec<u8>>, limit: usize) {
        if limit == 0 {
            return;
        }
        let mut g = match self.tx.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut taken = 0;
        while taken < limit {
            match g.pop_front() {
                Some(pkt) => {
                    pending.push_back(pkt);
                    taken += 1;
                }
                None => break,
            }
        }
    }

    fn recycle_tx(&self, buf: Vec<u8>) {
        pool_put(&self.tx_pool, buf);
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((
            TunRxToken {
                data: Some(pkt),
                pool: self.rx_pool.clone(),
            },
            TunTxToken {
                tx: self.tx.clone(),
                pool: self.tx_pool.clone(),
                cap: self.queue_cap,
                pkt_cap: (self.mtu + 32).clamp(1532, MAX_TUN_PACKET),
                stats: self.stats.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        {
            let g = match self.tx.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if g.len() >= self.queue_cap {
                // 高水位返回 None，smoltcp 会把报文保留在 socket 发送缓冲，
                // 下一次 poll 再试；这是背压，不是丢包。
                self.stats
                    .tun_tx_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
        Some(TunTxToken {
            tx: self.tx.clone(),
            pool: self.tx_pool.clone(),
            cap: self.queue_cap,
            pkt_cap: (self.mtu + 32).clamp(1532, MAX_TUN_PACKET),
            stats: self.stats.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // TUN 是本地虚拟设备：RX 报文全部由内核协议栈生成（VpnService 不暴露
        // vnet_hdr，不存在部分校验和 offload），校验和必然正确，逐包验收是纯开销。
        // 默认只算发：TX 仍必须计算——内核从 tun fd 读包时会校验，错的直接丢。
        // 配置 tun_rx_checksum_verify=true 恢复逐包验收，做真机 A/B 对照。
        let mut ck = ChecksumCapabilities::default();
        if !self.rx_verify {
            ck.ipv4 = smoltcp::phy::Checksum::Tx;
            ck.udp = smoltcp::phy::Checksum::Tx;
            ck.tcp = smoltcp::phy::Checksum::Tx;
            ck.icmpv4 = smoltcp::phy::Checksum::Tx;
            ck.icmpv6 = smoltcp::phy::Checksum::Tx;
        }
        caps.checksum = ck;
        caps
    }
}

impl RxToken for TunRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let data = self.data.take().expect("TunRxToken consumed twice");
        let r = f(&data);
        pool_put(&self.pool, data);
        r
    }
}

impl Drop for TunRxToken {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            pool_put(&self.pool, data);
        }
    }
}

impl TxToken for TunTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = pool_take(&self.pool, len.max(self.pkt_cap), false);
        buf.clear();
        buf.resize(len, 0);
        let r = f(&mut buf);
        let mut g = match self.tx.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if g.len() < self.cap {
            g.push_back(buf);
        } else {
            // transmit() 已做高水位检查；这里只是最后一道保护，正常不应命中。
            drop(g);
            pool_put(&self.pool, buf);
            self.stats.tun_tx_drop.fetch_add(1, Ordering::Relaxed);
        }
        r
    }
}

/// 记录 pending_out 峰值；高水位只做背压，不再截断。
fn note_pending_out(pending: &VecDeque<Vec<u8>>, stats: &Stats) {
    stats
        .tun_pending_peak
        .fetch_max(pending.len() as u64, Ordering::Relaxed);
}

/// 连通性探测（captive portal / 网络验证）域名清单。
/// Android NetworkMonitor、GMS 与各家 ROM 用这些域名判断网络「能不能上网」。
/// 探测走 VPN 全部超时（海外直连不可达）时，系统会把 VPN 一直标成「未验证」
/// 并每 3s 重探一轮；很多 App（含测速）要等网络「已验证」回调才开始干活，
/// 这正是测速迟迟不出数的系统级原因之一。Surge/Loon 对这类探测都做本地处理。
const PROBE_HOSTS: &[&str] = &[
    "www.google.com",
    "www.google.cn",
    "connectivitycheck.gstatic.com",
    "www.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "clients4.google.com",
    "connect.rom.miui.com",
    "connectivitycheck.platform.hicloud.com",
    "connectivitycheck.platform.hihonorcloud.com",
    "conn1.oppomobile.com",
    "conn2.oppomobile.com",
    "wifi.vivo.com.cn",
    "captive.apple.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    // GMS 后台域名：直连必不通，不快速 RST 的话 GMS 每 2s 一轮无限重试，
    // 白占连接名额和主循环时间片。RST 后 GMS 进入自己的指数退避。
    // 与上面一样只拦直连：配了节点走代理时不受影响。
    "firebaseinstallations.googleapis.com",
    "checkin.gstatic.com",
    "android.clients.google.com",
    "mtalk.google.com",
    "alt1-mtalk.google.com",
    "alt2-mtalk.google.com",
    "alt3-mtalk.google.com",
    "alt4-mtalk.google.com",
    "alt5-mtalk.google.com",
    "alt6-mtalk.google.com",
    "alt7-mtalk.google.com",
    "alt8-mtalk.google.com",
];

fn is_probe_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    PROBE_HOSTS.iter().any(|p| h == *p)
}

/// HTTP 连通性探测本地代答：只应答「探测域名 + 探测路径」的组合，
/// 正常网页流量（其他路径/域名）原样放行，不影响真实业务。
/// 头部不完整或非明文 HTTP 返回 None，由调用方决定等待或放行。
fn probe_http_response(req: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(req).ok()?;
    let end = text.find("\r\n\r\n")?;
    let head = &text[..end];
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next()?;
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let path = parts.next()?;
    let host = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("host") {
            Some(v.trim())
        } else {
            None
        }
    })?;
    if !is_probe_host(host) {
        return None;
    }
    let path = path.split('?').next().unwrap_or(path);
    let body: &[u8] = match path {
        "/generate_204" | "/gen_204" | "/generate204" => {
            return Some(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n".to_vec(),
            );
        }
        "/hotspot-detect.html" | "/library/test/success.html" => {
            b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
        }
        "/connecttest.txt" => b"Microsoft Connect Test",
        "/ncsi.txt" => b"Microsoft NCSI",
        "/success.txt" => b"success\n",
        _ => return None,
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    Some(out)
}

struct TcpConn {
    handle: SocketHandle,
    /// 连接快照 id；本地代答/熔断抑制/DNS over TCP 等没有真实出站的连接为 None。
    snap: Option<u64>,
    to_relay: Option<mpsc::Sender<Vec<u8>>>,
    from_relay: mpsc::Receiver<Vec<u8>>,
    pending: VecDeque<Vec<u8>>,
    /// pending 中的总字节数，与 TCP_PENDING_CAP 配对形成下行背压。
    pending_bytes: usize,
    /// 下行背压滞回标志：pending ≥2MB 置位停搬，≤1MB 清零恢复。
    /// 没有它，单阈值会在门槛处每轮开/关振荡，relay 读上游跟着抖。
    relay_paused: bool,
    /// 主循环搬走 pending/通道数据后通知 relay 恢复读上游。
    /// 没有它，relay 在通道满时会永久停读（mpsc 不会因容量释放唤醒发送方）。
    read_wake: Arc<Notify>,
    relay_closed: bool,
    client_closed: bool,
    closing: bool,
    /// 最后一次有业务数据流动的时刻（任一方向）。keepalive ACK 不算业务数据：
    /// 上限淘汰和空闲回收只按真实流量排序，避免把「心跳很密但没数据」的连接误判成活跃。
    last_active: Instant,
    /// 每连接流量计（上行/下行累计字节），壳层据此算速率。
    meter: Option<Arc<crate::conns::ConnMeter>>,
    /// 接收缓冲是否已进入「满」状态：只在进入时计数一次，避免每轮重复 +1。
    recv_full: bool,
    /// 发送被对端零窗口卡住的起始时刻；用于停滞告警与判别计数。
    send_stall_since: Option<Instant>,
    /// 停滞告警是否已经打过（>3s 只打一条，不刷屏）。
    send_stall_logged: bool,
    /// 上次速率采样时的累计字节（≥10s 差分用）。
    rate_prev_up: u64,
    rate_prev_down: u64,
    /// 上次速率采样时刻。每连接独立 10s 窗口、错峰摊销：
    /// 旧实现每 10s 一轮把全部连接扫一遍（持写锁 + 逐条查缓冲档位），
    /// 1024 条时这一轮就是长轮尖刺来源；现在每轮最多结算一批到期连接。
    rate_last: Instant,
    /// 无进展观测（B6）：上次仪表采样时的未确认队列长度与上行累计字节。
    /// 「队列在缩短」或「上行字节在增长」任一成立即算有进展；
    /// 两者都不动才是真停滞（只对端零窗口告警覆盖不了 ACK 丢失/重传黑洞）。
    stall_prev_sq: usize,
    stall_prev_up: u64,
    stall_prev_down: u64,
    /// 最近一次确认「有进展」的时刻；停滞时长按它算。
    stall_progress_at: Instant,
    /// 无进展告警是否已打过（一个停滞期只打一条）。
    stall_logged: bool,
}

/// 是否还有出站数据躺在 relay 通道里没搬进 smoltcp。
/// 用于把兜底轮询收紧到 1ms：Notify 只保证「有新数据」时唤醒，
/// 但被背压打断的一轮可能只搬了一部分，这里保证剩余部分不等到兜底间隔。
fn has_relay_backlog(conns: &[TcpConn]) -> bool {
    // 滞回暂停中的连接不算 backlog：它是故意停搬，1ms 兜底轮询围着它空转是纯耗电；
    // 恢复由主循环每轮的 drain_relay_to_pending 按低水位判定，不依赖兜底间隔。
    conns
        .iter()
        .any(|c| !c.relay_paused && !c.from_relay.is_empty())
}

/// 把下行数据从 relay 通道搬入 pending，受 TCP_PENDING_CAP 字节上限约束。
/// 返回是否搬到了数据（调用方据此更新活跃时间）。搬到数据即唤醒 relay：
/// 通道腾出了容量，它可以恢复读上游了。
/// `budget` 是本轮全局剩余搬运块数：用完即停，防止重流量连接拉长单轮。
fn drain_relay_to_pending(conn: &mut TcpConn, budget: &mut usize) -> bool {
    // 滞回：≥2MB 暂停、≤1MB 恢复。暂停期间不搬也不唤醒 relay，
    // 让通道保持满、上游窗口保持收紧，直到 pending 真正排空到低水位。
    if !conn.relay_paused && conn.pending_bytes >= TCP_PENDING_CAP {
        conn.relay_paused = true;
    }
    if conn.relay_paused && conn.pending_bytes <= TCP_PENDING_RESUME {
        conn.relay_paused = false;
    }
    if conn.relay_paused || *budget == 0 {
        return false;
    }
    let mut drained = false;
    while conn.pending_bytes < TCP_PENDING_CAP && *budget > 0 {
        match conn.from_relay.try_recv() {
            Ok(data) => {
                drained = true;
                *budget -= 1;
                conn.pending_bytes += data.len();
                conn.pending.push_back(data);
                if conn.pending.len() >= RELAY_DRAIN_BURST {
                    break;
                }
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                conn.relay_closed = true;
                break;
            }
        }
    }
    if drained {
        conn.read_wake.notify_one();
    }
    drained
}

/// 熔断键：优先按「域名+端口」计，纯 IP 连接（测速服务器等）才按「IP+端口」。
/// 只按 IP 计会让 CDN 下同 IP:443 的不同域名互相连坐——一个域名失败，
/// 同 IP 的另一个域名也被冷却，而它们的真实可达性未必相同。
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum DialKey {
    /// 域名 + 实际拨号地址 + 端口：同一域名换到另一个正常 IP 时必须独立尝试，
    /// 不能继承旧 IP 的冷却。
    Name(String, IpAddr, u16),
    Addr(IpAddr, u16),
}

fn dial_key(domain: Option<&str>, ip: IpAddr, port: u16) -> DialKey {
    match domain {
        Some(d) if !d.is_empty() => DialKey::Name(d.to_ascii_lowercase(), ip, port),
        _ => DialKey::Addr(ip, port),
    }
}

impl DialKey {
    fn ip(&self) -> IpAddr {
        match self {
            DialKey::Name(_, ip, _) | DialKey::Addr(ip, _) => *ip,
        }
    }

    fn port(&self) -> u16 {
        match self {
            DialKey::Name(_, _, port) | DialKey::Addr(_, port) => *port,
        }
    }

    fn domain(&self) -> Option<&str> {
        match self {
            DialKey::Name(d, _, _) => Some(d.as_str()),
            DialKey::Addr(_, _) => None,
        }
    }
}

/// 直连拨号失败冷却表。只记 DIRECT：代理节点已有健康登记 + top3 回落，不重复管。
#[derive(Default)]
struct DialFails {
    /// 值=(连续失败次数, 冷却截止)。
    fails: HashMap<DialKey, (u32, Instant)>,
    /// 近期失败（实际拨号地址 + 时刻），用于区分「目标全死了」和「本机链路出问题了」。
    /// 按 IP 去重：同一 CDN 地址被多个域名共用时只是一次链路故障，
    /// 按域名计数会把 8 个域名误判成 8 个独立目标，触发假自愈。
    recent: VecDeque<(IpAddr, Instant)>,
    /// 链路自愈：多目标同时失败时暂停熔断，期间一律真实拨号。
    suspend_until: Option<Instant>,
    /// IP 级熔断：同一个地址被「多个不同高端口」轮番超时，说明该地址对本机
    /// 整体不可达（P2P 探测、被丢包、对端防火墙），换端口重试只会重复等超时。
    ip_fails: HashMap<IpAddr, IpFails>,
}

/// 单个 IP 的多端口失败记账。
#[derive(Default)]
struct IpFails {
    /// 窗口内失败过的端口 → 最近失败时刻。
    ports: HashMap<u16, Instant>,
    /// 本轮冷却实际压制过的端口。只有真正失败过的端口才被静音，
    /// 没失败过的端口仍保留探测机会（避免三个关闭端口连坐健康端口）。
    blocked: std::collections::HashSet<u16>,
    /// 触发轮次，用于冷却升级。
    strikes: u32,
    /// 冷却截止。
    until: Option<Instant>,
}

/// 链路自愈判据：10s 内 ≥8 个不同目标失败，基本只能是本机链路问题
/// （信号差/切网瞬间/上游断），此时熔断纯属误伤，清空并暂停。
const LINK_FAIL_WINDOW_SECS: u64 = 10;
const LINK_FAIL_DISTINCT_TARGETS: usize = 8;
/// 自愈后暂停熔断的时长：给链路恢复留时间，暂停期也不累计失败。
const LINK_SELF_HEAL_SUSPEND_SECS: u64 = 30;
/// 熔断命中后的失败时序：必须与真实拨号超时（outbound 2s）一致。
const SUPPRESSED_DIAL_FAIL_SECS: u64 = 2;
/// IP 级熔断：统计窗口 / 触发所需的不同端口数 / 冷却基数与上限。
/// 只统计 ≥1024 的端口：443/80/8080 这些业务口的可达性单独由 key 级熔断判定，
/// 不能因为某个 P2P 探测把同一 CDN IP 的 HTTPS 也一起静音。
const IP_BREAKER_WINDOW_SECS: u64 = 120;
const IP_BREAKER_DISTINCT_PORTS: usize = 3;
const IP_BREAKER_MIN_PORT: u16 = 1024;
const IP_BREAKER_BASE_SECS: u64 = 60;
const IP_BREAKER_CAP_SECS: u64 = 300;

/// 该 IP 是否处于 IP 级冷却（只对高端口生效）。
fn ip_breaker_armed(fails: &DialFails, ip: IpAddr, port: u16, now: Instant) -> bool {
    if port < IP_BREAKER_MIN_PORT {
        return false;
    }
    fails
        .ip_fails
        .get(&ip)
        .map(|st| st.until.map(|u| now < u).unwrap_or(false) && st.blocked.contains(&port))
        .unwrap_or(false)
}

/// 记录一次高端口失败；返回 true 表示本次刚刚进入 IP 级冷却（调用方负责打日志）。
fn ip_breaker_record(fails: &mut DialFails, ip: IpAddr, port: u16, now: Instant) -> bool {
    if port < IP_BREAKER_MIN_PORT {
        return false;
    }
    // 链路自愈暂停期与 key 级熔断共用同一个暂停状态：判定是本机链路问题时，
    // IP 级记账也不能继续累计，否则暂停期内的失败会把刚清空的表重新填满。
    if fails.suspend_until.map(|u| now < u).unwrap_or(false) {
        return false;
    }
    let window = Duration::from_secs(IP_BREAKER_WINDOW_SECS);
    let st = fails.ip_fails.entry(ip).or_default();
    // 已在冷却：只把这次也失败的端口加入静音集合，没失败过的端口不动。
    if st.until.map(|u| now < u).unwrap_or(false) {
        st.blocked.insert(port);
        return false;
    }
    st.ports
        .retain(|_, t| now.saturating_duration_since(*t) <= window);
    st.ports.insert(port, now);
    if st.ports.len() < IP_BREAKER_DISTINCT_PORTS {
        return false;
    }
    st.strikes = st.strikes.saturating_add(1);
    let exp = (st.strikes - 1).min(3);
    let cd = (IP_BREAKER_BASE_SECS << exp).min(IP_BREAKER_CAP_SECS);
    st.until = Some(now + Duration::from_secs(cd));
    st.blocked = st.ports.keys().copied().collect();
    st.ports.clear();
    true
}

/// 成功拨通即清除该端口的 IP 失败记账；冷却本身不下调（它已经按轮次计过）。
fn ip_breaker_clear(fails: &mut DialFails, ip: IpAddr, port: u16) {
    if let Some(st) = fails.ip_fails.get_mut(&ip) {
        st.ports.remove(&port);
        // 成功拨通说明这个端口是健康的：即便 IP 还在冷却，也不再压制它。
        st.blocked.remove(&port);
    }
}

/// 按连续失败次数算冷却时长：1 次不冷却，2 次 10s，翻倍封顶 60s。
fn dial_cooldown(fails: u32) -> Option<Duration> {
    if fails < 2 {
        return None;
    }
    let exp = (fails - 2).min(6);
    Some(Duration::from_secs(
        (DIAL_BREAKER_BASE_SECS << exp).min(DIAL_BREAKER_CAP_SECS),
    ))
}

fn dial_breaker_active(fails: &DialFails, key: &DialKey, now: Instant) -> bool {
    // 链路自愈暂停期一律不熔断：这时候失败多半不是目标的错。
    if fails.suspend_until.map(|u| now < u).unwrap_or(false) {
        return false;
    }
    fails
        .fails
        .get(key)
        .map(|(_, until)| now < *until)
        .unwrap_or(false)
}

/// 记录一次直连失败；返回 true 表示触发了链路自愈（调用方负责打日志）。
fn dial_breaker_record(fails: &mut DialFails, key: DialKey, now: Instant) -> bool {
    if fails.suspend_until.map(|u| now < u).unwrap_or(false) {
        // 暂停期不累计：链路恢复过程中的失败不该被记成目标的连续失败。
        return false;
    }
    fails.suspend_until = None;
    let e = fails.fails.entry(key.clone()).or_insert((0, now));
    e.0 = e.0.saturating_add(1);
    if let Some(cd) = dial_cooldown(e.0) {
        e.1 = now + cd;
    }
    let window = Duration::from_secs(LINK_FAIL_WINDOW_SECS);
    fails.recent.push_back((key.ip(), now));
    while fails
        .recent
        .front()
        .map(|(_, t)| now.saturating_duration_since(*t) > window)
        .unwrap_or(false)
    {
        fails.recent.pop_front();
    }
    // 同一 IP 可能被多个域名共用：按地址去重后才代表「几个不同目标」。
    let distinct: std::collections::HashSet<IpAddr> =
        fails.recent.iter().map(|(ip, _)| *ip).collect();
    if distinct.len() >= LINK_FAIL_DISTINCT_TARGETS {
        fails.fails.clear();
        fails.recent.clear();
        fails.ip_fails.clear();
        fails.suspend_until = Some(now + Duration::from_secs(LINK_SELF_HEAL_SUSPEND_SECS));
        return true;
    }
    false
}

/// 端口拒绝（ECONNREFUSED）只累计目标自身的连续失败，不进入链路自愈判据，
/// 也不参与 IP 级熔断——收到 RST 说明地址可达，只是端口没开。
fn dial_breaker_record_refused(fails: &mut DialFails, key: DialKey, now: Instant) {
    if fails.suspend_until.map(|u| now < u).unwrap_or(false) {
        return;
    }
    let e = fails.fails.entry(key).or_insert((0, now));
    e.0 = e.0.saturating_add(1);
    if let Some(cd) = dial_cooldown(e.0) {
        e.1 = now + cd;
    }
}

fn dial_breaker_clear(fails: &mut DialFails, key: &DialKey) {
    fails.fails.remove(key);
    // 已拨通的地址要从链路自愈的失败窗口里移除：成功证据不能被旧失败继续拖累。
    let ip = key.ip();
    fails.recent.retain(|(i, _)| *i != ip);
}

/// 按实际拨号地址恢复：同地址同端口的域名冷却一并解除。
/// 「目标恢复」是地址级事实，不能让另一个仍在冷却的域名继续留在失败窗口里。
fn dial_breaker_recover(fails: &mut DialFails, ip: IpAddr, port: u16) {
    fails
        .fails
        .retain(|k, _| !(k.ip() == ip && k.port() == port));
    fails.recent.retain(|(i, _)| *i != ip);
}

/// 当前应跳过的地址：已确认冷却的 key（同域名/同端口）与 IP 级熔断地址。
/// 只跳过这些地址，不结束整条连接——同域名其他候选仍要按规则复判后拨号。
fn cooled_addrs(
    fails: &DialFails,
    domain: Option<&str>,
    primary: IpAddr,
    port: u16,
    now: Instant,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut push = |ip: IpAddr| {
        if !out.contains(&ip) {
            out.push(ip);
        }
    };
    if dial_breaker_active(fails, &dial_key(domain, primary, port), now) {
        push(primary);
    }
    if let Some(d) = domain {
        for (key, (_, until)) in fails.fails.iter() {
            if now >= *until || key.port() != port {
                continue;
            }
            if key.domain().map_or(false, |k| k.eq_ignore_ascii_case(d)) {
                push(key.ip());
            }
        }
    }
    if ip_breaker_armed(fails, primary, port, now) {
        push(primary);
    }
    out
}

/// 熔断表清陈旧：冷却结束超过 5 分钟且无新失败的条目丢弃，
/// 保留近期条目以便再次失败时继续升级冷却。
fn dial_breaker_sweep(fails: &mut DialFails) {
    fails
        .fails
        .retain(|_, (_, until)| until.elapsed() < Duration::from_secs(300));
    let stale = Duration::from_secs(300);
    fails.ip_fails.retain(|_, st| {
        st.ports.retain(|_, t| t.elapsed() < stale);
        let live: std::collections::HashSet<u16> = st.ports.keys().copied().collect();
        let cooling = st.until.map(|u| u.elapsed() < stale).unwrap_or(false);
        st.blocked.retain(|p| live.contains(p) || cooling);
        !st.ports.is_empty() || !st.blocked.is_empty() || cooling
    });
}

/// 上限淘汰的排序键：先按「有没有堆积」分组（有堆积的排在后面，别踢正在传输的连接），
/// 同组内越久没有业务数据越先淘汰。
fn victim_rank(idle: Duration, busy: bool) -> (u8, std::cmp::Reverse<u128>) {
    (busy as u8, std::cmp::Reverse(idle.as_millis()))
}

/// 选择上限压力下要被淘汰的连接。closing 的不选（已经在四次挥手，马上自己释放）。
fn pick_victim(conns: &[TcpConn], now: Instant) -> Option<usize> {
    conns
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.closing)
        .min_by_key(|(_, c)| {
            victim_rank(
                now.saturating_duration_since(c.last_active),
                !c.pending.is_empty() || !c.from_relay.is_empty(),
            )
        })
        .map(|(idx, _)| idx)
}

/// 空闲回收判据：既没堆积、也没有半关闭流程，且超过兜底阈值才回收。
/// 正在慢速传输（有 pending/from_relay 数据）的连接绝不按时间踢掉。
fn should_reap_idle(idle: Duration, busy: bool, closing: bool) -> bool {
    !closing && !busy && idle >= Duration::from_secs(TCP_IDLE_REAP_SECS)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct QuicPath {
    ip: IpAddr,
    port: u16,
    domain: Option<String>,
    node: Option<String>,
    route_generation: u64,
}

impl QuicPath {
    fn new(target: &Target, mode: &UdpMode, route_generation: u64) -> Self {
        let node = match mode {
            UdpMode::Ss(node)
            | UdpMode::Socks5(node)
            | UdpMode::Trojan(node)
            | UdpMode::Vless(node)
            | UdpMode::Tuic(node)
            | UdpMode::Hysteria2(node) => Some(if node.node_id.is_empty() {
                node.name.clone()
            } else {
                node.node_id.clone()
            }),
            UdpMode::Direct | UdpMode::Unsupported(_) => None,
        };
        Self {
            ip: target.ip,
            port: target.port,
            domain: if node.is_some() || outbound::is_fake_ip(target.ip) {
                target.domain.clone()
            } else {
                None
            },
            route_generation: if node.is_some() { route_generation } else { 0 },
            node,
        }
    }
}

/// 未知归属的 UDP 报文暂存。等待移出 TUN 主循环：报文先按流堆在这里，
/// UID 返回或到达该流截止时间后再按原序处理，已知流与本地 DNS 不受阻塞。
struct UdpUidStash {
    deadline: Instant,
    packets: VecDeque<(IpEndpoint, IpEndpoint, Vec<u8>)>,
    bytes: usize,
}

struct UdpClient {
    /// 实时连接页里的 UDP/QUIC 会话行；与 TCP 共用同一个 ConnTable。
    conn_id: u64,
    conn_meter: Arc<crate::conns::ConnMeter>,
    quic_path: Option<QuicPath>,
    /// 这条流已被识别为 QUIC（首包像 Initial，或后续包属于已知 QUIC 流）。
    /// 普通 UDP:443 不能被 QUIC 黑洞判定误杀。
    quic: bool,
    /// 上次选路实际使用的归属。首包可能因 UID 晚到先按未知转发；
    /// 一旦补齐就必须用真实 UID 重判，不能沿用旧出口或旧拦截结论。
    decision_uid: Option<u32>,
    /// 上次选路使用的域名快照。QUIC 后续包才读出 SNI 时，路由域名变化
    /// 必须重判；否则会复用首包（无域名）时的出口。
    route_domain: Option<String>,
    tx: mpsc::Sender<(Target, Vec<u8>)>,
    mode: UdpMode,
    task: tokio::task::JoinHandle<()>,
    generation: u64,
    /// 配置代次：热重载后旧会话必须重新选路，普通轮询不能逐包改出口。
    route_generation: u64,
    last: Instant,
}

impl Drop for UdpClient {
    fn drop(&mut self) {
        // Sender 被丢弃时接收端仍会消费旧队列。取消旧任务才能停止旧出口。
        self.task.abort();
    }
}

#[derive(Clone, Copy)]
struct UdpTarget {
    handle: SocketHandle,
    last: Instant,
    generation: u64,
}

/// DNS 回包要投递到的绑定。固定 10.10.10.53/fd00:1::53 用 Fixed；
/// 任意目的 :53 用 Dynamic，并带 generation 防止旧查询回包命中复用后的槽位。
#[derive(Clone, Copy)]
enum DnsReplyTarget {
    Fixed(SocketHandle),
    Dynamic {
        key: (IpAddress, u16),
        generation: u64,
    },
}

fn dynamic_dns_handle(
    dns: &HashMap<(IpAddress, u16), UdpTarget>,
    key: (IpAddress, u16),
    generation: u64,
) -> Option<SocketHandle> {
    dns.get(&key)
        .filter(|t| t.generation == generation)
        .map(|t| t.handle)
}

fn udp_target_has_session(
    clients: &HashMap<(IpAddress, u16, IpAddress, u16), UdpClient>,
    addr: IpAddress,
    port: u16,
) -> bool {
    clients
        .keys()
        .any(|(_, _, dst_addr, dst_port)| *dst_addr == addr && *dst_port == port)
}

/// 目标 socket 的空闲判据：没有待收包、发送缓冲还有空间，且超过空闲阈值。
/// 旧代码要求 `can_send() == false`（发送缓冲满）才回收，空闲目标永远不满足。
fn udp_target_idle(
    sockets: &SocketSet<'_>,
    target: &UdpTarget,
    now: Instant,
    require_idle: bool,
) -> bool {
    let s = sockets.get::<udp::Socket>(target.handle);
    if s.can_recv() || !s.can_send() {
        return false;
    }
    !require_idle || now.duration_since(target.last) >= Duration::from_secs(UDP_TARGET_IDLE_SECS)
}

/// 普通目标与 DNS 动态目标共用一个预算；满时优先淘汰最久空闲、无活动会话的 socket。
fn evict_udp_target(
    sockets: &mut SocketSet<'_>,
    normal: &mut HashMap<(IpAddress, u16), UdpTarget>,
    dns: &mut HashMap<(IpAddress, u16), UdpTarget>,
    clients: &HashMap<(IpAddress, u16, IpAddress, u16), UdpClient>,
    now: Instant,
    require_idle: bool,
) -> bool {
    let mut victim: Option<((IpAddress, u16), bool, u128)> = None;
    for (key, target) in normal.iter() {
        if udp_target_has_session(clients, key.0, key.1) {
            continue;
        }
        if !udp_target_idle(sockets, target, now, require_idle) {
            continue;
        }
        let idle = now.duration_since(target.last).as_millis();
        if victim.as_ref().map(|(_, _, v)| idle > *v).unwrap_or(true) {
            victim = Some((*key, false, idle));
        }
    }
    for (key, target) in dns.iter() {
        if !udp_target_idle(sockets, target, now, require_idle) {
            continue;
        }
        let idle = now.duration_since(target.last).as_millis();
        if victim.as_ref().map(|(_, _, v)| idle > *v).unwrap_or(true) {
            victim = Some((*key, true, idle));
        }
    }
    let Some((key, is_dns, _)) = victim else {
        return false;
    };
    let entry = if is_dns {
        dns.remove(&key)
    } else {
        normal.remove(&key)
    };
    if let Some(target) = entry {
        let _ = sockets.remove(target.handle);
        true
    } else {
        false
    }
}

/// 创建一个动态目标 socket；两张目标表共用 MAX_UDP_TARGETS，超限先淘汰空闲项。
fn ensure_udp_target(
    sockets: &mut SocketSet<'_>,
    normal: &mut HashMap<(IpAddress, u16), UdpTarget>,
    dns: &mut HashMap<(IpAddress, u16), UdpTarget>,
    clients: &HashMap<(IpAddress, u16, IpAddress, u16), UdpClient>,
    addr: IpAddress,
    port: u16,
    now: Instant,
    is_dns: bool,
) -> Option<SocketHandle> {
    let key = (addr, port);
    if let Some(t) = if is_dns {
        dns.get(&key)
    } else {
        normal.get(&key)
    } {
        return Some(t.handle);
    }
    if normal.len() + dns.len() >= MAX_UDP_TARGETS
        && !evict_udp_target(sockets, normal, dns, clients, now, false)
    {
        return None;
    }
    let handle = add_udp_dst_socket(sockets, addr, port)?;
    let generation = UDP_TARGET_GEN.fetch_add(1, Ordering::Relaxed);
    let target = UdpTarget {
        handle,
        last: now,
        generation,
    };
    if is_dns {
        dns.insert(key, target);
    } else {
        normal.insert(key, target);
    }
    Some(handle)
}

fn smol_now(start: Instant) -> SmolInstant {
    SmolInstant::from_millis(start.elapsed().as_millis() as i64)
}

fn dns_v6_addr() -> Ipv6Address {
    // 必须与 Android 侧公布的本地 DNS 一致：Shell 用 "fd00:1::53"，
    // 文本里的 53 是十六进制 0x53；这里传十进制 53 会变成 fd00:1::35，
    // IPv6 DNS 查询会打到没人监听的地�址。
    Ipv6Address::new(0xfd00, 0x0001, 0, 0, 0, 0, 0, 0x53)
}

fn dns_v4_addr() -> Ipv4Address {
    Ipv4Address::new(10, 10, 10, 53)
}

fn is_local_dns_endpoint(ep: IpEndpoint) -> bool {
    if ep.port != 53 {
        return false;
    }
    match ep.addr {
        IpAddress::Ipv4(a) => a == dns_v4_addr(),
        IpAddress::Ipv6(a) => a == dns_v6_addr(),
    }
}

/// 应用被公布的本地 DNS 地址（10.10.10.53 / fd00:1::53）。
/// 无论 DNS 劫持开关如何，这两个地址都必须由本地 DNS 服务端应答：
/// 劫持关闭只应停止接管“其他目的地址”的 53 端口，不能把应用配置的
/// 本地解析器一起切走——否则 TCP 查询会被当成普通连接，截断后失败。
fn is_local_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => Ipv4Address::from_octets(v4.octets()) == dns_v4_addr(),
        IpAddr::V6(v6) => Ipv6Address::from_octets(v6.octets()) == dns_v6_addr(),
    }
}

fn write_tun(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // TUN 正常按整包写入；部分写意味着包会被截断，必须显式报错而不是静默丢弃。
    if (n as usize) != data.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "TUN 部分写入"));
    }
    Ok(())
}

/// RFC 1071 因特网校验和（16 位反码求和）。
fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let w = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            (chunk[0] as u16) << 8
        };
        sum += w as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 合成 ICMP echo reply（v4 type 8→0 / v6 type 128→129），本地代答。
/// 用户态栈不转发 ICMP：测速/探活类 App 用 ping 给服务器排序选路，
/// 全部超时会让它不停重选服务器、测速迟迟不出数（Clash/sing-box TUN 同样本地代答）。
/// 非 echo request、截断或校验和错误的报文返回 None。
fn icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    let version = *pkt.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Icmp {
                return None;
            }
            let ihl = ip.header_len() as usize;
            let total = ip.total_len() as usize;
            if total > pkt.len() || ihl >= total {
                return None;
            }
            let icmp = &pkt[ihl..total];
            if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
                return None;
            }
            if inet_checksum(icmp) != 0 {
                return None;
            }
            let mut out = pkt[..total].to_vec();
            // 交换 src/dst：16 位求和可交换，IPv4 头校验和不变，TTL 不动。
            out[12..16].copy_from_slice(&pkt[16..20]);
            out[16..20].copy_from_slice(&pkt[12..16]);
            out[ihl] = 0;
            out[ihl + 2] = 0;
            out[ihl + 3] = 0;
            let c = inet_checksum(&out[ihl..]);
            out[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
            Some(out)
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Icmpv6 {
                return None;
            }
            let start = 40;
            let end = start + ip.payload_len() as usize;
            if end > pkt.len() {
                return None;
            }
            let icmp = &pkt[start..end];
            if icmp.len() < 8 || icmp[0] != 128 || icmp[1] != 0 {
                return None;
            }
            let mut out = pkt[..end].to_vec();
            out[8..24].copy_from_slice(&pkt[24..40]);
            out[24..40].copy_from_slice(&pkt[8..24]);
            out[start] = 129;
            out[start + 2] = 0;
            out[start + 3] = 0;
            // ICMPv6 校验和含伪头：src + dst + 上层长度 + next_header(58)。
            let mut sum = 0u32;
            for chunk in out[8..40].chunks(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            let len = out.len() - start;
            sum += (len as u32) >> 16;
            sum += (len as u32) & 0xFFFF;
            sum += 58;
            for chunk in out[start..].chunks(2) {
                let w = if chunk.len() == 2 {
                    u16::from_be_bytes([chunk[0], chunk[1]])
                } else {
                    (chunk[0] as u16) << 8
                };
                sum += w as u32;
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let c = !(sum as u16);
            // RFC 4443：ICMPv6 校验和不允许为 0（0 表示未计算）。
            let c = if c == 0 { 0xFFFF } else { c };
            out[start + 2..start + 4].copy_from_slice(&c.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

fn lookup_tcp_dst(pkt: &[u8]) -> Option<(u16, IpAddress)> {
    let version = *pkt.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.syn() && !tcp.ack() {
                Some((tcp.dst_port(), IpAddress::Ipv4(ip.dst_addr())))
            } else {
                None
            }
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.syn() && !tcp.ack() {
                Some((tcp.dst_port(), IpAddress::Ipv6(ip.dst_addr())))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn lookup_udp_flow(pkt: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let version = *pkt.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            Some((
                IpEndpoint::new(IpAddress::Ipv4(ip.src_addr()), udp.src_port()),
                IpEndpoint::new(IpAddress::Ipv4(ip.dst_addr()), udp.dst_port()),
            ))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            Some((
                IpEndpoint::new(IpAddress::Ipv6(ip.src_addr()), udp.src_port()),
                IpEndpoint::new(IpAddress::Ipv6(ip.dst_addr()), udp.dst_port()),
            ))
        }
        _ => None,
    }
}

/// 半开强制小档判据：半开堆积达到阈值「且」大档名额被**真实传输**用掉一半
/// 以上才触发。real_big_used = BIG_TIER_IN_USE - 半开占用的大档数：半开自己
/// 堆得再多也不该把真实连接降档（风暴隔离）；名额充足时即使半开偏高也不降级
/// ——测速/视频多开不该被误伤。内存上限始终由 BIG_TIER_IN_USE 守卫兜底。
fn half_open_downgrade(half_open: usize, real_big_used: usize) -> bool {
    half_open >= TCP_HALFOPEN_SMALL_TIER_AT && real_big_used >= TCP_BUFFER_HIGH_TIER_MAX / 2
}

/// 半开当前占用的大档名额数。入场判定与诊断采样共用同一口径：
/// 按 recv 容量判档（大档 512K / 小档 128K），不另设计数器。
/// 入场时实时计算（而非读 500ms 前的采样），否则风暴前半秒预算形同虚设。
fn half_open_big_count(
    sockets: &SocketSet<'_>,
    pending: &[(IpAddress, u16, SocketHandle, Instant, Instant, UidPhase)],
) -> usize {
    // 两部分都要算，缺一段就会超发名额：
    // ①还在握手的（Listen / SynReceived）—— 旧口径完全看不到，同批次新建的
    //   listener 要等握手完成才进 pending，突发时在空窗里连续超发；
    // ②已握手完成、等应用 accept 的（pending_accept 里）。
    // 已被 accept 的真实连接不计：它们状态是 Established 且不在 pending 里。
    // 去重：握手完成的 socket 在 poll 后仍是 SynReceived/Listen 时可能同时出现在
    // pending 与 sockets 遍历里，按 handle 只算一次，否则 16 个真实连接能把 32 个
    // 大档名额占满、触发本不该发生的降档。
    let mut counted: Vec<SocketHandle> = Vec::with_capacity(pending.len());
    let mut total = 0usize;
    for (_, _, h, _, _, _) in pending {
        if sockets.get::<tcp::Socket>(*h).recv_capacity() == TCP_SOCKET_BUFFER {
            counted.push(*h);
            total += 1;
        }
    }
    for (handle, s) in sockets.iter() {
        let Some(tcp) = tcp::Socket::downcast(s) else {
            continue;
        };
        if !matches!(tcp.state(), tcp::State::Listen | tcp::State::SynReceived)
            || tcp.recv_capacity() != TCP_SOCKET_BUFFER
        {
            continue;
        }
        if counted.contains(&handle) {
            continue;
        }
        total += 1;
    }
    total
}

fn add_listener(
    sockets: &mut SocketSet<'_>,
    addr: IpAddress,
    port: u16,
    stats: &crate::stats::Stats,
    half_open: usize,
    half_open_big: usize,
) -> Option<SocketHandle> {
    let (buf_bytes, tier_denied) = next_tcp_buffer_bytes();
    // 半开大档预算：超出 32 个的半开一律小档入场，把大档留给真实传输。
    // 超预算小档同样计入 tcp_halfopen_downgrade（口径变更后该计数上涨是预期）。
    let over_budget = half_open_big >= TCP_HALFOPEN_BIG_TIER_MAX;
    // 堆积降档只看真实传输占用：半开自己占的大档不算在内。
    let real_big_used = BIG_TIER_IN_USE
        .load(Ordering::Relaxed)
        .saturating_sub(half_open_big);
    let half_open_forced = over_budget || half_open_downgrade(half_open, real_big_used);
    let downgraded = tier_denied || half_open_forced;
    let buf_bytes = if half_open_forced {
        TCP_SOCKET_BUFFER_MIN
    } else {
        buf_bytes
    };
    if tier_denied {
        stats.tcp_buffer_denied.fetch_add(1, Ordering::Relaxed);
    }
    if half_open_forced {
        stats.tcp_halfopen_downgrade.fetch_add(1, Ordering::Relaxed);
    }
    // 缓冲：大档 recv/tx 同 512K（tx 吸收 ACK 回填的调度尖刺），
    // 降级档双向同 128K。
    let tx_bytes = if downgraded {
        buf_bytes
    } else {
        TCP_SOCKET_BUFFER_TX
    };
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; buf_bytes]),
        tcp::SocketBuffer::new(vec![0u8; tx_bytes]),
    );
    // 这个 TUN 数据面是「一条 TCP 连接就是一条本地 smoltcp 连接」，监听 socket 直接
    // 转成已建立连接（state != Listen 后原地复用），所以在这里设一次即全程生效。
    // 关 Nagle：小包（TLS 握手、请求头、交互式请求）被合并就是固定的 RTT 级等待，
    // 这里换不到「少发几个包」的收益，只剩延迟成本。
    socket.set_nagle_enabled(false);
    // 延迟 ACK：smoltcp 默认 10ms，压到 5ms。ACK 回填更快，下行窗口不会因为
    // 等 ACK 而断流；多出来的纯 ACK 包走本机 TUN 上行，几乎没有成本。
    socket.set_ack_delay(Some(Duration::from_millis(ACK_DELAY_MS).into()));
    // 监听 socket 上设一次，accept 出来的连接自动继承：
    // keepalive 负责续住空闲长连接并配合 timeout 识别静默死亡的对端；
    // timeout 同时兜住「SYN 之后客户端消失」的半开连接，避免永久占用缓冲。
    socket.set_keep_alive(Some(Duration::from_secs(TCP_KEEPALIVE_SECS).into()));
    socket.set_timeout(Some(Duration::from_secs(TCP_DEAD_TIMEOUT_SECS).into()));
    if socket
        .listen(IpListenEndpoint {
            addr: Some(addr),
            port,
        })
        .is_err()
    {
        return None;
    }
    TCP_SOCKETS.fetch_add(1, Ordering::Relaxed);
    if !downgraded {
        BIG_TIER_IN_USE.fetch_add(1, Ordering::Relaxed);
    }
    Some(sockets.add(socket))
}

fn add_udp_dst_socket(
    sockets: &mut SocketSet<'_>,
    addr: IpAddress,
    port: u16,
) -> Option<SocketHandle> {
    let mut socket = udp::Socket::new(
        udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
            vec![0u8; UDP_DST_BUF],
        ),
        udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
            vec![0u8; UDP_DST_BUF],
        ),
    );
    if socket
        .bind(IpListenEndpoint {
            addr: Some(addr),
            port,
        })
        .is_err()
    {
        return None;
    }
    Some(sockets.add(socket))
}

/// 每个 UDP 流使用一个真实或代理 UDP 会话。
fn spawn_udp_client(
    client: IpEndpoint,
    mode: UdpMode,
    resp_tx: mpsc::Sender<UdpReply>,
    dns: Arc<std::sync::RwLock<Arc<DnsEngine>>>,
    route_domain: Option<String>,
    route_generation: u64,
    health: Option<crate::udp::UdpHealth>,
    decision_uid: Option<u32>,
    conn_id: u64,
    conn_meter: Arc<crate::conns::ConnMeter>,
) -> UdpClient {
    let (tx, rx) = mpsc::channel::<(Target, Vec<u8>)>(64);
    let generation = UDP_SESSION_GEN.fetch_add(1, Ordering::Relaxed);
    let reply = ReplySender {
        generation,
        tx: resp_tx,
    };
    let task = tokio::spawn(crate::udp::run(
        client,
        mode.clone(),
        rx,
        reply,
        dns,
        health,
    ));
    UdpClient {
        conn_id,
        conn_meter,
        quic_path: None,
        quic: false,
        decision_uid,
        tx,
        mode,
        task,
        generation,
        route_domain,
        route_generation,
        last: Instant::now(),
    }
}

fn udp_action_label(mode: &UdpMode) -> String {
    match mode {
        UdpMode::Direct => "DIRECT".to_string(),
        UdpMode::Unsupported(reason) => format!("BLOCK: {reason}"),
        _ => mode.node().map(|n| n.label()).unwrap_or_default(),
    }
}

fn selected_node(ctx: &Ctx) -> Option<Node> {
    let nodes = ctx.nodes_snapshot();
    if let Some(name) = ctx.selected_snapshot() {
        if let Some(n) = nodes.iter().find(|n| n.node_id == name || n.name == name) {
            return Some(n.clone());
        }
    }
    nodes.first().cloned()
}

fn udp_mode(ctx: &Ctx, action: &Action) -> UdpMode {
    let node = match action {
        Action::Direct => return UdpMode::Direct,
        Action::Block => return UdpMode::Unsupported("规则拦截".into()),
        Action::Proxy => match selected_node(ctx) {
            Some(n) => n,
            None => return UdpMode::Unsupported("没有可用节点".into()),
        },
        Action::Node(name) => {
            // 策略组已在 decide_action 中解析为具体节点；这里不再回落到当前选中节点。
            let nodes = ctx.nodes_snapshot();
            match nodes.iter().find(|n| &n.name == name).cloned() {
                Some(n) => n,
                None => return UdpMode::Unsupported(format!("节点不存在: {}（引用已失效）", name)),
            }
        }
        Action::Group(name) => {
            return UdpMode::Unsupported(format!("策略组未解析: {}", name));
        }
        Action::Missing(name) => {
            return UdpMode::Unsupported(format!("策略引用不存在: {}", name));
        }
    };
    // 节点级 udp:false 优先：即使协议本身支持 UDP，也按用户配置拒绝转发。
    if !node.udp_supported() {
        return if node.udp == Some(false) {
            UdpMode::Unsupported(format!("{} 节点已关闭 UDP（udp: false）", node.label()))
        } else {
            UdpMode::Unsupported(format!("{} 节点不支持 UDP", node.kind))
        };
    }
    match node.kind.as_str() {
        "ss" => UdpMode::Ss(node),
        "socks5" => UdpMode::Socks5(node),
        "trojan" => UdpMode::Trojan(node),
        "vless" => UdpMode::Vless(node),
        "tuic" => UdpMode::Tuic(node),
        "hysteria2" | "hy2" => UdpMode::Hysteria2(node),
        other => UdpMode::Unsupported(format!("{} 节点暂不支持 UDP", other)),
    }
}

/// MITM 拨号共用的候选复判：域名结论只代表首个地址，真实 IP 仍要按
/// 同一份连接上下文重新匹配规则。MITM 路径没有 UID 上下文时传 None。
pub(crate) fn candidate_filter_for(
    ctx: &Arc<Ctx>,
    domain: Option<&str>,
    port: u16,
    uid: Option<u32>,
    sniffed: bool,
) -> Arc<outbound::CandidateFilter> {
    let filter_ctx = ctx.clone();
    let filter_domain = domain.map(str::to_owned);
    Arc::new(move |ip| {
        let (action, _, _) = decide_detail_for(
            &filter_ctx,
            filter_domain.as_deref(),
            ip,
            port,
            None,
            ConnKind::Tcp,
            uid,
            sniffed,
            None,
            false,
        );
        matches!(action, Action::Direct)
    })
}

/// 返回最终出站动作和用于连接日志的判定原因。
fn decide_detail_for(
    ctx: &Ctx,
    domain: Option<&str>,
    ip: IpAddr,
    port: u16,
    source_port: Option<u16>,
    kind: ConnKind,
    uid: Option<u32>,
    sniffed_domain: bool,
    base_domain: Option<&str>,
    record_hits: bool,
) -> (Action, String, Option<String>) {
    // mihomo/sing-box 同款：853 是 DoT/DoQ，私人 DNS 开着时会绕过 53 劫持。
    // 直接拒绝，让 Android 的 opportunistic 模式回落到 VPN DNS。
    if port == 853 && ctx.block_dot() {
        ctx.stats.dot_blocked.fetch_add(1, Ordering::Relaxed);
        return (Action::Block, "DoT(853) 已阻断".to_string(), None);
    }
    let mode = ctx.mode();
    let decision = ctx
        .rules
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .decide_connection(
            &mode,
            &crate::engine::MatchInput {
                domain,
                ip,
                port,
                source_port,
                kind,
                uid,
            },
            sniffed_domain,
            base_domain,
        );
    let filter = ctx.dns().filter_snapshot();
    // dns_only 只接管 DNS：连接层不再按域名改 Block，避免「先判直连、
    // 随后又被通用过滤逻辑拦截」的自相矛盾结果。
    let mode = ctx
        .cfg
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .mode
        .clone();
    let (mut action, mut detail, identity) =
        connection_filter_overlay_for_mode(&mode, decision, domain, &filter);
    if record_hits {
        if let Some(identity) = identity {
            let host = domain.map(str::to_owned).unwrap_or_else(|| ip.to_string());
            let label = if matches!(action, Action::Block) {
                "block"
            } else {
                "route"
            };
            ctx.stats.hits.record_hit(&identity, &host, label);
        }
    }
    // 策略组只在规则/最终策略真正引用它时展开；global 模式仍走当前选中节点。
    let mut group = None;
    if let Action::Group(name) = action.clone() {
        let target = format!(
            "{}:{}",
            domain
                .map(|d| d.to_string())
                .unwrap_or_else(|| ip.to_string()),
            port
        );
        action = resolve_group_action(ctx, &name, kind, Some(&target));
        detail.push_str(&format!(
            "\n策略组 {} → {}",
            name,
            ctx.rules
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .decision_label(&action)
        ));
        group = Some(name);
    }
    if let Action::Missing(name) = &action {
        logging::warn(
            "strategy",
            format!(
                "规则引用的目标已失效：{}；按拦截处理，不回落到当前选中节点",
                name
            ),
        );
        return (
            Action::Block,
            format!("{}；目标 {} 已失效，按拦截处理", detail, name),
            None,
        );
    }
    if let Action::Node(name) = &action {
        if !ctx.nodes_snapshot().iter().any(|n| &n.name == name) {
            logging::warn(
                "strategy",
                format!("节点已不存在：{}；按拦截处理，不回落到当前选中节点", name),
            );
            return (
                Action::Block,
                format!("{}；节点 {} 已不存在，按拦截处理", detail, name),
                None,
            );
        }
    }
    if matches!(action, Action::Proxy) && ctx.nodes_snapshot().is_empty() {
        action = if ctx.block_when_no_node() {
            Action::Block
        } else {
            Action::Direct
        };
        detail = format!(
            "{}；无可用节点，已降级为{}",
            detail,
            if action == Action::Block {
                "拦截"
            } else {
                "直连"
            }
        );
    }
    // HTTPS 连通性探测：直连时这些海外域名根本不可达，挂 4~7s 等超时只会让
    // 系统验证反复失败、每 3s 重探一轮。立即 RST 让 NetworkMonitor 快速回落
    // 到 HTTP 探测（由 probe_http_response 本地代答），VPN 网络秒级变「已验证」。
    // 只拦直连：配置了代理节点时探测走节点，不受影响。
    if port == 443 && matches!(action, Action::Direct) {
        if let Some(d) = domain {
            if is_probe_host(d) {
                logging::info(
                    "probe",
                    format!("连通性探测快速拒绝 {}:{}（直连不可达）", d, port),
                );
                return (
                    Action::Block,
                    "连通性探测：直连不可达，快速拒绝".to_string(),
                    None,
                );
            }
        }
    }
    (action, detail, group)
}

fn resolve_group_action(ctx: &Ctx, name: &str, kind: ConnKind, target: Option<&str>) -> Action {
    let strategy = ctx.strategy_snapshot();
    let transport = match kind {
        ConnKind::Tcp => Transport::Tcp,
        ConnKind::Udp => Transport::Udp,
    };
    match strategy.resolve_group_with_target(name, transport, &ctx.health, target) {
        Ok(r) => {
            logging::info(
                "strategy",
                format!(
                    "{} [{}] 策略组解析：{}",
                    target.unwrap_or("-"),
                    if kind == ConnKind::Tcp { "TCP" } else { "UDP" },
                    r.chain.join(" -> ")
                ),
            );
            Action::Node(r.node)
        }
        Err(e) => {
            let policy = e.policy.chosen(ctx.block_when_no_node());
            logging::warn(
                "strategy",
                format!(
                    "{} [{}] 策略组解析失败：{}（链：{}）；无可用节点策略={:?}",
                    target.unwrap_or("-"),
                    if kind == ConnKind::Tcp { "TCP" } else { "UDP" },
                    e.message,
                    e.chain.join(" -> "),
                    match policy {
                        NoNodePolicy::Block => "BLOCK",
                        NoNodePolicy::Direct => "DIRECT",
                        NoNodePolicy::Global => "GLOBAL",
                    }
                ),
            );
            match policy {
                NoNodePolicy::Direct => Action::Direct,
                _ => Action::Block,
            }
        }
    }
}

/// 依次写空上行缓冲：一次唤醒内连续 write 到 Pending 为止，
/// 写完一块立刻接预取槽里的下一块（流水），把每块的调度往返压到最少。
/// 返回 Ok(()) 表示当前已无待写数据（up_next 也为空），调用方把 up_active 置 false。
async fn write_up_flow<W>(
    w: &mut W,
    up_buf: &mut Vec<u8>,
    up_off: &mut usize,
    up_next: &mut Option<Vec<u8>>,
) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    loop {
        if *up_off >= up_buf.len() {
            match up_next.take() {
                Some(next) => {
                    *up_buf = next;
                    *up_off = 0;
                }
                None => return Ok(()),
            }
        }
        let n = w.write(&up_buf[*up_off..]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "relay upstream write returned 0",
            ));
        }
        *up_off += n;
    }
}

async fn relay_stream(
    stream: BoxStream,
    mut client_rx: mpsc::Receiver<Vec<u8>>,
    server_tx: mpsc::Sender<Vec<u8>>,
    relay_wake: Arc<Notify>,
    read_wake: Arc<Notify>,
) {
    let (mut r, mut w) = tokio::io::split(stream);
    let mut buf = vec![0u8; 16384];
    // 半关闭语义：客户端停止发送（channel 关闭）只关出站写侧，
    // 服务端方向的响应必须继续读完，否则半关闭客户端会丢响应。
    let mut client_done = false;
    // 上行暂存：数据 + 已写偏移。旧实现在 select 处理器里 write_all().await，
    // 上游写不动时整个循环被挂住，下行读取跟着停摆（双向互卡）。
    // 改为独立 write 分支按偏移推进：两个方向在同一个 select 里各自独立，
    // 任一方向阻塞只挂起自己的分支。
    let mut up_buf: Vec<u8> = Vec::new();
    let mut up_off = 0usize;
    let mut up_active = false;
    // 预取槽（流水深度 2）：写当前块的同时允许 recv 分支收取下一块。
    // 没有它时上行严格串行——每块都要「写完 → 回 select → 再收 → 再写」，
    // TLS 写缓冲接近满时每块要多次 Pending 往返，上传速度既慢又抖。
    let mut up_next: Option<Vec<u8>> = None;
    let mut up_shutdown = false;
    // 下行背压：通道满时绝不能阻塞在 send().await——select 会卡在发送分支，
    // 上传方向跟着一起停摆（双向流互卡）。改为把读到的块暂存 staged、
    // 禁用读分支，等主循环搬走数据后 read_wake 唤醒；上传分支全程可服务。
    let mut staged: Option<Vec<u8>> = None;
    loop {
        if let Some(data) = staged.take() {
            match server_tx.try_send(data) {
                Ok(_) => {
                    // 出站数据已入 channel：必须显式唤醒主循环，
                    // 否则它只能靠兜底定时器醒来，稳态下载被判死在上限里。
                    relay_wake.notify_one();
                }
                Err(mpsc::error::TrySendError::Full(data)) => staged = Some(data),
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
        // 客户端 FIN 且上行尾部全部写完，才关出站写侧；
        // 提前 shutdown 会把还没写出去的上传末尾截掉。
        if client_done && !up_active && up_next.is_none() && !up_shutdown {
            let _ = w.shutdown().await;
            up_shutdown = true;
        }
        tokio::select! {
            // 预取：只要槽是空的就收下一块，不与「正在写」互斥，
            // 写块 N 的同时把块 N+1 拿到手。
            msg = client_rx.recv(), if !client_done && up_next.is_none() => {
                match msg {
                    Some(data) => {
                        if up_active {
                            up_next = Some(data);
                        } else {
                            up_buf = data;
                            up_off = 0;
                            up_active = true;
                        }
                    }
                    None => {
                        client_done = true;
                    }
                }
            }
            // 一次唤醒连续写到 Pending 为止，减少 TLS 写缓冲的往返次数；
            // 写完当前块立刻接预取槽里的下一块，流水不中断。
            res = write_up_flow(&mut w, &mut up_buf, &mut up_off, &mut up_next), if up_active => {
                match res {
                    Ok(()) => up_active = false,
                    Err(_) => break,
                }
            }
            res = r.read(&mut buf), if staged.is_none() && server_tx.capacity() > 0 => {
                match res {
                    Ok(0) => break,
                    Ok(n) => staged = Some(buf[..n].to_vec()),
                    Err(_) => break,
                }
            }
            _ = read_wake.notified(), if staged.is_some() || server_tx.capacity() == 0 => {}
        }
    }
    let _ = w.shutdown().await;
}

const DNS_MAX_IN_FLIGHT: usize = 128;
const DNS_TCP_MAX_PER_CONN: usize = 8;
const DNS_MAX_PENDING_REPLIES: usize = 256;
type DnsUdpPacket = (DnsReplyTarget, IpEndpoint, Vec<u8>);

async fn dns_tcp_server(ctx: Arc<Ctx>, pipe: DuplexStream, slots: Arc<Semaphore>) {
    let conn_slots = Arc::new(Semaphore::new(DNS_TCP_MAX_PER_CONN));
    let (mut pr, pw) = tokio::io::split(pipe);
    // RFC 7766 允许乱序应答（客户端按 ID 匹配）：每条查询独立 spawn，
    // 慢查询不再阻塞同一连接上的后续 pipelined 查询。
    let pw = Arc::new(tokio::sync::Mutex::new(pw));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 8192];
    loop {
        let n = match pr.read(&mut chunk).await {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        loop {
            if buf.len() < 2 {
                break;
            }
            let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if buf.len() < 2 + len {
                break;
            }
            let Ok(conn_slot) = conn_slots.clone().acquire_owned().await else {
                return;
            };
            let Ok(resolve_slot) = slots.clone().acquire_owned().await else {
                return;
            };
            let query = buf[2..2 + len].to_vec();
            buf.drain(..2 + len);
            let dns = ctx.dns();
            let dns_slot = ctx.dns.clone();
            let pw = pw.clone();
            tokio::spawn(async move {
                let _conn_slot = conn_slot;
                let started = Instant::now();
                let response = resolve_with_current(dns, dns_slot, &query, started, true).await;
                drop(resolve_slot);
                if let Some(resp) = response {
                    if resp.len() > 0xFFFF {
                        // DNS over TCP 的长度前缀只有 16 位，超长应答只能丢弃
                        return;
                    }
                    let mut out = Vec::with_capacity(resp.len() + 2);
                    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp);
                    let _ = pw.lock().await.write_all(&out).await;
                }
            });
        }
    }
}

fn reap_udp_targets(
    sockets: &mut SocketSet<'_>,
    targets: &mut HashMap<(IpAddress, u16), UdpTarget>,
    now: Instant,
    can_reap: impl Fn(&(IpAddress, u16)) -> bool,
) {
    targets.retain(|key, target| {
        if !can_reap(key) || !udp_target_idle(sockets, target, now, true) {
            return true;
        }
        let _ = sockets.remove(target.handle);
        false
    });
}

/// 单次 DNS 回复的总预算。热重载跨越查询时，旧引擎结果作废，
/// 新引擎必须在原请求剩余的预算内重查，不能重新获得一整套上游超时。
const DNS_REPLY_BUDGET: Duration = Duration::from_secs(20);

/// 查询发起后热重载换过 DNS 引擎：旧应答不能直接回给客户端
/// （新过滤规则可能已拦截该域名），改用当前引擎重查，沿用原请求预算。
async fn resolve_with_current(
    dns: Arc<DnsEngine>,
    slot: Arc<std::sync::RwLock<Arc<DnsEngine>>>,
    query: &[u8],
    started: Instant,
    tcp: bool,
) -> Option<Vec<u8>> {
    // 每次查询完成都要重新核对代次，而不是只核对第一次。A 查询在途时
    // 换到 B，A 回包后向 B 重查；若 B 查询期间又换到 C，B 的应答同样
    // 不能回给客户端，必须继续用 C 重查。所有尝试共用原请求的 20s 预算。
    let mut current = dns;
    let mut requery = false;
    loop {
        let generation = current.generation();
        let remaining = DNS_REPLY_BUDGET.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return None;
        }
        let result = if requery {
            tokio::time::timeout(remaining, current.resolve_requery(query, tcp))
                .await
                .ok()
                .flatten()
        } else if tcp {
            tokio::time::timeout(remaining, current.resolve_tcp(query))
                .await
                .ok()
                .flatten()
        } else {
            tokio::time::timeout(remaining, current.resolve(query))
                .await
                .ok()
                .flatten()
        };
        let latest = slot.read().unwrap_or_else(|p| p.into_inner()).clone();
        if latest.generation() == generation {
            return result;
        }
        current = latest;
        requery = true;
    }
}

fn dispatch_udp_dns(
    sockets: &mut SocketSet<'_>,
    fixed: [SocketHandle; 2],
    dynamic: &mut HashMap<(IpAddress, u16), UdpTarget>,
    ctx: &Ctx,
    slots: &Arc<Semaphore>,
    tx: &mpsc::Sender<DnsUdpPacket>,
) {
    let dns = ctx.dns();
    let dns_slot = ctx.dns.clone();
    let mut dispatch = |handle, binding| {
        let socket = sockets.get_mut::<udp::Socket>(handle);
        let mut received = false;
        while let Ok((payload, meta)) = socket.recv() {
            received = true;
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                ctx.stats
                    .dns_overload_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let query = payload.to_vec();
            let endpoint = meta.endpoint;
            let dns = dns.clone();
            let fit_dns = dns.clone();
            let dns_slot = dns_slot.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let started = Instant::now();
                if let Some(response) =
                    resolve_with_current(dns, dns_slot, &query, started, false).await
                {
                    let ipv6 = matches!(endpoint.addr, IpAddress::Ipv6(_));
                    let response = fit_dns.fit_udp_response_for(&query, response, ipv6);
                    let _ = tx.send((binding, endpoint, response)).await;
                }
            });
        }
        received
    };
    for handle in fixed {
        dispatch(handle, DnsReplyTarget::Fixed(handle));
    }
    for (key, target) in dynamic {
        let binding = DnsReplyTarget::Dynamic {
            key: *key,
            generation: target.generation,
        };
        if dispatch(target.handle, binding) {
            target.last = Instant::now();
        }
    }
}

fn flush_udp_dns_replies(
    sockets: &mut SocketSet<'_>,
    dynamic: &mut HashMap<(IpAddress, u16), UdpTarget>,
    rx: &mut mpsc::Receiver<DnsUdpPacket>,
    pending: &mut VecDeque<DnsUdpPacket>,
    stats: &Stats,
) {
    while pending.len() < DNS_MAX_PENDING_REPLIES {
        match rx.try_recv() {
            Ok(reply) => pending.push_back(reply),
            Err(_) => break,
        }
    }
    // Each queued reply gets one chance per round. A full destination socket
    // should not delay replies to other destinations.
    for _ in 0..pending.len() {
        let Some((binding, endpoint, data)) = pending.pop_front() else {
            break;
        };
        let handle = match binding {
            DnsReplyTarget::Fixed(handle) => Some(handle),
            DnsReplyTarget::Dynamic { key, generation } => {
                dynamic_dns_handle(dynamic, key, generation)
            }
        };
        let Some(handle) = handle else {
            stats.dns_stale_reply.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let socket = sockets.get_mut::<udp::Socket>(handle);
        match socket.send_slice(&data, endpoint) {
            Ok(()) => {
                if let DnsReplyTarget::Dynamic { key, .. } = binding {
                    if let Some(target) = dynamic.get_mut(&key) {
                        target.last = Instant::now();
                    }
                }
            }
            Err(udp::SendError::BufferFull) => pending.push_back((binding, endpoint, data)),
            Err(udp::SendError::Unaddressable) => {}
        }
    }
}

/// TUN 协议栈是否已进入读循环：nativeStart 用它做「启动成功」确认。
pub static STACK_READY: AtomicBool = AtomicBool::new(false);
/// 协议栈在非停机状态下退出：壳层必须据此重建 TUN，不能继续显示已连接。
pub static STACK_FAILED: AtomicBool = AtomicBool::new(false);

pub async fn run(fd: RawFd, ctx: Arc<Ctx>) -> io::Result<()> {
    STACK_FAILED.store(false, Ordering::Release);
    STACK_READY.store(false, Ordering::Release);
    let result = run_inner(fd, ctx.clone()).await;
    STACK_READY.store(false, Ordering::Release);
    if result.is_err() || !ctx.shutdown.load(Ordering::Relaxed) {
        STACK_FAILED.store(true, Ordering::Release);
        // 失效会话立即冻结 uptime：界面不能继续显示「运行时长增长中的已连接」。
        ctx.stats
            .stopped_at
            .store(crate::stats::now_ms() as i64, Ordering::Relaxed);
        if let Err(e) = &result {
            crate::logging::error("tun", format!("协议栈退出，需要重建 TUN：{}", e));
        } else {
            crate::logging::error("tun", "协议栈非停机状态退出，需要重建 TUN");
        }
    }
    result
}

async fn run_inner(fd: RawFd, ctx: Arc<Ctx>) -> io::Result<()> {
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
    let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    let async_fd = unsafe { tokio::io::unix::AsyncFd::register(owned)? };
    STACK_READY.store(true, Ordering::Release);

    let mtu = ctx
        .cfg
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .mtu
        .clamp(1280, 9000);
    ctx.stats.tun_mtu.store(mtu as i64, Ordering::Relaxed);
    let rx_verify = ctx
        .cfg
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .tun_rx_checksum_verify;
    let mut device = TunDevice::new(mtu, ctx.stats.clone(), rx_verify);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(Instant::now()));
    iface.update_ip_addrs(|addrs| {
        let mut failed = 0usize;
        for cidr in [
            IpCidr::new(IpAddress::v4(10, 10, 10, 1), 24),
            // DNS 端点必须在 TUN 内但又不是 Android 接口地址：
            // 若和 addAddress 相同，内核会把发往它的报文当本机投递，根本不写进 TUN。
            IpCidr::new(IpAddress::v4(10, 10, 10, 53), 32),
            IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfd00, 1, 0, 0, 0, 0, 0, 1)),
                64,
            ),
            IpCidr::new(IpAddress::Ipv6(dns_v6_addr()), 128),
        ] {
            if addrs.push(cidr).is_err() {
                failed += 1;
            }
        }
        if failed > 0 {
            logging::warn(
                "netstack",
                format!(
                    "TUN 地址容量不足，{} 个地址未加入（IPv6 可能不可用）",
                    failed
                ),
            );
        }
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 1, 0, 0, 0, 0, 0, 1));
    // 关键：允许接管发往任意公网 IP / IPv6 的报文（TUN 模式必需）
    iface.set_any_ip(true);

    let mut sockets = SocketSet::new(vec![]);

    let mut dns4_socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 16384]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 16384]),
    );
    dns4_socket
        .bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(dns_v4_addr())),
            port: 53,
        })
        .map_err(|e| outbound::io_err(format!("绑定 IPv4 DNS 端口失败: {:?}", e)))?;
    let dns4_handle = sockets.add(dns4_socket);

    let mut dns6_socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 16384]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 16384]),
    );
    dns6_socket
        .bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv6(dns_v6_addr())),
            port: 53,
        })
        .map_err(|e| outbound::io_err(format!("绑定 IPv6 DNS 端口失败: {:?}", e)))?;
    let dns6_handle = sockets.add(dns6_socket);

    let dns_slots = Arc::new(Semaphore::new(DNS_MAX_IN_FLIGHT));
    let (dns_tx, mut dns_rx) = mpsc::channel::<DnsUdpPacket>(128);
    let mut dns_pending = VecDeque::new();
    // 任意目的地址的 53 端口：按目的地址动态建 socket，应答源地址才能保持 8.8.8.8:53 等原值。
    let mut dns_udp_dsts: HashMap<(IpAddress, u16), UdpTarget> = HashMap::new();

    // 同一 endpoint 允许挂多个 listener：smoltcp 的 listen() 不做全局 endpoint 唯一性校验，
    // process_tcp 按插入顺序取第一个 accepts() 的 socket，Listen socket 遇到带 ACK 的包会让位。
    let mut listeners: HashMap<(IpAddress, u16), Vec<(SocketHandle, Instant)>> = HashMap::new();
    // 本轮 RX burst 里已被某个 SYN 认领的 listener。poll 在 burst 之后才跑，
    // 期间所有 listener 都还是 Listen，按状态判据会全部命中同一个 socket，
    // 第二条 SYN 无人认领会被 iface 直接 RST（不是静默等重传）。
    let mut claimed: HashSet<SocketHandle> = HashSet::new();
    // QUIC 假活探测按实际出口与目标归属，切换出口独立试探。
    // 只有「持续有上行、却一个回包都没见到」才算假活；纯空闲会话不判死，
    // 否则 keepalive 间隔长的 QUIC 会被误杀。
    let mut quic_probe: HashMap<QuicPath, (Instant, Instant, bool)> = HashMap::new();
    let mut udp_uid_stash: HashMap<(IpAddress, u16, IpAddress, u16), UdpUidStash> = HashMap::new();
    // 等满 200ms 仍未知的流进入短期负缓存：后续包直接按未知放行，
    // 不能每 200ms 重新登记一次 UID 查询（无线程取队列时会白烧 CPU）。
    let mut udp_uid_unknown: HashMap<(IpAddress, u16, IpAddress, u16), Instant> = HashMap::new();
    // 判为 UDP 黑洞的路径 + 判定时刻，有效期 10 分钟。
    let mut quic_blackhole: HashMap<QuicPath, Instant> = HashMap::new();
    let mut quic_initial = crate::quic::InitialSniffer::new();
    let mut sniff_buffer = [0u8; TLS_SNI_PEEK_MAX];
    let mut pending_accept: Vec<(IpAddress, u16, SocketHandle, Instant, Instant, UidPhase)> =
        Vec::new();
    let mut conns: Vec<TcpConn> = Vec::new();
    // 判别仪表节拍：每 500ms 扫一次连接队列水位。
    let mut last_meter = Instant::now();
    // 每连接速率采样节拍：10s 一次（太短会被瞬时抖动放大）。
    let mut last_rate_sample = Instant::now();
    // 摊销批大小：1024 条连接 × 各自 10s 窗口 → 稳态每 10s 约 1024 条到期，
    // 每轮 64 条在 1ms 轮询下 16ms 内就能消化完，远快于到期速度。
    const RATE_BATCH: usize = 64;
    let mut rate_top: Vec<(u64, u64, &'static str)> = Vec::new();
    // 出站数据唤醒：relay 读到上游数据后 notify，主循环立刻排空，
    // 而不是只能等兜底定时器；否则单连接稳态吞吐被「每轮块数 / 轮询间隔」卡死。
    let relay_wake = Arc::new(Notify::new());

    let mut udp_dsts: HashMap<(IpAddress, u16), UdpTarget> = HashMap::new();
    let mut udp_clients: HashMap<(IpAddress, u16, IpAddress, u16), UdpClient> = HashMap::new();
    let (udp_resp_tx, mut udp_resp_rx) = mpsc::channel::<UdpReply>(256);
    let mut udp_replies = VecDeque::<UdpReply>::new();

    let mut pending_out: VecDeque<Vec<u8>> = VecDeque::new();
    let mut write_blocked = false;
    let mut last_sweep = Instant::now();
    let mut last_quic_check = Instant::now();
    // 全局暂存停搬标志（合计 ≥32MB 置位、≤24MB 清零，滞回防振荡）。
    let mut global_drain_paused = false;
    // 直连拨号失败冷却表：主循环判定 + 拨号任务记录，跨任务共享。
    let dial_fails: Arc<Mutex<DialFails>> = Arc::new(Mutex::new(DialFails::default()));
    let start = Instant::now();

    logging::info(
        "tun",
        "用户态协议栈已启动 (10.10.10.1/24, fd00:1::1/64, DNS 10.10.10.53 + fd00:1::53)",
    );

    // 主循环耗时仪表：结算「select 返回 → 本轮处理完、下一轮 select 前」的时间。
    // 长轮会饿死同循环里的其他连接，这个数比主观体感可靠。
    let mut round_started: Option<Instant> = None;
    // 每轮 CPU 结算基线：(tid, 线程CPU纳秒)。tokio worker 会迁移 task，
    // 轮首尾 tid 不一致时本轮 CPU 样本作废（墙钟毫秒不受影响）。
    let mut round_cpu: Option<(i64, u64)> = None;
    // 每秒 CPU 占比采样基线：(tid, CPU纳秒, 墙钟)。口径 = 主循环所在 worker
    // 的整线程占用（含同 worker 的拨号/DNS 任务），用于判定「阻塞还是算力」。
    let mut cpu_pct_base: Option<(i64, u64, Instant)> = None;
    loop {
        if ctx.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if let Some(t) = round_started.take() {
            let ms = t.elapsed().as_millis() as u64;
            ctx.stats.loop_round_ms_last.store(ms, Ordering::Relaxed);
            ctx.stats.loop_round_ms_max.fetch_max(ms, Ordering::Relaxed);
            let tid = current_tid();
            let cpu = thread_cpu_ns();
            if let (Some(cpu1), Some((tid0, cpu0))) = (cpu, round_cpu.take()) {
                if tid0 == tid {
                    let us = cpu1.saturating_sub(cpu0) / 1_000;
                    ctx.stats.loop_cpu_us_last.store(us, Ordering::Relaxed);
                    ctx.stats.loop_cpu_us_max.fetch_max(us, Ordering::Relaxed);
                }
            }
            if let Some(cpu1) = cpu {
                match cpu_pct_base {
                    Some((tid0, cpu0, t0)) if tid0 == tid => {
                        let wall = t0.elapsed();
                        if wall >= Duration::from_secs(1) {
                            let wall_us = (wall.as_micros() as u64).max(1);
                            let pct = (cpu1.saturating_sub(cpu0) / 1_000 * 100 / wall_us).min(100);
                            ctx.stats.loop_thread_cpu_pct.store(pct, Ordering::Relaxed);
                            cpu_pct_base = Some((tid, cpu1, Instant::now()));
                        }
                    }
                    // worker 迁移或首次采样：重置基线，占比保持上一次有效值。
                    _ => cpu_pct_base = Some((tid, cpu1, Instant::now())),
                }
            }
        }
        // 切网（蜂窝↔Wi-Fi）后旧网络的 QUIC 假活结论必须失效：壳层置位，这里整表清空。
        if ctx.quic_clear.swap(false, Ordering::Relaxed) {
            let n = quic_blackhole.len();
            quic_blackhole.clear();
            quic_probe.clear();
            quic_initial.clear();
            if n > 0 {
                logging::info("tun", format!("网络切换：清空 {} 条 QUIC 黑洞判定", n));
            }
        }

        // 空闲时降低唤醒频率；有 tx backlog 或写阻塞时保持 1ms 兜底。
        // 新报文到达、TUN 可写、出站数据入队都会立即唤醒，这里的兜底只防漏唤醒。
        let idle = conns.is_empty() && udp_clients.is_empty();
        // 高水位不再停读 TUN：停读会把客户端 ACK 一起饿死——ACK 进不来，
        // smoltcp 的 tx 缓冲不释放，中继 pending 到顶后暂停读上游，表现就是
        // 「下载中途掉速再恢复」的锯齿。所有入队点（device.transmit / ICMP /
        // UDP / DNS）各自按 pending_cap 封顶，读取本身不会让队列无界增长。
        // 只在极端失控（4 倍上限）时兜底停读。
        let read_starved = pending_out.len() >= device.pending_cap.saturating_mul(4);
        // 嗅探窗口的截止时间必须在分支之前算：空闲分支原来固定 250ms，
        // 「只有一条正在等 SNI 的连接」时会被误判成空闲，首包白等约 250ms。
        let now_deadline = Instant::now();
        let udp_deadline = udp_uid_stash
            .values()
            .map(|st| st.deadline.saturating_duration_since(now_deadline))
            .min();
        let app_deadline = match (app_deadline_in(&pending_accept, now_deadline), udp_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let wait = if write_blocked
            || !pending_out.is_empty()
            || !dns_pending.is_empty()
            || (!global_drain_paused && has_relay_backlog(&conns))
        {
            Duration::from_millis(1)
        } else if idle {
            // 无任何连接时的兜底：新报文/新事件都由 readable 立即唤醒，这里只防漏唤醒。
            // 1s → 3s：息屏后台少 2/3 的空轮（每轮都要读 TUN + poll），
            // 有嗅探/接入截止时间时仍按截止时间醒。
            match app_deadline {
                Some(d) => Duration::from_millis(d.as_millis().clamp(1, 1000) as u64),
                None => Duration::from_millis(3000),
            }
        } else {
            // 空闲长连接不再每 20ms 空转：按 smoltcp 给出的最近截止时间醒，
            // 重传、握手、keepalive 仍按各自时间点处理。
            let proto_ms = iface
                .poll_delay(smol_now(start), &sockets)
                .map(|d| d.total_millis() as u64)
                .unwrap_or(MAX_PROTO_WAIT_MS)
                .clamp(1, MAX_PROTO_WAIT_MS);
            let ms = match app_deadline {
                Some(d) => proto_ms.min(d.as_millis().clamp(1, MAX_PROTO_WAIT_MS as u128) as u64),
                None => proto_ms,
            };
            Duration::from_millis(ms.max(1))
        };
        // 事件驱动：TUN 可读、TUN 可写、UDP 响应、DNS 响应任一到达即唤醒。
        // 高水位不再停读（ACK 必须持续回填）；只有 read_starved 极端失控才兜底。
        tokio::select! {
            // readable 只负责唤醒并清掉就绪位；真正的读取在下方固定步骤执行，
            // 不再「赌 select 选中这个分支」——边沿触发或漏唤醒会把 RX 停住，
            // RX 一停 ACK 回填就慢，下行窗口跟着被压。
            r = async_fd.readable(), if !read_starved => {
                if let Ok(mut g) = r {
                    g.clear_ready();
                }
            }
            r = async_fd.writable(), if write_blocked => {
                if let Ok(mut g) = r {
                    g.clear_ready();
                    write_blocked = false;
                }
            }
            r = udp_resp_rx.recv(), if udp_replies.len() < 512 => {
                if let Some(reply) = r {
                    udp_replies.push_back(reply);
                }
            }
            r = dns_rx.recv(), if dns_pending.len() < DNS_MAX_PENDING_REPLIES => {
                if let Some(reply) = r {
                    dns_pending.push_back(reply);
                }
            }
            // 出站数据到达即唤醒：relay 读到上游数据后 notify_one，
            // 这里醒来后紧接着的 drain 段把 channel 搬进 smoltcp。
            // Notify 会保留一个 permit，drain 与唤醒之间不会丢事件。
            _ = relay_wake.notified() => {}
            _ = ctx.uid_wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }

        // 唤醒计数：配合 uptime 可算出后台平均每秒轮数（省电验收用）。
        ctx.stats.loop_rounds.fetch_add(1, Ordering::Relaxed);
        if idle {
            ctx.stats.loop_rounds_idle.fetch_add(1, Ordering::Relaxed);
        }
        round_started = Some(Instant::now());
        round_cpu = thread_cpu_ns().map(|c| (current_tid(), c));
        claimed.clear();
        // 读 TUN 是每轮固定步骤：非阻塞读到 WouldBlock 即止，单轮最多 MAX_RX_BURST 包。
        // 只有 read_starved（极端失控）才跳过；普通高水位照读，ACK 必须持续回填。
        if !read_starved {
            let mut rounds = 0;
            loop {
                rounds += 1;
                if rounds > MAX_RX_BURST {
                    break;
                }
                match device.read_rx(async_fd.get_ref().as_raw_fd()) {
                    Ok(Some(pkt)) => {
                        ctx.stats
                            .up_bytes
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        // ICMP echo 本地代答：不进 smoltcp（它不路由非本机目的地址，
                        // 转发型 ping 会被静默丢弃），直接合成应答写回 TUN。
                        if pkt.first().map(|b| b >> 4) == Some(6)
                            && !ctx.cfg.read().unwrap_or_else(|p| p.into_inner()).ipv6
                        {
                            continue;
                        }
                        if let Some(reply) = icmp_echo_reply(&pkt) {
                            if pending_out.len() < device.pending_cap {
                                pending_out.push_back(reply);
                            }
                            continue;
                        }
                        if let Some((port, addr)) = lookup_tcp_dst(&pkt) {
                            let key = (addr, port);
                            // 每条 SYN 独占一个未被认领的 Listen socket；没有就新建。
                            let mut reuse = None;
                            if let Some(v) = listeners.get(&key) {
                                for (h, _) in v {
                                    if !claimed.contains(h)
                                        && sockets.get::<tcp::Socket>(*h).state()
                                            == tcp::State::Listen
                                    {
                                        reuse = Some(*h);
                                        break;
                                    }
                                }
                            }
                            let handle = match reuse {
                                Some(h) => Some(h),
                                None => {
                                    let hob = half_open_big_count(&sockets, &pending_accept);
                                    add_listener(
                                        &mut sockets,
                                        addr,
                                        port,
                                        &ctx.stats,
                                        pending_accept.len(),
                                        hob,
                                    )
                                }
                                .map(|h| {
                                    listeners.entry(key).or_default().push((h, Instant::now()));
                                    h
                                }),
                            };
                            if let Some(h) = handle {
                                claimed.insert(h);
                            }
                        }
                        if let Some((_, dst)) = lookup_udp_flow(&pkt) {
                            let is_dns = dst.port == 53
                                && (ctx.dns().hijack_enabled() || is_local_dns_endpoint(dst));
                            // 劫持端口 53 的回包要保留原目的地址；固定 DNS 已有 socket。
                            // 普通 UDP 只绑定到 smoltcp，等待校验后再为每个报文选出口。
                            if !(is_dns && is_local_dns_endpoint(dst))
                                && ensure_udp_target(
                                    &mut sockets,
                                    &mut udp_dsts,
                                    &mut dns_udp_dsts,
                                    &udp_clients,
                                    dst.addr,
                                    dst.port,
                                    Instant::now(),
                                    is_dns,
                                )
                                .is_none()
                            {
                                continue;
                            }
                        }
                        device.rx.push_back(pkt);
                    }
                    Ok(None) => break,
                    Err(e) => {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        // 读错误不是主动停机：绝不能写 shutdown，否则 run() 会把
                        // 这次致命错误当成正常退出，服务端永远收不到需要重建。
                        logging::error("tun", format!("读取失败，协议栈退出: {}", e));
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("TUN 读取失败: {e}"),
                        ));
                    }
                }
            }
        }

        // 协作让出①：RX burst 之后让同 worker 的拨号/DNS 任务跑一轮，
        // 避免长轮把它们饿死（排队尖刺的来源）。
        tokio::task::yield_now().await;
        let now = smol_now(start);
        let _ = iface.poll(now, &mut device, &mut sockets);

        // TCP 监听器 -> 已建立连接
        let mut lost: Vec<(IpAddress, u16, SocketHandle)> = Vec::new();
        let mut accepted: Vec<(IpAddress, u16, SocketHandle, Instant)> = Vec::new();
        for (key, v) in listeners.iter() {
            for (handle, _) in v {
                let state = sockets.get::<tcp::Socket>(*handle).state();
                if state != tcp::State::Listen {
                    lost.push((key.0, key.1, *handle));
                    accepted.push((key.0, key.1, *handle, Instant::now()));
                }
            }
        }
        for (addr, port, handle) in lost {
            let mut empty = false;
            if let Some(v) = listeners.get_mut(&(addr, port)) {
                v.retain(|(h, _)| *h != handle);
                empty = v.is_empty();
            }
            if empty {
                listeners.remove(&(addr, port));
            }
        }
        for (addr, port, handle, accepted_at) in accepted {
            // 半开连接也要封顶：每个 socket 带 256K 缓冲，只靠 listeners 上限兜不住。
            // 超限时先清掉最早那一条（它等首包/握手的时间最长，基本已经废了）。
            if pending_accept.len() >= MAX_PENDING_ACCEPT {
                let (a, p, h, _, _, _) = pending_accept.remove(0);
                logging::warn(
                    "tun",
                    format!(
                        "等待首包的连接过多({})，丢弃最早一条 {}:{}",
                        MAX_PENDING_ACCEPT,
                        IpAddr::from(a),
                        p
                    ),
                );
                release_tcp_socket(&mut sockets, h);
            }
            pending_accept.push((
                addr,
                port,
                handle,
                accepted_at,
                Instant::now(),
                UidPhase::Fresh,
            ));
        }
        // 不再为已消费端口预建 standby listener：收包路径只在 SYN&&!ACK 时按需建，
        // 下一条新连接的 SYN 自己会拿到 socket。预建的 standby 每个白占 512K+256K 大档，
        // 挂到过期才释放，会把大档名额挤给空气、让真连接触发降级。

        // 新连接建立
        let mut still_pending = Vec::new();
        let tier_tight =
            BIG_TIER_IN_USE.load(Ordering::Relaxed) >= TCP_BUFFER_HIGH_TIER_MAX * 3 / 4;
        for (addr, port, handle, accepted_at, sniff_at, uid_phase) in pending_accept.into_iter() {
            // 大档名额紧张（≥96/128）时快清陈旧半开：SNI 等待只有 60ms，
            // linger 到 5s 仍未完成握手/首包判定的基本是客户端已放弃的预连/弃连，
            // 回收它们把大档名额还给真实传输。名额宽裕时不动，仍走 180s 超时，
            // 避免误杀正常慢首包连接（修一个风暴引入另一个偶发断连）。
            if tier_tight && accepted_at.elapsed() >= Duration::from_secs(TCP_HALFOPEN_REAP_SECS) {
                logging::info(
                    "tun",
                    format!(
                        "大档名额紧张，快清 {}s 无首包的半开连接 {}:{}",
                        TCP_HALFOPEN_REAP_SECS,
                        IpAddr::from(addr),
                        port
                    ),
                );
                release_tcp_socket(&mut sockets, handle);
                ctx.stats
                    .tcp_halfopen_reaped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let state = sockets.get::<tcp::Socket>(handle).state();
            match state {
                tcp::State::Established => {
                    // 连接总数上限：每条连接带协议栈缓冲与中继任务，不能让内存无界增长。
                    // 但绝不能像旧逻辑那样「满了就拒绝新连接」——那会让所有 APP 一起断网。
                    // 先淘汰最久没有业务数据的那条（死连接早就该被 keepalive/timeout 清掉，
                    // 走到这里说明对端还活着但没流量），实在没有可淘汰的才拒绝。
                    if conns.len() >= MAX_TCP_CONNS {
                        let now_i = Instant::now();
                        if let Some(idx) = pick_victim(&conns, now_i) {
                            let victim = conns.swap_remove(idx);
                            ctx.conns
                                .write()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(victim.snap);
                            let victim_ep = sockets
                                .get::<tcp::Socket>(victim.handle)
                                .remote_endpoint()
                                .map(|e| e.to_string())
                                .unwrap_or_else(|| "-".into());
                            let idle_secs = now_i
                                .saturating_duration_since(victim.last_active)
                                .as_secs();
                            release_tcp_socket(&mut sockets, victim.handle);
                            ctx.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
                            ctx.stats.tcp_limit_evicted.fetch_add(1, Ordering::Relaxed);
                            logging::warn(
                                "tun",
                                format!(
                                    "并发连接达到上限({})，淘汰最久空闲连接 {}（空闲 {}s）",
                                    MAX_TCP_CONNS, victim_ep, idle_secs
                                ),
                            );
                        } else {
                            logging::warn(
                                "tun",
                                format!(
                                    "并发连接达到上限({})，暂无可淘汰连接，拒绝新连接",
                                    MAX_TCP_CONNS
                                ),
                            );
                            release_tcp_socket(&mut sockets, handle);
                            continue;
                        }
                    }
                    let remote = sockets.get::<tcp::Socket>(handle).remote_endpoint();
                    let local_ip = IpAddr::from(addr);
                    // App 归属：用 (客户端端口, 目标地址, 目标端口) 查壳层下发的 socket 表。
                    // 客户端 IP 只作精确匹配用——TUN 里是 VPN 地址、表里是物理网卡地址，
                    // 所以真正的定位靠端口，IP 对不上是常态而不是异常。
                    // App 归属：首次选路前做一次限时查询。管道读表有轮询间隔，
                    // 若不等这一下，首包会先按「未知」放出去，UID 回传后同一连接
                    // 仍然能继续发数据——按 UID 拒绝的规则等于失效。
                    // UID 查询不再阻塞主循环：第一次遇到未知归属时只登记查询并
                    // 把连接放回等待队列，期间主循环继续收包（ClientHello 留在
                    // socket 里不会被消费）。归属回来或到达该连接自己的截止时间后，
                    // 才进入分流/嗅探；嗅探预算从这一刻重新计时。
                    let client_uid = remote.and_then(|r| {
                        ctx.peek_uid(
                            crate::uidmap::UidProto::Tcp,
                            IpAddr::from(r.addr),
                            r.port,
                            local_ip,
                            port,
                        )
                    });
                    let mut sniff_at = sniff_at;
                    let mut uid_phase = uid_phase;
                    let now = Instant::now();
                    let mut resolved_now = false;
                    match uid_phase {
                        UidPhase::Done | UidPhase::MitmDone => {}
                        UidPhase::Fresh => {
                            if client_uid.is_some() {
                                uid_phase = UidPhase::Done;
                                resolved_now = true;
                            } else if ctx.uid_needed() {
                                if let Some(r) = remote {
                                    ctx.note_uid_pending(UidPendingFlow {
                                        proto: crate::uidmap::UidProto::Tcp,
                                        client_ip: IpAddr::from(r.addr),
                                        client_port: r.port,
                                        server_ip: local_ip,
                                        server_port: port,
                                    });
                                }
                                uid_phase = UidPhase::Waiting(now + UID_WAIT_TCP);
                                still_pending.push((
                                    addr,
                                    port,
                                    handle,
                                    accepted_at,
                                    sniff_at,
                                    uid_phase,
                                ));
                                continue;
                            } else {
                                // 只有连接页在看归属：登记异步查询后立即放行，
                                // 选中行随后由 nativeConnections 补填，不拖首包。
                                if ctx.uid_ui_demand() {
                                    if let Some(r) = remote {
                                        ctx.note_uid_pending(UidPendingFlow {
                                            proto: crate::uidmap::UidProto::Tcp,
                                            client_ip: IpAddr::from(r.addr),
                                            client_port: r.port,
                                            server_ip: local_ip,
                                            server_port: port,
                                        });
                                    }
                                }
                                uid_phase = UidPhase::Done;
                            }
                        }
                        UidPhase::Waiting(deadline) => {
                            if client_uid.is_some() {
                                // 等过归属才拿到的连接：SNI 计时从现在开始，
                                // 不能把等待的 200ms 算进 60ms 嗅探窗口。
                                sniff_at = now;
                                uid_phase = UidPhase::Done;
                                resolved_now = true;
                            } else if now < deadline {
                                still_pending.push((
                                    addr,
                                    port,
                                    handle,
                                    accepted_at,
                                    sniff_at,
                                    uid_phase,
                                ));
                                continue;
                            } else {
                                // 到期仍未知：标成 Done，只从这里进入一次嗅探窗口。
                                ctx.stats.uid_unknown.fetch_add(1, Ordering::Relaxed);
                                ctx.stats
                                    .uid_wait_timeout
                                    .fetch_add(1, Ordering::Relaxed);
                                sniff_at = now;
                                uid_phase = UidPhase::Done;
                            }
                        }
                        UidPhase::MitmWaiting(deadline) => {
                            if client_uid.is_some() {
                                uid_phase = UidPhase::MitmDone;
                                resolved_now = true;
                            } else if now < deadline {
                                still_pending.push((
                                    addr,
                                    port,
                                    handle,
                                    accepted_at,
                                    sniff_at,
                                    uid_phase,
                                ));
                                continue;
                            } else {
                                ctx.stats
                                    .uid_wait_timeout
                                    .fetch_add(1, Ordering::Relaxed);
                                uid_phase = UidPhase::MitmDone;
                            }
                        }
                    }
                    if resolved_now {
                        ctx.stats.uid_resolved.fetch_add(1, Ordering::Relaxed);
                    }
                    let mut domain = ctx
                        .dns()
                        .reverse
                        .lock()
                        .ok()
                        .and_then(|m| m.lookup(local_ip));
                    let has_dns_domain = domain.is_some();
                    let dns_conn = port == 53
                        && (ctx.dns().hijack_enabled() || is_local_dns_ip(local_ip));
                    let mut sni: Option<String> = None;
                    let mut sniff_attempted = false;
                    let mitm = ctx.mitm();
                    // 443 的 MITM 需要真实 SNI 才能签出匹配的叶子证书。这个提取
                    // 与「域名嗅探」分流开关是两件事：关闭嗅探只应停止用 SNI
                    // 参与选路，不能把 MITM 一起关掉，否则 QUIC 被迫降后 TCP
                    // 回落却没人接管，表现为整条连接断掉。
                    let https_could_intercept = port == 443
                        && mitm.active()
                        && !mitm.engine.hosts.is_empty()
                        && ((client_uid.is_none() && mitm.engine.uid_could_change_mitm())
                            || (mitm.app_allows(client_uid)
                                && mitm.engine.finance_bypass(client_uid, None).is_none()));
                    let routing_sniff = ctx.sniff() && !dns_conn;
                    let mitm_sni_peek = https_could_intercept && !dns_conn;
                    if routing_sniff || mitm_sni_peek {
                        sniff_attempted = routing_sniff;
                        // 443 不能只信 DNS 反向映射：CDN 共用 IP 时反向域名可能属于
                        // 另一个站点。优先从本次 ClientHello 读取 SNI；读不到就不 MITM，
                        // 由上层透明转发，避免签出与 SNI 不匹配的叶子证书。
                        let peek_limit = if https_could_intercept {
                            TLS_SNI_PEEK_MAX
                        } else {
                            DEFAULT_SNI_PEEK_MAX
                        };
                        let n = sockets
                            .get_mut::<tcp::Socket>(handle)
                            .peek_slice(&mut sniff_buffer[..peek_limit])
                            .unwrap_or(0);
                        if n > 0 {
                            sni = crate::sniff::sniff_domain(&sniff_buffer[..n]);
                            // 只有分流嗅探才把 SNI 写回路由域名；MITM 专用提取
                            // 不能改变关闭嗅探后的选路结果。
                            if routing_sniff && domain.is_none() {
                                domain = sni.clone();
                            }
                        }
                        let dns_could_match = domain
                            .as_deref()
                            .map(|host| mitm.should_mitm_uid(host, client_uid))
                            .unwrap_or(true);
                        if sni.is_none()
                            && n < peek_limit
                            && sniff_at.elapsed() < Duration::from_millis(SNI_WAIT_MS)
                            && wait_for_sniff_payload(
                                &sniff_buffer[..n],
                                dns_could_match,
                                https_could_intercept,
                            )
                        {
                            still_pending.push((
                                addr,
                                port,
                                handle,
                                accepted_at,
                                sniff_at,
                                uid_phase,
                            ));
                            continue;
                        }
                        // 嗅探结果仅属于当前连接。写回 DNS 反查会让下一条
                        // 同 IP 连接误把嗅探名当成原始域名。
                        if let Some(d) = sni.as_deref() {
                            logging::info("sniff", format!("{}:{} -> {}", local_ip, port, d));
                        }
                    }
                    if sniff_attempted {
                        let elapsed = sniff_at.elapsed();
                        let timed_out =
                            sni.is_none() && elapsed >= Duration::from_millis(SNI_WAIT_MS);
                        // ⑦ 验收钩子：超时且客户端零字节 = server-first 协议被白等满预算，
                        // 真机对比改动前后首字节延迟/失败率时用它定位受影响连接数。
                        if timed_out {
                            let mut probe = [0u8; 1];
                            let n = sockets
                                .get_mut::<tcp::Socket>(handle)
                                .peek_slice(&mut probe)
                                .unwrap_or(0);
                            if n == 0 {
                                ctx.stats.sniff_server_first.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ctx.stats.record_sniff(
                            elapsed.as_micros() as u64,
                            sni.is_some(),
                            timed_out,
                        );
                    }
                    // HTTP 连通性探测本地代答：系统/ROM 的 generate_204 等探测
                    // 直接回 204/Success，让 VPN 网络立即通过「已验证」，
                    // App 不再等验证回调，探测风暴也就此停止。
                    if !dns_conn && port == 80 {
                        let mut first = [0u8; 2048];
                        let n = sockets
                            .get_mut::<tcp::Socket>(handle)
                            .peek_slice(&mut first)
                            .unwrap_or(0);
                        if n > 0 {
                            if let Some(resp) = probe_http_response(&first[..n]) {
                                let (stx, srx) = mpsc::channel::<Vec<u8>>(1);
                                let _ = stx.try_send(resp);
                                drop(stx); // 响应发完即 EOF：主循环排空后正常四次挥手
                                conns.push(TcpConn {
                                    handle,
                                    snap: None,
                                    to_relay: None,
                                    from_relay: srx,
                                    pending: VecDeque::new(),
                                    pending_bytes: 0,
                                    relay_paused: false,
                                    read_wake: Arc::new(Notify::new()),
                                    relay_closed: false,
                                    client_closed: false,
                                    closing: false,
                                    last_active: Instant::now(),
                                    meter: None,
                                    recv_full: false,
                                    send_stall_since: None,
                                    send_stall_logged: false,
                                    rate_prev_up: 0,
                                    rate_prev_down: 0,
                                    rate_last: Instant::now(),
                                    stall_prev_sq: 0,
                                    stall_prev_up: 0,
                                    stall_prev_down: 0,
                                    stall_progress_at: Instant::now(),
                                    stall_logged: false,
                                });
                                ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
                                ctx.stats.total_conns.fetch_add(1, Ordering::Relaxed);
                                logging::info(
                                    "probe",
                                    format!("连通性探测本地代答 {}:{}", local_ip, port),
                                );
                                continue;
                            }
                            // 头部还没收全：最多再等 SNI_WAIT_MS，避免探测请求分包漏判。
                            if !first[..n].windows(4).any(|w| w == b"\r\n\r\n")
                                && sniff_at.elapsed() < Duration::from_millis(SNI_WAIT_MS)
                            {
                                still_pending.push((
                                    addr,
                                    port,
                                    handle,
                                    accepted_at,
                                    sniff_at,
                                    uid_phase,
                                ));
                                continue;
                            }
                        } else if sniff_at.elapsed() < Duration::from_millis(SNI_WAIT_MS) {
                            still_pending.push((
                                addr,
                                port,
                                handle,
                                accepted_at,
                                sniff_at,
                                uid_phase,
                            ));
                            continue;
                        }
                    }
                    // 分流嗅探关闭时，SNI 只允许用于 MITM 判定，不得写回选路域名。
                    let route_domain = if routing_sniff {
                        sni.clone().or_else(|| domain.clone())
                    } else {
                        domain.clone()
                    };
                    let mitm_host = if port == 443 {
                        sni.clone()
                    } else {
                        route_domain.clone()
                    };
                    // UID 只影响「是否按 App 解密/金融排除」时，等 SNI 已知再补一次；
                    // 非 MITM 域名、全量接管且无金融 UID 的连接直接异步补归属。
                    if client_uid.is_none() && port == 443 && uid_phase != UidPhase::MitmDone {
                        if let (Some(r), Some(host)) = (remote, mitm_host.as_deref()) {
                            if mitm.engine.uid_could_change_mitm_for(host) {
                                ctx.note_uid_pending(UidPendingFlow {
                                    proto: crate::uidmap::UidProto::Tcp,
                                    client_ip: IpAddr::from(r.addr),
                                    client_port: r.port,
                                    server_ip: local_ip,
                                    server_port: port,
                                });
                                uid_phase = UidPhase::MitmWaiting(
                                    Instant::now() + UID_WAIT_TCP,
                                );
                                still_pending.push((
                                    addr,
                                    port,
                                    handle,
                                    accepted_at,
                                    sniff_at,
                                    uid_phase,
                                ));
                                continue;
                            }
                        }
                    }
                    // 连接页只展示归属：MITM 等待不命中时仍异步补一次，不拖首包。
                    if client_uid.is_none() && ctx.uid_ui_demand() {
                        if let Some(r) = remote {
                            ctx.note_uid_pending(UidPendingFlow {
                                proto: crate::uidmap::UidProto::Tcp,
                                client_ip: IpAddr::from(r.addr),
                                client_port: r.port,
                                server_ip: local_ip,
                                server_port: port,
                            });
                        }
                    }
                    let target = Target {
                        ip: local_ip,
                        port,
                        domain: route_domain.clone(),
                    };
                    // 任意目的地址的 TCP/53 都由本地 DNS 服务端应答；
                    // 不能再走规则判定，否则命中外网规则会被 BLOCK 掉。
                    let decision_guard = ctx.decision.read().unwrap_or_else(|p| p.into_inner());
                    let (action, rule_detail, group) = if dns_conn {
                        (Action::Direct, "DNS over TCP：本地应答".to_string(), None)
                    } else {
                        decide_detail_for(
                            &ctx,
                            route_domain.as_deref(),
                            local_ip,
                            port,
                            remote.map(|endpoint| endpoint.port),
                            ConnKind::Tcp,
                            client_uid,
                            sni.is_some(),
                            domain.as_deref().filter(|_| has_dns_domain),
                            true,
                        )
                    };
                    // 运行日志、连接表、慢连接榜共用同一个连接 ID。
                    let conn_id = ctx.conns.write().unwrap_or_else(|p| p.into_inner()).reserve_id();
                    let target_label = route_domain.clone().unwrap_or_else(|| local_ip.to_string());
                    let group = group.map(|name| (name, ctx.strategy_snapshot()));
                    let (action_label, route_node, route_chain, route_note) =
                        ctx.describe_route(&action, ConnKind::Tcp, Some(&target_label));
                    drop(decision_guard);
                    logging::info(
                        "conn",
                        format!(
                            "#{} {}:{} [{}]-> {} · {}",
                            conn_id,
                            target_label,
                            port,
                            action_label,
                            remote.map(|r| r.to_string()).unwrap_or_else(|| "-".into()),
                            rule_detail.lines().take(2).collect::<Vec<_>>().join(" · ")
                        ),
                    );

                    if matches!(action, Action::Block) {
                        // 主动 RST：DoT 探测快速失败，Android 才能尽快回落；
                        // 规则拦截的连接也不该挂着等超时。
                        release_tcp_socket(&mut sockets, handle);
                        continue;
                    }
                    // 直连熔断不再在这里终结整条连接：冷却只跳过已确认失败的地址，
                    // 同域名的其他候选仍要按规则复判后拨号（见下方 skip_ips）。
                    // MITM：SNI/反向映射命中域名列表的 443 连接改走本地 TLS 终止 + 规则改写。
                    // 金融保护先于一切命中：支付/银行连接被劫持不是「解不开」，而是被弄断。
                    let mitm_state = ctx.mitm();
                    if let Some(reason) = mitm_state
                        .engine
                        .finance_bypass(client_uid, mitm_host.as_deref())
                    {
                        ctx.stats
                            .mitm_finance_skipped
                            .fetch_add(1, Ordering::Relaxed);
                        logging::info(
                            "mitm",
                            format!(
                                "#{} 金融保护跳过 {}（{}，uid={}）",
                                conn_id,
                                mitm_host.clone().unwrap_or_default(),
                                reason,
                                client_uid
                                    .map(|u| u.to_string())
                                    .unwrap_or_else(|| "未知".into())
                            ),
                        );
                    }
                    // 临时放行窗口内该域名完全不解密：这是「改写突然失效」的直接来源，
                    // 必须逐条可见，否则诊断只能看到改写数不涨却找不到原因。
                    if !dns_conn && port == 443 {
                        if let Some(d) = mitm_host.as_deref() {
                            if let Some(left) = mitm_state.engine.bypass_remaining(d, client_uid) {
                                ctx.stats.mitm_bypassed.fetch_add(1, Ordering::Relaxed);
                                logging::info(
                                    "mitm",
                                    format!(
                                        "#{} {} 处于临时放行窗口（剩 {}s），本条不解密",
                                        conn_id, d, left
                                    ),
                                );
                            }
                        }
                    }
                    let mitm_hit = !dns_conn
                        && port == 443
                        && mitm_state
                            .engine
                            .finance_bypass(client_uid, mitm_host.as_deref())
                            .is_none()
                        && mitm_host
                            .as_deref()
                            .map(|d| mitm_state.should_mitm_uid(d, client_uid))
                            .unwrap_or(false);
                    if mitm_hit {
                        let (a, b) = tokio::io::duplex(MITM_DUPLEX_CAP);
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                        let (stx, srx) = mpsc::channel::<Vec<u8>>(64);
                        let host = mitm_host.clone().unwrap_or_default();
                        let ctx2 = ctx.clone();
                        let ms = mitm_state.clone();
                        let route = match group {
                            Some((name, strategy)) => MitmRoute::for_group(
                                name,
                                format!("{target_label}:{port}"),
                                strategy,
                                action.clone(),
                            ),
                            None => action.clone().into(),
                        };
                        let target2 = target.clone();
                        tokio::spawn(async move {
                            crate::mitm::handle(
                                a, host, target2, route, ctx2, ms, client_uid, conn_id,
                            )
                            .await;
                        });
                        let read_wake = Arc::new(Notify::new());
                        tokio::spawn(relay_stream(
                            Box::new(b),
                            rx,
                            stx,
                            relay_wake.clone(),
                            read_wake.clone(),
                        ));
                        let (snap, meter) =
                            ctx.conns.write().unwrap_or_else(|p| p.into_inner()).insert_tracked(
                                Some(conn_id),
                                "tcp",
                                client_uid,
                                mitm_host.clone(),
                                local_ip.to_string(),
                                port,
                                remote.map(|r| IpAddr::from(r.addr).to_string()).unwrap_or_default(),
                                remote.map(|r| r.port).unwrap_or(0),
                                action_label.clone(),
                                rule_detail.split('\n').next().unwrap_or("").to_string(),
                                route_node.clone(),
                                route_chain.clone(),
                                route_note.clone(),
                                true,
                            );
                        conns.push(TcpConn {
                            handle,
                            snap: Some(snap),
                            to_relay: Some(tx),
                            from_relay: srx,
                            pending: VecDeque::new(),
                            pending_bytes: 0,
                            relay_paused: false,
                            read_wake,
                            relay_closed: false,
                            client_closed: false,
                            closing: false,
                            last_active: Instant::now(),
                            meter: Some(meter),
                            recv_full: false,
                            send_stall_since: None,
                            send_stall_logged: false,
                            rate_prev_up: 0,
                            rate_prev_down: 0,
                            rate_last: Instant::now(),
                            stall_prev_sq: 0,
                            stall_prev_up: 0,
                            stall_prev_down: 0,
                            stall_progress_at: Instant::now(),
                            stall_logged: false,
                        });
                        ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.total_conns.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if dns_conn {
                        let (a, b) = tokio::io::duplex(DNS_TCP_DUPLEX_CAP);
                        tokio::spawn(dns_tcp_server(ctx.clone(), a, dns_slots.clone()));
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                        let (stx, srx) = mpsc::channel::<Vec<u8>>(64);
                        let read_wake = Arc::new(Notify::new());
                        tokio::spawn(relay_stream(
                            Box::new(b),
                            rx,
                            stx,
                            relay_wake.clone(),
                            read_wake.clone(),
                        ));
                        conns.push(TcpConn {
                            handle,
                            snap: None,
                            to_relay: Some(tx),
                            from_relay: srx,
                            pending: VecDeque::new(),
                            pending_bytes: 0,
                            relay_paused: false,
                            read_wake,
                            relay_closed: false,
                            client_closed: false,
                            closing: false,
                            last_active: Instant::now(),
                            meter: None,
                            recv_full: false,
                            send_stall_since: None,
                            send_stall_logged: false,
                            rate_prev_up: 0,
                            rate_prev_down: 0,
                            rate_last: Instant::now(),
                            stall_prev_sq: 0,
                            stall_prev_up: 0,
                            stall_prev_down: 0,
                            stall_progress_at: Instant::now(),
                            stall_logged: false,
                        });
                        ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.total_conns.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                        let (stx, srx) = mpsc::channel::<Vec<u8>>(64);
                        let nodes = ctx.nodes_snapshot();
                        let selected = ctx.selected_snapshot();
                        let dns = ctx.dns();
                        let action2 = action.clone();
                        let target_label2 = target_label.clone();
                        let action_label2 = action_label.clone();
                        let health = ctx.health.clone();
                        let health_action = action2.clone();
                        let health_started = Instant::now();
                        // 真实连接必须按所属组自己的失败/恢复阈值记账。
                        let (health_fail_threshold, health_recover_threshold) = group
                            .as_ref()
                            .and_then(|(name, strategy)| strategy.group_thresholds(name))
                            .unwrap_or((3, 2));
                        // 拨号开始时的路由代次；期间热重载换端口则结果作废。
                        let health_epoch = ctx.udp_route_generation.load(Ordering::Relaxed);
                        // 唤醒句柄必须在外层 clone 后 move 进 spawn 块，
                        // 否则 Arc 被 move 走，主循环这一轮之后就拿不到它了。
                        let relay_wake2 = relay_wake.clone();
                        let read_wake = Arc::new(Notify::new());
                        let read_wake2 = read_wake.clone();
                        let dial_fails2 = dial_fails.clone();
                        let breaker_key = dial_key(route_domain.as_deref(), local_ip, port);
                        // 冷却只跳过已确认失败的地址：同域名其他候选仍有机会。
                        // 之前在这里直接结束整条连接，备用地址永远拨不出去。
                        let skip_ips = if matches!(action2, Action::Direct) {
                            let br = dial_fails.lock().unwrap_or_else(|p| p.into_inner());
                            cooled_addrs(
                                &br,
                                route_domain.as_deref(),
                                local_ip,
                                port,
                                Instant::now(),
                            )
                        } else {
                            Vec::new()
                        };
                        let ctx_for_dial = ctx.clone();
                        // 备用 IP 补拨前用同一套规则与过滤 overlay 复判。首个 IP
                        // 的 DIRECT 只代表它自己；同域名其他地址可能命中 IP-CIDR/
                        // GEOIP 而落到 PROXY/BLOCK，直接补拨会绕过规则。
                        let candidate_filter: Arc<outbound::CandidateFilter> = {
                            let filter_ctx = ctx_for_dial.clone();
                            let filter_domain = route_domain.clone();
                            let filter_base = domain
                                .as_deref()
                                .filter(|_| has_dns_domain)
                                .map(str::to_owned);
                            let filter_source_port = remote.map(|endpoint| endpoint.port);
                            let filter_sniffed = sni.is_some();
                            Arc::new(move |ip| {
                                let (action, _, _) = decide_detail_for(
                                    &filter_ctx,
                                    filter_domain.as_deref(),
                                    ip,
                                    port,
                                    filter_source_port,
                                    ConnKind::Tcp,
                                    client_uid,
                                    filter_sniffed,
                                    filter_base.as_deref(),
                                    false,
                                );
                                matches!(action, Action::Direct)
                            })
                        };
                        // 快照必须在 spawn 之前建好：拨号任务成功后会按实际出口修正它。
                        let (snap, meter) =
                            ctx.conns.write().unwrap_or_else(|p| p.into_inner()).insert_tracked(
                                Some(conn_id),
                                "tcp",
                                client_uid,
                                route_domain.clone(),
                                local_ip.to_string(),
                                port,
                                remote.map(|r| IpAddr::from(r.addr).to_string()).unwrap_or_default(),
                                remote.map(|r| r.port).unwrap_or(0),
                                action_label.clone(),
                                rule_detail.split('\n').next().unwrap_or("").to_string(),
                                route_node.clone(),
                                route_chain.clone(),
                                route_note.clone(),
                                false,
                            );
                        tokio::spawn(async move {
                            // 分段计时：排队（accept→任务首次执行）与拨号分开，
                            // 否则「耗时 7914ms」分不清是 2s 拨号超时还是任务被调度挂住。
                            let dial_start = Instant::now();
                            let result = outbound::connect_routed_with_filter(
                                &action2,
                                &nodes,
                                selected.as_deref(),
                                target,
                                Some(&dns),
                                Some(candidate_filter),
                                skip_ips,
                            )
                            .await;
                            let dial_ms = dial_start.elapsed().as_millis();
                            if let Action::Node(preferred) = &health_action {
                                // 失败记首选节点；成功记实际节点（自动选中可能回退到 B），
                                // 否则 B 的连续成功永远不增长，恢复阈值永远达不到。
                                // 用真实连接结果更新 TCP 健康；UDP 状态绝不从这里推导。
                                let (health_node, ok) = match &result {
                                    Ok(route) => (
                                        route.node.clone().unwrap_or_else(|| preferred.clone()),
                                        true,
                                    ),
                                    Err(_) => (preferred.clone(), false),
                                };
                                // 拨号可能持续数秒，期间热重载可能已改掉同名节点的
                                // 端口/凭据。旧拨号结果只能记到旧参数上；若当前节点
                                // 指纹已变化，直接丢弃，避免污染新节点健康状态。
                                // 与主动测速的 key 校验同源（connection_fingerprint）。
                                let snapshot_fingerprint = nodes
                                    .iter()
                                    .find(|n| n.name == health_node)
                                    .map(|n| n.connection_fingerprint());
                                let current_fingerprint = ctx_for_dial
                                    .nodes_snapshot()
                                    .iter()
                                    .find(|n| n.name == health_node)
                                    .map(|n| n.connection_fingerprint());
                                if snapshot_fingerprint.is_some()
                                    && snapshot_fingerprint == current_fingerprint
                                {
                                    health.record_versioned(
                                        health_epoch,
                                        crate::strategy::CONN_SCOPE,
                                        &health_node,
                                        Transport::Tcp,
                                        ok,
                                        if ok {
                                            Some(health_started.elapsed().as_millis() as u64)
                                        } else {
                                            None
                                        },
                                        health_fail_threshold,
                                        health_recover_threshold,
                                        crate::stats::now_ms(),
                                    );
                                }
                            }
                            match result {
                                Ok(route) => {
                                    // 实际出口可能与决策不同（自动选中回退）；成功即修正
                                    // 实时连接，界面同时保留 preferred 供对比。
                                    if let Some(actual) = route.node.as_deref() {
                                        let actual_label = format!("节点 {}", actual);
                                        let mut table = ctx_for_dial
                                            .conns
                                            .write()
                                            .unwrap_or_else(|p| p.into_inner());
                                        table.update_route(
                                            snap,
                                            actual_label,
                                            actual.to_string(),
                                            route.fallback_note.clone(),
                                        );
                                    }
                                    // 直连成功即清除冷却计数：路径恢复后不该继续被熔断。
                                    // 按实际拨通地址清，Fake-IP/首选 IP 不能替真正成功的
                                    // 备用地址背锅，也不能把成功证据留在失败窗口里。
                                    if matches!(health_action, Action::Direct) {
                                        let mut br =
                                            dial_fails2.lock().unwrap_or_else(|p| p.into_inner());
                                        dial_breaker_clear(&mut br, &breaker_key);
                                        if let Some(peer) = route.peer {
                                            dial_breaker_recover(&mut br, peer.ip(), port);
                                            ip_breaker_clear(&mut br, peer.ip(), port);
                                        }
                                    }
                                    relay_stream(route.stream, rx, stx, relay_wake2, read_wake2)
                                        .await
                                }
                                Err(e) => {
                                    // 直连失败按结构化归因分桶：解析失败不是目标 IP 的错，
                                    // 冷却跳过不是一次新失败，只有真实发过 SYN 的尝试才记熔断。
                                    // 每次尝试按实际拨号地址记账，备用地址的失败不再算到首个 IP。
                                    if matches!(health_action, Action::Direct) {
                                        let failure = outbound::DialFailure::of(&e);
                                        let stage = failure
                                            .map(|f| f.stage)
                                            .unwrap_or(outbound::DialStage::Connect);
                                        let attempts =
                                            failure.map(|f| f.attempts.clone()).unwrap_or_default();
                                        match stage {
                                            outbound::DialStage::Resolve => {
                                                ctx_for_dial.stats.dns_upstream_fail.fetch_add(
                                                    1,
                                                    Ordering::Relaxed,
                                                );
                                                logging::warn(
                                                    "conn",
                                                    format!(
                                                        "#{} 直连解析失败，不记目标熔断：{}",
                                                        conn_id, e
                                                    ),
                                                );
                                            }
                                            outbound::DialStage::Suppressed => {
                                                // 保持与真实拨号失败一致的收尾时序：冷却跳过
                                                // 也不立即 RST，避免探活 App 把秒拒当成另一种结果。
                                                tokio::time::sleep(Duration::from_secs(
                                                    SUPPRESSED_DIAL_FAIL_SECS,
                                                ))
                                                .await;
                                                ctx_for_dial
                                                    .stats
                                                    .dial_breaker_rejected
                                                    .fetch_add(1, Ordering::Relaxed);
                                                logging::info(
                                                    "conn",
                                                    format!(
                                                        "#{} 直连候选均在冷却中，按拨号失败时序收尾（未发 SYN） {}:{}（{}s）",
                                                        conn_id,
                                                        target_label2,
                                                        port,
                                                        SUPPRESSED_DIAL_FAIL_SECS
                                                    ),
                                                );
                                            }
                                            outbound::DialStage::AllCandidatesRejected
                                            | outbound::DialStage::Blocked
                                            | outbound::DialStage::NoNode
                                            | outbound::DialStage::Budget => {
                                                logging::warn(
                                                    "conn",
                                                    format!(
                                                        "#{} 直连未发起有效尝试（{}）：{}",
                                                        conn_id,
                                                        stage.as_str(),
                                                        e
                                                    ),
                                                );
                                            }
                                            outbound::DialStage::Connect
                                            | outbound::DialStage::Proxy => {
                                                let now = Instant::now();
                                                let (mut healed, mut ip_armed, mut recorded) =
                                                    (false, false, 0);
                                                {
                                                    let mut br = dial_fails2
                                                        .lock()
                                                        .unwrap_or_else(|p| p.into_inner());
                                                    for a in attempts.iter() {
                                                        if a.outcome
                                                            == outbound::AttemptOutcome::Unroutable
                                                        {
                                                            continue;
                                                        }
                                                        recorded += 1;
                                                        // 端口拒绝（收到 RST）说明 IP 本身可达，
                                                        // 只是该端口没开：不能计入 IP 级「多端口
                                                        // 超时」熔断，也不参与链路自愈判据。
                                                        if a.outcome
                                                            == outbound::AttemptOutcome::Refused
                                                        {
                                                            dial_breaker_record_refused(
                                                                &mut br,
                                                                dial_key(
                                                                    route_domain.as_deref(),
                                                                    a.addr.ip(),
                                                                    port,
                                                                ),
                                                                now,
                                                            );
                                                            ip_breaker_clear(
                                                                &mut br,
                                                                a.addr.ip(),
                                                                port,
                                                            );
                                                        } else {
                                                            healed |= dial_breaker_record(
                                                                &mut br,
                                                                dial_key(
                                                                    route_domain.as_deref(),
                                                                    a.addr.ip(),
                                                                    port,
                                                                ),
                                                                now,
                                                            );
                                                            ip_armed |= ip_breaker_record(
                                                                &mut br,
                                                                a.addr.ip(),
                                                                port,
                                                                now,
                                                            );
                                                        }
                                                    }
                                                    if recorded == 0 {
                                                        // 旧错误没有结构化地址：退回决策地址，
                                                        // 保持兼容，但不影响新路径的精确归因。
                                                        if e.kind()
                                                            == std::io::ErrorKind::ConnectionRefused
                                                        {
                                                            dial_breaker_record_refused(
                                                                &mut br,
                                                                breaker_key.clone(),
                                                                now,
                                                            );
                                                            ip_breaker_clear(
                                                                &mut br,
                                                                local_ip,
                                                                port,
                                                            );
                                                        } else {
                                                            healed |= dial_breaker_record(
                                                                &mut br,
                                                                breaker_key.clone(),
                                                                now,
                                                            );
                                                            ip_armed |= ip_breaker_record(
                                                                &mut br,
                                                                local_ip,
                                                                port,
                                                                now,
                                                            );
                                                        }
                                                    }
                                                }
                                                if healed {
                                                    logging::warn(
                                                        "conn",
                                                        format!(
                                                            "{}s 内多个不同地址拨号失败，判定为本地链路问题：清空熔断并暂停 {}s",
                                                            LINK_FAIL_WINDOW_SECS,
                                                            LINK_SELF_HEAL_SUSPEND_SECS
                                                        ),
                                                    );
                                                }
                                                if ip_armed {
                                                    logging::warn(
                                                        "conn",
                                                        format!(
                                                            "{} 在 {}s 内有 {} 个不同高端口拨号超时，判定该地址整体不可达：IP 级熔断生效（仅高端口）",
                                                            local_ip,
                                                            IP_BREAKER_WINDOW_SECS,
                                                            IP_BREAKER_DISTINCT_PORTS
                                                        ),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    logging::warn(
                                        "conn",
                                        format!(
                                            "#{} 连接失败 {}:{} [{}] 耗时 {}ms（排队 {}ms + 拨号 {}ms）: {}",
                                            conn_id,
                                            target_label2,
                                            port,
                                            action_label2,
                                            accepted_at.elapsed().as_millis(),
                                            dial_start.duration_since(accepted_at).as_millis(),
                                            dial_ms,
                                            e
                                        ),
                                    );
                                    drop(stx);
                                }
                            }
                        });
                        conns.push(TcpConn {
                            handle,
                            snap: Some(snap),
                            to_relay: Some(tx),
                            from_relay: srx,
                            pending: VecDeque::new(),
                            pending_bytes: 0,
                            relay_paused: false,
                            read_wake,
                            relay_closed: false,
                            client_closed: false,
                            closing: false,
                            last_active: Instant::now(),
                            meter: Some(meter),
                            recv_full: false,
                            send_stall_since: None,
                            send_stall_logged: false,
                            rate_prev_up: 0,
                            rate_prev_down: 0,
                            rate_last: Instant::now(),
                            stall_prev_sq: 0,
                            stall_prev_up: 0,
                            stall_prev_down: 0,
                            stall_progress_at: Instant::now(),
                            stall_logged: false,
                        });
                        ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.total_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tcp::State::Closed => {
                    release_tcp_socket(&mut sockets, handle);
                }
                _ => {
                    still_pending.push((addr, port, handle, accepted_at, sniff_at, uid_phase));
                }
            }
        }
        pending_accept = still_pending;

        // 全局暂存预算：合计字节超上限本轮全体停搬（通道填满 → 上游窗口收紧），
        // 排空到低水位恢复。搬运配额按连接发放（见 ROUND_DRAIN_PER_CONN），
        // 这里只留一个全局软上限兜底极端连接数。
        let total_pending: usize = conns.iter().map(|c| c.pending_bytes).sum();
        if !global_drain_paused && total_pending >= TCP_PENDING_TOTAL_CAP {
            global_drain_paused = true;
        }
        if global_drain_paused && total_pending <= TCP_PENDING_TOTAL_RESUME {
            global_drain_paused = false;
        }
        let mut round_drain_total = if global_drain_paused {
            0
        } else {
            ROUND_DRAIN_TOTAL
        };

        // TCP 连接数据（scratch 复用，避免每个报文都新建 16KB）
        let mut dead: Vec<usize> = Vec::new();
        let mut tcp_scratch = vec![0u8; 16384];
        // 每轮只取一次时钟：1024 条连接全调 Instant::now 是无谓的系统调用开销。
        let now_i = Instant::now();
        for (idx, conn) in conns.iter_mut().enumerate() {
            let mut touched = false;
            let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
            if sock.state() == tcp::State::Closed {
                dead.push(idx);
                continue;
            }

            while sock.can_recv() {
                let mut relay_closed = false;
                // Clone the sender so the permit's borrow is tied to this local handle,
                // not to `conn.to_relay`; otherwise the closed branch cannot clear it.
                let sender = conn.to_relay.clone();
                let permit = match sender.as_ref().map(|t| t.try_reserve()) {
                    Some(Ok(p)) => Some(p),
                    Some(Err(mpsc::error::TrySendError::Full(_))) => break,
                    Some(Err(mpsc::error::TrySendError::Closed(_))) | None => {
                        relay_closed = true;
                        None
                    }
                };
                if relay_closed {
                    conn.to_relay = None;
                    conn.relay_closed = true;
                    break;
                }
                let Some(permit) = permit else {
                    break;
                };
                match sock.recv_slice(&mut tcp_scratch) {
                    Ok(n) if n > 0 => {
                        touched = true;
                        if let Some(m) = conn.meter.as_ref() {
                            m.up.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        permit.send(tcp_scratch[..n].to_vec());
                    }
                    _ => break,
                }
            }

            if sock.state() == tcp::State::CloseWait {
                conn.client_closed = true;
            }
            // 客户端半关闭（FIN）：只停止 client->server 方向——drop to_relay
            // 让中继关闭出站写侧；服务端响应要继续收到 relay EOF，不能整条关闭。
            // 必须等接收缓冲里的尾部数据全部搬进中继通道再 drop：
            // FIN 前的上传末尾可能还躺在 smoltcp 缓冲里（通道满时搬运暂停），
            // 提前 drop 会把这段字节直接丢掉。
            if conn.client_closed && conn.to_relay.is_some() && !sock.can_recv() {
                conn.to_relay = None;
            }

            // 下行背压：pending 到上限就停止搬运，让通道填满、relay 停读上游。
            // 配额按连接发放：每条连接每轮最多 ROUND_DRAIN_PER_CONN 块，
            // 全局软上限只兜底连接数极多的情况，不再是逐连接额度。
            if round_drain_total > 0 {
                let mut conn_budget = ROUND_DRAIN_PER_CONN.min(round_drain_total);
                let before = conn_budget;
                if drain_relay_to_pending(conn, &mut conn_budget) {
                    touched = true;
                }
                round_drain_total -= before - conn_budget;
            }
            // best-fit：send_slice 返回实际入队字节数，头块写不完就部分写入、
            // 剩余留在队头下轮续写——字节流顺序不变，也不因单块装不下而整环停摆。
            while sock.can_send() {
                match conn.pending.front_mut() {
                    Some(front) => match sock.send_slice(front) {
                        Ok(n) if n == front.len() => {
                            touched = true;
                            conn.pending_bytes -= front.len();
                            if let Some(m) = conn.meter.as_ref() {
                                m.down.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            conn.pending.pop_front();
                        }
                        Ok(0) => break,
                        Ok(n) => {
                            touched = true;
                            conn.pending_bytes -= n;
                            if let Some(m) = conn.meter.as_ref() {
                                m.down.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            front.drain(..n);
                        }
                        Err(_) => break,
                    },
                    None => break,
                }
            }
            // 只有服务端方向也结束（relay_closed）且缓冲排空后才真正关闭。
            if conn.relay_closed
                && conn.pending.is_empty()
                && !conn.closing
                && matches!(
                    sock.state(),
                    tcp::State::Established | tcp::State::CloseWait
                )
            {
                sock.close();
                conn.closing = true;
                conn.to_relay = None;
            }
            if sock.state() == tcp::State::Closed {
                dead.push(idx);
            } else if touched {
                conn.last_active = now_i;
            }
        }
        if !dead.is_empty() {
            let mut removed = 0i64;
            for idx in dead.into_iter().rev() {
                let conn = conns.swap_remove(idx);
                // 正常关闭（FIN 走完 state==Closed）也必须归还大档计数，
                // 否则 TCP_SOCKETS 只增不减，后面的新连接永远被降级到 128K。
                release_tcp_socket(&mut sockets, conn.handle);
                ctx.conns
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(conn.snap);
                removed += 1;
            }
            ctx.stats.active_conns.fetch_sub(removed, Ordering::Relaxed);
        }

        // 数据面判别仪表：每 500ms 采样一次，按「条件成立期间累计毫秒」记，不记轮数。
        // 主循环 wait 在 1ms/空闲之间切换，轮数换算出来会失真；毫秒口径可以直接
        // 换算成「这段时间里有多少比例在等」。
        if last_meter.elapsed() >= Duration::from_millis(METER_TICK_MS) {
            // 实际拍长：空闲期兜底等待会把拍拉长到 500~750ms，按固定 500ms
            // 换算会低估速率；用真实经过时长算，曲线才可信。
            let tick_ms = last_meter.elapsed().as_millis().max(1) as u64;
            last_meter = Instant::now();
            let now_m = Instant::now();
            for conn in conns.iter_mut() {
                let sock = sockets.get::<tcp::Socket>(conn.handle);
                let rc = sock.recv_capacity();
                let rq = sock.recv_queue();
                let sq = sock.send_queue();
                // H1 实锤：本地接收缓冲满，并且 relay 侧还有积压（上游数据已经躺在通道里）。
                // 只满足前者可能是对端在灌包而我们正在搬；两个同时成立才是「收不下」。
                let recv_pressure =
                    rc > 0 && rq >= rc && (!conn.from_relay.is_empty() || !conn.pending.is_empty());
                if recv_pressure && !conn.recv_full {
                    conn.recv_full = true;
                } else if !recv_pressure {
                    conn.recv_full = false;
                }
                if recv_pressure {
                    ctx.stats
                        .tcp_recv_full
                        .fetch_add(METER_TICK_MS, Ordering::Relaxed);
                }
                // 发送停滞判据：未确认队列非空且本拍无进展。
                // 旧判据 `sc == 0` 是死代码——send_capacity() 返回的是本地
                // tx 缓冲容量（恒 >0），不是对端通告窗口；smoltcp 0.14 不公开
                // remote_win，零窗口无法直接观测。零窗口/重传/对端静默都表现
                // 为「无进展」，统一按此计，20s 档再单独给疑似重传告警。
                let up_now = conn
                    .meter
                    .as_ref()
                    .map(|m| m.up.load(Ordering::Relaxed))
                    .unwrap_or(0);
                // 下行字节也算进展：稳态下载时未确认队列会被 ACK 和补发互相抵消
                // （sq 几乎不变），只按 sq 判会把「满速下载」全记成停滞，仪表因此失真。
                let down_now = conn
                    .meter
                    .as_ref()
                    .map(|m| m.down.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let progressed = unacked_progressed(
                    sq,
                    conn.stall_prev_sq,
                    up_now,
                    conn.stall_prev_up,
                    down_now,
                    conn.stall_prev_down,
                );
                if sq > 0 && !progressed {
                    ctx.stats
                        .tcp_send_stalled
                        .fetch_add(METER_TICK_MS, Ordering::Relaxed);
                    let since = *conn.send_stall_since.get_or_insert(now_m);
                    if !conn.send_stall_logged
                        && now_m.duration_since(since) >= Duration::from_secs(3)
                    {
                        conn.send_stall_logged = true;
                        let ep = sock
                            .remote_endpoint()
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "-".into());
                        logging::warn(
                            "tun",
                            format!(
                                "发送停滞超过 3s：{} 未确认队列无进展，待发 {}B（零窗口/重传/对端静默，本地接收队列 {}/{}B）",
                                ep, sq, rq, rc
                            ),
                        );
                    }
                } else {
                    conn.send_stall_since = None;
                    conn.send_stall_logged = false;
                }
                // B6 无进展观测：队列缩短（ACK 前进）或上行字节增长任一成立
                // 即有进展；两者都不动才是真停滞。纯观测，不改任何转发决策。
                if progressed {
                    conn.stall_progress_at = now_m;
                    conn.stall_logged = false;
                } else if !conn.stall_logged
                    && now_m.duration_since(conn.stall_progress_at)
                        >= Duration::from_secs(TCP_UNACKED_WARN_SECS)
                {
                    conn.stall_logged = true;
                    ctx.stats.tcp_unacked_stall.fetch_add(1, Ordering::Relaxed);
                    let ep = sock
                        .remote_endpoint()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "-".into());
                    logging::warn(
                        "tun",
                        format!(
                            "疑似重传超时：#{} {} 未确认队列 {}s 无进展（{}B），下行积压 {}B；也可能是对端静默，非确诊",
                            conn.snap.map(|id| id.to_string()).unwrap_or_else(|| "-".into()),
                            ep,
                            TCP_UNACKED_WARN_SECS,
                            sq,
                            conn.pending_bytes
                        ),
                    );
                }
                conn.stall_prev_sq = sq;
                conn.stall_prev_up = up_now;
                conn.stall_prev_down = down_now;
            }
            // B4 观测：半开连接（已 accept、还没完成首包判定）当前占用的
            // 大档名额数。与入场预算判定共用 half_open_big_count 同一口径。
            let half_open_big = half_open_big_count(&sockets, &pending_accept);
            ctx.stats
                .tcp_halfopen_big_tier
                .store(half_open_big as u64, Ordering::Relaxed);

            // 吞吐时间线：每拍差分一次聚合下行字节，换算成 KB/s 存进环形缓冲。
            // 这是「掉速再恢复」的唯一客观证据来源——锯齿（本机饿死 ACK）与
            // 链路抖动（Wi-Fi 争用）在这条曲线上形状完全不同。
            let down_total = ctx.stats.down_bytes.load(Ordering::Relaxed);
            let prev_total = ctx.stats.down_rate_prev.swap(down_total, Ordering::Relaxed);
            let has_baseline = prev_total > 0;
            let kbs = down_total.saturating_sub(prev_total) * 1000 / tick_ms / 1024;
            ctx.stats.push_down_rate(kbs, has_baseline);
        }

        // 每连接速率：各自 ≥10s 窗口错峰结算，每轮最多 RATE_BATCH 条到期连接。
        // 旧实现每 10s 全量扫（1024 条持写锁 + 逐条查档位）是长轮尖刺来源；
        // 摊销后单轮成本封顶，写锁只圈住表更新，速率差分按每条自己的窗口算。
        // top5 日志节奏不变：候选随批次累积，每 10s 打一条后清空。
        {
            let mut updates: Vec<(u64, u64, u64)> = Vec::new();
            let mut settled = 0usize;
            for conn in conns.iter_mut() {
                if settled >= RATE_BATCH {
                    break;
                }
                let elapsed = conn.rate_last.elapsed();
                if elapsed < Duration::from_secs(10) {
                    continue;
                }
                let Some(id) = conn.snap else { continue };
                let Some(m) = conn.meter.as_ref() else {
                    continue;
                };
                settled += 1;
                let secs = elapsed.as_secs_f64().max(1.0);
                let up = m.up.load(Ordering::Relaxed);
                let down = m.down.load(Ordering::Relaxed);
                let up_bps = ((up.saturating_sub(conn.rate_prev_up)) as f64 / secs) as u64;
                let down_bps = ((down.saturating_sub(conn.rate_prev_down)) as f64 / secs) as u64;
                conn.rate_prev_up = up;
                conn.rate_prev_down = down;
                conn.rate_last = Instant::now();
                updates.push((id, up_bps, down_bps));
                if down_bps > 0 {
                    // 档位标签：诊断时要能一眼看出这条流是不是被降到了 128K。
                    let tier = if sockets.get::<tcp::Socket>(conn.handle).recv_capacity()
                        >= TCP_SOCKET_BUFFER
                    {
                        "512K"
                    } else {
                        "128K"
                    };
                    rate_top.push((id, down_bps, tier));
                }
            }
            if !updates.is_empty() {
                let mut table = ctx.conns.write().unwrap_or_else(|p| p.into_inner());
                for (id, up, down) in updates {
                    table.set_rates(id, up, down);
                }
            }
            if last_rate_sample.elapsed() >= Duration::from_secs(10) {
                last_rate_sample = Instant::now();
                rate_top.sort_by(|a, b| b.1.cmp(&a.1));
                rate_top.truncate(5);
                if !rate_top.is_empty() {
                    logging::info(
                        "tun",
                        format!(
                            "连接速率 top{}：{}",
                            rate_top.len(),
                            rate_top
                                .iter()
                                .map(|(id, bps, tier)| format!(
                                    "#{} {} {}KB/s",
                                    id,
                                    tier,
                                    bps / 1024
                                ))
                                .collect::<Vec<_>>()
                                .join(" · ")
                        ),
                    );
                }
                rate_top.clear();
                // 慢连接 top5 快照：按无进展时长排序，只收确有积压/未确认数据的。
                // 3s 起步过滤掉正常突发间隙；与速率日志同节拍，10s 刷新一次。
                let mut slow: Vec<(u64, u64, u64, u64)> = Vec::new();
                for conn in conns.iter() {
                    let Some(id) = conn.snap else { continue };
                    let stall_ms = conn.stall_progress_at.elapsed().as_millis() as u64;
                    let sq = sockets.get::<tcp::Socket>(conn.handle).send_queue() as u64;
                    if stall_ms >= 3_000 && (sq > 0 || conn.pending_bytes > 0) {
                        slow.push((id, stall_ms, conn.pending_bytes as u64, sq));
                    }
                }
                slow.sort_by(|a, b| b.1.cmp(&a.1));
                slow.truncate(5);
                *TOP_SLOW.lock().unwrap_or_else(|p| p.into_inner()) = slow;
            }
        }

        // 协作让出②：连接遍历（最重的一段）之后，拨号/DNS 任务插队执行。
        tokio::task::yield_now().await;

        // UDP 客户端 -> 远端：从每个目标地址的 smoltcp socket 收取数据
        {
            let mut incoming: Vec<(IpEndpoint, IpEndpoint, Vec<u8>)> = Vec::new();
            for (dst_key, target) in udp_dsts.iter() {
                let s = sockets.get_mut::<udp::Socket>(target.handle);
                while s.can_recv() {
                    // recv() 直接借出实际长度的负载，再复制成 owned Vec；
                    // 不再用固定 4096 的 recv_slice —— 超 4096 但能装进 MTU 9000
                    // 的 UDP 报文会被 Truncated 整包丢弃。
                    match s.recv() {
                        Ok((payload, meta)) => {
                            incoming.push((
                                IpEndpoint::new(dst_key.0, dst_key.1),
                                meta.endpoint,
                                payload.to_vec(),
                            ));
                        }
                        Err(_) => break,
                    }
                }
            }
            // 未知归属的 UDP 不再 await：先按流暂存，UID 返回或到期后再处理。
            // 已识别流、本地 DNS 直接进入 ready，主循环不会被少数新流拖住。
            let mut ready: Vec<(IpEndpoint, IpEndpoint, Vec<u8>, Option<u32>)> = Vec::new();
            let now_udp = Instant::now();
            let mut drained: Vec<(IpAddress, u16, IpAddress, u16)> = Vec::new();
            for (key, st) in udp_uid_stash.iter_mut() {
                let uid = ctx.peek_uid(
                    crate::uidmap::UidProto::Udp,
                    IpAddr::from(key.0),
                    key.1,
                    IpAddr::from(key.2),
                    key.3,
                );
                if uid.is_some() || now_udp >= st.deadline {
                    while let Some((dst, client, data)) = st.packets.pop_front() {
                        ready.push((dst, client, data, uid));
                    }
                    if uid.is_none() {
                        udp_uid_unknown.insert(*key, now_udp + UID_UNKNOWN_TTL);
                    }
                    drained.push(*key);
                }
            }
            for key in drained {
                udp_uid_stash.remove(&key);
            }
            for (dst, client, data) in incoming {
                let key = (client.addr, client.port, dst.addr, dst.port);
                let ip = IpAddr::from(dst.addr);
                let uid = ctx.peek_uid(
                    crate::uidmap::UidProto::Udp,
                    IpAddr::from(client.addr),
                    client.port,
                    ip,
                    dst.port,
                );
                let dns_local = dst.port == 53
                    && (ctx.dns().hijack_enabled() || is_local_dns_endpoint(dst));
                // 只有连接页在看归属：登记异步补填后立即放行，不占 UDP 等待预算。
                if uid.is_none() && !ctx.uid_needed() && ctx.uid_ui_demand() {
                    ctx.note_uid_pending(UidPendingFlow {
                        proto: crate::uidmap::UidProto::Udp,
                        client_ip: IpAddr::from(client.addr),
                        client_port: client.port,
                        server_ip: ip,
                        server_port: dst.port,
                    });
                }
                if let Some(until) = udp_uid_unknown.get(&key).copied() {
                    if uid.is_some() || now_udp >= until {
                        udp_uid_unknown.remove(&key);
                    } else {
                        ready.push((dst, client, data, None));
                        continue;
                    }
                }
                // 同一流已有暂存：新包追加到队尾，沿用首包的截止时间。
                // 不能把队首旧包提前放出去——那会让第二个包绕过 UID 等待，
                // 首包反而在约 47ms 就被转发。
                if let Some(mut st) = udp_uid_stash.remove(&key) {
                    // 单流包数/字节数封顶：超限只丢新包，已有队列继续沿用
                    // 首包 deadline，不能因为新包把队列撑爆或重新计时。
                    let over_limit = st.packets.len() >= UDP_UID_STASH_PER_FLOW
                        || st.bytes.saturating_add(data.len()) > UDP_UID_STASH_BYTES_PER_FLOW;
                    let release =
                        uid.is_some() || now_udp >= st.deadline || dns_local || !ctx.uid_needed();
                    if release {
                        // 已到释放条件时，新包若未超限也随队列一起放行；
                        // 超限则只丢新包，已有队列照常释放。
                        if !over_limit {
                            st.bytes = st.bytes.saturating_add(data.len());
                            st.packets.push_back((dst, client, data));
                        }
                        while let Some((d, c, p)) = st.packets.pop_front() {
                            ready.push((d, c, p, uid));
                        }
                        if uid.is_none() {
                            udp_uid_unknown.insert(key, now_udp + UID_UNKNOWN_TTL);
                        }
                    } else if over_limit {
                        udp_uid_stash.insert(key, st);
                    } else {
                        st.bytes = st.bytes.saturating_add(data.len());
                        st.packets.push_back((dst, client, data));
                        // 保留原 deadline：不能因为新包到达就重新计时或提前放行。
                        udp_uid_stash.insert(key, st);
                    }
                    continue;
                }
                if uid.is_some() || dns_local || !ctx.uid_needed() {
                    ready.push((dst, client, data, uid));
                    continue;
                }
                // 真正未知且需要 UID：只登记一次查询，报文留在暂存区。
                if udp_uid_stash.len() >= UDP_UID_STASH_FLOWS {
                    ready.push((dst, client, data, None));
                    continue;
                }
                ctx.note_uid_pending(UidPendingFlow {
                    proto: crate::uidmap::UidProto::Udp,
                    client_ip: IpAddr::from(client.addr),
                    client_port: client.port,
                    server_ip: ip,
                    server_port: dst.port,
                });
                let mut packets = VecDeque::new();
                let bytes = data.len();
                packets.push_back((dst, client, data));
                udp_uid_stash.insert(
                    key,
                    UdpUidStash {
                        deadline: now_udp + UID_WAIT_UDP,
                        packets,
                        bytes,
                    },
                );
            }
            if udp_uid_unknown.len() > 256 {
                udp_uid_unknown.retain(|_, until| *until > now_udp);
            }
            for (dst, client, data, uid) in ready {
                if let Some(target) = udp_dsts.get_mut(&(dst.addr, dst.port)) {
                    target.last = Instant::now();
                }
                let key = (client.addr, client.port, dst.addr, dst.port);
                let ip = IpAddr::from(dst.addr);
                // 归属查询已在暂存阶段完成：这里不再 await，RwLockReadGuard 不跨 await。
                let decision_guard = ctx.decision.read().unwrap_or_else(|p| p.into_inner());
                let dns = ctx.dns();
                let (domain, outbound_domain) = dns.reverse_lookup(ip);
                // 先判协议、再取 SNI：普通 UDP 不能因为目标 IP 反查到域名就被迫降。
                let quic_like = crate::quic::looks_like_quic_initial(&data);
                let quic_host = quic_initial.sniff(key, &data);
                if quic_host.as_ref().is_some_and(|entry| entry.fresh) {
                    ctx.stats.udp_sniff_hits.fetch_add(1, Ordering::Relaxed);
                }
                let quic_host_sni = quic_host.map(|entry| entry.host);
                let sniffed = if ctx.sniff() {
                    quic_host_sni.clone()
                } else {
                    None
                };
                // MITM 的 QUIC 迫降也独立取 SNI：关闭分流嗅探只停用「按 SNI 选路」，
                // 不能连「这条 QUIC 是否属于要解密的域名」一起放弃。
                let mitm_domain = quic_host_sni.as_deref().or(domain.as_deref());
                let route_domain = sniffed.as_deref().or(domain.as_deref());

                // 迫降必须与 TCP MITM 的接管范围完全一致：TCP 只在 443 上做 TLS 终止，
                // 非 443 的 QUIC Initial 一旦丢弃，客户端回落 TCP 也没人接管，等于整条断掉。
                // 同时必须确认是 QUIC：普通 UDP 在 443 上仅凭 DNS 反查命中域名就会被误杀。
                let mitm_host = if dst.port == 443 && quic_like {
                    mitm_domain
                } else {
                    None
                };
                if mitm_host.is_some_and(|host| ctx.mitm().should_mitm_uid(host, uid)) {
                    ctx.stats.mitm_quic_blocked.fetch_add(1, Ordering::Relaxed);
                    udp_clients.remove(&key);
                    continue;
                }
                if sniffed.is_some() {
                    ctx.stats.udp_sniff_routed.fetch_add(1, Ordering::Relaxed);
                }
                let route_generation = ctx.udp_route_generation.load(Ordering::Relaxed);
                // 轮询只给新流分配出口：同一五元组已有存活会话时不再逐包
                // 重新解析策略组，否则 round-robin 会让 A→B→A→B 反复拆会话。
                // 但 UID 晚到必须重判一次：首包以未知归属转发后，同一会话不能
                // 一直沿用旧出口，更不能绕过后来才命中的 BLOCK。
                let uid_changed = udp_clients
                    .get(&key)
                    .is_some_and(|sess| uid.is_some() && sess.decision_uid != uid);
                let reusable = udp_clients.get(&key).filter(|sess| {
                    !sess.tx.is_closed()
                        && sess.route_generation == route_generation
                        && sess.route_domain.as_deref() == route_domain
                        && !uid_changed
                });
                // 不能复用时必须显式丢掉旧会话：后续 entry().or_insert_with()
                // 会直接拿回旧会话，只改 mode 变量不会换出口。
                // 丢掉前记住它是否为 QUIC 流：后续包通常不再带 Initial，
                // 不能因为换域名/换代次就把 QUIC 探测与黑洞保护一起丢掉。
                let was_quic = udp_clients.get(&key).is_some_and(|sess| sess.quic);
                let reusable_session = reusable.is_some();
                let (mode, action_group) = if let Some(sess) = reusable {
                    (sess.mode.clone(), None)
                } else {
                    let (action, _, group) = decide_detail_for(
                        &ctx,
                        route_domain,
                        ip,
                        dst.port,
                        Some(client.port),
                        ConnKind::Udp,
                        uid,
                        sniffed.is_some(),
                        domain.as_deref(),
                        true,
                    );
                    (udp_mode(&ctx, &action), group)
                };
                if matches!(mode, UdpMode::Unsupported(_)) {
                    udp_clients.remove(&key);
                    continue;
                }
                if !reusable_session {
                    udp_clients.remove(&key);
                }

                let target = Target {
                    ip,
                    port: dst.port,
                    domain: sniffed.map(str::to_owned).or(outbound_domain),
                };
                // 先确认这条流是 QUIC，再谈探测与黑洞丢包：
                // 普通 UDP 443（自建服务、游戏、探测报文）没有 Initial 特征，
                // 不能因为端口是 443 就被当成 QUIC 静默丢弃。
                let quic_flow = dst.port == 443 && (quic_like || was_quic);
                let quic_path = if quic_flow
                    && ctx
                        .cfg
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .quic_fallback
                {
                    let path = QuicPath::new(
                        &target,
                        &mode,
                        ctx.udp_route_generation.load(Ordering::Relaxed),
                    );
                    if let Some(at) = quic_blackhole.get(&path) {
                        if at.elapsed() < Duration::from_secs(QUIC_BLACKHOLE_TTL_SECS) {
                            ctx.stats.quic_fallback.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        quic_blackhole.remove(&path);
                    }
                    Some(path)
                } else {
                    None
                };

                // 每个报文在已验证的 UDP 载荷上判定，按当时的决定立即入队。
                // 同一收包批次里的后续报文不能改变此前报文的出口。
                if udp_clients.get(&key).is_some_and(|sess| {
                    sess.mode != mode
                        || sess.tx.is_closed()
                        || sess.route_generation != route_generation
                        || sess
                            .quic_path
                            .as_ref()
                            .zip(quic_path.as_ref())
                            .is_some_and(|(old, new)| old.domain != new.domain)
                }) {
                    udp_clients.remove(&key);
                }
                if !udp_clients.contains_key(&key) && udp_clients.len() >= 512 {
                    if let Some(oldest) = udp_clients
                        .iter()
                        .min_by_key(|(_, sess)| sess.last)
                        .map(|(k, _)| *k)
                    {
                        udp_clients.remove(&oldest);
                    }
                }
                let sess = udp_clients.entry(key).or_insert_with(|| {
                    let health = action_group.as_deref().and_then(|group| {
                        let node = mode.node()?;
                        let (failure, recovery) = ctx
                            .strategy_snapshot()
                            .group_thresholds(group)
                            .unwrap_or((3, 2));
                        Some(crate::udp::UdpHealth::new(
                            ctx.health.clone(),
                            node.label(),
                            failure,
                            recovery,
                            route_generation,
                        ))
                    });
                    let action = udp_action_label(&mode);
                    let node = mode.node().map(|n| n.label()).unwrap_or_default();
                    let (conn_id, conn_meter) = ctx
                        .conns
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert_udp(
                            uid,
                            route_domain.map(str::to_owned),
                            target.ip.to_string(),
                            target.port,
                            IpAddr::from(client.addr).to_string(),
                            client.port,
                            action,
                            String::new(),
                            node,
                            String::new(),
                            String::new(),
                        );
                    spawn_udp_client(
                        client,
                        mode,
                        udp_resp_tx.clone(),
                        ctx.dns.clone(),
                        route_domain.map(str::to_owned),
                        route_generation,
                        health,
                        uid,
                        conn_id,
                        conn_meter,
                    )
                });
                sess.last = Instant::now();
                // 归属从「未知」补齐到真实 UID，或 UID 发生变化：即使出口相同，
                // 也要把本次决策的归属记下来，后续包不再按未知归属反复重判。
                if uid.is_some() {
                    sess.decision_uid = uid;
                }
                if quic_like {
                    sess.quic = true;
                }
                match sess.tx.try_send((target, data)) {
                    Ok(()) => {
                        sess.conn_meter.up.fetch_add(1, Ordering::Relaxed);
                        if let Some(path) = &quic_path {
                            let now = Instant::now();
                            quic_probe
                                .entry(path.clone())
                                .and_modify(|(_, last, _)| *last = now)
                                .or_insert((now, now, false));
                        }
                        sess.quic_path = quic_path;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        udp_clients.remove(&key);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
                drop(decision_guard);
            }
        }

        // 旧会话回包即便已排队，也不能投递给同一四元组上的新会话。
        while udp_replies.len() < 512 {
            let Ok(reply) = udp_resp_rx.try_recv() else {
                break;
            };
            udp_replies.push_back(reply);
        }
        while let Some((generation, client, remote, data)) = udp_replies.front() {
            let flow_key = (client.addr, client.port, remote.addr, remote.port);
            let target_key = (remote.addr, remote.port);
            let Some(sess) = udp_clients
                .get(&flow_key)
                .filter(|sess| sess.generation == *generation)
            else {
                udp_replies.pop_front();
                continue;
            };
            let Some(target) = udp_dsts.get_mut(&target_key) else {
                udp_replies.pop_front();
                continue;
            };
            // 已见回包的会话豁免 QUIC 黑洞判定。
            if let Some(path) = &sess.quic_path {
                if let Some(probe) = quic_probe.get_mut(path) {
                    probe.2 = true;
                }
                quic_blackhole.remove(path);
            }
            let socket = sockets.get_mut::<udp::Socket>(target.handle);
            if socket.send_slice(data, *client).is_err() {
                break;
            }
            target.last = Instant::now();
            udp_replies.pop_front();
        }

        // QUIC 假活判定不能跟着 10s 扫描走：门槛是 2.5s/5s，等到 10s 才检查
        // 会让判定晚 5 秒以上。这里 500ms 检查一次，命中后立即压制。
        if last_quic_check.elapsed() >= Duration::from_millis(500) {
            last_quic_check = Instant::now();
            let now_q = Instant::now();
            // QUIC 假活判定：探测窗口内一次回包都没有 → 判黑洞，压制一段时间。
            if ctx
                .cfg
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .quic_fallback
            {
                let mut judged = Vec::new();
                let mut idle = Vec::new();
                for (key, (first, last, saw_down)) in quic_probe.iter() {
                    if now_q.duration_since(*last) >= Duration::from_millis(QUIC_PROBE_WAIT_MS) {
                        // 已经静默了：纯空闲会话不判死，只丢掉探测记录，下次上行重新计时。
                        idle.push(key.clone());
                    } else if !saw_down
                        && now_q.duration_since(*first)
                            >= Duration::from_millis(QUIC_HANDSHAKE_WAIT_MS)
                    {
                        // 窗口内一直有上行、却从头到尾没见过任何下行 = 握手无回包 → 判黑洞。
                        // 已建立流（saw_down）豁免：纯上传阶段（同步/备份/上报）本来就没有
                        // 下行，判死会把健康 QUIC 白拆成 TCP。
                        judged.push(key.clone());
                    }
                }
                for key in idle {
                    quic_probe.remove(&key);
                }
                for key in judged {
                    quic_probe.remove(&key);
                    if !quic_blackhole.contains_key(&key) {
                        quic_blackhole.insert(key.clone(), now_q);
                        ctx.stats.quic_blackholed.fetch_add(1, Ordering::Relaxed);
                        logging::warn(
                            "tun",
                            format!(
                                "QUIC 握手无回包：{}:{} 持续 {}ms 有上行但无任何下行回包（握手未完成），{}s 内丢弃它的 QUIC 让客户端回落 TCP；已建立流豁免此判定",
                                key.ip, key.port, QUIC_HANDSHAKE_WAIT_MS, QUIC_BLACKHOLE_TTL_SECS
                            ),
                        );
                    }
                }
                // 过期黑洞重新试探。
                quic_blackhole.retain(|_, at| {
                    now_q.duration_since(*at) < Duration::from_secs(QUIC_BLACKHOLE_TTL_SECS)
                });
            }
        }

        // 定期回收闲置监听器 / UDP 会话，避免长期运行累积 socket
        if last_sweep.elapsed() >= Duration::from_secs(10) {
            // 熔断表清陈旧：冷却结束超过 5 分钟且无新失败的条目丢弃，
            // 保留近期条目以便再次失败时继续升级冷却；顺带把 IP 级记账的
            // 当前规模导出到诊断——抑制计数只有在「后续拨号真的命中冷却」
            // 时才递增，正在冷却但没人再拨也能是 0 次，光看次数分不清
            // 「没触发」和「没记录」。
            {
                let mut br = dial_fails.lock().unwrap_or_else(|p| p.into_inner());
                dial_breaker_sweep(&mut br);
                let window = Duration::from_secs(IP_BREAKER_WINDOW_SECS);
                let now_b = Instant::now();
                let tracked = br
                    .ip_fails
                    .values()
                    .filter(|st| {
                        st.ports
                            .values()
                            .any(|t| now_b.saturating_duration_since(*t) <= window)
                    })
                    .count();
                let cooling = br
                    .ip_fails
                    .values()
                    .filter(|st| st.until.map(|u| now_b < u).unwrap_or(false))
                    .count();
                ctx.stats
                    .dial_breaker_ips_tracked
                    .store(tracked as i64, Ordering::Relaxed);
                ctx.stats
                    .dial_breaker_ips_cooling
                    .store(cooling as i64, Ordering::Relaxed);
            }
            last_sweep = Instant::now();
            let now_i = Instant::now();

            // 诊断口径：真实大档占用（分配/释放处维护），不再用 min(socket 总数,128)
            // 代理——总数含 listener/降级档/关闭中，既虚占名额也骗仪表。
            // 必须放在 QUIC 开关之外——否则关掉 QUIC 回落，这个仪表就冻住了。
            ctx.stats.big_tier_in_use.store(
                BIG_TIER_IN_USE.load(Ordering::Relaxed) as i64,
                Ordering::Relaxed,
            );
            ctx.stats.tcp_sockets.store(
                TCP_SOCKETS.load(Ordering::Relaxed) as i64,
                Ordering::Relaxed,
            );

            // TCP 空闲/僵尸连接回收。对端静默死亡时 keepalive + smoltcp timeout 会先
            // abort；这里兜「还能回 ACK、但长时间没有任何业务数据」的僵尸连接。
            // 有堆积（慢速传输中）或已在关闭流程的连接不动，避免误杀。
            let mut reap: Vec<usize> = Vec::new();
            for (idx, conn) in conns.iter().enumerate() {
                let busy = !conn.pending.is_empty() || !conn.from_relay.is_empty();
                if should_reap_idle(
                    now_i.saturating_duration_since(conn.last_active),
                    busy,
                    conn.closing,
                ) {
                    reap.push(idx);
                }
            }
            if !reap.is_empty() {
                let mut removed = 0i64;
                for idx in reap.into_iter().rev() {
                    let conn = conns.swap_remove(idx);
                    ctx.conns
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(conn.snap);
                    let idle_secs = now_i.saturating_duration_since(conn.last_active).as_secs();
                    let ep = sockets
                        .get::<tcp::Socket>(conn.handle)
                        .remote_endpoint()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "-".into());
                    release_tcp_socket(&mut sockets, conn.handle);
                    ctx.stats.tcp_idle_reaped.fetch_add(1, Ordering::Relaxed);
                    removed += 1;
                    logging::info(
                        "tun",
                        format!("空闲回收 TCP 连接 {}（空闲 {}s）", ep, idle_secs),
                    );
                }
                ctx.stats.active_conns.fetch_sub(removed, Ordering::Relaxed);
            }

            let expired_udp: Vec<(IpAddress, u16, IpAddress, u16)> = udp_clients
                .iter()
                .filter(|(_, c)| now_i.duration_since(c.last) > Duration::from_secs(180))
                .map(|(k, _)| *k)
                .collect();
            for key in expired_udp {
                udp_clients.remove(&key);
            }
            let active_udp: std::collections::HashSet<u64> =
                udp_clients.values().map(|c| c.conn_id).collect();
            ctx.conns
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .retain_udp(&active_udp);

            reap_udp_targets(&mut sockets, &mut udp_dsts, now_i, |key| {
                !udp_target_has_session(&udp_clients, key.0, key.1)
            });
            reap_udp_targets(&mut sockets, &mut dns_udp_dsts, now_i, |_| true);

            ctx.stats.udp_targets.store(
                (udp_dsts.len() + dns_udp_dsts.len()) as u64,
                Ordering::Relaxed,
            );
            ctx.stats.udp_target_buf_bytes.store(
                ((udp_dsts.len() + dns_udp_dsts.len()) * UDP_DST_BUF * 2) as u64,
                Ordering::Relaxed,
            );

            let mut expired_listeners: Vec<((IpAddress, u16), SocketHandle)> = Vec::new();
            for (key, v) in listeners.iter() {
                for (handle, created) in v {
                    let listening =
                        sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Listen;
                    if listening && now_i.duration_since(*created) > Duration::from_secs(25) {
                        expired_listeners.push((*key, *handle));
                    }
                }
            }
            let total_listeners: usize = listeners.values().map(|v| v.len()).sum();
            if total_listeners > 1200 {
                let mut olds: Vec<((IpAddress, u16), SocketHandle, Instant)> = Vec::new();
                for (key, v) in listeners.iter() {
                    for (handle, created) in v {
                        if sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Listen {
                            olds.push((*key, *handle, *created));
                        }
                    }
                }
                olds.sort_by_key(|(_, _, c)| *c);
                let need = total_listeners.saturating_sub(1200);
                for (key, handle, _) in olds.into_iter().take(need) {
                    expired_listeners.push((key, handle));
                }
            }
            for (key, handle) in expired_listeners {
                let mut empty = false;
                if let Some(v) = listeners.get_mut(&key) {
                    if let Some(pos) = v.iter().position(|(h, _)| *h == handle) {
                        let (h, _) = v.remove(pos);
                        release_tcp_socket(&mut sockets, h);
                    }
                    empty = v.is_empty();
                }
                if empty {
                    listeners.remove(&key);
                }
            }
        }

        dispatch_udp_dns(
            &mut sockets,
            [dns4_handle, dns6_handle],
            &mut dns_udp_dsts,
            &ctx,
            &dns_slots,
            &dns_tx,
        );
        flush_udp_dns_replies(
            &mut sockets,
            &mut dns_udp_dsts,
            &mut dns_rx,
            &mut dns_pending,
            &ctx.stats,
        );

        // 发送到 TUN
        let _ = iface.poll(smol_now(start), &mut device, &mut sockets);
        if pending_out.len() < device.pending_cap {
            let room = device.pending_cap - pending_out.len();
            device.drain_tx_into(&mut pending_out, room);
        }
        note_pending_out(&pending_out, &ctx.stats);
        let mut tx_written = 0usize;
        while let Some(pkt) = pending_out.pop_front() {
            match write_tun(async_fd.get_ref().as_raw_fd(), &pkt) {
                Ok(_) => {
                    ctx.stats
                        .down_bytes
                        .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    device.recycle_tx(pkt);
                    write_blocked = false;
                    tx_written += 1;
                    // 每轮封顶：剩余包留在 pending_out，等待逻辑见其非空即 1ms 兜底，
                    // 吞吐不降，但单轮时长有界，拨号/DNS 不再被长轮压住。
                    if tx_written >= device.write_burst {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ctx.stats
                        .tun_write_would_block
                        .fetch_add(1, Ordering::Relaxed);
                    pending_out.push_front(pkt);
                    write_blocked = true;
                    break;
                }
                Err(e) => {
                    ctx.stats.tun_write_error.fetch_add(1, Ordering::Relaxed);
                    logging::warn("tun", format!("写入失败: {}", e));
                    device.recycle_tx(pkt);
                    write_blocked = false;
                    if matches!(e.raw_os_error(), Some(9 | 19 | 6)) {
                        // 描述符失效是致命故障，不是用户主动停止。走 Err 让
                        // netstack::run 发布 STACK_FAILED/needsRebuild。
                        logging::error("tun", "TUN 描述符已失效，退出协议栈主循环");
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("TUN 写入失败: {e}"),
                        ));
                    }
                    break;
                }
            }
        }
        // 协作让出③：TX 写出后让出，本轮结束前再给其他任务一次机会。
        tokio::task::yield_now().await;
    }

    logging::info("tun", "协议栈已停止");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::connection_filter_overlay;

    fn test_stats() -> Arc<Stats> {
        Arc::new(Stats::new())
    }

    #[test]
    fn http_probe_gets_local_answer() {
        // Android/ROM 的 generate_204 探测：本地回 204
        let req = b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nUser-Agent: dalvik\r\n\r\n";
        assert!(probe_http_response(req)
            .unwrap()
            .starts_with(b"HTTP/1.1 204"));
        let req2 = b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\n\r\n";
        assert!(probe_http_response(req2)
            .unwrap()
            .starts_with(b"HTTP/1.1 204"));
        // Apple 探测：回 Success 页面
        let req3 = b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\n\r\n";
        let r3 = probe_http_response(req3).unwrap();
        assert!(r3.starts_with(b"HTTP/1.1 200"));
        assert!(r3.windows(7).any(|w| w == b"Success"));
        // 微软探测
        let req4 = b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\n\r\n";
        assert!(probe_http_response(req4)
            .unwrap()
            .windows(22)
            .any(|w| w == b"Microsoft Connect Test"));
        // 正常路径 / 非探测域名：不代答，原样放行
        assert!(probe_http_response(b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n").is_none());
        assert!(
            probe_http_response(b"GET /generate_204 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .is_none()
        );
        // 头部不完整 / 非明文 HTTP：不代答
        assert!(probe_http_response(b"GET /generate_204 HTTP/1.1\r\nHost: gstatic").is_none());
        assert!(probe_http_response(&[0x16, 0x03, 0x01, 0x00]).is_none());
    }

    #[test]
    fn probe_hosts_match_exactly() {
        assert!(is_probe_host("www.google.com"));
        assert!(is_probe_host("ConnectivityCheck.Gstatic.com."));
        assert!(is_probe_host("captive.apple.com"));
        // 精确匹配：不能把子串/相似域名误判成探测
        assert!(!is_probe_host("google.com"));
        assert!(!is_probe_host("evil-www.google.com"));
        assert!(!is_probe_host("www.google.com.attacker.cn"));
        assert!(!is_probe_host("gstatic.com"));
    }

    #[test]
    fn icmpv4_echo_request_gets_local_reply() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 10, 10, 2]);
        pkt[16..20].copy_from_slice(&[1, 2, 3, 4]);
        let hc = inet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hc.to_be_bytes());
        pkt[20] = 8;
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        let ic = inet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&ic.to_be_bytes());

        let reply = icmp_echo_reply(&pkt).expect("应生成本地应答");
        assert_eq!(reply[20], 0);
        assert_eq!(&reply[12..16], &[1, 2, 3, 4]);
        assert_eq!(&reply[16..20], &[10, 10, 10, 2]);
        assert_eq!(inet_checksum(&reply[..20]), 0);
        assert_eq!(inet_checksum(&reply[20..]), 0);
        assert_eq!(&reply[24..28], &pkt[24..28]);
        // echo reply、非 ICMP、截断报文都不代答
        assert!(icmp_echo_reply(&reply).is_none());
        let mut tcp = pkt.clone();
        tcp[9] = 6;
        assert!(icmp_echo_reply(&tcp).is_none());
        assert!(icmp_echo_reply(&pkt[..10]).is_none());
    }

    #[test]
    fn icmpv6_echo_request_gets_local_reply() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 64;
        pkt[8] = 0xfd;
        pkt[23] = 2;
        pkt[24] = 0x24;
        pkt[39] = 1;
        pkt[40] = 128;
        let mut sum = 0u32;
        for c in pkt[8..40].chunks(2) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        sum += 8 + 58;
        for c in pkt[40..].chunks(2) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        pkt[42..44].copy_from_slice(&(!(sum as u16)).to_be_bytes());

        let reply = icmp_echo_reply(&pkt).expect("应生成本地应答");
        assert_eq!(reply[40], 129);
        assert_eq!(&reply[8..24], &pkt[24..40]);
        assert_eq!(&reply[24..40], &pkt[8..24]);
        let mut sum = 0u32;
        for c in reply[8..40].chunks(2) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        sum += 8 + 58;
        for c in reply[40..].chunks(2) {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xFFFF);
        assert!(icmp_echo_reply(&reply).is_none());
    }

    #[test]
    fn tcp_keepalive_and_timeout_plan() {
        // keepalive 必须明显早于运营商 NAT 的空闲映射回收（3~5 分钟）。
        assert!(TCP_KEEPALIVE_SECS <= 60);
        // 判死不能拖到默认 TCP 重传的十几分钟，也不能短到误杀慢速链路。
        assert!((120..=300).contains(&TCP_DEAD_TIMEOUT_SECS));
        // 空闲兜底要明显长于正常心跳间隔，避免误杀微信这类长连接。
        assert!(TCP_IDLE_REAP_SECS >= 1800);
        // 上限仍然保持 1024（每条连接 256K 缓冲），只是满了改为淘汰而不是拒绝。
        assert_eq!(MAX_TCP_CONNS, 1024);
        assert!(MAX_PENDING_ACCEPT < MAX_TCP_CONNS);
    }

    #[test]
    fn tun_checksum_is_tx_only() {
        // A1：默认 RX 验收关、TX 保留（内核读 tun 时校验）；
        // 配置开关可恢复逐包验收做真机 A/B。
        let dev = TunDevice::new(1500, test_stats(), false);
        let ck = dev.capabilities().checksum;
        for c in [ck.ipv4, ck.udp, ck.tcp, ck.icmpv4, ck.icmpv6] {
            assert!(!c.rx(), "RX 校验必须关闭");
            assert!(c.tx(), "TX 校验必须保留");
        }
        let dev = TunDevice::new(1500, test_stats(), true);
        let ck = dev.capabilities().checksum;
        for c in [ck.ipv4, ck.udp, ck.tcp, ck.icmpv4, ck.icmpv6] {
            assert!(c.rx(), "开关打开后 RX 验收必须恢复");
            assert!(c.tx());
        }
    }

    #[test]
    fn thread_cpu_probe_works() {
        // A2：CLOCK_THREAD_CPUTIME_ID 可用且单调；tid 合法。
        let a = thread_cpu_ns().expect("线程 CPU 时钟不可用");
        let b = thread_cpu_ns().expect("线程 CPU 时钟不可用");
        assert!(b >= a);
        assert!(current_tid() > 0);
    }

    #[test]
    fn half_open_pressure_forces_small_tier() {
        // B4：半开堆积「且」大档名额吃紧才强制小档。只半开高、名额充足时
        // 不降级（保护测速/视频多开的真实传输）；名额耗尽走 tier_denied 另一条路。
        assert!(half_open_downgrade(
            TCP_HALFOPEN_SMALL_TIER_AT,
            TCP_BUFFER_HIGH_TIER_MAX / 2
        ));
        assert!(half_open_downgrade(
            TCP_HALFOPEN_SMALL_TIER_AT + 1,
            TCP_BUFFER_HIGH_TIER_MAX
        ));
        // 半开高但名额充足：不误伤。
        assert!(!half_open_downgrade(TCP_HALFOPEN_SMALL_TIER_AT, 0));
        assert!(!half_open_downgrade(
            TCP_HALFOPEN_SMALL_TIER_AT,
            TCP_BUFFER_HIGH_TIER_MAX / 2 - 1
        ));
        // 半开低于阈值：无论名额都不触发半开降级。
        assert!(!half_open_downgrade(0, TCP_BUFFER_HIGH_TIER_MAX));
        assert!(!half_open_downgrade(
            TCP_HALFOPEN_SMALL_TIER_AT - 1,
            TCP_BUFFER_HIGH_TIER_MAX
        ));
        // 阈值必须远低于半开上限，否则封顶形同虚设；也不能太小误伤正常并发。
        assert!(TCP_HALFOPEN_SMALL_TIER_AT >= 64);
        assert!(TCP_HALFOPEN_SMALL_TIER_AT < MAX_PENDING_ACCEPT);
    }

    #[test]
    fn half_open_big_budget_isolates_storm() {
        // 半开大档预算必须给真实传输留足名额：预算 < 全局上限的一半，
        // 这样即使半开占满预算，真实传输仍有 >64 个大档可用，不会触发堆积降档。
        assert!(TCP_HALFOPEN_BIG_TIER_MAX < TCP_BUFFER_HIGH_TIER_MAX / 2);
        assert!(TCP_HALFOPEN_BIG_TIER_MAX > 0);
        // 风暴场景：124 条半开全占大档（旧行为），真实占用 = 128-124 = 4，
        // 改口径后不应触发对真实连接的降档（旧口径 big_used=124 会误触发）。
        assert!(!half_open_downgrade(124, 128usize.saturating_sub(124)));
        // 真实传输确实吃紧（半开 0、真实占 64）仍要降档保护内存。
        assert!(half_open_downgrade(
            TCP_HALFOPEN_SMALL_TIER_AT,
            TCP_BUFFER_HIGH_TIER_MAX / 2
        ));
        // 快清时限远大于 SNI 等待（正常连接 60ms 内离开 pending），
        // 又远小于 180s 判死，只在名额紧张时启用。
        assert!(TCP_HALFOPEN_REAP_SECS * 1000 > SNI_WAIT_MS);
        assert!(TCP_HALFOPEN_REAP_SECS < TCP_DEAD_TIMEOUT_SECS);
    }

    #[test]
    fn unacked_progress_judgement() {
        // B6：空队列 / 队列缩短 / 上行增长 / 下行增长任一成立即有进展。
        assert!(unacked_progressed(0, 0, 100, 100, 100, 100));
        assert!(unacked_progressed(500, 1000, 100, 100, 100, 100));
        assert!(unacked_progressed(1000, 1000, 200, 100, 100, 100));
        // 下行字节增长也算进展（稳态下载时 sq 会被 ACK 与补发互相抵消）。
        assert!(unacked_progressed(1000, 1000, 100, 100, 200, 100));
        // 队列不动、上下行都不动：真停滞。
        assert!(!unacked_progressed(1000, 1000, 100, 100, 100, 100));
        // 队列变长但上下行都没动（对端不回 ACK、本地还在灌）：同样停滞。
        assert!(!unacked_progressed(2000, 1000, 100, 100, 100, 100));
        // 告警阈值必须落在「正常 RTO 退避」和「180s 判死」之间。
        assert!(TCP_UNACKED_WARN_SECS >= 10);
        assert!(TCP_UNACKED_WARN_SECS < TCP_DEAD_TIMEOUT_SECS);
    }

    #[test]
    fn victim_rank_prefers_idle_and_oldest() {
        // 有堆积的连接排后面：正在传输的连接要优先保留。
        assert!(
            victim_rank(Duration::from_secs(60), false) < victim_rank(Duration::from_secs(0), true)
        );
        // 同为空闲时，越久没有业务数据越先淘汰。
        assert!(
            victim_rank(Duration::from_secs(600), false)
                < victim_rank(Duration::from_secs(60), false)
        );
        // 同为堆积时同样按空闲时间排序。
        assert!(
            victim_rank(Duration::from_secs(600), true)
                < victim_rank(Duration::from_secs(60), true)
        );
    }

    #[test]
    fn idle_reap_never_kills_busy_or_closing() {
        let over = Duration::from_secs(TCP_IDLE_REAP_SECS + 1);
        let under = Duration::from_secs(TCP_IDLE_REAP_SECS - 1);
        assert!(should_reap_idle(over, false, false));
        assert!(!should_reap_idle(over, true, false));
        assert!(!should_reap_idle(over, false, true));
        assert!(!should_reap_idle(under, false, false));
    }

    #[test]
    fn buffer_plan_uses_512k_tcp_and_memory_guard() {
        // recv 512K 保住上行突发闸门（窗口缩放 shift=3）；tx 大档同 512K：
        // ACK 回填受主循环节奏约束，调度尖刺下 256K 会压住单流极限。
        assert_eq!(TCP_SOCKET_BUFFER, 512 * 1024);
        assert_eq!(TCP_SOCKET_BUFFER_TX, 512 * 1024);
        // 水位守卫：大档只给当前并发前 128 条 socket，其余降级 128K。
        assert_eq!(TCP_SOCKET_BUFFER_MIN, 128 * 1024);
        assert!(TCP_BUFFER_HIGH_TIER_MAX >= 64);
        // 最坏内存：128×(512K+512K) + (1024-128)×256K ≈ 352MB 虚拟口径，
        // 远低于「裸提 1024 条全 512K 双向」的 1GB；惰性零页下 PSS 只随真实流量涨。
        assert!(
            TCP_BUFFER_HIGH_TIER_MAX * (TCP_SOCKET_BUFFER + TCP_SOCKET_BUFFER_TX)
                + (1024 - TCP_BUFFER_HIGH_TIER_MAX) * 2 * TCP_SOCKET_BUFFER_MIN
                <= 384 * 1024 * 1024
        );
        assert_eq!(MITM_DUPLEX_CAP, 128 * 1024);
        assert_eq!(DNS_TCP_DUPLEX_CAP, 64 * 1024);
    }

    #[test]
    fn quic_fallback_probe_window_is_sane() {
        // 探测窗口要覆盖蜂窝 RTT（太短会把正常 QUIC 误判成假活），也不能拖太久。
        assert!(QUIC_PROBE_WAIT_MS >= 1000);
        assert!(QUIC_PROBE_WAIT_MS <= 4000);
        // 握手无回包窗口必须比静默窗口长（覆盖 PTO 重传），又不至于拖到分钟级。
        assert!(QUIC_HANDSHAKE_WAIT_MS > QUIC_PROBE_WAIT_MS);
        assert!(QUIC_HANDSHAKE_WAIT_MS <= 10_000);
        // 黑洞有效期至少几分钟，否则客户端每轮都要重新踩一次假活。
        assert!(QUIC_BLACKHOLE_TTL_SECS >= 300);
    }

    #[test]
    fn https_sniff_waits_even_if_reverse_dns_would_skip_mitm() {
        assert!(wait_for_sniff_payload(&[], false, true));
        assert!(wait_for_sniff_payload(&[0x16, 3, 1, 0, 50, 1], false, true));
        assert!(!wait_for_sniff_payload(b"SSH-2.0", false, true));
        assert!(!wait_for_sniff_payload(
            &[0x16, 3, 1, 0, 50, 1],
            false,
            false
        ));
    }

    #[test]
    fn app_deadline_tracks_sniff_window() {
        let now = Instant::now();
        assert!(app_deadline_in(&[], now).is_none());
        // 刚进入嗅探窗口：必须给出接近整窗的截止，主循环兜底不能把这个等待吃掉。
        let ip = IpAddress::v4(10, 0, 0, 1);
        let row = (ip, 443, SocketHandle::default(), now, now, UidPhase::Done);
        let d = app_deadline_in(&[row], now).expect("应给出截止时间");
        assert!(d >= Duration::from_millis(50) && d <= Duration::from_millis(SNI_WAIT_MS));
        // 已过窗口：不必再为它额外唤醒。
        let old = now - Duration::from_millis(SNI_WAIT_MS + 5);
        let expired = (ip, 443, SocketHandle::default(), old, old, UidPhase::Done);
        assert!(app_deadline_in(&[expired], now).is_none());
    }

    #[test]
    fn app_deadline_polls_uid_wait_every_step() {
        let now = Instant::now();
        let ip = IpAddress::v4(10, 0, 0, 1);
        // 连接还在等 UID：主循环必须 20ms 一步醒来查看归属，
        // 不能一口气睡到 260ms 截止，否则期间收不到新包。
        let row = (
            ip,
            443,
            SocketHandle::default(),
            now,
            now,
            UidPhase::Waiting(now + UID_WAIT_TCP),
        );
        let d = app_deadline_in(&[row], now).expect("应给出 UID 轮询节拍");
        assert!(d > Duration::ZERO && d <= UID_WAIT_STEP);
    }

    #[test]
    fn app_deadline_wakes_while_waiting_uid() {
        let now = Instant::now();
        let ip = IpAddress::v4(10, 0, 0, 1);
        let deadline = now + Duration::from_millis(260);
        let row = (
            ip,
            443,
            SocketHandle::default(),
            now,
            now,
            UidPhase::Waiting(deadline),
        );
        let d = app_deadline_in(&[row], now).expect("等 UID 时必须定期唤醒");
        assert!(d <= UID_WAIT_STEP && !d.is_zero());
    }

    #[test]
    fn latency_plan_caps_queueing_and_sniff_wait() {
        // 字节预算 ≈1MB：1500 档仍 512 包；巨帧 9000 档按字节换算，背压口径不漂移。
        assert_eq!(queue_caps(1500), (512, 512, 512));
        let (q, p, b) = queue_caps(9000);
        assert_eq!(q, p);
        assert_eq!(b, p);
        assert!(p >= 64);
        assert!(p * 9000 <= TUN_QUEUE_BYTES + 9000);
        // 首包等待不能回到 180ms：延迟探测类连接连上不发数据，等待即纯延迟。
        assert!(SNI_WAIT_MS <= 60);
    }

    #[test]
    fn relay_drain_is_event_driven_not_timer_bound() {
        // 出站数据必须由 Notify 唤醒，不能靠收紧兜底定时器去刷吞吐：
        // 兜底保持 20ms，挂着空闲长连接时不该被更密的定时器空转（那是纯耗电）。
        assert!(IDLE_SAFETY_WAIT_MS >= 20);
        // 有会话时改由 smoltcp poll_delay 驱动，兜底上限 2s：
        // 挂着空闲长连接时不能再按毫秒级定时器空转。
        assert!(MAX_PROTO_WAIT_MS >= 1000);
        // 单次唤醒搬够 512KB，漏唤醒时的最坏下限也不至于掉回 100Mbps 量级。
        const RELAY_CHUNK: usize = 16384;
        assert!(RELAY_DRAIN_BURST * RELAY_CHUNK >= 512 * 1024);
    }

    #[test]
    fn pending_cap_bounds_downstream_memory() {
        // 上限必须明显大于 smoltcp 缓冲（健康连接不受影响）：2MB = 4×recv / 8×tx，
        // 高 BDP 单流一次 RTT 抖动不会填满 pending 就停搬。
        assert!(TCP_PENDING_CAP >= 4 * TCP_SOCKET_BUFFER);
        assert!(TCP_PENDING_CAP <= 2 * 1024 * 1024);
        // 滞回恢复水位必须严格低于暂停水位，否则门槛处开/关振荡。
        assert!(TCP_PENDING_RESUME < TCP_PENDING_CAP);
        assert!(TCP_PENDING_RESUME >= TCP_SOCKET_BUFFER);
    }

    fn dummy_handle() -> SocketHandle {
        let mut sockets = SocketSet::new(vec![]);
        let s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        );
        sockets.add(s)
    }

    #[tokio::test]
    async fn drain_stops_at_pending_cap_and_wakes_relay() {
        let (stx, srx) = mpsc::channel::<Vec<u8>>(200);
        let mut conn = TcpConn {
            handle: dummy_handle(),
            snap: None,
            to_relay: None,
            from_relay: srx,
            pending: VecDeque::new(),
            pending_bytes: 0,
            relay_paused: false,
            read_wake: Arc::new(Notify::new()),
            relay_closed: false,
            client_closed: false,
            closing: false,
            last_active: Instant::now(),
            meter: None,
            recv_full: false,
            send_stall_since: None,
            send_stall_logged: false,
            rate_prev_up: 0,
            rate_prev_down: 0,
            rate_last: Instant::now(),
            stall_prev_sq: 0,
            stall_prev_up: 0,
            stall_prev_down: 0,
            stall_progress_at: Instant::now(),
            stall_logged: false,
        };
        // 灌 2.24MB（140×16K），超过 2MB 上限；单轮最多搬 RELAY_DRAIN_BURST 块，
        // 循环搬到滞回暂停为止。
        for _ in 0..140 {
            stx.send(vec![7u8; 16384]).await.unwrap();
        }
        let mut moved = false;
        let mut budget = usize::MAX;
        while drain_relay_to_pending(&mut conn, &mut budget) {
            moved = true;
        }
        assert!(moved);
        // 搬运在达到上限后停止：最多超出一个块（先检查后搬运）。
        assert!(conn.pending_bytes >= TCP_PENDING_CAP);
        assert!(conn.pending_bytes <= TCP_PENDING_CAP + 16384);
        assert!(conn.relay_paused);
        assert!(!conn.relay_closed);
        // 搬到数据必须唤醒 relay（permit 已存，立即就绪）。
        assert!(
            tokio::time::timeout(Duration::from_millis(50), conn.read_wake.notified())
                .await
                .is_ok()
        );
        // 暂停期间继续搬运无效：通道里还有数据但 pending 未到低水位。
        assert!(!drain_relay_to_pending(&mut conn, &mut budget));
        // 滞回：只排空到 1.5MB（高于 1MB 恢复水位）不得恢复搬运，
        // 单阈值实现会在这里立刻恢复→门槛处振荡。
        while conn.pending_bytes > 1_500_000 {
            let f = conn.pending.pop_front().unwrap();
            conn.pending_bytes -= f.len();
        }
        assert!(!drain_relay_to_pending(&mut conn, &mut budget));
        assert!(conn.relay_paused);
        // 模拟发送 loop 把 pending 写进 smoltcp 排空到低水位以下，下一轮恢复搬运。
        conn.pending.clear();
        conn.pending_bytes = 0;
        assert!(drain_relay_to_pending(&mut conn, &mut budget));
        assert!(!conn.relay_paused);
        assert!(conn.pending_bytes > 0);
    }

    #[tokio::test]
    async fn relay_backpressure_keeps_upload_flowing() {
        // 下行通道满（客户端收不动）时，上传方向必须仍可写：
        // 旧实现阻塞在 send().await 会把 select 卡死，双向一起停摆。
        let (upstream, relay_end) = tokio::io::duplex(64 * 1024);
        let (ctx_tx, ctx_rx) = mpsc::channel::<Vec<u8>>(64);
        let (stx, mut srx) = mpsc::channel::<Vec<u8>>(2);
        let relay_wake = Arc::new(Notify::new());
        let read_wake = Arc::new(Notify::new());
        let h = tokio::spawn(relay_stream(
            Box::new(relay_end),
            ctx_rx,
            stx,
            relay_wake.clone(),
            read_wake.clone(),
        ));
        let (mut up_r, mut up_w) = tokio::io::split(upstream);
        // 上游猛灌 1MB，无人消费 srx → 通道满 + staged → relay 停读。
        tokio::spawn(async move {
            let data = vec![9u8; 16384];
            for _ in 0..64 {
                if up_w.write_all(&data).await.is_err() {
                    break;
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        // 下行已背压，上传 PING 仍必须穿过 relay 到达上游。
        ctx_tx.send(b"PING".to_vec()).await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), up_r.read_exact(&mut buf))
            .await
            .expect("背压期间上传方向被卡死")
            .unwrap();
        assert_eq!(&buf, b"PING");
        // 主循环搬走数据并唤醒后，下行恢复流动。
        while srx.try_recv().is_ok() {}
        read_wake.notify_one();
        let got = tokio::time::timeout(Duration::from_secs(2), srx.recv())
            .await
            .expect("唤醒后下行未恢复");
        assert!(got.is_some());
        h.abort();
    }

    #[test]
    fn probe_hosts_cover_gms_background() {
        assert!(is_probe_host("firebaseinstallations.googleapis.com"));
        assert!(is_probe_host("checkin.gstatic.com"));
        assert!(is_probe_host("android.clients.google.com"));
        assert!(is_probe_host("mtalk.google.com"));
        assert!(is_probe_host("alt5-mtalk.google.com"));
        // 正常业务域名不能被探测清单误伤（清单是精确匹配，不含通配）。
        assert!(!is_probe_host("firebase.googleapis.com"));
        assert!(!is_probe_host("www.googleapis.com"));
        assert!(!is_probe_host("mtalk.google.com.example.com"));
    }

    #[tokio::test]
    async fn relay_fin_flushes_upload_tail_before_shutdown() {
        // 客户端 FIN（channel 关闭）后，已收到的上传末尾必须全部写到上游，
        // 才能关写侧；随后服务端响应仍要完整送达（半关闭语义）。
        let (upstream, relay_end) = tokio::io::duplex(64 * 1024);
        let (ctx_tx, ctx_rx) = mpsc::channel::<Vec<u8>>(64);
        let (stx, mut srx) = mpsc::channel::<Vec<u8>>(8);
        let h = tokio::spawn(relay_stream(
            Box::new(relay_end),
            ctx_rx,
            stx,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
        ));
        let (mut up_r, mut up_w) = tokio::io::split(upstream);
        ctx_tx.send(b"HEAD".to_vec()).await.unwrap();
        ctx_tx.send(b"TAIL".to_vec()).await.unwrap();
        drop(ctx_tx); // FIN
        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(2), up_r.read_exact(&mut buf))
            .await
            .expect("FIN 后上传末尾丢失")
            .unwrap();
        assert_eq!(&buf, b"HEADTAIL");
        // 写侧已关：上游读到 EOF。
        let mut end = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), up_r.read(&mut end))
            .await
            .expect("FIN 后写侧未关闭")
            .unwrap();
        assert_eq!(n, 0);
        // 服务端响应在 FIN 之后仍必须送达。
        up_w.write_all(b"RESP").await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), srx.recv())
            .await
            .expect("FIN 后响应丢失")
            .unwrap();
        assert_eq!(got, b"RESP".to_vec());
        drop(up_w);
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }

    #[tokio::test]
    async fn relay_upload_stall_does_not_block_download() {
        // 上游写不动（duplex 写满、无人读）时，下行读取必须继续推进：
        // 旧实现在 select 处理器里 write_all().await，上行一卡整个循环停摆。
        let (upstream, relay_end) = tokio::io::duplex(1024);
        let (ctx_tx, ctx_rx) = mpsc::channel::<Vec<u8>>(64);
        let (stx, mut srx) = mpsc::channel::<Vec<u8>>(8);
        let h = tokio::spawn(relay_stream(
            Box::new(relay_end),
            ctx_rx,
            stx,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
        ));
        let (mut up_r, mut up_w) = tokio::io::split(upstream);
        // 灌 8KB 上行：duplex 只有 1KB，写分支必然挂起。
        ctx_tx.send(vec![7u8; 8192]).await.unwrap();
        // 上游持续灌响应，下行必须照常进 channel。
        tokio::spawn(async move {
            let data = vec![3u8; 512];
            for _ in 0..8 {
                if up_w.write_all(&data).await.is_err() {
                    break;
                }
            }
        });
        let got = tokio::time::timeout(Duration::from_secs(2), srx.recv())
            .await
            .expect("上行写阻塞时下行被卡死")
            .unwrap();
        // duplex 可能把相邻写合并成一次读，只断言收到了数据且内容正确。
        assert!(!got.is_empty() && got.iter().all(|&b| b == 3));
        // 上游开始消费后，挂起的上行尾部也要继续写完。
        let mut sink = vec![0u8; 8192];
        tokio::time::timeout(Duration::from_secs(2), up_r.read_exact(&mut sink))
            .await
            .expect("上行恢复后尾部未写完")
            .unwrap();
        assert!(sink.iter().all(|&b| b == 7));
        h.abort();
    }

    #[tokio::test]
    async fn drain_budget_stops_within_round() {
        // 单轮配额用完即停：通道里还有数据也不搬，下轮继续。
        let (stx, srx) = mpsc::channel::<Vec<u8>>(64);
        let mut conn = TcpConn {
            handle: dummy_handle(),
            snap: None,
            to_relay: None,
            from_relay: srx,
            pending: VecDeque::new(),
            pending_bytes: 0,
            relay_paused: false,
            read_wake: Arc::new(Notify::new()),
            relay_closed: false,
            client_closed: false,
            closing: false,
            last_active: Instant::now(),
            meter: None,
            recv_full: false,
            send_stall_since: None,
            send_stall_logged: false,
            rate_prev_up: 0,
            rate_prev_down: 0,
            rate_last: Instant::now(),
            stall_prev_sq: 0,
            stall_prev_up: 0,
            stall_prev_down: 0,
            stall_progress_at: Instant::now(),
            stall_logged: false,
        };
        for _ in 0..8 {
            stx.send(vec![1u8; 16384]).await.unwrap();
        }
        let mut budget = 2usize;
        assert!(drain_relay_to_pending(&mut conn, &mut budget));
        assert_eq!(budget, 0);
        assert_eq!(conn.pending.len(), 2);
        assert!(!drain_relay_to_pending(&mut conn, &mut budget));
        // 全局预算常量口径：恢复水位必须低于停搬水位（滞回），
        // 单轮配额不能小于单连接 burst（否则一条流都搬不完整）。
        assert!(TCP_PENDING_TOTAL_RESUME < TCP_PENDING_TOTAL_CAP);
        assert!(ROUND_DRAIN_PER_CONN >= RELAY_DRAIN_BURST);
    }

    #[test]
    fn drain_quota_is_per_connection_not_global() {
        // 回归用例：配额曾是全局共享——11 条并发下载时前 4 条各吃满 128 块
        // 就耗光整轮额度，其余连接每轮拿 0 块，极限下载速度掉档。
        // 现在每连接独立发放，连接数再多也都能拿到自己的额度。
        assert!(ROUND_DRAIN_TOTAL > ROUND_DRAIN_PER_CONN * 8);
        // 全局软上限必须远大于常见的十几条并发连接的合计额度，
        // 否则它就退化成了实际的逐连接配额。
        assert!(ROUND_DRAIN_TOTAL >= ROUND_DRAIN_PER_CONN * 12);
    }

    #[tokio::test]
    async fn upload_prefetch_pipelines_next_chunk() {
        // 回归用例：上行曾是严格串行——写完一块才回 select 收下一块，
        // TLS 写缓冲接近满时每块多次 Pending 往返，上传慢且抖。
        // 现在预取槽让「写块 N」与「收块 N+1」并行，写完立即接续写。
        use tokio::io::AsyncReadExt as _;
        let (upstream, relay_end) = tokio::io::duplex(64 * 1024);
        let (mut up_r, _up_w) = tokio::io::split(upstream);
        let (ctx_tx, ctx_rx) = mpsc::channel::<Vec<u8>>(8);
        let (stx, srx) = mpsc::channel::<Vec<u8>>(8);
        let _keep = srx; // 下行无人消费，本用例只验证上行
        let h = tokio::spawn(relay_stream(
            Box::new(relay_end),
            ctx_rx,
            stx,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
        ));
        ctx_tx.send(vec![1u8; 4096]).await.unwrap();
        ctx_tx.send(vec![2u8; 4096]).await.unwrap();
        let mut got = vec![0u8; 8192];
        let mut read = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            while read < 8192 {
                let n = up_r.read(&mut got[read..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                read += n;
            }
        })
        .await
        .expect("预取流水下两块的字节没完整到达");
        assert_eq!(read, 8192, "上行只写出 {} 字节", read);
        assert!(got[..4096].iter().all(|&b| b == 1));
        assert!(got[4096..].iter().all(|&b| b == 2));
        h.abort();
    }

    #[test]
    fn dial_breaker_cooldown_escalates_and_caps() {
        assert_eq!(dial_cooldown(0), None);
        assert_eq!(dial_cooldown(1), None);
        assert_eq!(dial_cooldown(2), Some(Duration::from_secs(10)));
        assert_eq!(dial_cooldown(3), Some(Duration::from_secs(20)));
        assert_eq!(dial_cooldown(4), Some(Duration::from_secs(40)));
        assert_eq!(dial_cooldown(5), Some(Duration::from_secs(60)));
        assert_eq!(dial_cooldown(50), Some(Duration::from_secs(60)));
    }

    #[test]
    fn dial_breaker_record_active_clear() {
        let mut f = DialFails::default();
        let key = dial_key(None, IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 443);
        let now = Instant::now();
        // 首次失败：容忍，不冷却。
        assert!(!dial_breaker_record(&mut f, key.clone(), now));
        assert!(!dial_breaker_active(&f, &key, now));
        // 第二次连续失败：进入 10s 冷却。
        assert!(!dial_breaker_record(&mut f, key.clone(), now));
        assert!(dial_breaker_active(&f, &key, now));
        assert!(!dial_breaker_active(
            &f,
            &key,
            now + Duration::from_secs(11)
        ));
        // 成功即清除：路径恢复后不再被熔断。
        dial_breaker_clear(&mut f, &key);
        assert!(!dial_breaker_active(&f, &key, now));
    }

    #[test]
    fn dial_breaker_key_isolates_cdn_domains_on_same_ip() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(104, 16, 1, 1));
        let mut f = DialFails::default();
        let now = Instant::now();
        let a = dial_key(Some("a.example.com"), ip, 443);
        let b = dial_key(Some("b.example.com"), ip, 443);
        let bare = dial_key(None, ip, 443);
        // 同一个 IP:443 上的 a 连续失败进入冷却，b 和裸 IP 连接都不能被连坐。
        dial_breaker_record(&mut f, a.clone(), now);
        dial_breaker_record(&mut f, a.clone(), now);
        assert!(dial_breaker_active(&f, &a, now));
        assert!(!dial_breaker_active(&f, &b, now));
        assert!(!dial_breaker_active(&f, &bare, now));
        // 同域名不同端口也是不同目标。
        assert!(!dial_breaker_active(
            &f,
            &dial_key(Some("a.example.com"), ip, 80),
            now
        ));
        // 域名大小写归一：同一域名不因为大小写差异被当成两个目标。
        assert_eq!(
            dial_key(Some("A.Example.COM"), ip, 443),
            dial_key(Some("a.example.com"), ip, 443)
        );
    }

    #[test]
    fn dial_breaker_self_heals_when_link_fails() {
        let mut f = DialFails::default();
        let now = Instant::now();
        // 先让某个目标进入冷却。
        let victim = dial_key(None, IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 443);
        dial_breaker_record(&mut f, victim.clone(), now);
        dial_breaker_record(&mut f, victim.clone(), now);
        assert!(dial_breaker_active(&f, &victim, now));
        // 10s 窗口内不同目标接连失败（含上面的 victim，满 8 个即触发）：
        // 触发后进入暂停期，后续 record 返回 false，所以要累计「是否曾触发」。
        // 注意每个目标必须是不同 IP：同一 CDN 地址被多个域名共用只算一个目标。
        let mut healed = false;
        for i in 0..LINK_FAIL_DISTINCT_TARGETS {
            let k = dial_key(
                Some(&format!("host{}.example.com", i)),
                IpAddr::V4(std::net::Ipv4Addr::new(2, 2, 2, (i + 1) as u8)),
                443,
            );
            healed = dial_breaker_record(&mut f, k, now) || healed;
        }
        assert!(healed, "多目标同时失败应触发链路自愈");
        // 自愈后：旧冷却被清空，暂停期内一律不熔断。
        assert!(!dial_breaker_active(&f, &victim, now));
        assert!(f.fails.is_empty());
        // 暂停期内的失败不累计（链路恢复中的失败不是目标的错）。
        assert!(!dial_breaker_record(&mut f, victim.clone(), now));
        assert!(!dial_breaker_active(&f, &victim, now));
        // 暂停期结束后恢复正常判定。
        let after = now + Duration::from_secs(LINK_SELF_HEAL_SUSPEND_SECS + 1);
        dial_breaker_record(&mut f, victim.clone(), after);
        dial_breaker_record(&mut f, victim.clone(), after);
        assert!(dial_breaker_active(&f, &victim, after));
    }

    #[test]
    fn dial_breaker_same_cdn_ip_across_domains_counts_once() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(151, 101, 1, 69));
        // 同一张 CDN 证书被几十个域名共用：地址只有一个，不能按域名算成
        // 多个独立目标，否则一次 CDN 故障就能触发假「本地链路问题」。
        let mut healed = false;
        for i in 0..(LINK_FAIL_DISTINCT_TARGETS * 3) {
            let k = dial_key(
                Some(&format!("cdn{}.example.com", i)),
                ip,
                443,
            );
            healed = dial_breaker_record(&mut f, k, now) || healed;
        }
        assert!(!healed, "同一地址的不同域名不应触发链路自愈");
        let distinct: HashSet<IpAddr> = f.recent.iter().map(|(ip, _)| *ip).collect();
        assert_eq!(distinct.len(), 1);
    }

    #[test]
    fn ip_breaker_pauses_with_link_self_heal() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let victim = dial_key(None, IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 443);
        for i in 0..LINK_FAIL_DISTINCT_TARGETS {
            let k = dial_key(
                Some(&format!("host{}.example.com", i)),
                IpAddr::V4(std::net::Ipv4Addr::new(3, 3, 3, (i + 1) as u8)),
                443,
            );
            dial_breaker_record(&mut f, k, now);
        }
        assert!(f.suspend_until.is_some());
        // 暂停期内 IP 级记账也必须停：否则 30s 暂停刚清空的表会被重新填满，
        // 出现「自愈期间 IP 级熔断仍然生效」的矛盾状态。
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(42, 81, 252, 154));
        for port in 63861..63864 {
            assert!(!ip_breaker_record(&mut f, ip, port, now));
        }
        assert!(!ip_breaker_armed(&f, ip, 63861, now));
    }

    #[test]
    fn dial_breaker_recover_clears_same_addr_evidence() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));
        for host in ["a.example.com", "b.example.com"] {
            let k = dial_key(Some(host), ip, 443);
            dial_breaker_record(&mut f, k.clone(), now);
            dial_breaker_record(&mut f, k, now);
        }
        assert!(dial_breaker_active(
            &f,
            &dial_key(Some("a.example.com"), ip, 443),
            now
        ));
        // 该地址 443 恢复：同地址同端口的失败证据一并移除，不能换个域名继续冷却。
        dial_breaker_recover(&mut f, ip, 443);
        assert!(!dial_breaker_active(
            &f,
            &dial_key(Some("a.example.com"), ip, 443),
            now
        ));
        assert!(!dial_breaker_active(
            &f,
            &dial_key(Some("b.example.com"), ip, 443),
            now
        ));
        assert!(f.recent.is_empty());
    }

    #[test]
    fn cooled_addrs_skip_only_confirmed_targets() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let ip_a = IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));
        let ip_b = IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 35));
        for _ in 0..2 {
            dial_breaker_record(
                &mut f,
                dial_key(Some("a.example.com"), ip_a, 443),
                now,
            );
        }
        // 同域名冷却地址会被跳过；同域名的另一个 IP、另一个域名都不连坐。
        assert_eq!(
            cooled_addrs(&f, Some("a.example.com"), ip_a, 443, now),
            vec![ip_a]
        );
        assert_eq!(
            cooled_addrs(&f, Some("a.example.com"), ip_b, 443, now),
            vec![ip_a]
        );
        assert!(cooled_addrs(&f, Some("b.example.com"), ip_b, 443, now).is_empty());
    }

    #[test]
    fn local_dns_endpoint_answers_regardless_of_hijack() {
        assert!(is_local_dns_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            10, 10, 10, 53
        ))));
        let v6: IpAddr = "fd00:1::53".parse().unwrap();
        assert!(is_local_dns_ip(v6));
        assert!(!is_local_dns_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            1, 1, 1, 1
        ))));
    }

    #[test]
    fn ip_breaker_only_blocks_ports_that_failed() {
        let mut f = DialFails::default();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(42, 81, 252, 154));
        let now = Instant::now();
        assert!(!ip_breaker_record(&mut f, ip, 63861, now));
        assert!(!ip_breaker_record(&mut f, ip, 63862, now));
        assert!(ip_breaker_record(&mut f, ip, 63863, now));
        // 三个失败过的端口被静音，没失败过的健康端口仍可探测。
        assert!(ip_breaker_armed(&f, ip, 63861, now));
        assert!(ip_breaker_armed(&f, ip, 63862, now));
        assert!(!ip_breaker_armed(&f, ip, 443, now));
        assert!(!ip_breaker_armed(&f, ip, 19999, now));
        // 冷却期内第四个端口也失败：只追加它自己，不影响其他端口。
        assert!(!ip_breaker_record(&mut f, ip, 19999, now));
        assert!(ip_breaker_armed(&f, ip, 19999, now));
        assert!(!ip_breaker_armed(&f, ip, 20000, now));
    }

    #[test]
    fn dial_breaker_isolates_same_domain_across_ips() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(2, 2, 2, 2));
        let a1 = dial_key(Some("cdn.example.com"), ip1, 443);
        let a2 = dial_key(Some("cdn.example.com"), ip2, 443);
        dial_breaker_record(&mut f, a1.clone(), now);
        dial_breaker_record(&mut f, a1.clone(), now);
        assert!(dial_breaker_active(&f, &a1, now));
        // 同一域名换到另一个正常 IP：必须能独立尝试。
        assert!(!dial_breaker_active(&f, &a2, now));
    }

    #[test]
    fn refused_records_do_not_trigger_link_self_heal() {
        let mut f = DialFails::default();
        let now = Instant::now();
        for i in 0..LINK_FAIL_DISTINCT_TARGETS {
            let k = dial_key(
                Some(&format!("closed{}.example.com", i)),
                IpAddr::V4(std::net::Ipv4Addr::new(3, 3, 3, 3)),
                10000 + i as u16,
            );
            dial_breaker_record_refused(&mut f, k, now);
        }
        assert!(f.suspend_until.is_none(), "端口拒绝不是链路故障");
        assert!(f.recent.is_empty(), "拒绝不应进入链路自愈窗口");
    }

    #[test]
    fn ip_breaker_arms_on_multiple_high_ports() {
        let mut f = DialFails::default();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(42, 81, 252, 154));
        let now = Instant::now();
        // 复刻现场：同一地址每分钟换一个高端口重试。
        assert!(!ip_breaker_record(&mut f, ip, 63861, now));
        assert!(!ip_breaker_record(
            &mut f,
            ip,
            23861,
            now + Duration::from_secs(60)
        ));
        // 第 3 个不同端口才触发，前两次仍真实拨号
        assert!(!ip_breaker_armed(&f, ip, 53861, now));
        assert!(ip_breaker_record(
            &mut f,
            ip,
            13861,
            now + Duration::from_secs(120)
        ));
        assert!(ip_breaker_armed(
            &f,
            ip,
            63861,
            now + Duration::from_secs(120)
        ));
        // 没失败过的端口保留探测机会：不能连坐健康端口。
        assert!(!ip_breaker_armed(
            &f,
            ip,
            53861,
            now + Duration::from_secs(120)
        ));
        // 冷却期内失败过的端口继续命中
        assert!(ip_breaker_armed(
            &f,
            ip,
            63861,
            now + Duration::from_secs(170)
        ));
        // 业务端口不受 IP 级熔断影响，仍由 key 级单独判定
        assert!(!ip_breaker_armed(
            &f,
            ip,
            443,
            now + Duration::from_secs(120)
        ));
        assert!(!ip_breaker_armed(
            &f,
            ip,
            80,
            now + Duration::from_secs(120)
        ));
        // 冷却到期自动解除
        assert!(!ip_breaker_armed(
            &f,
            ip,
            port_hint(),
            now + Duration::from_secs(IP_BREAKER_BASE_SECS + 130)
        ));
    }

    fn port_hint() -> u16 {
        40000
    }

    #[test]
    fn ip_breaker_counts_only_high_ports_and_isolates_ips() {
        let mut f = DialFails::default();
        let now = Instant::now();
        let a = IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        let b = IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8));
        // 443/80 这类业务口不参与 IP 级累计：不能因为 CDN 同 IP 的 HTTPS
        // 偶发失败就把整台服务器的动态端口静音。
        for p in [443u16, 80, 8080] {
            assert!(!ip_breaker_record(&mut f, a, p, now));
        }
        assert!(!ip_breaker_armed(&f, a, 40000, now));
        // 另一个 IP 完全不受牵连
        assert!(!ip_breaker_record(&mut f, b, 50001, now));
        assert!(!ip_breaker_record(&mut f, b, 50002, now));
        assert!(!ip_breaker_armed(&f, a, 50001, now));
        // 窗口外的失败不计入（每 120s 一次，永远攒不到 3 个端口）
        assert!(!ip_breaker_record(
            &mut f,
            b,
            50003,
            now + Duration::from_secs(IP_BREAKER_WINDOW_SECS + 10)
        ));
        assert!(!ip_breaker_armed(
            &f,
            b,
            50001,
            now + Duration::from_secs(130)
        ));
    }

    #[test]
    fn ip_breaker_clears_port_on_success_and_escalates() {
        let mut f = DialFails::default();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9));
        let now = Instant::now();
        ip_breaker_record(&mut f, ip, 30001, now);
        ip_breaker_record(&mut f, ip, 30002, now);
        // 其中一条拨通了：该端口记账被清掉，不至于把「偶发失败」攒成熔断
        ip_breaker_clear(&mut f, ip, 30001);
        assert!(!ip_breaker_record(&mut f, ip, 30003, now));
        assert!(!ip_breaker_armed(&f, ip, 30003, now));
        // 再补两个端口才触发
        assert!(ip_breaker_record(&mut f, ip, 30004, now));
        assert!(ip_breaker_armed(&f, ip, 30002, now));
        // 没参与过失败的端口不被静音
        assert!(!ip_breaker_armed(&f, ip, 30005, now));
        // 上一轮冷却结束后再触发一次：冷却从 60s 升级到 120s
        let later = now + Duration::from_secs(IP_BREAKER_BASE_SECS + 1);
        ip_breaker_record(&mut f, ip, 31001, later);
        ip_breaker_record(&mut f, ip, 31002, later);
        assert!(ip_breaker_record(&mut f, ip, 31003, later));
        assert!(ip_breaker_armed(
            &f,
            ip,
            31001,
            later + Duration::from_secs(IP_BREAKER_BASE_SECS + 1)
        ));
        assert!(!ip_breaker_armed(
            &f,
            ip,
            31004,
            later + Duration::from_secs(IP_BREAKER_BASE_SECS + 1)
        ));
        assert!(!ip_breaker_armed(
            &f,
            ip,
            31004,
            later + Duration::from_secs(IP_BREAKER_BASE_SECS * 2 + 2)
        ));
    }

    #[test]
    fn suppressed_dial_keeps_real_failure_timing() {
        // 熔断抑制拨号后必须保持与真实拨号超时相同的失败时序：
        // 立即 RST 会让测速/探活 App 把「秒拒」当成另一种结果，污染延迟读数。
        assert_eq!(SUPPRESSED_DIAL_FAIL_SECS, 2);
        // 自愈判据必须明显严于「单个目标反复失败」，否则正常重试也会误触暂停。
        assert!(LINK_FAIL_DISTINCT_TARGETS >= 8);
        assert!(LINK_SELF_HEAL_SUSPEND_SECS >= 30);
    }

    #[test]
    fn tx_write_burst_bounds_round_length() {
        // 封顶必须不大于 pending_out 容量（否则上限无意义），
        // 又不能太小（单轮搬运量过低会抬高调度开销）；巨帧档同口径换算。
        for mtu in [1500, 9000] {
            let (q, p, b) = queue_caps(mtu);
            assert!(b <= p);
            assert!(b >= 64);
            assert_eq!(q, p);
        }
    }

    #[test]
    fn udp_dst_buffer_fits_real_quic_bursts() {
        // QUIC 包约 1400 字节；64K 仍能装 40+ 个包，不会因为降内存把正常突发打穿。
        const QUIC_PKT: usize = 1400;
        assert!(UDP_DST_BUF / QUIC_PKT >= 40);
        // metadata 槽位不能先于缓冲耗尽，否则扩容缓冲毫无意义。
        assert!(UDP_META_SLOTS >= UDP_DST_BUF / QUIC_PKT);
    }

    #[test]
    fn udp_target_tables_share_a_bounded_budget() {
        // 4.0：普通表和 DNS 表合起来最多 256 个目标，每目标 rx+tx 预分配 128K，
        // 容量上限 32MiB（物理页懒提交）；空闲阈值 25s 覆盖 QUIC 心跳间隔。
        assert_eq!(MAX_UDP_TARGETS, 256);
        assert!(MAX_UDP_TARGETS * UDP_DST_BUF * 2 <= 32 * 1024 * 1024);
        assert!(UDP_DST_BUF >= 8 * 1024);
        assert_eq!(UDP_TARGET_IDLE_SECS, 25);
    }

    #[test]
    fn quic_fallback_keys_do_not_cross_egress_or_proxy_destinations() {
        let mut target = Target {
            ip: "192.0.2.1".parse().unwrap(),
            port: 443,
            domain: Some("first.test".into()),
        };
        let node = |id: &str| {
            UdpMode::Socks5(Node {
                node_id: id.into(),
                ..Default::default()
            })
        };
        let path_a = QuicPath::new(&target, &node("a"), 1);
        let cooldown = HashMap::from([(path_a.clone(), Instant::now())]);
        assert!(cooldown.contains_key(&QuicPath::new(&target, &node("a"), 1)));
        assert!(!cooldown.contains_key(&QuicPath::new(&target, &node("b"), 1)));
        assert!(!cooldown.contains_key(&QuicPath::new(&target, &node("a"), 2)));
        assert!(!cooldown.contains_key(&QuicPath::new(&target, &UdpMode::Direct, 1)));
        target.domain = Some("second.test".into());
        assert!(!cooldown.contains_key(&QuicPath::new(&target, &node("a"), 1)));
    }

    /// 占位会话：目标表测试只看会话存在性。
    fn dummy_udp_client(last: Instant) -> UdpClient {
        UdpClient {
            conn_id: 0,
            conn_meter: Arc::new(crate::conns::ConnMeter::default()),
            quic_path: None,
            quic: false,
            decision_uid: None,
            route_domain: None,
            tx: mpsc::channel(1).0,
            mode: UdpMode::Direct,
            route_generation: 0,
            task: tokio::spawn(std::future::pending()),
            generation: 1,
            last,
        }
    }

    /// 造一个绑定到指定目标的 udp socket，供 UDP 目标表单测复用。
    fn test_udp_socket(addr: Ipv4Address, port: u16) -> udp::Socket<'static> {
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_DST_BUF],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_DST_BUF],
            ),
        );
        s.bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(addr)),
            port,
        })
        .unwrap();
        s
    }

    #[test]
    fn stale_dns_reply_is_dropped_and_counted() {
        // 缩容后旧绑定会更快消失：迟到回包必须被丢弃并计入 dnsStaleReply，
        // 绝不错投到同 key 复用槽位；generation 对得上的新回包正常投递。
        let mut sockets = SocketSet::new(vec![]);
        let ip = Ipv4Address::new(8, 8, 4, 4);
        let handle = sockets.add(test_udp_socket(ip, 53));
        let key = (IpAddress::Ipv4(ip), 53);
        let mut dynamic = HashMap::new();
        dynamic.insert(
            key,
            UdpTarget {
                handle,
                last: Instant::now(),
                generation: 2,
            },
        );
        let (tx, mut rx) = mpsc::channel::<DnsUdpPacket>(8);
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 40000);
        // 旧代回包（generation=1）先入队，新代（generation=2）随后。
        tx.try_send((
            DnsReplyTarget::Dynamic { key, generation: 1 },
            endpoint,
            vec![1u8; 24],
        ))
        .unwrap();
        tx.try_send((
            DnsReplyTarget::Dynamic { key, generation: 2 },
            endpoint,
            vec![2u8; 24],
        ))
        .unwrap();
        let stats = Stats::default();
        let mut pending = VecDeque::new();
        flush_udp_dns_replies(&mut sockets, &mut dynamic, &mut rx, &mut pending, &stats);
        assert_eq!(
            stats.dns_stale_reply.load(Ordering::Relaxed),
            1,
            "旧代回包应丢弃并计数"
        );
        assert!(pending.is_empty(), "两个回包都在本轮处理完");
        // 新代回包已排进目标 socket 的发送队列（DNS 回包走 send_slice 直接发出），
        // 队列字节数正好是这一个 24 字节回包，旧代没有进去。
        let socket = sockets.get_mut::<udp::Socket>(handle);
        assert_eq!(socket.send_queue(), 24, "只应有新代回包入队");
    }

    #[tokio::test]
    async fn active_session_survives_idle_reap_then_expires() {
        // QUIC 有会话但静默超过 25s：只按时间空转不能回收（会话还活着）；
        // 会话本身 180s 过期后，静默目标才允许清掉。
        let mut sockets = SocketSet::new(vec![]);
        let ip = Ipv4Address::new(142, 250, 80, 46);
        let handle = sockets.add(test_udp_socket(ip, 443));
        let key = (IpAddress::Ipv4(ip), 443);
        let now = Instant::now();
        let mut targets = HashMap::new();
        targets.insert(
            key,
            UdpTarget {
                handle,
                last: now - Duration::from_secs(UDP_TARGET_IDLE_SECS + 5),
                generation: 3,
            },
        );
        let mut clients = HashMap::new();
        clients.insert(
            (
                IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
                50000,
                key.0,
                key.1,
            ),
            dummy_udp_client(now),
        );
        reap_udp_targets(&mut sockets, &mut targets, now, |k| {
            !udp_target_has_session(&clients, k.0, k.1)
        });
        assert_eq!(targets.len(), 1, "有会话的目标不能按空闲时间踢掉");

        // 会话过期（>180s 未活动，调用方会先清 map）后：静默目标正常回收。
        clients.clear();
        reap_udp_targets(&mut sockets, &mut targets, now, |k| {
            !udp_target_has_session(&clients, k.0, k.1)
        });
        assert!(targets.is_empty(), "会话消失后静默目标应被回收");
    }

    #[tokio::test]
    async fn full_target_table_evicts_idle_and_still_creates() {
        // 两张表共用 256 预算：满载时先淘汰最久空闲的目标，新连接仍能建起来；
        // 全部目标都忙时返回 None（宁可丢包也不挤掉活跃目标）。
        let mut sockets = SocketSet::new(vec![]);
        let mut normal = HashMap::new();
        let mut dns = HashMap::new();
        let now = Instant::now();
        for i in 0..MAX_UDP_TARGETS {
            let ip = Ipv4Address::new(1, 2, (i / 250) as u8, (i % 250 + 1) as u8);
            let handle = sockets.add(test_udp_socket(ip, 9000));
            normal.insert(
                (IpAddress::Ipv4(ip), 9000),
                UdpTarget {
                    handle,
                    last: now - Duration::from_secs(UDP_TARGET_IDLE_SECS + i as u64),
                    generation: i as u64,
                },
            );
        }
        let clients = HashMap::new();
        let created = ensure_udp_target(
            &mut sockets,
            &mut normal,
            &mut dns,
            &clients,
            IpAddress::Ipv4(Ipv4Address::new(9, 9, 9, 9)),
            9001,
            now,
            false,
        );
        assert!(created.is_some(), "满载但有空闲目标时应淘汰后新建");
        assert_eq!(normal.len(), MAX_UDP_TARGETS, "总数始终不超过预算");

        // 全部目标都处活跃会话：不能再淘汰，新建返回 None。
        let mut busy_clients = HashMap::new();
        for key in normal.keys() {
            busy_clients.insert(
                (
                    IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
                    50000,
                    key.0,
                    key.1,
                ),
                dummy_udp_client(now),
            );
        }
        let denied = ensure_udp_target(
            &mut sockets,
            &mut normal,
            &mut dns,
            &busy_clients,
            IpAddress::Ipv4(Ipv4Address::new(9, 9, 9, 10)),
            9002,
            now,
            false,
        );
        assert!(denied.is_none(), "活跃目标不可被挤掉");
    }

    #[test]
    fn udp_target_idle_no_longer_requires_full_send_buffer() {
        let mut sockets = SocketSet::new(vec![]);
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_DST_BUF],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_DST_BUF],
            ),
        );
        s.bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::new(8, 8, 8, 8))),
            port: 53,
        })
        .unwrap();
        let handle = sockets.add(s);
        let key = (IpAddress::Ipv4(Ipv4Address::new(8, 8, 8, 8)), 53);
        let target = UdpTarget {
            handle,
            last: Instant::now(),
            generation: 7,
        };
        // 空闲且发送缓冲有空间：旧判据 can_send()==false 会把它永远留在表里。
        assert!(udp_target_idle(&sockets, &target, Instant::now(), false));
        assert!(!udp_target_idle(&sockets, &target, Instant::now(), true));
        let old = UdpTarget {
            last: Instant::now() - Duration::from_secs(UDP_TARGET_IDLE_SECS + 1),
            ..target
        };
        assert!(udp_target_idle(&sockets, &old, Instant::now(), true));
        let mut map = HashMap::new();
        map.insert(key, target);
        assert_eq!(dynamic_dns_handle(&map, key, 7), Some(handle));
        assert_eq!(dynamic_dns_handle(&map, key, 8), None);
    }

    #[test]
    fn tx_token_queue_full_counts_silent_drop() {
        let stats = test_stats();
        let tx = Arc::new(Mutex::new(
            (0..MAX_TX_QUEUE)
                .map(|_| vec![0u8; 4])
                .collect::<VecDeque<_>>(),
        ));
        let pool = Arc::new(Mutex::new(Vec::new()));
        let token = TunTxToken {
            tx: tx.clone(),
            pool: pool.clone(),
            cap: MAX_TX_QUEUE,
            pkt_cap: MAX_TUN_PACKET,
            stats: stats.clone(),
        };
        let len = token.consume(4, |buf| {
            buf[0] = 1;
            buf.len()
        });
        assert_eq!(len, 4);
        assert_eq!(
            tx.lock().unwrap_or_else(|p| p.into_inner()).len(),
            MAX_TX_QUEUE
        );
        assert_eq!(stats.tun_tx_drop.load(Ordering::Relaxed), 1);
        assert_eq!(stats.tun_pending_drop.load(Ordering::Relaxed), 0);
        assert_eq!(pool.lock().unwrap_or_else(|p| p.into_inner()).len(), 1);
    }

    #[test]
    fn tx_token_queue_below_limit_keeps_packet() {
        let stats = test_stats();
        let tx = Arc::new(Mutex::new(
            (0..MAX_TX_QUEUE - 1)
                .map(|_| vec![0u8; 4])
                .collect::<VecDeque<_>>(),
        ));
        let pool = Arc::new(Mutex::new(Vec::new()));
        let token = TunTxToken {
            tx: tx.clone(),
            pool,
            cap: MAX_TX_QUEUE,
            pkt_cap: MAX_TUN_PACKET,
            stats: stats.clone(),
        };
        let _ = token.consume(4, |buf| {
            buf.fill(2);
        });
        assert_eq!(
            tx.lock().unwrap_or_else(|p| p.into_inner()).len(),
            MAX_TX_QUEUE
        );
        assert_eq!(stats.tun_tx_drop.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn transmit_returns_none_at_tx_high_water() {
        let stats = test_stats();
        let mut device = TunDevice::new(1500, stats.clone(), false);
        {
            let mut g = device.tx.lock().unwrap_or_else(|p| p.into_inner());
            for _ in 0..MAX_TX_QUEUE {
                g.push_back(vec![0u8; 4]);
            }
        }
        assert!(device.transmit(SmolInstant::from_millis(0)).is_none());
        assert_eq!(stats.tun_tx_backpressure.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn pending_out_peak_is_counted_without_truncation() {
        let stats = test_stats();
        let mut pending: VecDeque<Vec<u8>> =
            (0..MAX_PENDING_OUT + 7).map(|i| vec![i as u8]).collect();
        note_pending_out(&pending, &stats);
        // 高水位是背压信号，不再截断 pending_out。
        assert_eq!(pending.len(), MAX_PENDING_OUT + 7);
        assert_eq!(
            stats.tun_pending_peak.load(Ordering::Relaxed),
            (MAX_PENDING_OUT + 7) as u64
        );
        assert_eq!(stats.tun_pending_drop.load(Ordering::Relaxed), 0);

        // 峰值只增不减；后续较短队列不应覆盖历史峰值。
        pending.truncate(3);
        note_pending_out(&pending, &stats);
        assert_eq!(
            stats.tun_pending_peak.load(Ordering::Relaxed),
            (MAX_PENDING_OUT + 7) as u64
        );
    }

    #[test]
    fn drain_tx_into_respects_remaining_room() {
        let stats = test_stats();
        let device = TunDevice::new(1500, stats, false);
        {
            let mut g = device.tx.lock().unwrap_or_else(|p| p.into_inner());
            for i in 0..5u8 {
                g.push_back(vec![i; 4]);
            }
        }
        let mut pending = VecDeque::new();
        device.drain_tx_into(&mut pending, 3);
        assert_eq!(pending.len(), 3);
        assert_eq!(device.tx.lock().unwrap_or_else(|p| p.into_inner()).len(), 2);
    }

    #[test]
    fn connection_filter_honors_local_allow_and_overrides_generic_route() {
        let cfg = Config {
            rules: vec![crate::config::RuleConf {
                kind: "DOMAIN".into(),
                value: "ads.example".into(),
                action: "block,extended-matching".into(),
                source: Some("广告模块".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Config::default()
        };
        let filter = crate::engine::build_filter(&cfg);
        let identity = |source: &'static str| crate::hits::RuleIdentity {
            source_id: Arc::from(source),
            ..Default::default()
        };
        let (blocked, detail, matched) = connection_filter_overlay(
            (
                Action::Direct,
                "IP-CIDR → DIRECT".into(),
                Some(identity("ip-list")),
            ),
            Some("ads.example"),
            &filter,
        );
        assert_eq!(blocked, Action::Block);
        assert!(detail.contains("拦截"));
        assert!(matched.is_some());

        let (allowed, _, matched) = connection_filter_overlay(
            (
                Action::Direct,
                "本地白名单".into(),
                Some(identity("__local_rules__")),
            ),
            Some("ads.example"),
            &filter,
        );
        assert_eq!(allowed, Action::Direct);
        assert_eq!(matched.unwrap().source_id.as_ref(), "__local_rules__");
    }

    #[test]
    fn dns_only_mode_does_not_block_at_connection_layer() {
        let cfg = Config {
            mode: "dns_only".into(),
            rules: vec![crate::config::RuleConf {
                kind: "DOMAIN".into(),
                value: "ads.example".into(),
                action: "block,extended-matching".into(),
                source: Some("广告模块".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Config::default()
        };
        let filter = crate::engine::build_filter(&cfg);
        let decision = || {
            (
                Action::Direct,
                "IP-CIDR → DIRECT".into(),
                None,
            )
        };
        // 「全量接管，仅过滤 DNS」：连接层保持直连，DNS 应答层才允许改 Block。
        let (action, detail, _) = crate::engine::connection_filter_overlay_for_mode(
            "dns_only",
            decision(),
            Some("ads.example"),
            &filter,
        );
        assert_eq!(action, Action::Direct);
        assert!(detail.contains("DIRECT"));
        // 其他模式（rule/filter_only）仍保留连接层域名拦截能力。
        let (action, _, matched) = crate::engine::connection_filter_overlay_for_mode(
            "rule",
            decision(),
            Some("ads.example"),
            &filter,
        );
        assert_eq!(action, Action::Block);
        assert!(matched.is_some());
    }
}
