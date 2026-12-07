use crate::config::{Node, Target};
use crate::dns::DnsEngine;
use crate::engine::Action;
use crate::logging;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

/// 握手时与头部一起读到的「早到数据」必须保留：
/// 前缀读完后无缝接上底层流，而不是丢弃（ws/HTTP CONNECT 首包丢失的根因）。
pub struct PrefixedStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: BoxStream,
}

impl PrefixedStream {
    pub fn new(prefix: Vec<u8>, inner: BoxStream) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        if pos < self.prefix.get_ref().len() {
            let remaining = &self.prefix.get_ref()[pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            let new_pos = pos as u64 + n as u64;
            self.prefix.set_position(new_pos);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 上游调优全局开关与统计入口：engine 启动/热更时下发，避免给每个 dial 路径传参。
static TUNE_BBR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static TUNE_STATS: std::sync::RwLock<Option<Arc<crate::stats::Stats>>> =
    std::sync::RwLock::new(None);
/// BBR 支持探测缓存：0=未探测，1=支持，2=不支持，3=正在探测。
/// 只探测一次：首条 WAN socket 上试设并 getsockopt 复核，失败后后续连接不再逐条
/// setsockopt，把「每条连接一次失败」收敛成「整机一次探测」。
static BBR_SUPPORT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_tuning(bbr: bool, stats: Arc<crate::stats::Stats>) {
    TUNE_BBR.store(bbr, std::sync::atomic::Ordering::Relaxed);
    // 手动关掉再打开时允许重新探测；不同设备/内核热更后也不沿用旧结论。
    BBR_SUPPORT.store(0, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut g) = TUNE_STATS.write() {
        *g = Some(stats);
    }
}

fn tune_stats() -> Option<Arc<crate::stats::Stats>> {
    TUNE_STATS.read().ok().and_then(|g| g.clone())
}

fn get_sockopt_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
) -> Option<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut v as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(v)
    } else {
        None
    }
}

fn get_congestion(fd: std::os::fd::RawFd) -> Option<String> {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = (len as usize).min(buf.len());
    let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
    String::from_utf8(buf[..end].to_vec()).ok()
}

/// 采样上游内核 socket 的收/发缓冲（自动调窗后的真实值），记观测最大值进诊断。
/// 不锁 SO_RCVBUF/SNDBUF：锁死会关掉内核自动调窗，高 BDP 单流反而被压低。
fn sample_sock_bufs(fd: std::os::fd::RawFd, stats: &Option<Arc<crate::stats::Stats>>) {
    let Some(st) = stats else { return };
    if let Some(v) = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF) {
        st.upstream_rcvbuf_max
            .fetch_max(v as i64, std::sync::atomic::Ordering::Relaxed);
    }
    if let Some(v) = get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF) {
        st.upstream_sndbuf_max
            .fetch_max(v as i64, std::sync::atomic::Ordering::Relaxed);
    }
}

/// 直连/代理出口 TCP 的包装流：每 10s 采样一次内核缓冲真实值（看自动调窗天花板），
/// 读写本身零拷贝委托，不引入额外缓冲或延迟。
pub struct MeteredStream {
    inner: TcpStream,
    stats: Option<Arc<crate::stats::Stats>>,
    last: std::time::Instant,
}

impl MeteredStream {
    pub fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            stats: tune_stats(),
            last: std::time::Instant::now(),
        }
    }

    fn maybe_sample(&mut self) {
        if self.last.elapsed() >= Duration::from_secs(10) {
            self.last = std::time::Instant::now();
            use std::os::fd::AsRawFd;
            sample_sock_bufs(self.inner.as_raw_fd(), &self.stats);
        }
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if r.is_ready() {
            self.maybe_sample();
        }
        r
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if r.is_ready() {
            self.maybe_sample();
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 拨号成功的实际出口。策略组/自动选中可能带多节点回退，调用方不能继续用
/// 「决策时的首选节点」写实时连接，否则会出现实际已走 B、界面仍显示 A。
pub struct ConnectRoute {
    pub stream: BoxStream,
    /// 实际连上的叶子节点名；DIRECT 等非代理路径为 None。
    pub node: Option<String>,
    /// 非空表示发生了回退：首选 X 失败，已回落到 Y。
    pub fallback_note: Option<String>,
    /// 直连时真正建立 TCP 的对端地址；代理路径为 None。
    /// 熔断记账必须用它，不能拿 Fake-IP 或决策时的首选地址代替。
    pub peer: Option<SocketAddr>,
}

/// 拨号失败发生在哪一层。调用方据此决定要不要把这次失败记到目标/地址头上：
/// 解析失败不是目标 IP 的错，冷却跳过也不是一次新的失败。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialStage {
    /// 域名解析失败/超时：不能记到任何目标地址。
    Resolve,
    /// 规则拦截。
    Blocked,
    /// 没有可用节点。
    NoNode,
    /// 所有候选都被规则复判或冷却名单拒绝：没有真正发过 SYN。
    AllCandidatesRejected,
    /// 冷却中的地址被跳过，且没有其他候选可拨。
    Suppressed,
    /// 至少一次真实连接尝试失败。
    Connect,
    /// 整次拨号总时限耗尽，无法归因到单个地址。
    Budget,
    /// 代理节点拨号失败。
    Proxy,
}

impl DialStage {
    pub fn as_str(self) -> &'static str {
        match self {
            DialStage::Resolve => "resolve",
            DialStage::Blocked => "blocked",
            DialStage::NoNode => "no-node",
            DialStage::AllCandidatesRejected => "all-rejected",
            DialStage::Suppressed => "suppressed",
            DialStage::Connect => "connect",
            DialStage::Budget => "budget",
            DialStage::Proxy => "proxy",
        }
    }
}

/// 单次真实连接尝试的结果。按实际拨号地址记账，备用地址的失败不再算到首个 IP 头上。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    Refused,
    TimedOut,
    Unroutable,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialAttempt {
    pub addr: SocketAddr,
    pub outcome: AttemptOutcome,
}

/// 带结构化归因的拨号错误。包在 io::Error 里跨 API 传递，调用方用
/// [`DialFailure::of`] 取回；`io::ErrorKind` 仍保留，旧的
/// `e.kind() == ConnectionRefused` 判断继续成立。
#[derive(Debug)]
pub struct DialFailure {
    pub stage: DialStage,
    pub attempts: Vec<DialAttempt>,
    msg: String,
    kind: io::ErrorKind,
}

impl DialFailure {
    pub fn new(
        stage: DialStage,
        attempts: Vec<DialAttempt>,
        msg: impl Into<String>,
        kind: io::ErrorKind,
    ) -> Self {
        Self {
            stage,
            attempts,
            msg: msg.into(),
            kind,
        }
    }

    /// 从任意 io::Error 里取出结构化归因；普通错误返回 None。
    pub fn of(err: &io::Error) -> Option<&DialFailure> {
        err.get_ref()?.downcast_ref::<DialFailure>()
    }

    pub fn into_io(self) -> io::Error {
        io::Error::new(self.kind, self)
    }
}

impl std::fmt::Display for DialFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for DialFailure {}

fn attempt(addr: SocketAddr, outcome: AttemptOutcome) -> DialAttempt {
    DialAttempt { addr, outcome }
}

fn dial_failure(
    stage: DialStage,
    addr: SocketAddr,
    outcome: AttemptOutcome,
    msg: impl Into<String>,
    kind: io::ErrorKind,
) -> io::Error {
    DialFailure::new(stage, vec![attempt(addr, outcome)], msg, kind).into_io()
}

/// 合并两次尝试的归因：保留先发生错误的语义阶段，把后一次的真实地址追加上去。
fn merge_dial_errors(first: io::Error, later: io::Error) -> io::Error {
    let (first_stage, mut attempts, first_msg, kind) = match DialFailure::of(&first) {
        Some(f) => (f.stage, f.attempts.clone(), f.msg.clone(), f.kind),
        None => (DialStage::Connect, Vec::new(), first.to_string(), first.kind()),
    };
    let later_msg = match DialFailure::of(&later) {
        Some(f) => {
            for a in &f.attempts {
                if !attempts.contains(a) {
                    attempts.push(*a);
                }
            }
            f.msg.clone()
        }
        None => later.to_string(),
    };
    DialFailure::new(
        first_stage,
        attempts,
        format!("{}；后续候选：{}", first_msg, later_msg),
        kind,
    )
    .into_io()
}

/// 一次拨号共用的候选检查：规则复判 + 冷却名单 + 预留段，三条入口
/// （普通 TCP、Fake-IP 还原、MITM）都用同一份策略，不再各写一套。
#[derive(Clone, Default)]
pub struct CandidatePolicy {
    pub filter: Option<Arc<CandidateFilter>>,
    pub skip: Vec<IpAddr>,
}

impl CandidatePolicy {
    pub fn new(filter: Option<Arc<CandidateFilter>>, skip: Vec<IpAddr>) -> Self {
        Self { filter, skip }
    }

    pub fn allows(&self, addr: SocketAddr) -> bool {
        !self.skip.contains(&addr.ip())
            && !is_unroutable(addr.ip())
            && self
                .filter
                .as_ref()
                .map_or(true, |allow| allow(addr.ip()))
    }

    pub fn retain(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if self.allows(addr) && !out.contains(&addr) {
                out.push(addr);
            }
        }
        out
    }
}

/// 直连补拨候选的规则复判：返回 false 的地址在本次补拨中直接跳过。
/// 只在首个真实 IP 拨号失败后使用；正常单 IP 路径不额外跑规则。
pub type CandidateFilter = dyn Fn(IpAddr) -> bool + Send + Sync;

pub async fn connect(
    action: &Action,
    nodes: &[Node],
    selected: Option<&str>,
    target: Target,
    dns: Option<&Arc<DnsEngine>>,
) -> io::Result<BoxStream> {
    Ok(connect_routed(action, nodes, selected, target, dns)
        .await?
        .stream)
}

/// 与 [`connect`] 相同，但把实际连上的节点一并返回，供实时连接更新归因。
pub async fn connect_routed(
    action: &Action,
    nodes: &[Node],
    selected: Option<&str>,
    target: Target,
    dns: Option<&Arc<DnsEngine>>,
) -> io::Result<ConnectRoute> {
    connect_routed_with_filter(
        action,
        nodes,
        selected,
        target,
        dns,
        None,
        Vec::new(),
    )
    .await
}

/// 带候选复判的拨号入口。`candidate_filter` 由 netstack 用同一套规则/
/// 过滤 overlay 生成：备用 IP 在补拨前必须仍是 DIRECT，不能拿首个 IP 的
/// 决策结果直接套到同域名的其他地址上。`skip` 是本轮冷却/禁止拨号的地址，
/// 只跳过这些地址，同域名的其他候选继续拨。
pub async fn connect_routed_with_filter(
    action: &Action,
    nodes: &[Node],
    selected: Option<&str>,
    target: Target,
    dns: Option<&Arc<DnsEngine>>,
    candidate_filter: Option<Arc<CandidateFilter>>,
    skip: Vec<IpAddr>,
) -> io::Result<ConnectRoute> {
    let policy = CandidatePolicy::new(candidate_filter, skip);
    match action {
        Action::Block => Err(DialFailure::new(
            DialStage::Blocked,
            Vec::new(),
            "被规则拦截",
            io::ErrorKind::PermissionDenied,
        )
        .into_io()),
        Action::Direct => {
            let (stream, peer) = direct(&target, dns, &policy).await?;
            Ok(ConnectRoute {
                stream,
                node: None,
                fallback_note: None,
                peer: Some(peer),
            })
        }
        Action::Proxy => {
            if nodes.is_empty() {
                return Err(DialFailure::new(
                    DialStage::NoNode,
                    Vec::new(),
                    "没有可用节点，请先导入订阅",
                    io::ErrorKind::NotFound,
                )
                .into_io());
            }
            let mut ordered: Vec<&Node> = Vec::new();
            if let Some(name) = selected {
                if let Some(n) = nodes.iter().find(|n| n.node_id == name || n.name == name) {
                    ordered.push(n);
                }
            }
            for n in nodes.iter() {
                if ordered.iter().any(|x| std::ptr::eq(*x, n)) {
                    continue;
                }
                if ordered.len() >= 3 {
                    break;
                }
                ordered.push(n);
            }
            let mut last_err = io_err("没有可用节点，请先导入订阅");
            let preferred = ordered.first().map(|n| n.label()).unwrap_or_default();
            for (idx, node) in ordered.iter().enumerate() {
                match proxy(node, target.clone()).await {
                    Ok(stream) => {
                        let fallback_note = if idx > 0 {
                            let note =
                                format!("首选 {} 失败，已回落到 {}", preferred, node.label());
                            logging::warn("proxy", note.clone());
                            Some(note)
                        } else {
                            None
                        };
                        return Ok(ConnectRoute {
                            stream,
                            node: Some(node.label()),
                            fallback_note,
                            peer: None,
                        });
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
            Err(last_err)
        }
        Action::Node(name) => {
            // M3：规则/策略组解析出的显式节点失效时必须报错，不能静默回落到当前选中节点。
            let node = nodes
                .iter()
                .find(|n| &n.name == name)
                .ok_or_else(|| io_err(format!("节点不存在: {}（引用已失效）", name)))?;
            proxy(node, target).await.map(|stream| ConnectRoute {
                stream,
                node: Some(node.label()),
                fallback_note: None,
                peer: None,
            })
        }
        Action::Group(name) => Err(io_err(format!("策略组未解析: {}", name))),
        Action::Missing(name) => Err(io_err(format!("策略引用不存在: {}", name))),
    }
}

async fn proxy(node: &Node, target: Target) -> io::Result<BoxStream> {
    let fut = async {
        match node.kind.as_str() {
            "ss" => crate::proto::ss::connect(node, target).await,
            "trojan" => crate::proto::trojan::connect(node, target).await,
            "vless" => crate::proto::vless::connect(node, target).await,
            "vmess" => crate::proto::vmess::connect(node, target).await,
            "anytls" => crate::proto::anytls::connect(node, target).await,
            "hysteria2" => crate::proto::hysteria2::connect(node, target).await,
            "tuic" => crate::proto::tuic::connect(node, target).await,
            // WireGuard 是 IP 隧道：这里在隧道上跑用户态 TCP，对外仍是普通流。
            "wireguard" | "wg" => crate::proto::wireguard::connect(node, target).await,
            "socks5" => crate::proto::socks::connect_socks5(node, target).await,
            "snell" => crate::proto::snell::connect(node, target).await,
            "http" => crate::proto::socks::connect_http(node, target).await,
            other => Err(io_err(format!("不支持的节点类型: {}", other))),
        }
    };
    match tokio::time::timeout(Duration::from_secs(12), fut).await {
        Ok(r) => r,
        Err(_) => Err(io_err("代理连接超时")),
    }
}

async fn direct(
    target: &Target,
    dns: Option<&Arc<DnsEngine>>,
    policy: &CandidatePolicy,
) -> io::Result<(BoxStream, SocketAddr)> {
    // 整次拨号（首拨 + 晚到补拨）共用一个截止时间：两批各拿一份 4s 预算，
    // 调用方取消后晚到任务还会继续跑，最坏能把一次连接拖到 8s。
    let deadline = tokio::time::Instant::now() + DIAL_TOTAL_BUDGET;
    // Fake-IP 只用于让流量进入 TUN，直连前必须还原真实地址；
    // 代理节点则直接接收域名，不做本地解析。
    let sock = if is_fake_ip(target.ip) {
        let Some(domain) = target.domain.as_deref() else {
            return Err(dial_failure(
                DialStage::Resolve,
                SocketAddr::new(target.ip, target.port),
                AttemptOutcome::Failed,
                "Fake-IP 缺少域名映射",
                io::ErrorKind::NotFound,
            ));
        };
        // 优先走本地 DNS 引擎（加密上游 + 缓存 + rebind 防护），
        // 不再向物理网络系统 DNS 泄露直连域名；无引擎时才回退系统解析。
        let (addrs, dial_id) = match dns {
            Some(d) => match tokio::time::timeout_at(
                deadline,
                d.resolve_real_for_dial(domain, target.port),
            )
            .await
            {
                Ok(Some(v)) => v,
                Ok(None) => {
                    return Err(DialFailure::new(
                        DialStage::Resolve,
                        Vec::new(),
                        format!("直连解析 {} 失败", domain),
                        io::ErrorKind::NotFound,
                    )
                    .into_io())
                }
                Err(_) => {
                    return Err(DialFailure::new(
                        DialStage::Resolve,
                        Vec::new(),
                        format!("直连解析 {} 超时", domain),
                        io::ErrorKind::TimedOut,
                    )
                    .into_io())
                }
            },
            None => match resolve_all(domain, target.port).await {
                Ok(v) => (v, 0),
                Err(e) => {
                    return Err(DialFailure::new(
                        DialStage::Resolve,
                        Vec::new(),
                        e.to_string(),
                        e.kind(),
                    )
                    .into_io())
                }
            },
        };
        let prefer = dns.map(|d| d.prefer_ipv6()).unwrap_or(false);
        // 还原后的首族候选也要过同一份检查：同域名的第二个地址可能命中
        // IP-CIDR/GEOIP 而应走代理/拦截，不能沿用 Fake-IP 的 DIRECT 结论。
        let first = policy.retain(addrs.clone());
        let late = match dns {
            Some(d) => {
                let d = d.clone();
                let domain = domain.to_string();
                let known = addrs.clone();
                let port = target.port;
                Some(async move {
                    d.resolve_real_late(&domain, port, &known, Some(dial_id))
                        .await
                        .unwrap_or_default()
                })
            }
            None => None,
        };
        match late {
            // 首族拨号与另一族的晚到结果并行：另一族一到就错峰开拨，
            // 不再等首族 2s 静默超时后才去取 AAAA/其它地址。
            Some(late) => connect_with_late(&first, prefer, late, deadline, policy.clone()).await?,
            None => connect_any_with_pref_until(&first, prefer, deadline).await?,
        }
    } else {
        // 已有真实 IP 时优先只拨这一个地址，避免 CDN 节点漂移。但移动网络
        // 对单个边缘 IP 的 SYN 丢包很常见（诊断里多次 2s 超时），失败后
        // 允许在同域名的其他解析结果里补拨一次；正常路径仍保持单 IP。
        let first = SocketAddr::new(target.ip, target.port);
        let first_err = if !policy.allows(first) {
            // 冷却/规则只跳过这个地址，同域名的其他候选仍要尝试。
            let stage = if policy.skip.contains(&first.ip()) {
                DialStage::Suppressed
            } else {
                DialStage::AllCandidatesRejected
            };
            DialFailure::new(
                stage,
                vec![attempt(first, AttemptOutcome::Failed)],
                format!("直连候选 {} 未通过规则或冷却检查", first),
                io::ErrorKind::Other,
            )
            .into_io()
        } else {
            match connect_one(first).await {
                Ok(sock) => {
                    let peer = sock.peer_addr().unwrap_or(first);
                    return Ok((Box::new(MeteredStream::new(sock)), peer));
                }
                Err(e) => e,
            }
        };
        let (Some(domain), Some(d)) = (target.domain.as_deref(), dns) else {
            return Err(first_err);
        };
        let (resolved, dial_id) =
            match tokio::time::timeout_at(deadline, d.resolve_real_for_dial(domain, target.port))
                .await
            {
                Ok(Some(v)) => v,
                // 解析失败/超时时保留首个地址的真实失败：解析不是它的错。
                _ => return Err(first_err),
            };
        let candidates = fallback_candidates_filtered(&resolved, first.ip(), policy);
        let late = {
            let d = d.clone();
            let domain = domain.to_string();
            let known = resolved.clone();
            let port = target.port;
            async move {
                d.resolve_real_late(&domain, port, &known, Some(dial_id))
                    .await
                    .unwrap_or_default()
            }
        };
        match connect_with_late(
            &candidates,
            d.prefer_ipv6(),
            late,
            deadline,
            policy.clone(),
        )
        .await
        {
            Ok(sock) => {
                logging::info(
                    "outbound",
                    format!(
                        "直连 {} 首地址 {} 失败（{}），同域名备用地址补拨成功",
                        domain, first, first_err
                    ),
                );
                sock
            }
            Err(e) => return Err(merge_dial_errors(first_err, e)),
        }
    };
    let peer = sock
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::new(target.ip, target.port));
    Ok((Box::new(MeteredStream::new(sock)), peer))
}

/// 同域名补拨候选：排除刚失败的 IP、不可路由地址、冷却名单和重复项。
#[cfg(test)]
fn fallback_candidates(addrs: &[SocketAddr], failed: IpAddr) -> Vec<SocketAddr> {
    fallback_candidates_filtered(addrs, failed, &CandidatePolicy::default())
}

/// 在 [`fallback_candidates`] 基础上再按候选 IP 复判规则。
/// 首个 IP 的 DIRECT 结论不能直接套到同域名的其他地址：IP-CIDR/GEOIP
/// 规则可能让备用地址落到代理或拦截，必须逐个过滤。
fn fallback_candidates_filtered(
    addrs: &[SocketAddr],
    failed: IpAddr,
    policy: &CandidatePolicy,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in addrs {
        if addr.ip() == failed || out.contains(addr) || !policy.allows(*addr) {
            continue;
        }
        out.push(*addr);
    }
    out
}

pub async fn tcp_connect(host: &str, port: u16) -> io::Result<BoxStream> {
    tcp_connect_with_peer(host, port)
        .await
        .map(|(stream, _)| stream)
}

/// 与 [`tcp_connect`] 相同，但返回内核实际建立的 TCP 对端地址。
/// SOCKS5 UDP ASSOCIATE 在代理返回 0.0.0.0/:: 时必须沿用它，
/// 不能重新解析节点域名：双栈/多 IP 节点可能解析到另一台服务器。
pub async fn tcp_connect_with_peer(host: &str, port: u16) -> io::Result<(BoxStream, SocketAddr)> {
    let started = std::time::Instant::now();
    let result: io::Result<(BoxStream, SocketAddr)> = async {
        let addrs = resolve_all(host, port).await?;
        let sock = connect_any(&addrs).await?;
        let peer = sock.peer_addr()?;
        Ok((Box::new(MeteredStream::new(sock)) as BoxStream, peer))
    }
    .await;
    if let Some(st) = tune_stats() {
        let dt = started.elapsed().as_millis() as u64;
        st.outbound_tcp_ms
            .fetch_add(dt, std::sync::atomic::Ordering::Relaxed);
        match &result {
            Ok(_) => st
                .outbound_tcp_ok
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            Err(_) => st
                .outbound_tcp_fail
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        };
    }
    result
}

static BOOTSTRAP_DNS: std::sync::OnceLock<std::sync::RwLock<String>> = std::sync::OnceLock::new();

pub fn set_bootstrap(bootstrap: String) {
    let lock = BOOTSTRAP_DNS.get_or_init(|| std::sync::RwLock::new(String::new()));
    if let Ok(mut g) = lock.write() {
        *g = bootstrap;
    }
}

fn current_bootstrap_ip() -> Option<IpAddr> {
    let lock = BOOTSTRAP_DNS.get()?;
    let g = lock.read().ok()?;
    g.trim().parse::<IpAddr>().ok()
}

pub async fn resolve(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(bs) = current_bootstrap_ip() {
        if let Some(ip) = crate::dns::bootstrap_lookup(bs, host).await {
            return Ok(SocketAddr::new(ip, port));
        }
    }
    let addrs = tokio::net::lookup_host(format!("{}:{}", host, port))
        .await
        .map_err(|e| io_err(format!("解析 {} 失败: {}", host, e)))?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| io_err("没有解析结果"))
}

/// 解析出多个地址（去重，最多 4 个），双栈下可依次尝试。
pub async fn resolve_all(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(bs) = current_bootstrap_ip() {
        if let Some(ip) = crate::dns::bootstrap_lookup(bs, host).await {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
    }
    let addrs = tokio::net::lookup_host(format!("{}:{}", host, port))
        .await
        .map_err(|e| io_err(format!("解析 {} 失败: {}", host, e)))?;
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
        if out.len() >= 4 {
            break;
        }
    }
    if out.is_empty() {
        return Err(io_err("没有解析结果"));
    }
    Ok(out)
}

/// 单地址连接：2s 超时，成功后关 Nagle（交互式代理流量不能被 Nagle 拖延迟）。
/// 4s 对「不可达备选服务器」判死太慢：测速类 App 会串行试多个服务器，
/// 每个白等 4s 把出数时间越拖越长；国内正常服务器 TCP 握手极少超过 1s。
/// 目的地址是否落在「永远连不通」的保留段。
///
/// `0.0.0.0/8` 按 RFC 1122 表示「本网络」，不能作为目的地址；`240.0.0.0/4` 是
/// 保留段；`255.255.255.255` 是广播；IPv6 未指定地址 `::` 同理。这些地址拨号
/// 一定失败，但走运营商网络时 SYN 无人应答，要等满 2 秒单拨超时——每小时一次的
/// 后台探测就会白白占掉一次拨号名额并拖慢同批次其他连接。
pub fn is_unroutable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || o[0] >= 224
        }
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

async fn connect_one(addr: SocketAddr) -> io::Result<TcpStream> {
    if is_unroutable(addr.ip()) {
        return Err(dial_failure(
            DialStage::Connect,
            addr,
            AttemptOutcome::Unroutable,
            format!("目的地址不可路由 {}", addr),
            io::ErrorKind::InvalidInput,
        ));
    }
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => {
            s.set_nodelay(true).ok();
            tune_tcp(&s);
            Ok(s)
        }
        Ok(Err(e)) => {
            let outcome = if e.kind() == io::ErrorKind::ConnectionRefused {
                AttemptOutcome::Refused
            } else {
                AttemptOutcome::Failed
            };
            Err(dial_failure(
                DialStage::Connect,
                addr,
                outcome,
                format!("直连 {} 失败: {}", addr, e),
                e.kind(),
            ))
        }
        Err(_) => Err(dial_failure(
            DialStage::Connect,
            addr,
            AttemptOutcome::TimedOut,
            format!("直连超时 {}", addr),
            io::ErrorKind::TimedOut,
        )),
    }
}

/// 上游空闲多久开始 keepalive 探测（秒）。
/// 运营商 NAT / 家用路由器的 TCP 映射通常空闲 3~5 分钟就被静默回收；
/// Linux 默认 keepalive 要 7200s 才发第一个探测，等于没有。
const UPSTREAM_KEEPALIVE_IDLE_SECS: libc::c_int = 60;
/// 探测间隔（秒）与探测次数：4 次无回应即判定对端死亡，总时长 ≈ 60s + 15s×4。
const UPSTREAM_KEEPALIVE_INTVL_SECS: libc::c_int = 15;
const UPSTREAM_KEEPALIVE_PROBES: libc::c_int = 4;
/// 有未确认数据时的内核级判死时间（毫秒）。默认 TCP 重传要 ~15 分钟才放弃，
/// 手机切网后中继任务会一直挂在这条死连接上，APP 侧只能干等到超时。
const UPSTREAM_USER_TIMEOUT_MS: libc::c_int = 120_000;

unsafe fn set_sockopt_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) {
    // 必须取 value 的地址：直接把整数 as *const 会变成「地址 = 60」的野指针，
    // setsockopt 返回 EFAULT 但不会报错，选项静默不生效（编译期看不出来）。
    libc::setsockopt(
        fd,
        level,
        name,
        &value as *const libc::c_int as *const libc::c_void,
        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
    );
}

/// 给所有上游 TCP 打开保活和判死超时。TUN 侧到 APP 是本机回环，没有 NAT；
/// 真正会被运营商静默掐掉的是「手机 -> 节点/目标站」这一段，必须在这里收紧。
/// 失败只忽略（不同内核个别选项可能不可用），不影响连接本身。
pub fn tune_tcp(stream: &TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    unsafe {
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set_sockopt_int(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            UPSTREAM_KEEPALIVE_IDLE_SECS,
        );
        set_sockopt_int(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            UPSTREAM_KEEPALIVE_INTVL_SECS,
        );
        set_sockopt_int(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            UPSTREAM_KEEPALIVE_PROBES,
        );
        set_sockopt_int(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            UPSTREAM_USER_TIMEOUT_MS,
        );
    }
    // WAN 腿 per-socket BBR：丢包 Wi-Fi/WAN 上不等丢包信号就维持速率（gVisor 也给不了这条）。
    // 先探测一次本机内核是否支持，再决定后续每条 socket 是否值得 setsockopt；
    // 内核无 bbr 时只留下一次探测失败，不再让每条连接都失败一次。
    apply_bbr(fd);
    sample_sock_bufs(fd, &tune_stats());
}

/// 设置并在本 socket 上复核 BBR。返回是否真正生效。
fn set_bbr(fd: std::os::fd::RawFd) -> bool {
    let name = b"bbr\0";
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_ptr() as *const libc::c_void,
            name.len() as libc::socklen_t,
        )
    };
    rc == 0 && get_congestion(fd).map(|s| s == "bbr").unwrap_or(false)
}

fn apply_bbr(fd: std::os::fd::RawFd) {
    use std::sync::atomic::Ordering;
    if !TUNE_BBR.load(Ordering::Relaxed) {
        return;
    }
    let state = BBR_SUPPORT.load(Ordering::Relaxed);
    match state {
        // 已知不支持：后续连接直接跳过 setsockopt。
        2 => return,
        // 另一条连接正在探测：这条先不设，避免并发探测重复计数。
        3 => return,
        // 已知支持：每条 socket 仍必须单独设置，拥塞算法是 per-socket 的。
        1 => {
            let ok = set_bbr(fd);
            if let Some(st) = tune_stats() {
                if ok {
                    st.tcp_bbr_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    // 缓存说支持但该 socket 设置失败：是真异常，保留计数。
                    st.tcp_bbr_fail.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }
        _ => {}
    }
    // 首连探测：只允许一个连接进入，其余并发首连先跳过 BBR（不影响连通）。
    if BBR_SUPPORT
        .compare_exchange(0, 3, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let ok = set_bbr(fd);
    BBR_SUPPORT.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
    if let Some(st) = tune_stats() {
        st.tcp_bbr_support
            .store(if ok { 1 } else { 2 }, Ordering::Relaxed);
        if ok {
            st.tcp_bbr_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            // 只记这一次探测失败；后续连接不会再尝试。
            st.tcp_bbr_fail.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// 双地址并发竞速（happy-eyeballs 的简化版）：两边同时发起，先成功者胜出。
/// 串行等首个地址会让「双栈首个地址不可达」白等整个超时，慢启动正是这么来的。
async fn race_two(a: SocketAddr, b: SocketAddr) -> io::Result<TcpStream> {
    let mut fa = Box::pin(connect_one(a));
    // b 是非首选族：短暂让位，首选族先通就不必等它（两条都发时 select 仍会
    // 在 a 成功后立即丢弃 b 的连接尝试）。
    let mut fb = Box::pin(async {
        tokio::time::sleep(DIAL_HEAD_START).await;
        connect_one(b).await
    });
    tokio::select! {
        r = fa.as_mut() => match r {
            Ok(s) => Ok(s),
            // 先返回失败不代表另一个也失败：另一个一直在并发跑，等它出结果。
            Err(e1) => fb.await.map_err(|e2| merge_dial_errors(e1, e2)),
        },
        r = fb.as_mut() => match r {
            Ok(s) => Ok(s),
            Err(e2) => fa.await.map_err(|e1| merge_dial_errors(e1, e2)),
        },
    }
}

pub async fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    connect_any_with_pref(addrs, false).await
}

/// 候选地址排序：两族交错（首选族领先），同族内保持原顺序。
/// 旧实现按族排序后取前两个：首选族 ≥2 个地址时另一族永远进不了竞速名单，
/// 首选族全被污染/不可达时，明明可用的另一族只能干等失败。
/// 交错后前两名必然覆盖两族（只要两族都有地址）。prefer-ipv6 反转领先族。
pub fn order_candidates(addrs: &[SocketAddr], prefer_v6: bool) -> Vec<SocketAddr> {
    let (pref, rest): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs
            .iter()
            .copied()
            .partition(|a| if prefer_v6 { a.is_ipv6() } else { a.is_ipv4() });
    let mut out = Vec::with_capacity(addrs.len());
    let (mut i, mut j) = (0, 0);
    while i < pref.len() || j < rest.len() {
        if i < pref.len() {
            out.push(pref[i]);
            i += 1;
        }
        if j < rest.len() {
            out.push(rest[j]);
            j += 1;
        }
    }
    out
}

/// 整次拨号总时限：前两名竞速（各 2s）+ 剩余候选顺序补试，全部圈在 4s 内。
/// 没有总时限的话，N 个候选顺序补试最坏 2s×N，App 侧表现为长时间转圈。
const DIAL_TOTAL_BUDGET: Duration = Duration::from_secs(4);
/// 非首选族短暂领先让位（Happy Eyeballs 同款）：首选族通常 10~50ms 就通，
/// 让 250ms 能避免大多数「v4 明明可用却多开一条 v6」的浪费。
const DIAL_HEAD_START: Duration = Duration::from_millis(250);

/// 拨号任务守卫：调用方取消（future 被 drop）时一并终止晚到补拨任务。
/// 之前 `tokio::spawn` 后只在成功返回时手动 abort，调用方取消时任务会
/// 继续跑自己的 4s 预算，白占一个拨号 worker。
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 首族拨号与「另一族晚到地址」并行：晚到结果一到就单独开拨，
/// 与仍在跑的首族竞速。两批共用一个截止时间，调用方取消时晚到任务一并终止。
async fn connect_with_late<F>(
    addrs: &[SocketAddr],
    prefer_v6: bool,
    late: F,
    deadline: tokio::time::Instant,
    policy: CandidatePolicy,
) -> io::Result<TcpStream>
where
    F: std::future::Future<Output = Vec<SocketAddr>> + Send + 'static,
{
    let mut first = Box::pin(connect_any_with_pref_until(addrs, prefer_v6, deadline));
    let (tx, mut rx) = mpsc::channel::<io::Result<TcpStream>>(1);
    let late_task = AbortOnDrop(tokio::spawn(async move {
        // 晚到地址也必须过同一份候选检查：规则复判与冷却名单不能只作用于首批。
        let extra = policy.retain(late.await);
        if extra.is_empty() {
            return;
        }
        let r = connect_any_with_pref_until(&extra, prefer_v6, deadline).await;
        let _ = tx.send(r).await;
    }));
    let mut first_err: Option<io::Error> = None;
    let mut late_err: Option<io::Error> = None;
    let mut first_done = false;
    let mut late_done = false;
    let outcome = tokio::time::timeout_at(deadline, async {
        loop {
            if first_done && late_done {
                return Err(match (first_err.take(), late_err.take()) {
                    (Some(a), Some(b)) => merge_dial_errors(a, b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => DialFailure::new(
                        DialStage::Connect,
                        Vec::new(),
                        "没有可用地址",
                        io::ErrorKind::NotFound,
                    )
                    .into_io(),
                });
            }
            tokio::select! {
                r = &mut first, if !first_done => {
                    first_done = true;
                    match r {
                        Ok(s) => return Ok(s),
                        Err(e) => first_err = Some(e),
                    }
                }
                msg = rx.recv(), if !late_done => {
                    match msg {
                        Some(Ok(s)) => return Ok(s),
                        Some(Err(e)) => {
                            late_done = true;
                            late_err = Some(e);
                        }
                        None => late_done = true,
                    }
                }
            }
        }
    })
    .await;
    drop(late_task);
    match outcome {
        Ok(r) => r,
        Err(_) => {
            // 预算耗尽无法归因到单个地址：只报总时限，让调用方不要拿
            // 「首个 IP」替整批候选背锅。
            let mut attempts = Vec::new();
            for e in [first_err.as_ref(), late_err.as_ref()].into_iter().flatten() {
                if let Some(f) = DialFailure::of(e) {
                    for a in &f.attempts {
                        if !attempts.contains(a) {
                            attempts.push(*a);
                        }
                    }
                }
            }
            Err(DialFailure::new(
                DialStage::Budget,
                attempts,
                "直连总时限超时（4s，首拨与晚到补拨共用）",
                io::ErrorKind::TimedOut,
            )
            .into_io())
        }
    }
}

pub async fn connect_any_with_pref(addrs: &[SocketAddr], prefer_v6: bool) -> io::Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + DIAL_TOTAL_BUDGET;
    connect_any_with_pref_until(addrs, prefer_v6, deadline).await
}

/// 在调用方给定的总截止时间前完成候选竞速与顺序补试。
async fn connect_any_with_pref_until(
    addrs: &[SocketAddr],
    prefer_v6: bool,
    deadline: tokio::time::Instant,
) -> io::Result<TcpStream> {
    let ordered = order_candidates(addrs, prefer_v6);
    // 保留段地址直接剔除：不参与竞速、不占 2 秒单拨超时，也不计入"候选全部未通"。
    let ordered: Vec<SocketAddr> = ordered
        .into_iter()
        .filter(|a| !is_unroutable(a.ip()))
        .collect();
    if ordered.is_empty() {
        return Err(DialFailure::new(
            DialStage::AllCandidatesRejected,
            addrs
                .iter()
                .map(|a| attempt(*a, AttemptOutcome::Unroutable))
                .collect(),
            format!(
                "目的地址不可路由 {}",
                addrs
                    .first()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "-".into())
            ),
            io::ErrorKind::InvalidInput,
        )
        .into_io());
    }
    let race = async {
        let mut it = ordered.iter().copied();
        let a = it.next().expect("非空已判");
        let Some(b) = it.next() else {
            return connect_one(a).await;
        };
        let first = race_two(a, b).await;
        if first.is_ok() {
            return first;
        }
        // 前两名都失败：剩余候选继续顺序补试（各自仍带 2s 单拨超时），
        // 总时限兜底，不会无限试下去。
        let mut last = first.unwrap_err();
        for c in it {
            match connect_one(c).await {
                Ok(s) => return Ok(s),
                Err(e) => last = merge_dial_errors(last, e),
            }
        }
        Err(last)
    };
    match tokio::time::timeout_at(deadline, race).await {
        Ok(r) => r,
        Err(_) => Err(DialFailure::new(
            DialStage::Budget,
            Vec::new(),
            "直连总时限超时（4s，候选全部未通）",
            io::ErrorKind::TimedOut,
        )
        .into_io()),
    }
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfc00 && s[1] == 1 && s[2] == 0 && s[3] == 1
        }
    }
}

pub fn io_err(msg: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_string())
}

/// 测速失败分桶：UI/诊断据此区分「节点真挂 / 80 口被墙 / 预算不够」，不再只剩「失败」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFail {
    Timeout,
    Connect,
    Tls,
    Http4xx,
    Proxy,
    Parse,
    /// 目标不在 WireGuard 的 allowed-ips 内：流量按规则直连，测速结果不能代表隧道。
    Bypass,
    /// 与在线隧道共用 peer 但配置不同：按约定跳过，不计入节点失败率。
    Skipped,
}

impl ProbeFail {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeFail::Timeout => "timeout",
            ProbeFail::Connect => "connect",
            ProbeFail::Tls => "tls",
            ProbeFail::Http4xx => "http4xx",
            ProbeFail::Proxy => "proxy",
            ProbeFail::Parse => "parse",
            ProbeFail::Bypass => "bypass",
            ProbeFail::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeError {
    pub kind: ProbeFail,
    pub msg: String,
}

impl ProbeError {
    pub fn new(kind: ProbeFail, msg: impl std::fmt::Display) -> Self {
        Self {
            kind,
            msg: msg.to_string(),
        }
    }
    /// 只有连接层错误（超时/拒连/EOF/隧道失败）才值得换 https 再试；
    /// HTTP 4xx、响应解析失败直接出结果，不白跑第二轮。
    pub fn connect_layer(&self) -> bool {
        matches!(
            self.kind,
            ProbeFail::Timeout | ProbeFail::Connect | ProbeFail::Proxy
        )
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}

/// 把代理/拨号层的 io::Error 归类：超时→timeout，节点/策略配置→proxy，其余→connect。
fn classify_proxy_err(e: io::Error) -> ProbeError {
    let m = e.to_string();
    let lower = m.to_ascii_lowercase();
    let kind = if e
        .get_ref()
        .is_some_and(|cause| cause.is::<crate::proto::wg_tunnel::ProbeConflict>())
    {
        ProbeFail::Skipped
    } else if e.kind() == io::ErrorKind::TimedOut
        || m.contains("超时")
        || lower.contains("timed out")
    {
        ProbeFail::Timeout
    } else if lower.contains("tls") || lower.contains("certificate") || m.contains("证书") {
        // TLS/证书失败要和「TCP 连不上」分开，否则节点看起来都像连接失败。
        ProbeFail::Tls
    } else if m.contains("节点") || m.contains("策略") || m.contains("订阅") {
        ProbeFail::Proxy
    } else {
        ProbeFail::Connect
    };
    ProbeError::new(kind, m)
}

/// 归一化测速 URL 的主机：`(拨号/SNI 用的裸主机, HTTP Host 头, IP 字面量)`。
///
/// `Url::host_str()` 对 IPv6 返回带方括号的 `[::1]`：直接 `parse::<IpAddr>()`
/// 会失败并留下 `0.0.0.0` 占位，TLS 也会收到带方括号的 ServerName。
/// 这里从类型化的 `Host` 取值——裸地址用于拨号与证书校验，只有 HTTP Host
/// 头按 RFC 保留方括号。
fn probe_host(parsed: &url::Url) -> Option<(String, String, Option<IpAddr>)> {
    match parsed.host()? {
        url::Host::Domain(d) => Some((d.to_string(), d.to_string(), None)),
        url::Host::Ipv4(ip) => Some((ip.to_string(), ip.to_string(), Some(IpAddr::V4(ip)))),
        url::Host::Ipv6(ip) => Some((ip.to_string(), format!("[{}]", ip), Some(IpAddr::V6(ip)))),
    }
}

/// HTTP Host 头必须带上非默认端口；漏掉会让 8080 测速被服务端当成 80，
/// 返回 404/400 后又被误判成节点故障。
fn probe_host_header(
    display: &str,
    bare: &str,
    literal_ip: Option<IpAddr>,
    port: u16,
    https: bool,
) -> String {
    let default_port = if https { 443 } else { 80 };
    if port == default_port {
        return display.to_string();
    }
    if matches!(literal_ip, Some(IpAddr::V6(_))) {
        format!("[{}]:{}", bare, port)
    } else {
        format!("{}:{}", display, port)
    }
}

/// 从已读到的字节里取最终状态码：跳过 1xx 临时响应（103 Early Hints 后
/// 仍会跟真正的 200/204），直到遇到非 1xx 的完整响应头。
fn probe_status_from_headers(bytes: &[u8]) -> Result<Option<u16>, ProbeError> {
    let mut rest = bytes;
    loop {
        let Some(pos) = rest.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Ok(None);
        };
        let head = String::from_utf8_lossy(&rest[..pos]);
        let first = head.lines().next().unwrap_or("");
        let code: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ProbeError::new(ProbeFail::Parse, "测速 URL 返回非 HTTP 响应"))?;
        if (100..200).contains(&code) {
            rest = &rest[pos + 4..];
            continue;
        }
        return Ok(Some(code));
    }
}

/// 通过真实节点探测一个测速 URL。只测 TCP/HTTP 路径；调用方必须把结果写入 TCP 健康状态，
/// 不能据此宣称同一节点的 UDP 可用。
/// 在途探测表：同一「节点名 + 测速目标」只真正拨号一次。
///
/// 后台健康检查按策略组各自调度，一个节点同时属于多个组时（980 个成员里很常见）
/// 会并发对同一节点发起多次拨号；加上组内上一轮还没跑完就被下一次定时触发，
/// 实测会看到 5 秒内对同一节点重复拨号。这里让后来者共享先到者的结果。
/// 共享探测的完整结果：各等待组复用同一次真实拨号的结果与耗时。
/// 若每组各自 Instant::now()，后加入的组等待时间短，会被记成“更快”，
/// 自动组据此选错节点。
#[derive(Clone, Debug)]
pub struct ProbeReport {
    pub result: Result<u16, ProbeError>,
    pub elapsed_ms: u64,
}

struct ProbeSlot {
    /// None = 尚未完成；Some = 真实拨号结果。用 watch 而不是 OnceCell：
    /// OnceCell 的初始化 future 绑定在第一个调用者上，调用者超时会把整次拨号取消。
    tx: tokio::sync::watch::Sender<Option<ProbeReport>>,
    waiters: AtomicUsize,
    abort: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

/// 等待者计数的 RAII：调用方被外部取消（超时、协程取消）时也会在 Drop 里
/// 释放计数。旧实现只在函数尾部 fetch_sub，取消路径会留下一个永久等待者，
/// 共享条目因此再也不会被最后一个离开的调用清理。
struct ProbeWaiter {
    key: String,
    slot: std::sync::Arc<ProbeSlot>,
}

impl Drop for ProbeWaiter {
    fn drop(&mut self) {
        if self.slot.waiters.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        // 最后一个等待者离开（含外部取消）时同步清理；std Mutex 不跨 await，
        // 可以在 Drop 里直接完成，不留“表里有等待者且结果为空”的僵尸条目。
        if remove_probe_slot(&self.key, &self.slot) {
            if let Ok(mut abort) = self.slot.abort.lock() {
                if let Some(h) = abort.take() {
                    h.abort();
                }
            }
        }
    }
}

static PROBE_SHARED: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<ProbeSlot>>>,
> = std::sync::OnceLock::new();

fn probe_shared(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<ProbeSlot>>> {
    PROBE_SHARED.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn remove_probe_slot(key: &str, slot: &std::sync::Arc<ProbeSlot>) -> bool {
    let mut map = probe_shared().lock().unwrap_or_else(|p| p.into_inner());
    if map
        .get(key)
        .map_or(false, |c| std::sync::Arc::ptr_eq(c, slot))
        && slot.waiters.load(Ordering::Acquire) == 0
    {
        map.remove(key);
        true
    } else {
        false
    }
}

fn probe_timeout() -> ProbeError {
    ProbeError::new(ProbeFail::Timeout, "健康检查超时")
}

pub async fn probe_node_shared(
    node: &Node,
    url: &str,
    timeout: Duration,
) -> ProbeReport {
    // 键必须绑定稳定 ID + 实际连接参数 + 测速 URL：只按显示名合并时，
    // 用户把节点换端口/密码后，新端口会直接复用旧端口的成功结果。
    let stable_id = if node.node_id.is_empty() {
        node.name.as_str()
    } else {
        node.node_id.as_str()
    };
    let key = format!(
        "{}\u{1}{}\u{1}{}",
        stable_id,
        node.connection_fingerprint(),
        url
    );
    const SHARED_PROBE_MAX: Duration = Duration::from_secs(30);
    let (slot, leader) = {
        let mut map = probe_shared().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = map.get(&key) {
            existing.waiters.fetch_add(1, Ordering::AcqRel);
            (existing.clone(), false)
        } else {
            let (tx, _rx) = tokio::sync::watch::channel(None);
            let slot = std::sync::Arc::new(ProbeSlot {
                tx,
                waiters: AtomicUsize::new(1),
                abort: std::sync::Mutex::new(None),
            });
            map.insert(key.clone(), slot.clone());
            (slot, true)
        }
    };
    // 从这里开始，任何提前返回/外部取消都由 Drop 归还等待者计数。
    let _waiter = ProbeWaiter {
        key: key.clone(),
        slot: slot.clone(),
    };
    // 真正拨号由独立任务领跑，拥有自己的 30s 截止时间；调用者只限制自己的
    // 等待时间，谁先超时都不会取消共享拨号。最后一个等待者离开时才清理。
    if leader {
        let node = node.clone();
        let url = url.to_string();
        let key2 = key.clone();
        let slot2 = slot.clone();
        let handle = tokio::spawn(async move {
            // 计时从实际发起探测的任务开始，而不是各等待组分别开始等待。
            let started = std::time::Instant::now();
            let result = probe_node(&node, &url, SHARED_PROBE_MAX).await;
            let report = ProbeReport {
                result,
                elapsed_ms: started.elapsed().as_millis() as u64,
            };
            let _ = slot2.tx.send(Some(report));
            remove_probe_slot(&key2, &slot2);
        });
        if let Ok(mut abort) = slot.abort.lock() {
            *abort = Some(handle.abort_handle());
        }
    }
    let mut rx = slot.tx.subscribe();
    let initial = {
        let current = rx.borrow();
        current.clone()
    };
    let report = if let Some(report) = initial {
        report
    } else {
        match tokio::time::timeout(timeout, rx.changed()).await {
            Ok(Ok(())) => {
                let ready = rx.borrow().clone();
                ready.unwrap_or_else(|| ProbeReport {
                    result: Err(probe_timeout()),
                    elapsed_ms: timeout.as_millis() as u64,
                })
            }
            _ => ProbeReport {
                result: Err(probe_timeout()),
                elapsed_ms: timeout.as_millis() as u64,
            },
        }
    };
    report
}

pub async fn probe_node(node: &Node, url: &str, timeout: Duration) -> Result<u16, ProbeError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ProbeError::new(ProbeFail::Parse, format!("测速 URL 无效: {}", e)))?;
    // `host_str()` 对 IPv6 返回带方括号的 `[::1]`：直接 parse 会失败并留下
    // 0.0.0.0 占位，TLS 校验也会收到带方括号的 SNI。这里用类型化的 Host
    // 归一化——target.ip 与 TLS 拿裸地址，只有 HTTP Host 头保留方括号。
    let (host, host_header, literal_ip) = probe_host(&parsed)
        .ok_or_else(|| ProbeError::new(ProbeFail::Parse, "测速 URL 缺少主机"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProbeError::new(ProbeFail::Parse, "测速 URL 缺少端口"))?;
    let https = parsed.scheme() == "https";
    let host_header = probe_host_header(&host_header, &host, literal_ip, port, https);
    let path = if parsed.query().is_some() {
        format!("{}?{}", parsed.path(), parsed.query().unwrap_or(""))
    } else if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    let fut = async move {
        let mut target = Target {
            ip: literal_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            port,
            domain: Some(host.clone()),
        };
        let stream = if node.kind.eq_ignore_ascii_case("wireguard")
            || node.kind.eq_ignore_ascii_case("wg")
        {
            let epoch = crate::proto::wg_tunnel::epoch_now();
            let params = crate::proto::wireguard::params(node).map_err(classify_proxy_err)?;
            // DNS 也计入探测时限。任何解析错误都结束探测，禁止回到普通拨号的直连路径。
            let ip = crate::proto::wireguard::resolve_target_ip(&params, &target)
                .await
                .map_err(classify_proxy_err)?;
            if !params.allowed.is_empty() && !params.allowed.iter().any(|cidr| cidr.contains(ip)) {
                return Err(ProbeError::new(
                    ProbeFail::Bypass,
                    format!("测速目标 {host} 将直连（{ip} 不在 allowed-ips 内），不代表隧道健康"),
                ));
            }
            target.ip = ip;
            crate::proto::wg_tunnel::connect_with_params(node, &params, target, epoch, true).await
        } else {
            proxy(node, target).await
        }
        .map_err(classify_proxy_err)?;
        let mut stream: BoxStream = if https {
            wrap_tls(stream, &host, false)
                .await
                .map_err(|e| ProbeError::new(ProbeFail::Tls, e))?
        } else {
            stream
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: NamuDNS-HealthCheck/1\r\nConnection: close\r\n\r\n",
            path, host_header
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| ProbeError::new(ProbeFail::Connect, e))?;
        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let code = loop {
            if let Some(code) = probe_status_from_headers(&buf)? {
                break code;
            }
            if buf.len() > 16 * 1024 {
                return Err(ProbeError::new(ProbeFail::Parse, "测速 URL 响应头过长"));
            }
            let mut tmp = [0u8; 1024];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| ProbeError::new(ProbeFail::Connect, e))?;
            if n == 0 {
                return Err(ProbeError::new(
                    ProbeFail::Connect,
                    if buf.is_empty() {
                        "测速 URL 未返回数据"
                    } else {
                        "测速 URL 未返回完整响应头"
                    },
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        if (200..400).contains(&code) {
            Ok(code)
        } else {
            Err(ProbeError::new(
                ProbeFail::Http4xx,
                format!("测速 URL 返回 HTTP {}", code),
            ))
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ProbeError::new(ProbeFail::Timeout, "健康检查超时"))?
}

async fn wrap_tls(stream: BoxStream, sni: &str, insecure: bool) -> io::Result<BoxStream> {
    let config = if insecure {
        TLS_INSECURE.clone()
    } else {
        TLS_SECURE.clone()
    };
    let connector = tokio_rustls::TlsConnector::from(config);
    let name = server_name(sni)?;
    let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(name, stream))
        .await
        .map_err(|_| io_err("TLS 握手超时"))?
        .map_err(|e| io_err(format!("TLS 握手失败: {}", e)))?;
    Ok(Box::new(tls))
}

// ---------------- TLS ----------------

#[derive(Debug)]
struct NoVerifier {
    schemes: Vec<rustls::SignatureScheme>,
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.schemes.clone()
    }
}

/// TLS 配置全局缓存：根证书库解析开销大，不能每条连接都重建。
static TLS_SECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });

static TLS_INSECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let provider = rustls::crypto::ring::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        let verifier = Arc::new(NoVerifier { schemes });
        Arc::new(
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        )
    });

/// QUIC 需要把 ALPN 固定成 h3；其余证书策略与 TCP TLS 共用同一套配置。
pub fn tls_config_for_quic(insecure: bool, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut config = if insecure {
        (**TLS_INSECURE).clone()
    } else {
        (**TLS_SECURE).clone()
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

#[derive(Debug)]
struct PinnedVerifier {
    pin: [u8; 32],
    verify_chain: bool,
}

static WEB_PKI: once_cell::sync::Lazy<Arc<rustls::client::WebPkiServerVerifier>> =
    once_cell::sync::Lazy::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .expect("WebPKI root certificates are available")
    });

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        let digest: [u8; 32] = sha2::Sha256::digest(end_entity.as_ref()).into();
        if digest != self.pin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.verify_chain {
            return WEB_PKI.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        WEB_PKI.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        WEB_PKI.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        WEB_PKI.supported_verify_schemes()
    }
}

pub(crate) fn tls_config_with_pin(
    insecure: bool,
    alpn: &[u8],
    pin: [u8; 32],
) -> Arc<rustls::ClientConfig> {
    let mut config = (**TLS_SECURE).clone();
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(PinnedVerifier {
            pin,
            verify_chain: !insecure,
        }));
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

/// 节点连接专用 TLS：ALPN 固定 h2。
/// 不复用 MITM 的那套配置，避免节点握手被算进 MITM TLS 统计、也会污染排障口径。
pub async fn tls_connect_h2(
    host: &str,
    port: u16,
    sni: &str,
    insecure: bool,
) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let config = tls_config_for_quic(insecure, b"h2");
    let connector = tokio_rustls::TlsConnector::from(config);
    let name = server_name(sni)?;
    let tcp = tcp_connect(host, port).await?;
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .map_err(|_| io_err("节点 h2 TLS 握手超时"))?
        .map_err(|e| io_err(format!("节点 h2 TLS 握手失败: {}", e)))?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err(io_err("节点未协商到 h2（服务端可能只支持 http/1.1）"));
    }
    Ok(tls)
}

pub async fn tls_connect(
    host: &str,
    port: u16,
    sni: &str,
    insecure: bool,
) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let started = std::time::Instant::now();
    // 拨号与握手分开记：拨号失败已经计入 tcp_fail，再记一次 tls_fail 会让
    // 「TLS 成功率」被同一批拨号失败压低（诊断里表现为 tcp_fail 与 tls_fail 恒等）。
    let tcp = tcp_connect(host, port).await?;
    let result = async {
        let config = if insecure {
            TLS_INSECURE.clone()
        } else {
            TLS_SECURE.clone()
        };
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = server_name(sni)?;
        let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(name, tcp))
            .await
            .map_err(|_| io_err("TLS 握手超时"))?
            .map_err(|e| io_err(format!("TLS 握手失败: {}", e)))?;
        logging::info("tls", format!("已建立 TLS: {}:{} ({})", host, port, sni));
        Ok(tls)
    }
    .await;
    if let Some(st) = tune_stats() {
        let dt = started.elapsed().as_millis() as u64;
        st.outbound_tls_ms
            .fetch_add(dt, std::sync::atomic::Ordering::Relaxed);
        match &result {
            Ok(_) => st
                .outbound_tls_ok
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            Err(_) => st
                .outbound_tls_fail
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        };
    }
    result
}

/// MITM 上游 TLS：HTTP/1.1 路径只提 http/1.1；h2 路径单独提 h2，
/// 避免真实服务器协商到无法解析的协议。
static MITM_TLS_SECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let mut c = TLS_SECURE.as_ref().clone();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(c)
    });

static MITM_TLS_INSECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let mut c = TLS_INSECURE.as_ref().clone();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(c)
    });

static MITM_TLS_H2_SECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let mut c = TLS_SECURE.as_ref().clone();
        c.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(c)
    });

static MITM_TLS_H2_INSECURE: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
    once_cell::sync::Lazy::new(|| {
        let mut c = TLS_INSECURE.as_ref().clone();
        c.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(c)
    });

/// 在已建立的出站流（直连 TCP 或代理隧道）上叠加到真实服务器的 TLS。
pub async fn tls_wrap(
    stream: BoxStream,
    sni: &str,
    insecure: bool,
) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let started = std::time::Instant::now();
    let result = async {
        let config = if insecure {
            MITM_TLS_INSECURE.clone()
        } else {
            MITM_TLS_SECURE.clone()
        };
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = server_name(sni)?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, stream))
            .await
            .map_err(|_| io_err("MITM 上游 TLS 握手超时"))?
            .map_err(|e| io_err(format!("MITM 上游 TLS 握手失败: {}", e)))?;
        Ok(tls)
    }
    .await;
    record_mitm_tls(&started, &result);
    result
}

/// MITM h2 上游：必须协商到 h2，否则降级回 HTTP/1.1 的字节流不能交给 h2 解析。
pub async fn tls_wrap_h2(
    stream: BoxStream,
    sni: &str,
    insecure: bool,
) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let started = std::time::Instant::now();
    let result = async {
        let config = if insecure {
            MITM_TLS_H2_INSECURE.clone()
        } else {
            MITM_TLS_H2_SECURE.clone()
        };
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = server_name(sni)?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, stream))
            .await
            .map_err(|_| io_err("MITM h2 上游 TLS 握手超时"))?
            .map_err(|e| io_err(format!("MITM h2 上游 TLS 握手失败: {}", e)))?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(io_err("MITM h2 上游未协商到 h2"));
        }
        Ok(tls)
    }
    .await;
    record_mitm_tls(&started, &result);
    result
}

fn record_mitm_tls<T>(started: &std::time::Instant, result: &io::Result<T>) {
    if let Some(st) = tune_stats() {
        let dt = started.elapsed().as_millis() as u64;
        st.outbound_tls_ms
            .fetch_add(dt, std::sync::atomic::Ordering::Relaxed);
        match result {
            Ok(_) => st
                .outbound_tls_ok
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            Err(_) => st
                .outbound_tls_fail
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        };
    }
}

fn server_name(sni: &str) -> io::Result<rustls::pki_types::ServerName<'static>> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| io_err(format!("非法 SNI {}: {}", sni, e)))
}

// ---------------- 地址编码 ----------------

pub fn encode_socks_addr(buf: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    if let Some(domain) = &target.domain {
        // 长度字节只有 8 位：超长域名必须拒绝，不能截断长度却写入全部字节（协议流会错位）。
        if domain.len() > 255 {
            return Err(io_err("域名超过 255 字节，无法编码"));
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
    buf.extend_from_slice(&(target.port).to_be_bytes());
    Ok(())
}

/// VLESS 地址类型：1=IPv4, 2=域名, 3=IPv6
pub fn encode_vless_addr(buf: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    // VLESS 规范与 SOCKS5 不同：端口写在地址类型/地址之前（port-then-address）。
    buf.extend_from_slice(&(target.port).to_be_bytes());
    if let Some(domain) = &target.domain {
        if domain.len() > 255 {
            return Err(io_err("域名超过 255 字节，无法编码"));
        }
        buf.push(0x02);
        // VLESS 域名长度是 1 字节（与 SOCKS5 一致），不是 2 字节。
        buf.push(domain.len() as u8);
        buf.extend_from_slice(domain.as_bytes());
    } else {
        match target.ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x03);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
    Ok(())
}

/// 解析 SOCKS5 地址（ATYP + ADDR + PORT），返回域名/IP、端口与负载起始偏移。
pub fn parse_socks_addr_bytes(
    buf: &[u8],
    offset: usize,
) -> io::Result<(Option<String>, IpAddr, u16, usize)> {
    let mut i = offset;
    let atyp = *buf.get(i).ok_or_else(|| io_err("地址长度不足"))?;
    i += 1;
    let (domain, ip) = match atyp {
        0x01 => {
            let b = buf
                .get(i..i + 4)
                .ok_or_else(|| io_err("IPv4 地址长度不足"))?;
            i += 4;
            (
                None,
                IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            )
        }
        0x03 => {
            let len = *buf.get(i).ok_or_else(|| io_err("域名长度不足"))? as usize;
            i += 1;
            let b = buf.get(i..i + len).ok_or_else(|| io_err("域名长度不足"))?;
            i += len;
            let d = String::from_utf8_lossy(b).to_string();
            if d.is_empty() {
                return Err(io_err("空域名"));
            }
            (Some(d), IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        }
        0x04 => {
            let b = buf
                .get(i..i + 16)
                .ok_or_else(|| io_err("IPv6 地址长度不足"))?;
            i += 16;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(b);
            (None, IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        other => return Err(io_err(format!("未知地址类型: {}", other))),
    };
    let port_bytes = buf.get(i..i + 2).ok_or_else(|| io_err("端口长度不足"))?;
    i += 2;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    Ok((domain, ip, port, i))
}

pub fn display_target(t: &Target) -> String {
    match &t.domain {
        Some(d) => format!("{}:{}", d, t.port),
        None => format!("{}:{}", t.ip, t.port),
    }
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    unsafe fn get_sockopt_int(
        fd: std::os::fd::RawFd,
        level: libc::c_int,
        name: libc::c_int,
    ) -> libc::c_int {
        let mut v: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = libc::getsockopt(
            fd,
            level,
            name,
            &mut v as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        );
        assert_eq!(rc, 0, "getsockopt {} 失败", name);
        v
    }

    #[tokio::test]
    async fn tune_tcp_options_are_actually_applied() {
        // 只断言常量不够：setsockopt 的指针参数写错会静默失败，
        // 必须用 getsockopt 回读，确认内核真的收下了。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        tune_tcp(&client);
        let fd = client.as_raw_fd();
        unsafe {
            assert_eq!(get_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
            assert_eq!(
                get_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
                UPSTREAM_KEEPALIVE_IDLE_SECS
            );
            assert_eq!(
                get_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
                UPSTREAM_KEEPALIVE_INTVL_SECS
            );
            assert_eq!(
                get_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
                UPSTREAM_KEEPALIVE_PROBES
            );
            assert_eq!(
                get_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
                UPSTREAM_USER_TIMEOUT_MS
            );
        }
        drop(listener);
    }

    #[test]
    fn upstream_keepalive_beats_nat_expiry() {
        // 运营商 NAT 空闲映射 3~5 分钟就没了：探测必须明显早于它。
        assert!(UPSTREAM_KEEPALIVE_IDLE_SECS <= 60);
        assert!(UPSTREAM_KEEPALIVE_INTVL_SECS <= 30);
        assert!(UPSTREAM_KEEPALIVE_PROBES >= 3);
        // 判死不能拖回默认 TCP 的 15 分钟：手机切网后中继必须尽快释放。
        assert!(UPSTREAM_USER_TIMEOUT_MS <= 180_000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unroutable_destinations_fail_without_dialing() {
        // 诊断里 0.0.0.1:xxxxx 每小时一次、每次白等 2 秒单拨超时。
        assert!(is_unroutable("0.0.0.1".parse().unwrap()));
        assert!(is_unroutable("0.0.0.0".parse().unwrap()));
        assert!(is_unroutable("255.255.255.255".parse().unwrap()));
        assert!(is_unroutable("240.0.0.1".parse().unwrap()));
        assert!(is_unroutable("224.0.0.1".parse().unwrap()));
        assert!(is_unroutable("::".parse().unwrap()));
        // 正常目的地址、回环、内网地址都不能被误伤。
        assert!(!is_unroutable("127.0.0.1".parse().unwrap()));
        assert!(!is_unroutable("10.10.10.1".parse().unwrap()));
        assert!(!is_unroutable("202.102.213.68".parse().unwrap()));
        assert!(!is_unroutable("::1".parse().unwrap()));
        assert!(!is_unroutable("2408:8720:1:c01:8000::10f".parse().unwrap()));
    }

    #[tokio::test]
    async fn late_candidate_is_dialed_after_first_batch_fails() {
        // 真实 IPv4 首拨失败后，晚到的 IPv6（这里用本地监听模拟）必须立即补拨，
        // 不能因为首批结果为空就立刻报错。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let late = async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            vec![live]
        };
        let started = std::time::Instant::now();
        let sock = connect_with_late(
            &[closed],
            false,
            late,
            deadline,
            CandidatePolicy::default(),
        )
        .await
        .expect("晚到候选应补拨成功");
        assert_eq!(sock.peer_addr().unwrap(), live);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "晚到候选不该等首批完整超时"
        );
    }

    #[test]
    fn candidate_policy_is_shared_by_fake_ip_and_mitm_paths() {
        let direct: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let proxied: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let cooled: SocketAddr = "93.184.216.35:443".parse().unwrap();
        let allow = Arc::new(move |ip: IpAddr| ip == direct.ip() || ip == cooled.ip());
        let policy = CandidatePolicy::new(Some(allow), vec![cooled.ip()]);
        // Fake-IP 还原后的候选与 MITM 拨号共用同一份检查：
        // 命中 IP-CIDR→PROXY 的地址被剔除，冷却地址被跳过。
        assert_eq!(policy.retain(vec![direct, proxied, cooled]), vec![direct]);
    }

    #[test]
    fn merged_dial_failure_keeps_every_attempt_and_error_kind() {
        let a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let b: SocketAddr = "2.2.2.2:443".parse().unwrap();
        let first = DialFailure::new(
            DialStage::Connect,
            vec![DialAttempt {
                addr: a,
                outcome: AttemptOutcome::TimedOut,
            }],
            "首个地址超时",
            io::ErrorKind::TimedOut,
        )
        .into_io();
        let later = DialFailure::new(
            DialStage::Connect,
            vec![DialAttempt {
                addr: b,
                outcome: AttemptOutcome::Refused,
            }],
            "备用地址拒绝",
            io::ErrorKind::ConnectionRefused,
        )
        .into_io();
        let merged = merge_dial_errors(first, later);
        let failure = DialFailure::of(&merged).expect("结构化归因不能丢");
        assert_eq!(failure.stage, DialStage::Connect);
        assert_eq!(failure.attempts.len(), 2);
        assert_eq!(failure.attempts[0].addr, a);
        assert_eq!(failure.attempts[1].addr, b);
        // io::ErrorKind 仍保留首个失败，旧调用方的判断继续成立。
        assert_eq!(merged.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn connect_any_rejects_unroutable_candidates_immediately() {
        let started = std::time::Instant::now();
        let err = connect_any(&[SocketAddr::from(([0, 0, 0, 1], 13861))])
            .await
            .expect_err("0.0.0.1 必须直接失败");
        assert!(err.to_string().contains("不可路由"), "错误文案: {}", err);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(50),
            "不可路由地址不该等到拨号超时"
        );
    }

    #[test]
    fn probe_classifies_tls_and_timeouts_apart_from_refused() {
        // TLS/证书失败必须落到 Tls，不能混成 Connect，否则「节点证书错」和
        // 「端口没人听」在测速列表里长得一模一样。
        assert_eq!(
            classify_proxy_err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer certificate: UnknownIssuer"
            ))
            .kind,
            ProbeFail::Tls,
        );
        assert_eq!(
            classify_proxy_err(io::Error::new(io::ErrorKind::InvalidData, "TLS 握手失败")).kind,
            ProbeFail::Tls,
        );
        assert_eq!(
            classify_proxy_err(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation timed out"
            ))
            .kind,
            ProbeFail::Timeout,
        );
        assert_eq!(
            classify_proxy_err(io::Error::new(io::ErrorKind::TimedOut, "代理连接超时")).kind,
            ProbeFail::Timeout,
        );
        assert_eq!(
            classify_proxy_err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "Connection refused"
            ))
            .kind,
            ProbeFail::Connect,
        );
    }

    #[test]
    fn probe_status_skips_early_hints() {
        let bytes = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(probe_status_from_headers(bytes).unwrap(), Some(204));
        let partial = b"HTTP/1.1 103 Early Hints\r\n\r\n";
        assert_eq!(probe_status_from_headers(partial).unwrap(), None);
    }

    #[test]
    fn probe_host_keeps_non_default_port_in_host_header() {
        assert_eq!(
            probe_host_header("example.com", "example.com", None, 8080, false),
            "example.com:8080"
        );
        assert_eq!(
            probe_host_header("example.com", "example.com", None, 443, true),
            "example.com"
        );
        assert_eq!(
            probe_host_header("[::1]", "::1", Some("::1".parse().unwrap()), 8080, false),
            "[::1]:8080"
        );
    }

    #[test]
    fn probe_host_strips_ipv6_brackets_for_dialing() {
        // host_str() 返回 `[addr]`：直接 parse 会失败并留下 0.0.0.0 占位，
        // TLS 也会收到带方括号的 ServerName。只有 HTTP Host 头保留方括号。
        let u = url::Url::parse("https://[2606:4700:4700::1111]:443/").unwrap();
        let (host, header, ip) = probe_host(&u).expect("IPv6 字面量必须能解析");
        assert_eq!(host, "2606:4700:4700::1111");
        assert_eq!(header, "[2606:4700:4700::1111]");
        assert_eq!(ip, Some("2606:4700:4700::1111".parse().unwrap()));

        let u = url::Url::parse("https://1.1.1.1/").unwrap();
        let (host, header, ip) = probe_host(&u).unwrap();
        assert_eq!(host, "1.1.1.1");
        assert_eq!(header, "1.1.1.1");
        assert_eq!(ip, Some("1.1.1.1".parse().unwrap()));

        let u = url::Url::parse("https://ads.example.com/").unwrap();
        let (host, header, ip) = probe_host(&u).unwrap();
        assert_eq!(host, "ads.example.com");
        assert_eq!(header, "ads.example.com");
        assert!(ip.is_none());
    }

    #[test]
    fn order_candidates_respects_prefer_ipv6() {
        let v4: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let v6: SocketAddr = "[2606:4700::1111]:443".parse().unwrap();
        let addrs = [v6, v4];
        assert_eq!(order_candidates(&addrs, false)[0], v4, "默认 v4 优先");
        assert_eq!(
            order_candidates(&addrs, true)[0],
            v6,
            "prefer-ipv6 时 v6 优先"
        );
        let same = [v4, "8.8.8.8:443".parse().unwrap()];
        assert_eq!(order_candidates(&same, true), same.to_vec(), "同族保持原序");
    }

    #[test]
    fn canceled_waiter_is_removed_from_shared_probe_table() {
        let key = format!("cancel-{}", std::process::id());
        let (tx, _rx) = tokio::sync::watch::channel(None);
        let slot = std::sync::Arc::new(ProbeSlot {
            tx,
            waiters: AtomicUsize::new(1),
            abort: std::sync::Mutex::new(None),
        });
        probe_shared()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.clone(), slot.clone());
        drop(ProbeWaiter {
            key: key.clone(),
            slot,
        });
        assert!(
            !probe_shared()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&key),
            "取消路径必须释放等待者并清掉空结果条目"
        );
    }

    #[test]
    fn order_candidates_interleaves_families() {
        // 首选族有多个地址时，前两名必须覆盖两族——否则另一族永远进不了竞速。
        let v4a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let v4b: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let v6a: SocketAddr = "[2606:4700::1111]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:4860::8888]:443".parse().unwrap();
        let got = order_candidates(&[v4a, v4b, v6a, v6b], false);
        assert_eq!(got, vec![v4a, v6a, v4b, v6b]);
        let got = order_candidates(&[v4a, v4b, v6a, v6b], true);
        assert_eq!(got, vec![v6a, v4a, v6b, v4b]);
        // 只有一族时退化为原序。
        let got = order_candidates(&[v4a, v4b], false);
        assert_eq!(got, vec![v4a, v4b]);
    }

    #[test]
    fn fallback_candidates_skip_failed_and_unroutable() {
        let failed: IpAddr = "221.231.92.65".parse().unwrap();
        let good: SocketAddr = "221.231.92.66:443".parse().unwrap();
        let addrs = vec![
            SocketAddr::new(failed, 443),
            good,
            "0.0.0.1:443".parse().unwrap(),
            good,
        ];
        assert_eq!(fallback_candidates(&addrs, failed), vec![good]);
    }

    #[test]
    fn fallback_candidates_rechecks_rule_decision() {
        let failed: IpAddr = "221.231.92.65".parse().unwrap();
        let direct: SocketAddr = "221.231.92.66:443".parse().unwrap();
        let proxied: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let addrs = vec![SocketAddr::new(failed, 443), direct, proxied];
        // 模拟第二个地址命中 IP-CIDR→PROXY：复判过滤器必须把它剔掉，
        // 不能因为同域名首个地址是 DIRECT 就跟着直连。
        let allow = Arc::new(move |ip: IpAddr| ip == direct.ip());
        let policy = CandidatePolicy::new(Some(allow), Vec::new());
        assert_eq!(
            fallback_candidates_filtered(&addrs, failed, &policy),
            vec![direct]
        );
    }
}
