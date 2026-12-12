use crate::config::DnsConfig;
use crate::dns_log;
use crate::engine::FilterEngine;
use crate::logging;
use crate::stats::{FallbackReason, Stats};
use base64::Engine as _;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::rdata::{A, AAAA, CNAME, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use once_cell::sync::Lazy;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// ANY 拆分时每个子查询单独记录「是否被拦截 / 首个命中身份」。
/// 子查询仍走全部过滤路径并记内部统计，但客户端级的 dns_blocked /
/// 命中历史必须由外层按合并后的最终结果记一次，避免 A、AAAA 各记一次。
#[derive(Default)]
struct QueryBlockAccounting {
    blocked: AtomicBool,
    hit: Mutex<Option<(crate::hits::RuleIdentity, String)>>,
}

#[derive(Clone)]
struct CacheEntry {
    bytes: Vec<u8>,
    /// 预解析结果：命中时免去每次全量解析 DNS 报文。
    msg: Option<Message>,
    expire: Instant,
    created: Instant,
    hits: u32,
    orig_ttl: u32,
    /// 最近使用序号：命中 O(1) 更新，淘汰时低频扫描最小值（真 LRU 语义）。
    last_use: u64,
}

/// RFC 2308 否定缓存 TTL：取 SOA 记录自身 TTL 与 SOA MINIMUM 的较小值。
fn negative_ttl(msg: &Message) -> Option<u32> {
    msg.name_servers().iter().find_map(|r| match r.data() {
        Some(RData::SOA(s)) => Some(r.ttl().min(s.minimum())),
        _ => None,
    })
}

/// 直连真实解析的分族缓存键：A/AAAA 各自独立过期，一族可用不必等另一族。
fn real_cache_key(domain: &str, qtype: RecordType) -> String {
    format!("{}|{}", domain, u16::from(qtype))
}

/// 缓存键：域名 + 类型 + 类别 + DO/CD 标志，避免不同查询语义复用同一应答。
/// 把整包应答外壳改成「当前请求」的：ID、RD、问题段。答案/权威/附加区原样复用。
/// 解析失败时退回只改 ID，至少不会让客户端按 ID 直接丢弃。
fn rebase_response(mut bytes: Vec<u8>, req: &Message) -> Vec<u8> {
    if let Ok(mut msg) = Message::from_vec(&bytes) {
        msg.set_id(req.id());
        msg.set_recursion_desired(req.recursion_desired());
        if let Some(q) = req.queries().first() {
            msg.queries_mut().clear();
            msg.add_query(q.clone());
        }
        if let Ok(out) = msg.to_vec() {
            return out;
        }
    }
    if bytes.len() >= 2 {
        bytes[0..2].copy_from_slice(&req.id().to_be_bytes());
    }
    bytes
}

fn cache_key(
    qname: &str,
    qtype: RecordType,
    qclass: DNSClass,
    dnssec_ok: bool,
    cd: bool,
) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        qname,
        u16::from(qtype),
        u16::from(qclass),
        u8::from(dnssec_ok),
        u8::from(cd)
    )
}

/// 同一目标文件的保存/发布串行锁：定时保存与热重载可能同时落盘，
/// 固定 `.tmp` 会让两个写者互相覆盖，甚至用已打开的句柄把正式文件写坏。
static CACHE_SAVE_LOCKS: Lazy<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static CACHE_SAVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn cache_save_lock(path: &str) -> Arc<Mutex<()>> {
    let mut locks = CACHE_SAVE_LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    locks
        .entry(path.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// 每次保存用独立临时文件，避免并发写者共用同一个 `.tmp`。
fn cache_temp_path(path: &str) -> String {
    format!(
        "{}.{}.{}.tmp",
        path,
        std::process::id(),
        CACHE_SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed),
    )
}

/// Persist only answers from the same resolver settings. Old cache files without a
/// scope are cold-started once, since their upstream cannot be inferred.
fn dns_cache_scope(cfg: &DnsConfig) -> String {
    use sha2::{Digest, Sha256};
    let settings = (
        &cfg.upstream,
        &cfg.fallback,
        &cfg.bootstrap,
        &cfg.headers,
        &cfg.policies,
        &cfg.hosts,
        cfg.race,
        cfg.block_aaaa,
        cfg.rebind_protection,
        cfg.fallback_filter,
        cfg.fallback_geo_check,
        // 跟随系统 DNS 时，上游地址可能在不同网络下完全相同（都是路由器
        // 192.168.1.1），但答案不同；只哈希地址会让新网络读回旧网络缓存。
        &cfg.cache_network,
    );
    let bytes = serde_json::to_vec(&settings).expect("DNS resolver settings are serializable");
    format!("{:x}", Sha256::digest(bytes))
}

struct Cache {
    map: HashMap<String, CacheEntry>,
    clock: u64,
    cap: usize,
    max_ttl: u32,
    /// 乐观缓存窗口：过期后仍可先应答的时长（mosdns serve-expired 同款）
    stale_window: Duration,
    refreshing: HashSet<String>,
    /// 有变化才落盘，避免每 60s 无条件写几 MB。
    dirty: bool,
    /// 变更序号：落盘期间新增的变更不能被本次成功的写盘误清 dirty。
    dirty_seq: u64,
}

impl Cache {
    fn new(cap: usize, max_ttl: u32) -> Self {
        Self {
            map: HashMap::new(),
            clock: 0,
            cap: cap.max(64),
            max_ttl,
            stale_window: Duration::from_secs(3600),
            refreshing: HashSet::new(),
            dirty: false,
            dirty_seq: 0,
        }
    }
    /// 作废单条缓存（规则变更后旧答案不再可信时使用）。
    fn remove(&mut self, key: &str) {
        if self.map.remove(key).is_some() {
            self.dirty = true;
            self.dirty_seq = self.dirty_seq.wrapping_add(1);
        }
    }

    /// 返回 (应答, 是否过期条目)。过期条目在窗口内保留，供后台刷新。
    fn get(&mut self, key: &str, id: u16) -> Option<(Vec<u8>, bool)> {
        self.get_for(key, id, None)
    }

    /// 带当前请求的命中：外壳（ID/RD/问题段）按本次查询重建。
    fn get_for(&mut self, key: &str, id: u16, req: Option<&Message>) -> Option<(Vec<u8>, bool)> {
        let now = Instant::now();
        let entry = self.map.get(key)?;
        let stale = entry.expire <= now;
        // 条目剩余有效期可能短于报文里的原始 TTL（max_ttl 截断、恢复时压过 TTL）。
        // 命中必须把应答 TTL 再压到剩余有效期，否则内核只剩 60s，客户端却按
        // 报文里的 600s 继续使用旧地址。
        let remaining = entry.expire.saturating_duration_since(now).as_secs() as u32;
        // 0/1/2 秒级短 TTL 不允许走 serve-stale，否则等于把 2 秒延长到一小时。
        if stale && (entry.orig_ttl <= 2 || now.duration_since(entry.expire) > self.stale_window) {
            // 短 TTL/超窗条目在这里被清掉，必须标脏：如果它是最后一条，
            // save_cache 仍要写空快照，否则重启会把旧地址读回来。
            self.map.remove(key);
            self.dirty = true;
            self.dirty_seq = self.dirty_seq.wrapping_add(1);
            return None;
        }
        let elapsed = now.duration_since(entry.created).as_secs() as u32;
        let bytes = entry.bytes.clone();
        let msg = entry.msg.clone();
        // 缓存命中必须递减 TTL，否则下游会一直使用过期地址。
        self.clock += 1;
        let clock = self.clock;
        if let Some(e) = self.map.get_mut(key) {
            e.hits = e.hits.saturating_add(1);
            e.last_use = clock;
        }
        if let Some(mut msg) = msg {
            msg.set_id(id);
            // RFC 1035：应答必须复制「当前这条查询」的 RD 与问题段。
            // 缓存键按规范化域名共享，大小写拼写/递归期望可能不同，
            // 原样回发上一条查询的外壳会被客户端当成不匹配。
            if let Some(req) = req {
                msg.set_recursion_desired(req.recursion_desired());
                if let Some(q) = req.queries().first() {
                    msg.queries_mut().clear();
                    msg.add_query(q.clone());
                }
            }
            // 应答、权威区、附加区都要递减：否定缓存带 SOA，SOA TTL 不减会让下游
            // 继续按原始负缓存时间判定，地址变更后仍然拿旧结果。
            let shrink = |r: &mut Record| {
                let ttl = if stale {
                    5
                } else {
                    r.ttl().saturating_sub(elapsed).min(remaining)
                };
                r.set_ttl(ttl);
            };
            for ans in msg.answers_mut() {
                shrink(ans);
            }
            for ns in msg.name_servers_mut() {
                shrink(ns);
            }
            for extra in msg.additionals_mut() {
                shrink(extra);
            }
            if let Ok(out) = msg.to_vec() {
                return Some((out, stale));
            }
        }
        let mut bytes = bytes;
        if bytes.len() >= 2 {
            bytes[0..2].copy_from_slice(&id.to_be_bytes());
        }
        Some((bytes, stale))
    }
    /// 热域预取（mosdns prefetch 同款）：命中>=3 且剩余 TTL 不足 1/5 时后台刷新。
    fn prefetch_due(&self, key: &str) -> bool {
        let Some(e) = self.map.get(key) else {
            return false;
        };
        let now = Instant::now();
        if e.expire <= now || e.hits < 3 || e.orig_ttl == 0 {
            return false;
        }
        let remaining = e.expire.duration_since(now).as_secs() as u32;
        remaining < (e.orig_ttl / 5).max(5)
    }
    fn mark_refreshing(&mut self, key: &str) -> bool {
        const MAX_BACKGROUND_REFRESHES: usize = 16;
        self.refreshing.len() < MAX_BACKGROUND_REFRESHES && self.refreshing.insert(key.to_string())
    }
    fn finish_refresh(&mut self, key: &str) {
        self.refreshing.remove(key);
    }
    fn put(&mut self, key: String, mut bytes: Vec<u8>, ttl: u32) {
        if bytes.len() < 2 {
            return;
        }
        bytes[0..2].copy_from_slice(&0u16.to_be_bytes());
        self.dirty = true;
        self.dirty_seq = self.dirty_seq.wrapping_add(1);
        let ttl = ttl.min(self.max_ttl.max(30));
        let created = Instant::now();
        let expire = created + Duration::from_secs(ttl as u64);
        let msg = Message::from_vec(&bytes).ok();
        self.clock += 1;
        let entry = CacheEntry {
            bytes,
            msg,
            expire,
            created,
            hits: 0,
            orig_ttl: ttl,
            last_use: self.clock,
        };
        if self.map.contains_key(&key) {
            self.map.insert(key, entry);
            return;
        }
        while self.map.len() >= self.cap {
            // 淘汰最久未用：扫描只发生在缓存满的低频路径，命中路径保持 O(1)。
            let victim = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_use)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.map.remove(&k);
                }
                None => break,
            }
        }
        self.map.insert(key, entry);
    }
}

struct ReverseDomain {
    domain: String,
    expires: Instant,
}

struct ReverseEntry {
    /// 同一 IP 可能被多个域名共用（典型是 CDN）。每个域名单独记过期时间：
    /// 短 TTL 的域名只让自己失效，不能把同 IP 上长 TTL 的域名映射一起冲掉。
    domains: Vec<ReverseDomain>,
}

pub struct ReverseMap {
    map: HashMap<IpAddr, ReverseEntry>,
    cap: usize,
    /// 当前允许写入的 DNS 引擎代次。热重载换实例后，旧引擎晚到的应答
    /// 不能再改这张共享表；已经交付给客户端的旧映射仍保留。
    active_generation: u64,
}

impl ReverseMap {
    pub fn new() -> Self {
        Self::new_with_cap(8192)
    }
    /// Fake-IP 反查独立于真实 IP 反查：容量必须覆盖整个分配池，
    /// 否则池里仍有效的地址会因为真实 IP 缓存写满而被整表清空。
    pub fn new_with_cap(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            cap,
            active_generation: 0,
        }
    }
    pub fn set_active_generation(&mut self, generation: u64) {
        self.active_generation = generation;
    }
    pub fn write_allowed(&self, generation: u64) -> bool {
        self.active_generation == 0 || self.active_generation == generation
    }
    pub fn insert(&mut self, ip: IpAddr, domain: &str, ttl: u32) {
        // 运行时最短保留 5 秒，避免短 TTL 域名在连接建立前就丢失映射。
        self.insert_with_floor(ip, domain, ttl, 5);
    }
    /// 真实 DNS 应答专用：按地址记录与 CNAME 链的最短 TTL 精确过期，
    /// 不再把 1 秒 TTL 抬到 60 秒，否则 DNS 已过期的新 UDP 流仍套旧域名规则。
    pub fn insert_exact(&mut self, ip: IpAddr, domain: &str, ttl: u32) {
        if ttl == 0 {
            return;
        }
        self.insert_with_floor(ip, domain, ttl, 1);
    }
    /// 缓存恢复专用：沿用条目剩余有效期，不套运行时 5 秒下限。
    pub fn insert_restored(&mut self, ip: IpAddr, domain: &str, ttl: u32) {
        self.insert_with_floor(ip, domain, ttl, 1);
    }
    /// 热重载：把旧引擎里尚未过期的 IP→域名映射带入新引擎。
    /// 每个域名单独保留剩余有效期，不能用一个字段覆盖整条 IP 记录。
    pub fn inherit_unexpired(&mut self, other: &ReverseMap) {
        let now = Instant::now();
        for (ip, e) in &other.map {
            for d in &e.domains {
                if d.expires <= now {
                    continue;
                }
                self.merge_domain(*ip, &d.domain, d.expires);
            }
        }
    }
    fn merge_domain(&mut self, ip: IpAddr, domain: &str, expires: Instant) {
        if let Some(existing) = self.map.get_mut(&ip) {
            existing.domains.retain(|d| d.expires > Instant::now());
            if let Some(d) = existing
                .domains
                .iter_mut()
                .find(|d| d.domain.eq_ignore_ascii_case(domain))
            {
                if expires > d.expires {
                    d.expires = expires;
                }
                return;
            }
            existing.domains.push(ReverseDomain {
                domain: domain.to_string(),
                expires,
            });
            return;
        }
        self.map.insert(
            ip,
            ReverseEntry {
                domains: vec![ReverseDomain {
                    domain: domain.to_string(),
                    expires,
                }],
            },
        );
    }
    fn insert_with_floor(&mut self, ip: IpAddr, domain: &str, ttl: u32, floor: u32) {
        if self.cap == 0 {
            return;
        }
        let now = Instant::now();
        // 只有新 IP 才需要腾位置；同一 IP 续期不能因为表满而被误删。
        if !self.map.contains_key(&ip) && self.map.len() >= self.cap {
            self.map.retain(|_, e| {
                e.domains.retain(|d| d.expires > now);
                !e.domains.is_empty()
            });
            // 逐项回收最接近过期的地址，绝不再整表清空：旧映射仍可能
            // 被客户端缓存使用，清空会让新 UDP 流查不到域名。
            while self.map.len() >= self.cap {
                let victim = self
                    .map
                    .iter()
                    .filter_map(|(candidate, e)| {
                        e.domains
                            .iter()
                            .map(|d| d.expires)
                            .min()
                            .map(|expires| (*candidate, expires))
                    })
                    .min_by_key(|(_, expires)| *expires)
                    .map(|(candidate, _)| candidate);
                match victim {
                    Some(candidate) => {
                        self.map.remove(&candidate);
                    }
                    None => break,
                }
            }
        }
        let expires = now + Duration::from_secs(ttl.max(floor) as u64);
        self.merge_domain(ip, domain, expires);
    }
    fn valid_domains(&self, ip: IpAddr) -> Vec<&ReverseDomain> {
        let Some(e) = self.map.get(&ip) else {
            return Vec::new();
        };
        let now = Instant::now();
        e.domains.iter().filter(|d| d.expires > now).collect()
    }
    /// Fake-IP 淘汰时同步删除反查：地址已经可能被重新分配给别的域名，
    /// 旧映射留着会把新连接套到旧域名的规则上。
    pub fn remove_ip(&mut self, ip: IpAddr) {
        self.map.remove(&ip);
    }
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        // 多域名共享时返回最近仍有效的一条，供非破坏性归因使用。
        self.valid_domains(ip).last().map(|d| d.domain.clone())
    }
    /// 只在反向映射唯一时返回；QUIC 443 丢包等破坏性策略使用。
    pub fn lookup_confident(&self, ip: IpAddr) -> Option<String> {
        let valid = self.valid_domains(ip);
        if valid.len() == 1 {
            Some(valid[0].domain.clone())
        } else {
            None
        }
    }
}

const FAKE_POOL_CAP: usize = 65_536;
const FAKE_SAVE_LIMIT: usize = 8_192;
const FAKE_TTL: u32 = 60;
const FAKE_V4_FIRST: u32 = 0xC6120001;
const FAKE_V4_LAST: u32 = 0xC613FFFE;
const FAKE_V4_COUNT: usize = (FAKE_V4_LAST - FAKE_V4_FIRST + 1) as usize;
const FAKE_V6_COUNT: usize = 0xFFFE;

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
struct FakeIpEntry {
    ip: IpAddr,
    /// 最近一次应答时间（Unix 秒）。重复查询会刷新，保存时按它优先保留
    /// 仍在 TTL 内的热门域名，而不是只看首次分配顺序。
    last_seen: u64,
    ttl: u32,
}

struct FakeIpPool {
    by_domain: HashMap<String, FakeIpEntry>,
    /// 分配顺序，池满时淘汰最老一条（原来整表清空会让存量 Fake-IP 指向错的域名）。
    order: VecDeque<String>,
    next4: u32,
    next6: u64,
    /// 按地址族记录真实占用，游标回卷后跳过仍有效的地址，避免把同一个
    /// Fake-IP 再发给第二个域名。
    used4: HashSet<u32>,
    used6: HashSet<u16>,
    dirty: bool,
}

impl FakeIpPool {
    fn new() -> Self {
        Self {
            by_domain: HashMap::new(),
            order: VecDeque::new(),
            next4: FAKE_V4_FIRST, // 198.18.0.1，Clash 常用 Fake-IP 段
            next6: 1,
            used4: HashSet::new(),
            used6: HashSet::new(),
            dirty: false,
        }
    }

    fn restore_entry(&mut self, key: &str, ip: IpAddr, last_seen: u64, ttl: u32) {
        if key.is_empty() || !key.contains('|') || self.by_domain.contains_key(key) {
            return;
        }
        if self.by_domain.len() >= FAKE_POOL_CAP {
            return;
        }
        // 快照可能被外部改坏：key 的地址族必须与 IP 一致，IP 必须落在
        // Fake-IP 段内，否则恢复后会把这个地址当成可反查的 Fake-IP。
        let valid = match ip {
            IpAddr::V4(v4) => {
                key.starts_with("4|") && (FAKE_V4_FIRST..=FAKE_V4_LAST).contains(&u32::from(v4))
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                key.starts_with("6|")
                    && seg[..7] == [0xfc00, 1, 0, 1, 0, 0, 0]
                    && (1..=0xFFFE).contains(&seg[7])
            }
        };
        if !valid {
            return;
        }
        let duplicate = match ip {
            IpAddr::V4(v4) => self.used4.contains(&u32::from(v4)),
            IpAddr::V6(v6) => self.used6.contains(&v6.segments()[7]),
        };
        if duplicate {
            return;
        }
        match ip {
            IpAddr::V4(v4) => {
                self.used4.insert(u32::from(v4));
            }
            IpAddr::V6(v6) => {
                self.used6.insert(v6.segments()[7]);
            }
        }
        self.by_domain.insert(
            key.to_string(),
            FakeIpEntry {
                ip,
                last_seen,
                ttl: ttl.max(1),
            },
        );
        self.order.push_back(key.to_string());
    }

    /// 从分配顺序里淘汰一条；`family` 限定地址族，`None` 表示任意。
    /// 返回被释放的地址，调用方必须同步删除它的 IP→域名反查。
    fn evict_one(&mut self, family: Option<bool>) -> Option<IpAddr> {
        loop {
            let pos = self.order.iter().position(|key| match family {
                Some(v4) => key.starts_with(if v4 { "4|" } else { "6|" }),
                None => true,
            })?;
            let key = self.order.remove(pos)?;
            let Some(entry) = self.by_domain.remove(&key) else {
                continue;
            };
            match entry.ip {
                IpAddr::V4(v4) => {
                    self.used4.remove(&u32::from(v4));
                }
                IpAddr::V6(v6) => {
                    self.used6.remove(&v6.segments()[7]);
                }
            }
            return Some(entry.ip);
        }
    }

    /// 返回 `(分配的地址, 被淘汰的旧地址列表)`。淘汰必须让调用方同步删掉
    /// IP→域名反查，否则池里已经换给新域名，连接层却仍按旧域名选路。
    fn allocate(&mut self, domain: &str, qtype: RecordType, ttl: u32) -> (IpAddr, Vec<IpAddr>) {
        let v4 = qtype == RecordType::A;
        let key = format!("{}|{}", if v4 { "4" } else { "6" }, domain);
        let now = unix_secs();
        if let Some(entry) = self.by_domain.get_mut(&key) {
            // 续发同一地址：刷新应答时间和 TTL，保存时才能优先保留热门域名。
            entry.last_seen = now;
            entry.ttl = ttl.max(1);
            self.dirty = true;
            return (entry.ip, Vec::new());
        }
        let mut evicted = Vec::new();
        // 池满后按分配顺序淘汰最老一条，保留其余映射（整表清空会误路由）。
        while self.by_domain.len() >= FAKE_POOL_CAP {
            match self.evict_one(None) {
                Some(ip) => evicted.push(ip),
                None => break,
            }
        }
        // 地址族耗尽而池里还有另一族的条目时，只按本族回收规则淘汰本族。
        if (v4 && self.used4.len() >= FAKE_V4_COUNT) || (!v4 && self.used6.len() >= FAKE_V6_COUNT) {
            if let Some(ip) = self.evict_one(Some(v4)) {
                evicted.push(ip);
            }
        }
        let ip = if v4 {
            loop {
                let ip = self.next4;
                self.next4 = if self.next4 >= FAKE_V4_LAST {
                    FAKE_V4_FIRST
                } else {
                    self.next4 + 1
                };
                if !self.used4.contains(&ip) {
                    break IpAddr::V4(Ipv4Addr::from(ip));
                }
            }
        } else {
            loop {
                let n = self.next6 as u16;
                self.next6 = if self.next6 >= 0xFFFE {
                    1
                } else {
                    self.next6 + 1
                };
                if !self.used6.contains(&n) {
                    break IpAddr::V6(Ipv6Addr::new(0xfc00, 1, 0, 1, 0, 0, 0, n));
                }
            }
        };
        match ip {
            IpAddr::V4(v4) => {
                self.used4.insert(u32::from(v4));
            }
            IpAddr::V6(v6) => {
                self.used6.insert(v6.segments()[7]);
            }
        }
        self.dirty = true;
        self.order.push_back(key.clone());
        self.by_domain.insert(
            key,
            FakeIpEntry {
                ip,
                last_seen: now,
                ttl: ttl.max(1),
            },
        );
        (ip, evicted)
    }

    /// 仍在 TTL 内的 Fake-IP 映射（含剩余 TTL）。重启恢复时反查表要和池
    /// 一起恢复，否则客户端缓存里的 198.18.x.x 在首次 UDP 连接时找不到域名。
    fn entries(&self) -> Vec<(IpAddr, String, u32)> {
        let now = unix_secs();
        self.by_domain
            .iter()
            .filter_map(|(key, entry)| {
                let (_, domain) = key.split_once('|')?;
                let expires = entry.last_seen.saturating_add(entry.ttl as u64);
                let remaining = expires.saturating_sub(now);
                if remaining == 0 {
                    return None;
                }
                Some((
                    entry.ip,
                    domain.to_string(),
                    remaining.min(u32::MAX as u64) as u32,
                ))
            })
            .collect()
    }

    /// mihomo/sing-box cache_file 同款：Fake-IP 映射落盘，重启后连接层仍能反查域名。
    fn save(&mut self, path: &str) {
        let lock = cache_save_lock(path);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        if !self.dirty {
            return;
        }
        let now = unix_secs();
        // 只保存最近 8192 条，避免长期运行后文件涨到几 MB、每 60s 写盘耗电。
        // 仍在 TTL 内的条目优先，其次按最近应答时间排序：只按首次分配顺序
        // 会把刚续发过的热门域名挤掉。
        let mut all: Vec<(&String, &FakeIpEntry)> = self.by_domain.iter().collect();
        all.sort_by(|a, b| {
            let a_live = a.1.last_seen.saturating_add(a.1.ttl as u64) > now;
            let b_live = b.1.last_seen.saturating_add(b.1.ttl as u64) > now;
            b_live.cmp(&a_live).then(b.1.last_seen.cmp(&a.1.last_seen))
        });
        let chosen: Vec<(&String, &FakeIpEntry)> = all.into_iter().take(FAKE_SAVE_LIMIT).collect();
        let mut saved = serde_json::Map::new();
        let mut detailed = Vec::with_capacity(chosen.len());
        for (key, entry) in chosen {
            saved.insert(key.clone(), serde_json::Value::String(entry.ip.to_string()));
            detailed.push(serde_json::json!({
                "key": key,
                "ip": entry.ip.to_string(),
                "last_seen": entry.last_seen,
                "ttl": entry.ttl,
            }));
        }
        let json = serde_json::json!({
            "by_domain": saved,
            "entries": detailed,
            "next4": self.next4,
            "next6": self.next6,
        });
        let tmp = cache_temp_path(path);
        let result =
            std::fs::write(&tmp, json.to_string()).and_then(|_| std::fs::rename(&tmp, path));
        match result {
            Ok(()) => self.dirty = false,
            Err(e) => {
                // 失败必须保留 dirty，下一轮保存继续重试；临时文件清掉，
                // 避免目录恢复后留下永远不生效的 .tmp。
                let _ = std::fs::remove_file(&tmp);
                logging::warn("dns", format!("Fake-IP 快照保存失败 {}: {}", path, e));
            }
        }
    }

    fn load(&mut self, path: &str) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            return;
        };
        let now = unix_secs();
        if let Some(entries) = v.get("entries").and_then(|e| e.as_array()) {
            for item in entries {
                let (Some(key), Some(ip)) = (
                    item.get("key").and_then(|k| k.as_str()),
                    item.get("ip")
                        .and_then(|i| i.as_str())
                        .and_then(|i| i.parse::<IpAddr>().ok()),
                ) else {
                    continue;
                };
                let last_seen = item
                    .get("last_seen")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(now);
                let ttl = item
                    .get("ttl")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(60)
                    .min(u32::MAX as u64) as u32;
                self.restore_entry(key, ip, last_seen, ttl);
            }
        } else if let Some(map) = v.get("by_domain").and_then(|m| m.as_object()) {
            // 4.8.5 及更早只存了 key→ip，没有应答时间：按当前时间恢复，
            // 保证升级后第一次启动不会把已有 Fake-IP 全部当成过期。
            for (k, val) in map {
                if let Some(ip) = val.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                    self.restore_entry(k, ip, now, FAKE_TTL);
                }
            }
        }
        if let Some(n) = v.get("next4").and_then(|n| n.as_u64()) {
            let n = n as u32;
            self.next4 = if (FAKE_V4_FIRST..=FAKE_V4_LAST).contains(&n) {
                n
            } else {
                FAKE_V4_FIRST
            };
        }
        if let Some(n) = v.get("next6").and_then(|n| n.as_u64()) {
            self.next6 = if (1..=0xFFFE).contains(&n) { n } else { 1 };
        }
        self.dirty = false;
    }
}

#[derive(Clone)]
enum UpstreamKind {
    Doh(reqwest::Client, String, HeaderMap),
    Dot(String, u16),
    Udp(String, u16),
}

const HOST_TTL: u32 = 60;

/// `[Host]` 一条配置的已解析形态。`*.domain` 只是匹配修饰，不改变这四类语义。
#[derive(Clone)]
enum HostEntry {
    /// 直接 IP：A/AAAA 本地构造应答，仍受 AAAA 过滤约束，不进 Fake-IP。
    Ip(Vec<IpAddr>),
    /// CNAME 别名：原 qname 改写为别名走上游，应答补 CNAME 链，不进 Fake-IP。
    Alias(String),
    /// server 指定上游：只在 query_upstream 按域名替换主上游，其余链路不动。
    Server(UpstreamKind),
}

#[derive(Clone, Default)]
struct HostMap {
    exact: HashMap<String, HostEntry>,
    /// (去掉 `*.` 的域名, 值)；按最长后缀匹配。
    wildcard: Vec<(String, HostEntry)>,
    /// D0：normalized key → 归因身份（exact 与 wildcard 共用一张表）。
    meta: HashMap<String, crate::hits::RuleMeta>,
    /// 解析期拒绝的条目，启动/热重载时写日志，不静默失效。
    rejected: Vec<String>,
}

impl HostMap {
    fn from_config(
        cfg: &DnsConfig,
        primary: Option<&UpstreamKind>,
        fallback: Option<&UpstreamKind>,
    ) -> Self {
        let mut map = HostMap::default();
        for m in &cfg.host_meta {
            if !m.key.trim().is_empty() {
                map.meta.insert(
                    m.key.trim().trim_end_matches('.').to_ascii_lowercase(),
                    m.clone(),
                );
            }
        }
        let mut allowed: HashSet<&'static str> = HashSet::new();
        if let Some(upstream) = primary {
            allowed.insert(upstream_protocol(upstream));
        }
        if let Some(f) = fallback {
            allowed.insert(upstream_protocol(f));
        }
        for (raw_key, raw_value) in &cfg.hosts {
            let key = raw_key.trim().trim_end_matches('.').to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let (name, wildcard) = if let Some(base) = key.strip_prefix("*.") {
                (base.trim_end_matches('.').to_string(), true)
            } else {
                (key.clone(), false)
            };
            if name.is_empty() || !valid_host_name(&name) {
                map.rejected
                    .push(format!("{} = {}（域名无效）", raw_key, raw_value));
                continue;
            }
            match parse_host_value(raw_value, cfg, &allowed) {
                Ok(entry) => {
                    if wildcard {
                        map.wildcard.push((name, entry));
                    } else {
                        map.exact.insert(name, entry);
                    }
                }
                Err(reason) => map
                    .rejected
                    .push(format!("{} = {}（{}）", raw_key, raw_value, reason)),
            }
        }
        // 最长后缀优先；同一后缀重复时先配置者优先（BTreeMap 已保证 key 唯一）。
        map.wildcard.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        map
    }

    fn lookup(&self, host: &str) -> Option<(&HostEntry, Option<&crate::hits::RuleMeta>)> {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return None;
        }
        if let Some(e) = self.exact.get(&h) {
            return Some((e, self.meta.get(&h)));
        }
        self.wildcard.iter().find_map(|(base, entry)| {
            // *.example.com 只匹配子域，不匹配 apex；避免把用户没写的根域一起覆盖。
            if h.len() > base.len()
                && h.ends_with(base)
                && h.as_bytes().get(h.len() - base.len() - 1) == Some(&b'.')
            {
                Some((entry, self.meta.get(base)))
            } else {
                None
            }
        })
    }
}

fn upstream_protocol(kind: &UpstreamKind) -> &'static str {
    match kind {
        UpstreamKind::Doh(_, url, _) if url.starts_with("https://") => "https",
        UpstreamKind::Doh(_, _, _) => "http",
        UpstreamKind::Dot(_, _) => "tls",
        UpstreamKind::Udp(_, _) => "udp",
    }
}

fn valid_host_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.contains('*') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn parse_host_value(
    raw: &str,
    cfg: &DnsConfig,
    allowed: &HashSet<&'static str>,
) -> Result<HostEntry, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("值为空".into());
    }
    if let Some(rest) = value.strip_prefix("server:") {
        let server = rest.trim();
        if server.is_empty() {
            return Err("server 后缺少上游".into());
        }
        if server.eq_ignore_ascii_case("system") {
            return Err("server:system 在 TUN 下语义不成立".into());
        }
        if server.starts_with("http://") {
            return Err("DoH 只接受 https://".into());
        }
        let protocol = if server.starts_with("https://") {
            "https"
        } else if server.starts_with("tls://") || server.starts_with("dot://") {
            "tls"
        } else if server.starts_with("udp://") || !server.contains("://") {
            "udp"
        } else {
            return Err("仅支持 udp://、tls://、https://".into());
        };
        if !allowed.contains(protocol) {
            return Err(format!("当前上游链没有 {} 客户端", protocol));
        }
        let kind = build_upstream(cfg, server, false)
            .ok_or_else(|| "上游地址无法解析".to_string())?;
        // 协议门已按上游链校验；这里只保留已存在的 UpstreamKind 变体，
        // 不为 Host 单独新建一套传输实现。
        return Ok(HostEntry::Server(kind));
    }
    let parts: Vec<&str> = value
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("值为空".into());
    }
    if parts.iter().all(|p| p.parse::<IpAddr>().is_ok()) {
        let ips: Vec<IpAddr> = parts.iter().filter_map(|p| p.parse().ok()).collect();
        if ips.is_empty() {
            return Err("IP 地址无效".into());
        }
        return Ok(HostEntry::Ip(ips));
    }
    if parts.len() != 1 {
        return Err("别名只能是一个域名，不能与 IP 混写".into());
    }
    let alias = parts[0].trim_end_matches('.');
    if alias.parse::<IpAddr>().is_ok() || !valid_host_name(alias) {
        return Err("别名域名无效".into());
    }
    Ok(HostEntry::Alias(alias.to_ascii_lowercase()))
}

pub struct DnsEngine {
    /// 引擎代次：热重载换实例时递增。回包路径用它识别「查询发起后已换代」，
    /// 避免旧规则引擎的应答和反查映射继续影响新会话。
    generation: u64,
    /// 本实例创建时实际加载的 cnip/ads/RULE-SET 等文件指纹。
    /// 热重载不能用「现在读一次旧配置、再读一次新配置」比较，否则同路径
    /// 原地替换后两边都读到新文件，会误判可复用而继续跑旧规则。
    loaded_rule_stamp: u64,
    filter: std::sync::RwLock<Arc<FilterEngine>>,
    pub stats: Arc<Stats>,
    /// IP→域名映射跨引擎共享：它记录的是已观测到的 DNS 事实，不是策略结论。
    /// 热重载后旧查询晚到的映射仍应被新连接看到，再由新规则重新判定。
    pub reverse: Arc<Mutex<ReverseMap>>,
    /// Fake-IP 专用反查表，与真实 IP 反查彻底拆开：Fake-IP 池可容纳 65536 条，
    /// 混在 8192 条真实 IP 缓存里会在第 8193 条时把仍有效的映射整表清空。
    fake_reverse: Arc<Mutex<ReverseMap>>,
    cache: Mutex<Cache>,
    primary: Vec<UpstreamKind>,
    /// [DNS] 按域名策略：(后缀, ".后缀", 上游列表)，按后缀长度降序，最长命中优先。
    policies: Vec<(String, String, Vec<UpstreamKind>)>,
    hijack: bool,
    prefer_ipv6: bool,
    /// 主/备上游均支持有序多地址，前一个失败后尝试下一个。
    fallback: Vec<UpstreamKind>,
    block_mode: String,
    block_enabled: bool,
    fake_enabled: bool,
    /// 热重载前后共用同一份分配池，旧引擎已经发出的地址不能被新引擎重发。
    fake_pool: Arc<Mutex<FakeIpPool>>,
    /// 池是否已从磁盘恢复；共享池热重载时不能再读旧快照回退游标。
    fake_loaded: Arc<AtomicBool>,
    fake_path: Option<String>,
    /// Fake-IP 排除表：局域网、联网探测、NTP/STUN 等必须返回真实地址。
    fake_filter: Vec<FakeFilterEntry>,
    /// fallback 污染复核开关与 CN IP 段（来自 cnip.txt）。
    fallback_filter: bool,
    /// 是否把「非 CN IP」也作为复核条件；默认关闭，避免把正常境外 CDN 当污染。
    fallback_geo_check: bool,
    block_ttl: u32,
    negative_ttl: u32,
    cn_ips: std::sync::RwLock<Vec<(u32, u32)>>,
    bootstrap: String,
    query_log: bool,
    serve_expired: bool,
    race: bool,
    rebind_protection: bool,
    inflight: Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Option<SharedDnsAnswer>>>>>,
    breaker: Mutex<Breaker>,
    /// 域名级指定上游的独立健康记录（Host / [DNS] 策略）。
    /// 它们只影响该域名自己的上游，绝不能把全局主上游熔断带偏。
    domain_health: Mutex<HashMap<String, (u32, Option<Instant>)>>,
    /// 本地拦截应答缓存：TTL 内跳过规则查询/报文构造；换规则时清空。
    blocked_cache: Mutex<HashMap<String, (Vec<u8>, Instant)>>,
    block_aaaa: bool,
    /// 缓存落盘路径（sing-box cache_file 同款）：重启后热域仍然命中。
    cache_path: Option<String>,
    cache_scope: String,
    /// DoT 连接池（sing-box/dnsproxy 同款）：复用 TLS 连接，且最多 4 条并行，
    /// 突发查询不再排在单条连接后面。
    dot_pool: tokio::sync::Mutex<Vec<DotConn>>,
    dot_sem: tokio::sync::Semaphore,
    /// 直连还原真实 IP 的解析缓存：走本引擎上游而不是物理网络系统 DNS，
    /// 避免直连域名泄露给 ISP，也避免逐连接/逐包重复解析。
    real_cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
    /// 首连双栈接力：另一族晚到的结果即使 TTL=0 也留给本次拨号一次，
    /// 只用于首路失败后的补探，不进入 real_cache、不影响后续连接。
    real_handoff: Mutex<HashMap<u64, (String, u16, Vec<(IpAddr, Instant)>)>>,
    next_real_dial_id: AtomicU64,
    /// `[Host]` 配置态；热重载换整颗 DNS 引擎，配置改动不会沿用旧结论。
    hosts: std::sync::RwLock<Arc<HostMap>>,
    /// TUN MTU：UDP DNS 载荷上限按回包地址族换算（IPv4 扣 28，IPv6 扣 48）。
    /// 只按客户端 4096 发 1797 字节时，TUN MTU 1500 会把包直接丢掉，
    /// 客户端永远收不到截断标志，也不会改走 TCP。
    udp_mtu: AtomicUsize,
}

struct DotConn {
    host: String,
    port: u16,
    stream: tokio_rustls::client::TlsStream<TcpStream>,
    last_used: Instant,
}

/// single-flight 的共享应答。拦截原因、规则身份与目标域名必须随应答一起
/// 传给每个跟随者：8 个客户端合并成 1 次上游查询时，8 个客户端都该各记 1 次拦截。
#[derive(Clone)]
struct SharedDnsAnswer {
    bytes: Vec<u8>,
    /// "" = 放行；"cname" / "rebind" = 拦截。
    reason: &'static str,
    identity: Option<crate::hits::RuleIdentity>,
    target: Option<String>,
    /// 实际胜出的上游来源与 DNS 响应码，日志不能把它们丢掉。
    via: &'static str,
    rcode: &'static str,
}

/// Host 别名处理结果：别名函数只返回实际结果，由调用方按原查询类型
/// 统一写一条 DNS 日志，避免「A/AAAA 拦截」和「A 放行」同时出现。
struct HostAliasReply {
    bytes: Vec<u8>,
    action: &'static str,
    detail: String,
}

fn rcode_label(code: ResponseCode) -> &'static str {
    match code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NotImp => "NOTIMP",
        ResponseCode::Refused => "REFUSED",
        _ => "OTHER",
    }
}

/// 证书库与 TLS 配置只加载一次（原来每次查询都读一遍系统证书）。
static TLS_CONFIG: Lazy<Arc<rustls::ClientConfig>> = Lazy::new(|| {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store())
        .with_no_client_auth();
    Arc::new(config)
});

/// 上游熔断（mihomo health-check / AdGuard failover 同款）：
/// 连续 3 次失败后 30s 内直接走备用，到期半开试探主上游。
struct Breaker {
    fails: u32,
    open_until: Option<Instant>,
}

/// DNS 引擎代次分配器。只在构造时递增，热重载不会复用旧代次。
static DNS_ENGINE_GENERATION: AtomicU64 = AtomicU64::new(0);

impl DnsEngine {
    pub fn new(
        cfg: &DnsConfig,
        filter: Arc<FilterEngine>,
        stats: Arc<Stats>,
        block_mode: &str,
        block_enabled: bool,
        fake_enabled: bool,
        query_log: bool,
    ) -> Self {
        let primary = parse_upstream(cfg);
        let fallback = parse_fallback(cfg);
        let mut fake_filter: Vec<FakeFilterEntry> = default_fake_filter()
            .into_iter()
            .map(FakeFilterEntry::new)
            .collect();
        for p in &cfg.fake_ip_filter {
            let e = FakeFilterEntry::new(p.trim().trim_end_matches('.').to_ascii_lowercase());
            if !e.pattern.is_empty() && !fake_filter.iter().any(|x| x.pattern == e.pattern) {
                fake_filter.push(e);
            }
        }
        let mut policies: Vec<(String, String, Vec<UpstreamKind>)> = Vec::new();
        for p in &cfg.policies {
            let suffix = p
                .pattern
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if suffix.is_empty() {
                continue;
            }
            let servers: Vec<UpstreamKind> = p
                .servers
                .split([',', '\n'])
                .filter_map(|raw| {
                    build_upstream(cfg, raw, false).or_else(|| {
                        parse_host_port(raw.trim(), 53).map(|(h, port)| UpstreamKind::Udp(h, port))
                    })
                })
                .collect();
            if servers.is_empty() {
                logging::warn("dns", format!("[DNS] 策略 {} 无可用上游，跳过", p.pattern));
                continue;
            }
            policies.push((suffix.clone(), format!(".{}", suffix), servers));
        }
        policies.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        let hosts = HostMap::from_config(cfg, primary.first(), fallback.first());
        for issue in &hosts.rejected {
            logging::warn("dns", format!("Host 配置未生效：{}", issue));
        }
        let engine = Self {
            generation: DNS_ENGINE_GENERATION.fetch_add(1, Ordering::Relaxed),
            loaded_rule_stamp: 0,
            filter: std::sync::RwLock::new(filter),
            stats,
            reverse: Arc::new(Mutex::new(ReverseMap::new())),
            fake_reverse: Arc::new(Mutex::new(ReverseMap::new_with_cap(FAKE_POOL_CAP))),
            cache: Mutex::new(Cache::new(cfg.cache_size, cfg.cache_ttl)),
            primary,
            policies,
            hijack: cfg.hijack,
            prefer_ipv6: false,
            fallback,
            block_mode: block_mode.to_string(),
            block_enabled,
            fake_enabled,
            fake_pool: Arc::new(Mutex::new(FakeIpPool::new())),
            fake_loaded: Arc::new(AtomicBool::new(false)),
            fake_path: None,
            fake_filter,
            fallback_filter: cfg.fallback_filter,
            fallback_geo_check: cfg.fallback_geo_check,
            block_ttl: cfg.block_ttl.max(1),
            negative_ttl: cfg.negative_ttl,
            cn_ips: std::sync::RwLock::new(Vec::new()),
            bootstrap: cfg.bootstrap.clone(),
            query_log,
            serve_expired: cfg.serve_expired,
            race: cfg.race,
            rebind_protection: cfg.rebind_protection,
            inflight: Mutex::new(HashMap::new()),
            breaker: Mutex::new(Breaker {
                fails: 0,
                open_until: None,
            }),
            domain_health: Mutex::new(HashMap::new()),
            blocked_cache: Mutex::new(HashMap::new()),
            block_aaaa: cfg.block_aaaa,
            cache_path: None,
            cache_scope: dns_cache_scope(cfg),
            dot_pool: tokio::sync::Mutex::new(Vec::new()),
            dot_sem: tokio::sync::Semaphore::new(4),
            real_cache: Mutex::new(HashMap::new()),
            real_handoff: Mutex::new(HashMap::new()),
            next_real_dial_id: AtomicU64::new(1),
            hosts: std::sync::RwLock::new(Arc::new(hosts)),
            udp_mtu: AtomicUsize::new(1500),
        };
        if let Ok(mut rev) = engine.reverse.lock() {
            rev.set_active_generation(engine.generation);
        }
        if let Ok(mut rev) = engine.fake_reverse.lock() {
            rev.set_active_generation(engine.generation);
        }
        engine
    }

    pub(crate) fn filter_snapshot(&self) -> Arc<FilterEngine> {
        self.filter
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 当前引擎代次。回包路径比较它判断查询是否跨越了热重载。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 热重载：新引擎直接接续旧引擎的 IP→域名映射（同一个 Arc），
    /// 旧查询晚到的写入不会再落进一颗已被换下的孤立表里。
    /// Fake-IP 分配池与反查表也必须同一份：只共享反查、却从磁盘恢复分配
    /// 游标，会把旧引擎已经发出的地址再发给第二个域名。
    pub fn adopt_reverse_from(&mut self, old: &DnsEngine) {
        self.reverse = old.reverse.clone();
        self.fake_reverse = old.fake_reverse.clone();
        self.fake_pool = old.fake_pool.clone();
        self.fake_loaded = old.fake_loaded.clone();
        if let Ok(mut rev) = self.reverse.lock() {
            rev.set_active_generation(self.generation);
        }
        if let Ok(mut rev) = self.fake_reverse.lock() {
            rev.set_active_generation(self.generation);
        }
    }

    /// 规则热重载（sing-box serviceReload 同款）：换过滤引擎，不重启 TUN。
    pub fn swap_filter(&self, filter: Arc<FilterEngine>) {
        if let Ok(mut f) = self.filter.write() {
            *f = filter;
        }
        // 规则变了，旧拦截结论不能继续命中。
        if let Ok(mut c) = self.blocked_cache.lock() {
            c.clear();
        }
    }

    /// 热重载继承：旧引擎未过期的 IP→域名映射直接并入新引擎。
    /// 后续连接拿到的域名会按新 FilterEngine 重新判定，旧映射不会被当成放行结论。
    pub fn inherit_reverse_from(&self, old: &DnsEngine) {
        // 已经共享同一张表时无需（也不能）再次加锁拷贝。
        if !Arc::ptr_eq(&self.reverse, &old.reverse) {
            let old = old.reverse.lock().unwrap_or_else(|p| p.into_inner());
            if let Ok(mut rev) = self.reverse.lock() {
                rev.inherit_unexpired(&old);
            }
        }
        if !Arc::ptr_eq(&self.fake_reverse, &old.fake_reverse) {
            let old = old.fake_reverse.lock().unwrap_or_else(|p| p.into_inner());
            if let Ok(mut rev) = self.fake_reverse.lock() {
                rev.inherit_unexpired(&old);
            }
        }
    }

    /// `[Host]` 配置热替换：和 swap_filter 一样清掉旧结论，避免改映射后仍回旧 IP。
    /// 当前外壳走整颗 DNS 引擎热重载；保留这个方法给后续原地刷新复用。
    pub fn swap_hosts(&self, cfg: &DnsConfig) {
        let map = HostMap::from_config(cfg, self.primary.first(), self.fallback.first());
        for issue in &map.rejected {
            logging::warn("dns", format!("Host 配置未生效：{}", issue));
        }
        if let Ok(mut h) = self.hosts.write() {
            *h = Arc::new(map);
        }
        self.clear_query_caches();
    }

    fn clear_query_caches(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.map.clear();
            // 清空也必须落盘：否则重启后 load_cache 会把旧文件里的地址读回来。
            c.dirty = true;
            c.dirty_seq = c.dirty_seq.wrapping_add(1);
        }
        if let Ok(mut c) = self.blocked_cache.lock() {
            c.clear();
        }
        if let Ok(mut c) = self.real_cache.lock() {
            c.clear();
        }
        if let Ok(mut c) = self.inflight.lock() {
            c.clear();
        }
    }

    fn host_entry(&self, qname: &str) -> Option<(HostEntry, Option<crate::hits::RuleMeta>)> {
        self.hosts
            .read()
            .map(|h| h.lookup(qname).map(|(e, m)| (e.clone(), m.cloned())))
            .unwrap_or_else(|p| {
                p.into_inner()
                    .lookup(qname)
                    .map(|(e, m)| (e.clone(), m.cloned()))
            })
    }

    /// hijack-dns 开关：TUN 内 :53 是否接管到本地解析。
    pub fn hijack_enabled(&self) -> bool {
        self.hijack
    }

    /// prefer-ipv6：直连候选地址排序是否 v6 优先。
    pub fn prefer_ipv6(&self) -> bool {
        self.prefer_ipv6
    }

    /// 记录实例实际加载时的外部规则文件指纹；只在构建期调用。
    pub fn set_loaded_rule_stamp(&mut self, stamp: u64) {
        self.loaded_rule_stamp = stamp;
    }

    pub fn loaded_rule_stamp(&self) -> u64 {
        self.loaded_rule_stamp
    }

    pub fn set_prefer_ipv6(&mut self, v: bool) {
        self.prefer_ipv6 = v;
    }

    /// [DNS] 按域名策略：最长后缀命中返回其上游列表（Host server 优先级更高，在交换入口先判）。
    fn policy_servers(&self, qname: &str) -> Option<&Vec<UpstreamKind>> {
        self.policies
            .iter()
            .find(|(suffix, dot, _)| qname == suffix || qname.ends_with(dot.as_str()))
            .map(|(_, _, servers)| servers)
    }

    fn host_server(&self, qname: &str) -> Option<UpstreamKind> {
        match self.host_entry(qname) {
            Some((HostEntry::Server(kind), _)) => Some(kind),
            _ => None,
        }
    }

    /// TUN MTU 换算成 UDP DNS 载荷上限：IPv4 扣 20+8，IPv6 扣 40+8。
    /// 调用方在启动/热重载时按当前 cfg.mtu 设置；具体扣多少由回包地址族决定。
    pub fn set_udp_payload_limit(&self, mtu: usize) {
        self.udp_mtu.store(mtu.clamp(576, 4096), Ordering::Relaxed);
    }

    fn udp_payload_limit_for(&self, ipv6: bool) -> usize {
        let overhead = if ipv6 { 48 } else { 28 };
        self.udp_mtu
            .load(Ordering::Relaxed)
            .saturating_sub(overhead)
            .clamp(512, 4096)
    }

    /// 按客户端声明与 TUN MTU 双约束裁剪 UDP 应答。
    pub fn fit_udp_response(&self, req: &[u8], resp: Vec<u8>) -> Vec<u8> {
        self.fit_udp_response_for(req, resp, false)
    }

    /// `ipv6` 必须是承载本次应答的 TUN 包地址族，而不是 DNS 记录类型：
    /// 同一个 A 记录查询走 IPv6 DNS 套接字时，外层 IPv6 头同样占 40 字节。
    pub fn fit_udp_response_for(&self, req: &[u8], resp: Vec<u8>, ipv6: bool) -> Vec<u8> {
        fit_udp_response_limited(req, resp, self.udp_payload_limit_for(ipv6))
    }

    fn record_real_handoff(&self, id: u64, key: &str, port: u16, ips: &[IpAddr]) {
        let now = Instant::now();
        let expire = now + Duration::from_secs(5);
        if let Ok(mut map) = self.real_handoff.lock() {
            map.retain(|_, (_, _, entries)| entries.iter().any(|(_, exp)| *exp > now));
            map.insert(
                id,
                (
                    key.to_string(),
                    port,
                    ips.iter().map(|ip| (*ip, expire)).collect(),
                ),
            );
        }
    }

    fn take_real_handoff(
        &self,
        id: u64,
        key: &str,
        port: u16,
        first: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        let Ok(mut map) = self.real_handoff.lock() else {
            return out;
        };
        let Some((entry_key, entry_port, entries)) = map.remove(&id) else {
            return out;
        };
        if entry_key != key || entry_port != port {
            return out;
        }
        let now = Instant::now();
        for (ip, exp) in entries {
            if exp <= now {
                continue;
            }
            let addr = SocketAddr::new(ip, port);
            if !first.contains(&addr) && !out.contains(&addr) {
                out.push(addr);
            }
        }
        out
    }

    fn cleanup_real_handoff(&self) {
        let now = Instant::now();
        if let Ok(mut map) = self.real_handoff.lock() {
            map.retain(|_, (_, _, entries)| entries.iter().any(|(_, exp)| *exp > now));
        }
    }

    pub fn set_fake_path(&mut self, path: Option<String>) {
        let mut restored = Vec::new();
        if let Some(p) = &path {
            if let Ok(mut pool) = self.fake_pool.lock() {
                // 热重载时池和反查表已经由 adopt_reverse_from 共享，不能
                // 再从磁盘快照重新 load：快照保存的是旧游标，会把旧引擎
                // 已发出的地址重新纳回可分配范围。
                if !self.fake_loaded.swap(true, Ordering::SeqCst) {
                    pool.load(p);
                    restored = pool.entries();
                }
            }
        }
        // 池子和反查表必须一起恢复：只恢复池会出现「地址能重新分配，
        // 但客户端拿旧地址直接发 UDP 时连接层查不到域名」。
        if !restored.is_empty() {
            if let Ok(mut rev) = self.fake_reverse.lock() {
                for (ip, domain, ttl) in restored {
                    // Fake-IP 是本次分配事实，不受引擎代次限制：热重载前
                    // 旧引擎晚到的应答也必须能被新连接反查到域名。
                    rev.insert_restored(ip, &domain, ttl);
                }
            }
        }
        self.fake_path = path;
    }

    /// CN IP 段由 cnip.txt 加载；为空时 fallback 复核只拦保留/污染网段。
    pub fn set_cn_ips(&self, ips: Vec<(u32, u32)>) {
        if let Ok(mut r) = self.cn_ips.write() {
            *r = ips;
        }
    }

    /// 把外部依赖版本并入持久缓存作用域：CNIP 库换版本后旧答案不能再命中。
    /// 必须在 `set_cache_path` 之前调用；反查映射独立于答案缓存，不受影响。
    pub fn set_cache_scope_tag(&mut self, tag: u64) {
        self.cache_scope = format!("{}|cnip:{}", self.cache_scope, tag);
    }

    pub fn set_cache_path(&mut self, path: Option<String>) {
        if let Some(p) = &path {
            self.load_cache(p);
        }
        self.cache_path = path;
    }

    fn load_cache(&self, path: &str) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            return;
        };
        if v.get("scope").and_then(|v| v.as_str()) != Some(self.cache_scope.as_str()) {
            return;
        }
        let Some(arr) = v.get("entries").and_then(|a| a.as_array()) else {
            return;
        };
        let now = crate::stats::now_ms() / 1000;
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        for item in arr {
            let (Some(k), Some(b), Some(e)) = (
                item.get("k").and_then(|x| x.as_str()),
                item.get("b").and_then(|x| x.as_str()),
                item.get("e").and_then(|x| x.as_u64()),
            ) else {
                continue;
            };
            if e <= now {
                continue;
            }
            let Ok(mut bytes) = base64::engine::general_purpose::STANDARD.decode(b) else {
                continue;
            };
            // 保留剩余 TTL 的精确值：抬到 5 秒会让 1/2 秒的短 TTL 条目
            // 绕过「orig_ttl <= 2 不 serve-stale」的限制，重启后反而多活几秒。
            let ttl = (e - now) as u32;
            // 关键：把报文内的记录 TTL 也压到剩余有效期。否则重载后 created 重置，
            // get() 按报文里的原始 TTL 递减，下游会拿到膨胀的 TTL（重启后旧地址被久用）。
            let (qname, qtype) = match Message::from_vec(&bytes) {
                Ok(mut msg) => {
                    for rec in msg.answers_mut() {
                        rec.set_ttl(rec.ttl().min(ttl));
                    }
                    for rec in msg.name_servers_mut() {
                        rec.set_ttl(rec.ttl().min(ttl));
                    }
                    for rec in msg.additionals_mut() {
                        rec.set_ttl(rec.ttl().min(ttl));
                    }
                    let q = msg.queries().first().map(|q| {
                        (
                            q.name()
                                .to_utf8()
                                .trim_end_matches('.')
                                .to_ascii_lowercase(),
                            q.query_type(),
                        )
                    });
                    if let Ok(b) = msg.to_vec() {
                        bytes = b;
                    }
                    match q {
                        Some(v) => v,
                        None => continue,
                    }
                }
                Err(_) => continue,
            };
            // 规则可能已在重启前更新：缓存应答必须按当前规则复查，否则旧缓存
            // 会把已拦截的域名继续放行，并补建错误的 IP→域名映射。
            let filter = self
                .filter
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if filter.is_blocked(&qname)
                || blocked_cname_target(&bytes, &filter, qtype, &qname).is_some()
                || (self.rebind_protection && is_rebind(&bytes, &qname, &filter))
            {
                continue;
            }
            // 真实 IP→域名映射随缓存一起恢复；Fake-IP 关闭时 UDP 只有目的 IP，
            // 没有这条映射，嗅探不出域名的连接会从拦截退化成直连。
            if let Ok(mut rev) = self.reverse.lock() {
                if let Ok(msg) = Message::from_vec(&bytes) {
                    for ans in msg.answers() {
                        let ip = match ans.data() {
                            Some(RData::A(a)) => IpAddr::V4(a.0),
                            Some(RData::AAAA(a)) => IpAddr::V6(a.0),
                            _ => continue,
                        };
                        // 恢复映射沿用缓存条目的剩余有效期，不能抬到 60 秒，
                        // 也不能套 ReverseMap 运行时 5 秒下限：2 秒后过期的条目
                        // 必须同样失效，否则无域名的新 UDP 流会继续套旧规则。
                        rev.insert_restored(ip, &qname, ttl);
                    }
                }
            }
            cache.put(k.to_string(), bytes, ttl);
        }
        logging::info("dns", format!("缓存预热载入 {} 条", cache.map.len()));
    }

    pub fn save_cache(&self) {
        let Some(p) = &self.cache_path else { return };
        // 定时保存与热重载的旧引擎可能同时保存同一个路径：必须串行，
        // 否则一个写者的 rename 会把另一个还在写的句柄/临时文件踩掉。
        let lock = cache_save_lock(p);
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let now_unix = crate::stats::now_ms() / 1000;
        let (seq, entries): (u64, Vec<serde_json::Value>) = {
            let Ok(c) = self.cache.lock() else { return };
            if !c.dirty {
                return;
            }
            // 按最近使用排序取前 4096：落盘保热域，而不是 HashMap 遍历序的随机子集。
            let mut hot: Vec<(&String, &CacheEntry)> =
                c.map.iter().filter(|(_, e)| e.expire > now).collect();
            hot.sort_by(|a, b| b.1.last_use.cmp(&a.1.last_use));
            let entries = hot
                .into_iter()
                .take(4096)
                .map(|(k, e)| {
                    serde_json::json!({
                        "k": k,
                        "b": base64::engine::general_purpose::STANDARD.encode(&e.bytes),
                        "e": now_unix + e.expire.duration_since(now).as_secs(),
                    })
                })
                .collect();
            (c.dirty_seq, entries)
        };
        let body =
            serde_json::json!({"v": 2, "scope": self.cache_scope, "entries": entries}).to_string();
        let tmp = cache_temp_path(p);
        let saved = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, p));
        match saved {
            Ok(()) => {
                if let Ok(mut c) = self.cache.lock() {
                    // 写盘期间又有 put/remove：序号变了，dirty 必须留到下一轮。
                    if c.dirty_seq == seq {
                        c.dirty = false;
                    }
                }
            }
            Err(e) => {
                // 独立临时文件失败时也要清掉，避免目录恢复后留下永远不生效的 .tmp。
                let _ = std::fs::remove_file(&tmp);
                // 目录暂不可写/磁盘满：保留 dirty，目录恢复后的下一次保存必须重试。
                if let Ok(mut c) = self.cache.lock() {
                    c.dirty = true;
                }
                logging::warn(
                    "dns",
                    format!("DNS 缓存落盘失败，保留待保存状态 {}：{}", p, e),
                );
            }
        }
    }

    /// 停止/周期落盘：Fake-IP 映射 + DNS 缓存一起保存。
    pub fn save_state(&self) {
        self.save_fakeip();
        self.save_cache();
    }

    pub fn save_fakeip(&self) {
        if let Some(p) = &self.fake_path {
            if let Ok(mut pool) = self.fake_pool.lock() {
                pool.save(p);
            }
        }
    }

    /// 连接层反查：Fake-IP 池与真实 IP 缓存分表后，先查 Fake-IP 专用表，
    /// 未命中再回落到真实 IP 反查。返回 `(唯一域名, 最近域名)`。
    pub fn reverse_lookup(&self, ip: IpAddr) -> (Option<String>, Option<String>) {
        let fake = self
            .fake_reverse
            .lock()
            .map(|map| (map.lookup_confident(ip), map.lookup(ip)))
            .unwrap_or_default();
        if fake.1.is_some() {
            return fake;
        }
        self.reverse
            .lock()
            .map(|map| (map.lookup_confident(ip), map.lookup(ip)))
            .unwrap_or_default()
    }

    /// 直连路径的真实解析：Fake-IP 还原 / 直连域名统一走本引擎上游
    /// （DoH/DoT/UDP + 缓存 + rebind 防护），不经过 Fake-IP 与广告拦截，
    /// 也不再向物理网络系统 DNS 泄露直连域名。
    pub async fn resolve_real(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
    ) -> Option<Vec<SocketAddr>> {
        self.resolve_real_inner(domain, port, false, None).await
    }

    /// TCP 首连专用：返回本次拨号 ID。首族先返回后，另一族晚到的结果会以
    /// 一次性接力条目的形式留给 `resolve_real_late`，TTL=0 也不会丢。
    pub async fn resolve_real_for_dial(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
    ) -> Option<(Vec<SocketAddr>, u64)> {
        let dial_id = self.next_real_dial_id.fetch_add(1, Ordering::Relaxed);
        self.cleanup_real_handoff();
        let addrs = self
            .resolve_real_inner(domain, port, false, Some(dial_id))
            .await?;
        Some((addrs, dial_id))
    }

    /// 首路拨号失败后的补探：先等首轮已发出的另一族查询落进 real_cache
    /// （最多 450ms），拿到没试过的地址就立刻返回；一直没有才重新并发查询。
    /// 旧实现直接 `force_all` 重查，第一轮晚到的 AAAA 已经写进缓存却被忽略，
    /// 首连因此白等到 900ms 后仍失败。
    pub async fn resolve_real_late(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
        first: &[SocketAddr],
        dial_id: Option<u64>,
    ) -> Option<Vec<SocketAddr>> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let qtypes: Vec<RecordType> = if self.block_aaaa {
            vec![RecordType::A]
        } else {
            vec![RecordType::A, RecordType::AAAA]
        };
        let deadline = Instant::now() + Duration::from_millis(450);
        loop {
            let mut extra: Vec<SocketAddr> = Vec::new();
            if let Some(id) = dial_id {
                extra.extend(self.take_real_handoff(id, &key, port, first));
            }
            if let Ok(cache) = self.real_cache.lock() {
                for qt in &qtypes {
                    if let Some((ips, exp)) = cache.get(&real_cache_key(&key, *qt)) {
                        if *exp > Instant::now() {
                            for ip in ips {
                                let addr = SocketAddr::new(*ip, port);
                                if !first.contains(&addr) && !extra.contains(&addr) {
                                    extra.push(addr);
                                }
                            }
                        }
                    }
                }
            }
            if !extra.is_empty() {
                return Some(extra);
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.resolve_real_inner(domain, port, true, dial_id).await
    }

    async fn resolve_real_inner(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
        force_all: bool,
        dial_id: Option<u64>,
    ) -> Option<Vec<SocketAddr>> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let qtypes: Vec<RecordType> = if self.block_aaaa {
            vec![RecordType::A]
        } else {
            vec![RecordType::A, RecordType::AAAA]
        };
        // 分族缓存：A 已可用时不必等 AAAA；另一族晚到的结果仍留在缓存里，
        // 下一次拨号可作回退地址使用。
        let mut cached: Vec<IpAddr> = Vec::new();
        if let Ok(cache) = self.real_cache.lock() {
            for qt in &qtypes {
                if let Some((ips, exp)) = cache.get(&real_cache_key(&key, *qt)) {
                    if *exp > Instant::now() {
                        for ip in ips {
                            if !cached.contains(ip) {
                                cached.push(*ip);
                            }
                        }
                    }
                }
            }
        }
        if !force_all && !cached.is_empty() {
            return Some(
                cached
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect(),
            );
        }
        let mut name = Name::from_ascii(&key).ok()?;
        // 直连真实解析也要遵守 [Host]：IP 直接返回，别名换 qname 查上游，
        // server 由 query_upstream 里的域名级上游选择接管。
        if let Some((entry, _meta)) = self.host_entry(&key) {
            match entry {
                HostEntry::Ip(ips) => {
                    let usable: Vec<IpAddr> = ips
                        .into_iter()
                        .filter(|ip| match ip {
                            IpAddr::V4(_) => true,
                            IpAddr::V6(_) => !self.block_aaaa,
                        })
                        .collect();
                    if usable.is_empty() {
                        return None;
                    }
                    return Some(
                        usable
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect(),
                    );
                }
                HostEntry::Alias(alias) => {
                    // 拨号入口必须和查询入口共用多级别名遍历：A -> B -> C -> IP
                    // 时不能只把 qname 改成 B 就去问上游，C 的本地 Host 映射
                    // 和后续别名链会全部丢失。
                    let original = Name::from_ascii(&key).ok()?;
                    match self.walk_host_aliases(original, &key, &alias) {
                        Ok((_, _, Some(ips))) => {
                            let usable: Vec<IpAddr> = ips
                                .into_iter()
                                .filter(|ip| match ip {
                                    IpAddr::V4(_) => true,
                                    IpAddr::V6(_) => !self.block_aaaa,
                                })
                                .collect();
                            if usable.is_empty() {
                                return None;
                            }
                            return Some(
                                usable
                                    .into_iter()
                                    .map(|ip| SocketAddr::new(ip, port))
                                    .collect(),
                            );
                        }
                        Ok((current, _, None)) => {
                            name = Name::from_ascii(&current).ok()?;
                        }
                        Err(_) => return None,
                    }
                }
                HostEntry::Server(_) => {}
            }
        }
        let filter = self
            .filter
            .read()
            .map(|f| f.clone())
            .unwrap_or_else(|p| p.into_inner().clone());
        // A / AAAA 并发，但不再「先回先走」：首连时 IPv4 可能很快返回一个连不上的
        // 地址，可用的 IPv6 晚 300ms 才回来；只拿先到的一族会让第一次拨号必失败。
        // 这里给两族一个共同的总预算，收集完再交给同一次 connect_any 依次尝试。
        let mut handles = Vec::new();
        for qt in qtypes {
            handles.push(tokio::spawn(self.clone().query_real_family(
                key.clone(),
                name.clone(),
                qt,
                filter.clone(),
                dial_id,
                port,
            )));
        }
        use std::future::Future;
        let mut done = vec![false; handles.len()];
        let mut remaining = handles.len();
        let deadline = Instant::now() + Duration::from_millis(900);
        let mut out: Vec<IpAddr> = Vec::new();
        while remaining > 0 {
            let next = std::future::poll_fn(|cx| {
                for (i, h) in handles.iter_mut().enumerate() {
                    if done[i] {
                        continue;
                    }
                    if let std::task::Poll::Ready(r) = std::pin::Pin::new(h).poll(cx) {
                        return std::task::Poll::Ready((i, r));
                    }
                }
                std::task::Poll::Pending
            });
            let picked = tokio::select! {
                r = next => Some(r),
                _ = tokio::time::sleep_until(deadline.into()) => None,
            };
            let Some((idx, res)) = picked else {
                break;
            };
            done[idx] = true;
            remaining -= 1;
            if let Ok(Some((ips, _ttl))) = res {
                for ip in ips {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            // 首连优先：只要有一族拿到可用地址就立刻返回，另一族的查询
            // 继续在后台跑完并写 real_cache，供首路失败后的补探使用。
            // force_all 用于失败后的补探，必须等两族都到齐（或 900ms 截止）。
            if !force_all && !out.is_empty() {
                break;
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(
                out.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect(),
            )
        }
    }

    /// 单族真实解析：校验、收集地址并按族写缓存。
    /// 由 `resolve_real` 并发拉起；先完成的一族直接返回，另一族继续跑完并落缓存。
    async fn query_real_family(
        self: Arc<Self>,
        key: String,
        name: Name,
        qtype: RecordType,
        filter: Arc<FilterEngine>,
        dial_id: Option<u64>,
        port: u16,
    ) -> Option<(Vec<IpAddr>, Option<u32>)> {
        let mut msg = Message::new();
        msg.set_id(rand::random())
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(name, qtype));
        let fwd = prepare_forward(&msg);
        let bytes = fwd.to_vec().ok()?;
        let t0 = Instant::now();
        let (resp, via) = self.exchange_with_breaker(&bytes, &msg).await;
        self.stats.record_dns_ms(t0.elapsed().as_millis() as u64);
        let Some(resp) = resp else {
            if self.query_log {
                dns_log::add(
                    &key,
                    &format!("{:?}", qtype),
                    "失败",
                    &format!("直连解析 · {} · 上游无响应", via),
                    t0.elapsed().as_millis() as u64,
                );
            }
            return None;
        };
        let rcode = Message::from_vec(&resp)
            .map(|m| rcode_label(m.response_code()))
            .unwrap_or("INVALID");
        if self.rebind_protection && is_rebind(&resp, &key, &filter) {
            logging::warn("dns", format!("rebind 防护拦截(直连解析) {}", key));
            if self.query_log {
                dns_log::add(
                    &key,
                    &format!("{:?}", qtype),
                    "拦截",
                    &format!("直连解析 · rebind 防护 · {} · {}", via, rcode),
                    t0.elapsed().as_millis() as u64,
                );
            }
            return None;
        }
        // Fake-IP 直连同样要查 CNAME 链：查询名正常、链上目标命中拦截时
        // 不能给出可拨号地址，否则 TCP/UDP 直连会绕过 DNS 拦截。
        if let Some((target, _meta)) = blocked_cname_target(&resp, &filter, qtype, &key) {
            logging::info(
                "dns",
                format!("CNAME 伪装拦截(直连解析) {} -> {}", key, target),
            );
            if self.query_log {
                dns_log::add(
                    &key,
                    &format!("{:?}", qtype),
                    "拦截",
                    &format!("直连解析 · CNAME 伪装 · {} · {}", via, rcode),
                    t0.elapsed().as_millis() as u64,
                );
            }
            return None;
        }
        let rmsg = Message::from_vec(&resp).ok()?;
        let mut out: Vec<IpAddr> = Vec::new();
        let mut min_ttl: Option<u32> = None;
        for ans in rmsg.answers() {
            let ttl = ans.ttl();
            match ans.data() {
                Some(RData::CNAME(_)) => {
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                Some(RData::A(a)) if qtype == RecordType::A => {
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                    let ip = IpAddr::V4(a.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                Some(RData::AAAA(a)) if qtype == RecordType::AAAA => {
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                    let ip = IpAddr::V6(a.0);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                _ => {}
            }
        }
        if self.query_log {
            // 直连真实解析是独立的上游查询，必须单独进耗时分布和日志：
            // 否则客户端日志只有一条 Fake-IP，真实上游的延迟/来源/应答码全丢失。
            dns_log::add(
                &key,
                &format!("{:?}", qtype),
                if out.is_empty() { "失败" } else { "放行" },
                &if out.is_empty() {
                    format!("直连解析 · {} · {} · 无可用地址", via, rcode)
                } else {
                    format!("直连解析 · {} · {}", via, rcode)
                },
                t0.elapsed().as_millis() as u64,
            );
        }
        if out.is_empty() {
            return None;
        }
        // 首连接力先于 TTL 判断：TTL=0 的 AAAA 不能进 real_cache，但必须留给
        // 本次拨号的失败补探一次，否则首路 IPv4 失败后只能白等到重查。
        if let Some(id) = dial_id {
            self.record_real_handoff(id, &key, port, &out);
        }
        // TTL 0 = 不缓存（每跳都重新解析），与 DNS 缓存语义保持一致。
        if let Some(ttl) = min_ttl.filter(|t| *t > 0) {
            if let Ok(mut cache) = self.real_cache.lock() {
                if cache.len() >= 4096 {
                    let now = Instant::now();
                    cache.retain(|_, (_, exp)| *exp > now);
                    if cache.len() >= 4096 {
                        cache.clear();
                    }
                }
                cache.insert(
                    real_cache_key(&key, qtype),
                    (
                        out.clone(),
                        Instant::now() + Duration::from_secs(ttl.min(600) as u64),
                    ),
                );
            }
        }
        Some((out, min_ttl))
    }

    pub async fn resolve(self: &Arc<Self>, req_bytes: &[u8]) -> Option<Vec<u8>> {
        self.resolve_impl(req_bytes, true, false, None).await
    }

    /// DNS over TCP 入口：不做 UDP 载荷裁剪，ANY 合并结果按 TCP 自己的
    /// 16 位长度上限返回。
    pub async fn resolve_tcp(self: &Arc<Self>, req_bytes: &[u8]) -> Option<Vec<u8>> {
        self.resolve_impl(req_bytes, true, true, None).await
    }

    /// 热重载跨越查询时，用当前引擎重新处理同一请求。
    /// 不重复记 DNS 查询数：客户端只发了一次查询，统计仍按一次算。
    pub(crate) async fn resolve_requery(
        self: &Arc<Self>,
        req_bytes: &[u8],
        tcp: bool,
    ) -> Option<Vec<u8>> {
        self.resolve_impl(req_bytes, false, tcp, None).await
    }

    /// count_query=false 供 ANY 拆分的内部子查询使用：查询计数只在顶层记一次，
    /// 缓存/过滤/熔断/备用等路径与普通查询完全共用。
    async fn resolve_impl(
        self: &Arc<Self>,
        req_bytes: &[u8],
        count_query: bool,
        tcp: bool,
        accounting: Option<&QueryBlockAccounting>,
    ) -> Option<Vec<u8>> {
        let req = match Message::from_vec(req_bytes) {
            Ok(m) => m,
            Err(_) => return None,
        };
        if req.message_type() != MessageType::Query || req.op_code() != OpCode::Query {
            return None;
        }
        let query = req.queries().first()?.clone();
        let qname = query
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let qtype = query.query_type();
        let id = req.id();
        let qtype_label = format!("{:?}", qtype);
        let started = Instant::now();
        if count_query {
            self.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
            self.stats.hits.record_query(false);
        }

        // 缓存与并发合并必须区分 qclass、DO、CD：带 DO 的查询要求 DNSSEC 记录，
        // 与普通查询共用条目会把无签名应答回给校验方；CD 影响上游是否做校验。
        let qclass = req
            .queries()
            .first()
            .map(|q| q.query_class())
            .unwrap_or(DNSClass::IN);
        let key = cache_key(
            &qname,
            qtype,
            qclass,
            req.extensions()
                .as_ref()
                .map(|e| e.dnssec_ok())
                .unwrap_or(false),
            req.checking_disabled(),
        );

        let filter = self.filter_snapshot();
        let filter_match = filter.match_detail(&qname);
        // 广告开关只约束「广告订阅/模块」来源的拦截：用户显式写的分流 REJECT
        // 是明确指令，DNS-only 模式连接层不会再有拦截机会，必须继续生效。
        if filter_match.is_block() && (self.block_enabled || filter_match.route) {
            self.account_block(
                count_query,
                accounting,
                Some(&filter_match.meta.identity()),
                &qname,
            );
            // 本地拦截应答缓存：规则命中的热门广告域在 TTL 内直接复用应答，
            // 不再每次构造报文/查规则；换规则时 swap_filter 会清空。
            let cached = self
                .blocked_cache
                .lock()
                .ok()
                .and_then(|c| c.get(&key).cloned())
                .filter(|(_, exp)| *exp > Instant::now());
            let resp = match cached {
                // 缓存放的是上一次的整包，ID/问题段/请求标志都属于旧请求。
                // 直接原样回发会让客户端按 ID 不匹配丢弃第二个应答，
                // 内核却已计入拦截。这里按当前请求重建外壳，只复用答案体。
                Some((resp, _)) => match Message::from_vec(&resp) {
                    Ok(old) => {
                        let mut fresh = Message::new();
                        fresh
                            .set_id(req.id())
                            .set_message_type(MessageType::Response)
                            .set_op_code(req.op_code())
                            .set_recursion_desired(req.recursion_desired())
                            .set_recursion_available(true)
                            .set_response_code(old.response_code());
                        for q in req.queries() {
                            fresh.add_query(q.clone());
                        }
                        for ans in old.answers() {
                            fresh.add_answer(ans.clone());
                        }
                        for ns in old.name_servers() {
                            fresh.add_name_server(ns.clone());
                        }
                        fresh.to_vec().unwrap_or(resp)
                    }
                    Err(_) => resp,
                },
                None => {
                    let resp = self.blocked_response(&req, qtype);
                    if let Ok(mut c) = self.blocked_cache.lock() {
                        if c.len() >= 2048 {
                            let now = Instant::now();
                            c.retain(|_, (_, exp)| *exp > now);
                            if c.len() >= 2048 {
                                c.clear();
                            }
                        }
                        c.insert(
                            key.clone(),
                            (
                                resp.clone(),
                                Instant::now() + Duration::from_secs(self.block_ttl as u64),
                            ),
                        );
                    }
                    resp
                }
            };
            self.stats
                .record_local_ms(started.elapsed().as_millis() as u64);
            if self.query_log {
                dns_log::add(
                    &qname,
                    &qtype_label,
                    "拦截",
                    &block_source_label(&filter_match.meta),
                    started.elapsed().as_millis() as u64,
                );
            }
            return Some(resp);
        }

        // Host 在拦截之后、AAAA/缓存/Fake-IP 之前生效：
        // - IP/别名在本地直接应答，跳过 Fake-IP；
        // - server 只记录为本次 query_upstream 的主上游，链路其余部分不动。
        // AAAA 关闭时，IP/别名同样返回空 NOERROR，不能因为 Host 绕过 AAAA 过滤。
        if qclass == DNSClass::IN {
            if let Some((entry, meta)) = self.host_entry(&qname) {
                if let Some(meta) = meta {
                    self.stats
                        .hits
                        .record_hit(&meta.identity(), &qname, "rewrite");
                }
                match entry {
                    HostEntry::Ip(ips) => {
                        let resp = self.host_ip_response(&req, qtype, &qname, &ips);
                        self.stats
                            .record_local_ms(started.elapsed().as_millis() as u64);
                        if self.query_log {
                            dns_log::add(
                                &qname,
                                &qtype_label,
                                "放行",
                                "Host·IP",
                                started.elapsed().as_millis() as u64,
                            );
                        }
                        return Some(resp);
                    }
                    HostEntry::Alias(alias) => {
                        let reply = if self.block_aaaa && qtype == RecordType::AAAA {
                            self.stats.dns_aaaa_blocked.fetch_add(1, Ordering::Relaxed);
                            HostAliasReply {
                                bytes: self.empty_response(&req),
                                action: "过滤",
                                detail: "AAAA 已关闭".to_string(),
                            }
                        } else {
                            self.host_alias_response(
                                &req,
                                qtype,
                                &qname,
                                &alias,
                                count_query,
                                accounting,
                            )
                            .await
                        };
                        self.stats
                            .record_local_ms(started.elapsed().as_millis() as u64);
                        if self.query_log {
                            // 别名处理只返回实际结果，这里按原查询类型统一写一条日志：
                            // 不能再让别名层写「A/AAAA 拦截」、外层又补一条「A 放行」。
                            dns_log::add(
                                &qname,
                                &qtype_label,
                                reply.action,
                                &reply.detail,
                                started.elapsed().as_millis() as u64,
                            );
                        }
                        return Some(reply.bytes);
                    }
                    HostEntry::Server(_) => {
                        // 由 exchange_with_breaker 读取同一份 HostMap 选择上游；
                        // 仍继续走 AAAA 过滤/缓存/Fake-IP/上游的固定顺序。
                    }
                }
            }
        }

        // AAAA 过滤：节点只有 v4 出口时，放行 AAAA 会让 App 拿到 v6 地址后连不通（mihomo ipv6:false 同款）。
        if self.block_aaaa && qtype == RecordType::AAAA {
            self.stats.dns_aaaa_blocked.fetch_add(1, Ordering::Relaxed);
            self.stats
                .record_local_ms(started.elapsed().as_millis() as u64);
            if self.query_log {
                dns_log::add(
                    &qname,
                    &qtype_label,
                    "过滤",
                    "AAAA 已关闭",
                    started.elapsed().as_millis() as u64,
                );
            }
            return Some(self.empty_response(&req));
        }

        if self.fake_enabled
            && (qtype == RecordType::A || qtype == RecordType::AAAA)
            && !self.is_fake_filtered(&qname)
        {
            self.stats
                .record_local_ms(started.elapsed().as_millis() as u64);
            if self.query_log {
                dns_log::add(
                    &qname,
                    &qtype_label,
                    "放行",
                    "Fake-IP",
                    started.elapsed().as_millis() as u64,
                );
            }
            return Some(self.fake_response(&req, qtype, &qname));
        }

        // ANY 不再转发上游：本地拆 A+AAAA 并行查询再合并应答（见 resolve_any）。
        if qtype == RecordType::ANY {
            return Some(self.resolve_any(&req, &qname, id, started, tcp).await);
        }

        self.stats.dns_cache_lookups.fetch_add(1, Ordering::Relaxed);
        let mut cached = self
            .cache
            .lock()
            .ok()
            .and_then(|mut c| c.get_for(&key, id, Some(&req)));
        // 旧规则下写入的缓存可能包含现在已被拦截的 CNAME 目标。
        // 放行前用当前规则复查答案链，命中就作废该键、重新解析，
        // 不能让旧地址在规则热加载后继续生效。
        let cached_rebind = cached
            .as_ref()
            .map(|(resp, _)| self.rebind_protection && is_rebind(resp, &qname, &filter))
            .unwrap_or(false);
        if cached_rebind {
            logging::info("dns", format!("重绑定防护拦截(缓存复查) {}", qname));
            self.stats.dns_rebind.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut c) = self.cache.lock() {
                c.remove(&key);
            }
            cached = None;
        }
        let cached_blocked = cached
            .as_ref()
            .and_then(|(resp, _)| blocked_cname_target(resp, &filter, qtype, &qname));
        if let Some((target, _meta)) = cached_blocked {
            logging::info(
                "dns",
                format!("CNAME 伪装拦截(缓存复查) {} -> {}", qname, target),
            );
            self.stats.dns_cname_blocked.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut c) = self.cache.lock() {
                c.remove(&key);
            }
            cached = None;
        }
        let cache_hit_now = cached.as_ref().map(|(_, stale)| !*stale).unwrap_or(false);
        self.stats.hits.record_cache_lookup(cache_hit_now);
        if let Some((cached, stale)) = cached {
            if !stale {
                self.stats.dns_cached.fetch_add(1, Ordering::Relaxed);
                let due = self
                    .cache
                    .lock()
                    .ok()
                    .map(|c| c.prefetch_due(&key))
                    .unwrap_or(false);
                if due {
                    self.spawn_refresh(&key, &qname, &req);
                }
                self.stats
                    .record_local_ms(started.elapsed().as_millis() as u64);
                if self.query_log {
                    dns_log::add(
                        &qname,
                        &qtype_label,
                        "放行",
                        "本地缓存",
                        started.elapsed().as_millis() as u64,
                    );
                }
                return Some(cached);
            }
            if self.serve_expired {
                // 乐观缓存：先应答过期条目（TTL 已在 get 里压到 5），后台刷新。
                // 这条过期地址实际交付给了客户端，反查表必须按本次应答的 5s TTL
                // 同步登记；否则连接层拿不到域名，会把直连流落到 FINAL 拦截。
                if let Ok(msg) = Message::from_vec(&cached) {
                    self.remember_reverse_answers(&qname, &msg);
                }
                self.stats.dns_stale.fetch_add(1, Ordering::Relaxed);
                self.spawn_refresh(&key, &qname, &req);
                self.stats
                    .record_local_ms(started.elapsed().as_millis() as u64);
                if self.query_log {
                    dns_log::add(
                        &qname,
                        &qtype_label,
                        "放行",
                        "过期缓存",
                        started.elapsed().as_millis() as u64,
                    );
                }
                return Some(cached);
            }
        }

        // 隐私：转发前剥掉 EDNS Client Subnet（AdGuard/dnsproxy 默认行为）。
        let fwd = prepare_forward(&req);
        let fwd_bytes = fwd.to_vec().unwrap_or_else(|_| req_bytes.to_vec());
        // single-flight：同域并发查询共享一次上游请求（AdGuard/dnsproxy 同款）。
        let (cell, leader) = {
            let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            let existed = map.contains_key(&key);
            let cell: Arc<tokio::sync::OnceCell<Option<SharedDnsAnswer>>> = map
                .entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                .clone();
            (cell, !existed)
        };
        let qname2 = qname.clone();
        let key2 = key.clone();
        let key3 = key.clone();
        let engine = self.clone();
        let req2 = req.clone();
        let cell_ref = Arc::clone(&cell);
        let answer = cell
            .get_or_init(|| async move {
                struct InflightGuard {
                    engine: Arc<DnsEngine>,
                    key: String,
                    cell: Arc<tokio::sync::OnceCell<Option<SharedDnsAnswer>>>,
                }
                impl Drop for InflightGuard {
                    fn drop(&mut self) {
                        if let Ok(mut map) = self.engine.inflight.lock() {
                            if map
                                .get(&self.key)
                                .map_or(false, |c| Arc::ptr_eq(c, &self.cell))
                            {
                                map.remove(&self.key);
                            }
                        }
                    }
                }
                let _inflight_guard = InflightGuard {
                    engine: Arc::clone(&engine),
                    key: key2.clone(),
                    cell: cell_ref,
                };
                let t0 = Instant::now();
                let (r, via) = engine.exchange_with_breaker(&fwd_bytes, &req2).await;
                engine.stats.record_dns_ms(t0.elapsed().as_millis() as u64);
                let r = match r {
                    Some(r) => {
                        if engine.rebind_protection && is_rebind(&r, &qname2, &filter) {
                            engine.stats.dns_rebind.fetch_add(1, Ordering::Relaxed);
                            logging::warn("dns", format!("rebind 防护拦截 {}", qname2));
                            Some(SharedDnsAnswer {
                                bytes: engine.blocked_response(&req2, qtype),
                                reason: "rebind",
                                identity: None,
                                target: None,
                                via,
                                rcode: rcode_label(ResponseCode::NoError),
                            })
                        } else if let Some((target, meta)) =
                            blocked_cname_target(&r, &filter, qtype, &qname2)
                        {
                            // CNAME 伪装：查询名是第一方正常域名，广告域名藏在应答链里。
                            // 只查 qname 会整条放过去，这里对链上目标再过一遍规则。
                            // 这里只统计「上游确实返回了伪装应答」这一次；按客户端
                            // 记账放到外层，每个跟随者各记一次。
                            engine
                                .stats
                                .dns_cname_blocked
                                .fetch_add(1, Ordering::Relaxed);
                            logging::info(
                                "dns",
                                format!("CNAME 伪装拦截 {} -> {}", qname2, target),
                            );
                            // 日志按客户端记账：这里只记上游这一次「确实返回了伪装应答」，
                            // 每条查询的日志由外层按真实客户端各写一次，避免 leader 被记两遍。
                            Some(SharedDnsAnswer {
                                bytes: engine.blocked_response(&req2, qtype),
                                reason: "cname",
                                identity: Some(meta.identity()),
                                target: Some(target),
                                via,
                                rcode: rcode_label(ResponseCode::NoError),
                            })
                        } else {
                            let rcode = Message::from_vec(&r)
                                .map(|m| rcode_label(m.response_code()))
                                .unwrap_or("INVALID");
                            engine.cache_and_reverse(&key3, &qname2, qtype, &r);
                            Some(SharedDnsAnswer {
                                bytes: r,
                                reason: "",
                                identity: None,
                                target: None,
                                via,
                                rcode,
                            })
                        }
                    }
                    None => None,
                };
                drop(_inflight_guard);
                r
            })
            .await
            .clone();
        if !leader {
            self.stats.dns_coalesced.fetch_add(1, Ordering::Relaxed);
        }
        let mut shared = match answer {
            Some(a) => a,
            None => {
                if self.query_log {
                    dns_log::add(
                        &qname,
                        &qtype_label,
                        "失败",
                        "上游无响应",
                        started.elapsed().as_millis() as u64,
                    );
                }
                logging::warn("dns", format!("解析失败 {}", qname));
                return Some(self.servfail_response(&req));
            }
        };
        // 每个真实客户端各记一次账：合并只省上游查询，不省客户端应答。
        // 后台刷新走 spawn_refresh，单独计数，不进这里。
        if !shared.reason.is_empty() {
            self.account_block(
                count_query,
                accounting,
                shared.identity.as_ref(),
                shared.target.as_deref().unwrap_or(&qname),
            );
            if self.query_log {
                let detail = match shared.reason {
                    "cname" => match &shared.identity {
                        Some(id) => format!(
                            "CNAME 伪装 · {} · {} · {}",
                            block_source_label(id),
                            shared.via,
                            shared.rcode
                        ),
                        None => format!("CNAME 伪装 · {} · {}", shared.via, shared.rcode),
                    },
                    _ => format!("rebind 防护 · {} · {}", shared.via, shared.rcode),
                };
                dns_log::add(
                    &qname,
                    &qtype_label,
                    "拦截",
                    &detail,
                    started.elapsed().as_millis() as u64,
                );
            }
        } else if self.query_log {
            // 过滤判定（action）、上游来源和 DNS 响应码分开保留：
            // 备用返回 NXDOMAIN 时，日志必须能看出是备用胜出且应答是 NXDOMAIN，
            // 不能只剩一句「放行·上游」。
            let detail = if leader {
                format!("{} · {}", shared.via, shared.rcode)
            } else {
                format!("并发合并 · {} · {}", shared.via, shared.rcode)
            };
            dns_log::add(
                &qname,
                &qtype_label,
                "放行",
                &detail,
                started.elapsed().as_millis() as u64,
            );
        }
        let mut resp = shared.bytes;
        // single-flight 复用的是 leader 的应答字节：ID、问题段与 RD 都属于 leader 的
        // 查询，跟随者必须按自己的请求重建外壳，否则客户端会按 ID 不匹配丢包，
        // 或收到「名称拼写/递归标志」与本次查询不一致的应答。
        if !leader {
            resp = rebase_response(resp, &req);
        } else if resp.len() >= 2 {
            resp[0..2].copy_from_slice(&id.to_be_bytes());
        }
        Some(resp)
    }

    /// ANY 本地拆分合并：很多上游（含运营商 DNS）对 ANY 不应答，旧逻辑重试 1-5 次
    /// 白等 3-5s，把平均延迟拖到数百 ms。拆成 A+AAAA 并行（子查询各走缓存/过滤/
    /// 熔断/备用全路径）后合并：任一 NoError 合并记录；都 NXDOMAIN 回 NXDOMAIN；
    /// 都无响应回 SERVFAIL——绝不回空答/NXDOMAIN，否则 App 以为域名不存在。
    async fn resolve_any(
        self: &Arc<Self>,
        req: &Message,
        qname: &str,
        id: u16,
        started: Instant,
        tcp: bool,
    ) -> Vec<u8> {
        use hickory_proto::op::ResponseCode;
        self.stats.dns_any_split.fetch_add(1, Ordering::Relaxed);
        let mut a_req = req.clone();
        a_req.queries_mut()[0].set_query_type(RecordType::A);
        let mut aaaa_req = req.clone();
        aaaa_req.queries_mut()[0].set_query_type(RecordType::AAAA);
        let a_bytes = a_req.to_vec().unwrap_or_default();
        let aaaa_bytes = aaaa_req.to_vec().unwrap_or_default();
        let acct_a = QueryBlockAccounting::default();
        let acct_b = QueryBlockAccounting::default();
        let (a, aaaa) = tokio::join!(
            Box::pin(self.resolve_impl(&a_bytes, false, tcp, Some(&acct_a))),
            Box::pin(self.resolve_impl(&aaaa_bytes, false, tcp, Some(&acct_b))),
        );
        let ma = a.as_deref().and_then(|b| Message::from_vec(b).ok());
        let mb = aaaa.as_deref().and_then(|b| Message::from_vec(b).ok());
        let ok_a = ma
            .as_ref()
            .map(|m| m.response_code() == ResponseCode::NoError)
            .unwrap_or(false);
        // AAAA 被配置主动关闭时，内部子查询返回的空 NOERROR 不是「成功」，
        // 否则 A 已经 SERVFAIL 的 ANY 会被这块空应答洗成 NoError。
        let aaaa_enabled = !self.block_aaaa;
        let ok_b = aaaa_enabled
            && mb
                .as_ref()
                .map(|m| m.response_code() == ResponseCode::NoError)
                .unwrap_or(false);
        let nx_a = ma
            .as_ref()
            .map(|m| m.response_code() == ResponseCode::NXDomain)
            .unwrap_or(false);
        let nx_b = aaaa_enabled
            && mb
                .as_ref()
                .map(|m| m.response_code() == ResponseCode::NXDomain)
                .unwrap_or(false);
        let aaaa_enabled_for_block = !self.block_aaaa;
        let blocked = acct_a.blocked.load(Ordering::Acquire)
            && (acct_b.blocked.load(Ordering::Acquire) || !aaaa_enabled_for_block);
        if blocked {
            self.stats.dns_blocked.fetch_add(1, Ordering::Relaxed);
            self.stats.hits.record_blocked();
            let hit = acct_a
                .hit
                .lock()
                .ok()
                .and_then(|h| h.clone())
                .or_else(|| acct_b.hit.lock().ok().and_then(|h| h.clone()));
            if let Some((identity, target)) = hit {
                self.stats.hits.record_hit(&identity, &target, "block");
            }
        }
        let mut out = Message::new();
        out.set_id(id);
        out.set_message_type(MessageType::Response);
        out.set_op_code(OpCode::Query);
        out.set_recursion_desired(req.recursion_desired());
        out.set_recursion_available(true);
        out.add_query(req.queries()[0].clone());
        let rcode = if ok_a || ok_b {
            for m in [ma.as_ref(), mb.as_ref()].into_iter().flatten() {
                if m.response_code() == ResponseCode::NoError {
                    out.add_answers(m.answers().iter().cloned());
                }
            }
            ResponseCode::NoError
        } else if nx_a || nx_b {
            for m in [ma.as_ref(), mb.as_ref()].into_iter().flatten() {
                if m.response_code() == ResponseCode::NXDomain {
                    out.add_name_servers(m.name_servers().iter().cloned());
                }
            }
            ResponseCode::NXDomain
        } else {
            ResponseCode::ServFail
        };
        out.set_response_code(rcode);
        // 合并应答不写 ANY 缓存键：让 A/AAAA 各自命中自己的缓存，避免 TTL 混。
        // UDP 载荷裁剪统一放到 netstack 的 fit_udp_response_for：那里才知道
        // 回包走 IPv4 还是 IPv6，不能在这里按 IPv4 的 28 字节一刀切。
        let bytes = out.to_vec().unwrap_or_default();
        // ANY 是父查询的端到端耗时；A/AAAA 子查询已经各自走过上游计时，
        // 这里再记一笔会让上游平均值被本地缓存命中的合并请求拉低/重复计数。
        self.stats
            .record_dns_any_ms(started.elapsed().as_millis() as u64);
        if self.query_log {
            dns_log::add(
                qname,
                "ANY",
                if rcode == ResponseCode::ServFail {
                    "失败"
                } else if blocked {
                    "拦截"
                } else {
                    "放行"
                },
                if blocked {
                    "本地拆分·子查询拦截"
                } else {
                    "本地拆分"
                },
                started.elapsed().as_millis() as u64,
            );
        }
        bytes
    }

    fn spawn_refresh(self: &Arc<Self>, key: &str, qname: &str, req: &Message) {
        let should = self
            .cache
            .lock()
            .ok()
            .map(|mut c| c.mark_refreshing(key))
            .unwrap_or(false);
        if !should {
            return;
        }
        let engine = self.clone();
        let fwd = prepare_forward(req);
        let req2 = req.clone();
        let key2 = key.to_string();
        let qname2 = qname.to_string();
        let qt = req.query().map(|q| q.query_type()).unwrap_or(RecordType::A);
        tokio::spawn(async move {
            let bytes = fwd.to_vec().unwrap_or_default();
            let resp = engine.query_upstream(&bytes, &req2).await;
            if let Some(r) = resp {
                let filter = engine
                    .filter
                    .read()
                    .map(|f| f.clone())
                    .unwrap_or_else(|p| p.into_inner().clone());
                if engine.rebind_protection && is_rebind(&r, &qname2, &filter) {
                    // 后台刷新也必须过同一套 rebind 检查，否则坏应答会绕过防护进缓存。
                    engine.stats.dns_rebind.fetch_add(1, Ordering::Relaxed);
                    logging::warn("dns", format!("rebind 防护拦截(刷新) {}", qname2));
                } else if let Some((target, _meta)) = blocked_cname_target(&r, &filter, qt, &qname2)
                {
                    // 刷新路径同样要查 CNAME，否则坏应答会先进缓存、绕过首次查询的检查。
                    // 刷新没有客户端，只单独计数，不进 dns_blocked / 命中历史。
                    engine
                        .stats
                        .dns_cname_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    engine
                        .stats
                        .dns_refresh_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    logging::info(
                        "dns",
                        format!("CNAME 伪装拦截(刷新) {} -> {}", qname2, target),
                    );
                    // 刷新已确认该键命中拦截：立即作废旧地址，
                    // 下一次查询不能继续拿刷新前的缓存放行。
                    if let Ok(mut c) = engine.cache.lock() {
                        c.remove(&key2);
                    }
                } else {
                    engine.cache_and_reverse(&key2, &qname2, qt, &r);
                }
            }
            if let Ok(mut c) = engine.cache.lock() {
                c.finish_refresh(&key2);
            }
        });
    }

    /// 熔断感知的主/备选择：熔断期内直接备用，半开期试探主上游。
    async fn exchange_with_breaker(
        &self,
        fwd: &[u8],
        req: &Message,
    ) -> (Option<Vec<u8>>, &'static str) {
        // Host server 模式：只替换本次查询的主上游，缓存/Fake-IP/过滤链路已经走完。
        // 不把失败回退到全局 fallback：用户显式指定了域名级上游，静默换走会改变预期。
        if let Some(q) = req.queries().first() {
            let qname = q
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(kind) = self.host_server(&qname) {
                let r = self.query_kind(&kind, fwd, req).await;
                self.record_domain_breaker(&qname, r.is_some());
                return (r, "Host·指定上游");
            }
            // [DNS] 按域名策略：与 Host server 同语义——只替换本次主上游（列表内有序重试），
            // 不静默回退全局 fallback，避免改变用户显式指定的出口预期。
            if let Some(servers) = self.policy_servers(&qname) {
                // 4.0.8：策略指定的多个上游同样竞速，避免串行重试把延迟拉满。
                let r = if servers.len() > 1 {
                    self.race_upstreams(servers, fwd, req).await
                } else {
                    self.query_kind(&servers[0], fwd, req).await
                };
                self.record_domain_breaker(&qname, r.is_some());
                return (r, "DNS·域名策略");
            }
        }
        let open = self
            .breaker
            .lock()
            .map(|b| b.open_until.map(|t| Instant::now() < t).unwrap_or(false))
            .unwrap_or(false);
        if open && !self.fallback.is_empty() {
            let r = self.query_fallback(fwd, req).await;
            if r.is_some() {
                self.stats.record_fallback(FallbackReason::Breaker);
            }
            return (r, "备用·熔断");
        }
        if self.race && !self.fallback.is_empty() {
            // race_query 内部按「主上游自己的结果」更新全局熔断：
            // 备用先回不能算作主上游健康，主上游失败也必须记失败。
            return self.race_query(fwd, req).await;
        }
        let r = self.query_primary(fwd, req).await;
        self.record_breaker(r.is_some());
        if let Some(resp) = r {
            // 异常应答复核：默认只复核私网/保留/广播等明显异常；
            // 非 CN IP 只有显式开启 fallback_geo_check 才复核，避免把正常境外 CDN 当污染。
            if self.fallback_filter && self.should_use_fallback(&resp) && !self.fallback.is_empty()
            {
                if let Some(fb_resp) = self.query_fallback(fwd, req).await {
                    if has_usable_answer(&fb_resp) {
                        self.stats.record_fallback(FallbackReason::Review);
                        return (Some(fb_resp), "备用·污染复核");
                    }
                }
            }
            return (Some(resp), "上游");
        }
        if self.fallback.is_empty() {
            (None, "无备用")
        } else {
            let r = self.query_fallback(fwd, req).await;
            if r.is_some() {
                self.stats.record_fallback(FallbackReason::PrimaryFailure);
            }
            (r, "备用")
        }
    }

    /// 域名级指定上游的健康只落本域名的记录，不触碰全局 breaker。
    fn record_domain_breaker(&self, qname: &str, ok: bool) {
        if !ok {
            self.stats.dns_upstream_fail.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut map) = self.domain_health.lock() {
            let ent = map.entry(qname.to_string()).or_insert((0, None));
            if ok {
                ent.0 = 0;
                ent.1 = None;
            } else {
                ent.0 += 1;
                if ent.0 >= 3 {
                    ent.1 = Some(Instant::now() + Duration::from_secs(30));
                    ent.0 = 0;
                }
            }
        }
    }

    fn record_breaker(&self, ok: bool) {
        if !ok {
            // 上游无响应必须计失败：进熔断/备用判定与诊断，
            // 否则「备用查询 0、失败一堆」是统计黑洞。
            self.stats.dns_upstream_fail.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut b) = self.breaker.lock() {
            if ok {
                b.fails = 0;
                b.open_until = None;
            } else {
                b.fails += 1;
                if b.fails >= 3 {
                    b.open_until = Some(Instant::now() + Duration::from_secs(30));
                    b.fails = 0;
                }
            }
        }
    }

    /// 把真实应答里的 A/AAAA 登记到 IP→域名反查表。
    /// 有效期取「地址记录自身 TTL」与「CNAME 链最短 TTL」的较小值：
    /// 短 TTL 地址过期后，新 UDP 流必须重新解析，不能继续套旧域名规则。
    /// 旧引擎晚到的应答不能改共享反查表；只有当前代次允许写入。
    fn reverse_insert(&self, ip: IpAddr, domain: &str, ttl: u32) {
        if let Ok(mut rev) = self.reverse.lock() {
            if rev.write_allowed(self.generation) {
                rev.insert_exact(ip, domain, ttl);
            }
        }
    }

    fn remember_reverse_answers(&self, qname: &str, msg: &Message) {
        let cname_ttl = msg
            .answers()
            .iter()
            .filter(|a| matches!(a.data(), Some(RData::CNAME(_))))
            .map(|a| a.ttl())
            .min();
        for ans in msg.answers() {
            let ip = match ans.data() {
                Some(RData::A(a)) => std::net::IpAddr::V4(a.0),
                Some(RData::AAAA(a)) => std::net::IpAddr::V6(a.0),
                _ => continue,
            };
            if crate::outbound::is_fake_ip(ip) && !self.fake_enabled {
                continue;
            }
            let ttl = cname_ttl
                .map(|c| c.min(ans.ttl()))
                .unwrap_or_else(|| ans.ttl());
            self.reverse_insert(ip, qname, ttl);
        }
    }

    /// 主/备并发竞速（dnsproxy parallel / sing-box race 同款）：先回先用，输家取消。
    /// 写缓存并建立 Fake-IP 反向映射；NXDOMAIN/空 NOERROR 走负缓存（sing-box 同款）。
    fn cache_and_reverse(&self, key: &str, qname: &str, qtype: RecordType, resp: &[u8]) {
        let Ok(msg) = Message::from_vec(resp) else {
            return;
        };
        // 键必须用「原始客户端查询」的键：上游可能在应答里回 DO=0（不支持 DNSSEC
        // 时这是合规行为），若从应答反推就会和查询键不一致，导致永远不命中。
        let key = key.to_string();
        let rcode = msg.response_code();
        // RFC 2308：NoError 但答案里没有「所查类型」的记录就是 NODATA。
        // 只判断 answers().is_empty() 会把「仅 CNAME、末端没有 A/AAAA」当成
        // 正常应答，按 CNAME TTL 缓存 300s，而 SOA 已给出 2s 负缓存。
        let has_qtype_answer = msg
            .answers()
            .iter()
            .any(|a| qtype == RecordType::ANY || a.record_type() == qtype);
        let cname_ttl = msg
            .answers()
            .iter()
            .filter(|a| matches!(a.data(), Some(RData::CNAME(_))))
            .map(|a| a.ttl())
            .min();
        let negative = rcode == hickory_proto::op::ResponseCode::NXDomain
            || (rcode == hickory_proto::op::ResponseCode::NoError && !has_qtype_answer);
        if negative {
            // RFC 2308：严格按 SOA 的 min(TTL, MINIMUM)，且不能超过 CNAME 链
            // 的有效期。带 CNAME 的 NXDOMAIN 若按别名 120s 缓存，会在别名过期后
            // 继续返回 NXDOMAIN 而不向上游重查。
            let mut ttl = negative_ttl(&msg).unwrap_or(self.negative_ttl).min(300);
            if let Some(c) = cname_ttl {
                ttl = ttl.min(c);
            }
            self.stats.dns_negative.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut c) = self.cache.lock() {
                if ttl > 0 {
                    c.put(key.clone(), resp.to_vec(), ttl);
                } else {
                    c.remove(&key);
                }
            }
        } else if let Some(t) = msg.answers().iter().map(|a| a.ttl()).min() {
            if let Ok(mut c) = self.cache.lock() {
                if t > 0 {
                    c.put(key.clone(), resp.to_vec(), t);
                } else {
                    // 后台刷新拿到 TTL=0 的新地址：旧缓存必须立刻删除，
                    // 否则下一次查询仍会命中旧地址，直到它自然过期。
                    c.remove(&key);
                }
            }
        }
        // 真实 IP 也要记反向映射：Fake-IP 关闭时，UDP 只有目的 IP、没有域名，
        // 不记就匹配不到域名规则（只能落 FINAL）。
        self.remember_reverse_answers(qname, &msg);
    }

    async fn race_query(&self, fwd: &[u8], req: &Message) -> (Option<Vec<u8>>, &'static str) {
        if self.fallback.is_empty() {
            return (None, "无备用");
        }
        let primary = self.query_primary(fwd, req);
        let fallback = self.query_fallback(fwd, req);
        tokio::pin!(primary);
        tokio::pin!(fallback);
        let mut p_done = false;
        let mut f_done = false;
        // 主上游先回但命中污染复核条件时，不能像普通竞速那样直接采纳；
        // 继续等待已经发出的备用查询，再按普通模式的复核规则二选一。
        let mut p_review: Option<Vec<u8>> = None;
        // 先回先用；输家保持存活——一方失败时继续等另一方在途的请求，
        // 而不是取消后重新发起一次全新查询（失败场景延迟翻倍）。
        loop {
            tokio::select! {
                r = &mut primary, if !p_done => {
                    p_done = true;
                    // 全局熔断只看主上游：备用赢下竞速不代表主上游恢复。
                    self.record_breaker(r.is_some());
                    match r {
                        Some(resp)
                            if self.fallback_filter
                                && !self.fallback.is_empty()
                                && self.should_use_fallback(&resp) =>
                        {
                            p_review = Some(resp);
                            // 不 return，继续等备用。
                        }
                        Some(resp) => return (Some(resp), "上游"),
                        None => {}
                    }
                }
                r = &mut fallback, if !f_done => {
                    f_done = true;
                    if let Some(fb) = r {
                        if let Some(primary_resp) = p_review.take() {
                            if has_usable_answer(&fb) {
                                self.stats.record_fallback(FallbackReason::Review);
                                return (Some(fb), "备用·污染复核");
                            }
                            return (Some(primary_resp), "上游");
                        }
                        self.stats.record_fallback(FallbackReason::Race);
                        return (Some(fb), "备用");
                    }
                    // 备用失败/无应答：主上游即使可疑也只能交付它，
                    // 与普通模式「复核备用不可用则保留主结果」一致。
                    if let Some(primary_resp) = p_review.take() {
                        return (Some(primary_resp), "上游");
                    }
                }
            }
            if p_done && f_done {
                return (p_review.map(|r| (Some(r), "上游")).unwrap_or((None, "无")));
            }
        }
    }

    async fn query_upstream(&self, fwd: &[u8], req: &Message) -> Option<Vec<u8>> {
        // 统一走熔断/污染复核路径：后台刷新与直连真实解析不能绕开 fallback-filter。
        self.exchange_with_breaker(fwd, req).await.0
    }

    /// 主上游查询。
    /// 4.0.8：多上游不再串行重试——DoH(6s)+DoT(8s) 串起来最坏 14 秒才出应答，
    /// 而且每次失败都计入熔断，3 次即把上游整体熔断 30s。
    /// 改为全部并发、首个可用即返回，其余自然取消（与 race_query 同一口径）。
    async fn query_primary(&self, req_bytes: &[u8], req: &Message) -> Option<Vec<u8>> {
        match self.primary.len() {
            0 => None,
            1 => self.query_kind(&self.primary[0], req_bytes, req).await,
            _ => self.race_upstreams(&self.primary, req_bytes, req).await,
        }
    }

    /// 同组上游并发竞速：先回先用。仅在「组内」做，不改变主/备优先级语义。
    /// 用 pin 住的 future + select!，不 spawn、不需要 DnsEngine: Clone。
    /// 失败的一方不取消其余在途请求（与 race_query 同一口径），避免失败场景延迟翻倍。
    async fn race_upstreams(
        &self,
        ups: &[UpstreamKind],
        req_bytes: &[u8],
        req: &Message,
    ) -> Option<Vec<u8>> {
        use std::future::Future;
        let mut futs: Vec<_> = ups
            .iter()
            .map(|u| {
                let fut = self.query_kind(u, req_bytes, req);
                Box::pin(fut)
            })
            .collect();
        let mut done = vec![false; futs.len()];
        let mut remaining = futs.len();
        while remaining > 0 {
            // 手工 poll 所有未完成分支：tokio::select! 要求分支数是字面量，
            // 这里用 FuturesUnordered 等价物——直接逐个 try_join 不可行，改为
            // 用 JoinSet 的借用版本：futures 不 spawn，因此用 poll_fn 轮询。
            let (idx, res) = std::future::poll_fn(|cx| {
                for (i, f) in futs.iter_mut().enumerate() {
                    if done[i] {
                        continue;
                    }
                    if let std::task::Poll::Ready(r) = f.as_mut().poll(cx) {
                        return std::task::Poll::Ready((i, r));
                    }
                }
                std::task::Poll::Pending
            })
            .await;
            done[idx] = true;
            remaining -= 1;
            if res.is_some() {
                return res;
            }
        }
        None
    }

    async fn query_fallback(&self, req_bytes: &[u8], req: &Message) -> Option<Vec<u8>> {
        if self.fallback.len() > 1 {
            return self.race_upstreams(&self.fallback, req_bytes, req).await;
        }
        for upstream in &self.fallback {
            if let Some(response) = self.query_kind(upstream, req_bytes, req).await {
                return Some(response);
            }
        }
        None
    }

    /// 执行任意一种上游：主上游与 fallback 共用，fallback 因此也支持 DoH/DoT/UDP。
    async fn query_kind(
        &self,
        kind: &UpstreamKind,
        req_bytes: &[u8],
        req: &Message,
    ) -> Option<Vec<u8>> {
        match kind {
            UpstreamKind::Doh(client, url, headers) => {
                let resp = client
                    .post(url)
                    .headers(headers.clone())
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(req_bytes.to_vec())
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                const MAX_DOH_BYTES: usize = 65536;
                if resp
                    .content_length()
                    .map_or(false, |len| len > MAX_DOH_BYTES as u64)
                {
                    return None;
                }
                let mut resp = resp;
                let mut bytes = Vec::new();
                while let Some(chunk) = resp.chunk().await.ok()? {
                    if chunk.len() > MAX_DOH_BYTES.saturating_sub(bytes.len()) {
                        return None;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                validate_response(&bytes, req)
            }
            UpstreamKind::Dot(host, port) => {
                let resp = self.dot_query(host, *port, req_bytes).await?;
                validate_response(&resp, req)
            }
            UpstreamKind::Udp(host, port) => {
                let addr = resolve_host(host, *port, &self.bootstrap).await?;
                udp_query(addr, req_bytes, req, &self.stats).await
            }
        }
    }

    /// DoT 查询：从连接池取一条空闲连接，池空则新建（最多 4 条并发）；
    /// 空闲超 30s 或出错时丢弃重连，失败自动重试一次。
    async fn dot_query(&self, host: &str, port: u16, req_bytes: &[u8]) -> Option<Vec<u8>> {
        // 等空闲连接的排队时间也算进 8s 预算，否则池满时总耗时可以无限拉长。
        tokio::time::timeout(Duration::from_secs(8), async {
            let _permit = self.dot_sem.acquire().await.ok()?;
            let cached = {
                let mut pool = self.dot_pool.lock().await;
                pool.retain(|c| c.last_used.elapsed() <= Duration::from_secs(30));
                pool.iter()
                    .rposition(|c| c.host == host && c.port == port)
                    .map(|idx| pool.remove(idx))
            };
            let mut conn = match cached {
                Some(c) => c,
                None => DotConn {
                    host: host.to_string(),
                    port,
                    stream: self.dot_connect(host, port).await?,
                    last_used: Instant::now(),
                },
            };
            let result = match dot_exchange(&mut conn, req_bytes).await {
                Ok(r) => {
                    conn.last_used = Instant::now();
                    Some(r)
                }
                Err(_) => {
                    // 连接可能已被对端关闭：重连后重试一次
                    let mut fresh = DotConn {
                        host: host.to_string(),
                        port,
                        stream: self.dot_connect(host, port).await?,
                        last_used: Instant::now(),
                    };
                    let r = dot_exchange(&mut fresh, req_bytes).await.ok();
                    if r.is_some() {
                        conn = fresh;
                    }
                    r
                }
            };
            if result.is_some() {
                let mut pool = self.dot_pool.lock().await;
                if pool.len() < 4 {
                    pool.push(conn);
                }
            }
            result
        })
        .await
        .ok()?
    }

    async fn dot_connect(
        &self,
        host: &str,
        port: u16,
    ) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
        let addr = resolve_host(host, port, &self.bootstrap).await?;
        let tcp = TcpStream::connect(addr).await.ok()?;
        tcp.set_nodelay(true).ok();
        // DoT 连接池里的空闲连接同样会被 NAT 清掉：统一开保活，别等 2 小时默认探测。
        crate::outbound::tune_tcp(&tcp);

        let connector = tokio_rustls::TlsConnector::from(TLS_CONFIG.clone());
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
        connector.connect(server_name, tcp).await.ok()
    }

    fn is_fake_filtered(&self, qname: &str) -> bool {
        self.fake_filter.iter().any(|e| e.matches(qname))
    }

    /// 主上游应答是否需要 fallback 复核：
    /// 1) 命中私网/保留/广播等明显异常 —— 默认开启；
    /// 2) 有 A 记录且不在 CN IP 库 —— 仅 fallback_geo_check=true 时开启。
    /// 「境外 IP」不是污染证据，默认不再因为非 CN 就重新查询明文 UDP。
    fn should_use_fallback(&self, resp: &[u8]) -> bool {
        if !self.fallback_filter {
            return false;
        }
        let Ok(msg) = Message::from_vec(resp) else {
            return false;
        };
        let ranges = self.cn_ips.read().unwrap_or_else(|p| p.into_inner());
        for ans in msg.answers() {
            match ans.data() {
                Some(RData::A(a)) => {
                    let ip = a.0;
                    if is_bogus_v4(ip) {
                        return true;
                    }
                    if self.fallback_geo_check && !ranges.is_empty() && !v4_in_ranges(ip, &ranges) {
                        return true;
                    }
                }
                Some(RData::AAAA(a)) => {
                    if is_bogus_v6(a.0) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Host IP 模式：与 AAAA 过滤共用同一条判定，ANY 同时给 A+AAAA。
    fn host_ip_response(
        &self,
        req: &Message,
        qtype: RecordType,
        qname: &str,
        ips: &[IpAddr],
    ) -> Vec<u8> {
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        let Some(q) = req.queries().first() else {
            return resp.to_vec().unwrap_or_default();
        };
        let want_v4 = qtype == RecordType::A || qtype == RecordType::ANY;
        let want_v6 = (qtype == RecordType::AAAA || qtype == RecordType::ANY) && !self.block_aaaa;
        for ip in ips {
            match ip {
                IpAddr::V4(v4) if want_v4 => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        HOST_TTL,
                        RData::A(A(*v4)),
                    ));
                    // 实际回给客户端的 Host 静态地址也要进反查表：
                    // 否则同域名同 IP，走上游解析的 UDP 能命中域名规则，
                    // 走本地 Host 映射的连接却因为拿不到域名落到默认策略。
                    self.reverse_insert(IpAddr::V4(*v4), qname, HOST_TTL);
                }
                IpAddr::V6(v6) if want_v6 => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        HOST_TTL,
                        RData::AAAA(AAAA(*v6)),
                    ));
                    self.reverse_insert(IpAddr::V6(*v6), qname, HOST_TTL);
                }
                _ => {}
            }
        }
        resp.to_vec().unwrap_or_default()
    }

    /// 遍历 `[Host]` 别名链，查询与拨号两个入口共用。
    /// 返回 (最终 qname, CNAME 链, 末端静态 IP)。末端是上游域名或 server
    /// 条目时 IP 为 None，由调用方按最终 qname 走域名级上游策略。
    fn walk_host_aliases(
        &self,
        original: Name,
        qname: &str,
        alias: &str,
    ) -> Result<(String, Vec<(Name, String)>, Option<Vec<IpAddr>>), ()> {
        let mut current = alias.trim_end_matches('.').to_ascii_lowercase();
        let mut chain: Vec<(Name, String)> = vec![(original, current.clone())];
        let mut visited = HashSet::new();
        visited.insert(qname.trim_end_matches('.').to_ascii_lowercase());
        let mut depth = 0usize;
        loop {
            if depth > 8 {
                logging::warn("dns", format!("Host 别名链超过 8 层，拒绝解析：{}", qname));
                return Err(());
            }
            if !visited.insert(current.clone()) {
                logging::warn("dns", format!("Host 别名循环：{} -> {}", qname, current));
                return Err(());
            }
            let Some(owner) = Name::from_ascii(&current).ok() else {
                return Err(());
            };
            match self.host_entry(&current) {
                Some((HostEntry::Ip(ips), _)) => return Ok((current, chain, Some(ips))),
                Some((HostEntry::Alias(next), _)) => {
                    let next = next.trim_end_matches('.').to_ascii_lowercase();
                    chain.push((owner, next.clone()));
                    current = next;
                    depth += 1;
                }
                // server 由 query_upstream 按最终域名选择；无 Host 条目直接查上游。
                _ => return Ok((current, chain, None)),
            }
        }
    }

    /// Host 别名模式：先递归应用目标名自己的 `[Host]` 配置，最后才查上游。
    /// 多级别名检测循环并限制深度；应答补完整 CNAME 链，客户端能拿到原始名到最终地址。
    async fn host_alias_response(
        &self,
        req: &Message,
        qtype: RecordType,
        qname: &str,
        alias: &str,
        count_query: bool,
        accounting: Option<&QueryBlockAccounting>,
    ) -> HostAliasReply {
        let failed = || HostAliasReply {
            bytes: self.servfail_response(req),
            action: "失败",
            detail: "Host·别名 · 解析失败".to_string(),
        };
        let Some(original) = req.queries().first().map(|q| q.name().clone()) else {
            return failed();
        };
        let Ok((current, chain, target_ips)) = self.walk_host_aliases(original, qname, alias)
        else {
            return failed();
        };

        // 别名不能成为绕过过滤的另一条路径：本地 IP 分支和走上游分支
        // 必须在同一个位置做完整条别名链的检查，不能只在最后查上游时做。
        // 原查询名明确放行时整条链豁免；否则链上任一名字命中拦截都拒绝。
        let filter = self.filter_snapshot();
        if !filter.is_explicit_allow(qname) {
            let mut blocked: Option<crate::hits::RuleIdentity> = None;
            for (_, target) in &chain {
                let hit = filter.match_detail(target);
                if hit.is_block() && (self.block_enabled || hit.route) {
                    blocked = Some(hit.meta);
                    break;
                }
            }
            if blocked.is_none() {
                let hit = filter.match_detail(&current);
                if hit.is_block() && (self.block_enabled || hit.route) {
                    blocked = Some(hit.meta);
                }
            }
            if let Some(meta) = blocked {
                self.account_block(count_query, accounting, Some(&meta), qname);
                logging::info(
                    "dns",
                    format!("Host 别名拦截 {} -> {}（别名链命中规则）", qname, current),
                );
                return HostAliasReply {
                    bytes: self.blocked_response(req, qtype),
                    action: "拦截",
                    detail: format!("Host·别名 · {}", block_source_label(&meta)),
                };
            }
        }

        if let Some(ips) = target_ips {
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_op_code(req.op_code())
                .set_recursion_desired(req.recursion_desired())
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            for q in req.queries() {
                resp.add_query(q.clone());
            }
            for (owner, target) in &chain {
                if let Ok(name) = Name::from_ascii(target) {
                    resp.add_answer(Record::from_rdata(
                        owner.clone(),
                        HOST_TTL,
                        RData::CNAME(CNAME(name)),
                    ));
                }
            }
            let Some(owner) = Name::from_ascii(&current).ok() else {
                return failed();
            };
            let want_v4 = qtype == RecordType::A || qtype == RecordType::ANY;
            let want_v6 =
                (qtype == RecordType::AAAA || qtype == RecordType::ANY) && !self.block_aaaa;
            for ip in ips {
                match ip {
                    IpAddr::V4(v4) if want_v4 => {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            HOST_TTL,
                            RData::A(A(v4)),
                        ));
                        self.reverse_insert(IpAddr::V4(v4), qname, HOST_TTL);
                    }
                    IpAddr::V6(v6) if want_v6 => {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            HOST_TTL,
                            RData::AAAA(AAAA(v6)),
                        ));
                        self.reverse_insert(IpAddr::V6(v6), qname, HOST_TTL);
                    }
                    _ => {}
                }
            }
            let bytes = resp
                .to_vec()
                .unwrap_or_else(|_| self.servfail_response(req));
            return HostAliasReply {
                bytes,
                action: "放行",
                detail: "Host·别名".to_string(),
            };
        }

        let Ok(final_name) = Name::from_ascii(&current) else {
            return failed();
        };
        let mut alias_req = req.clone();
        if let Some(q) = alias_req.queries_mut().first_mut() {
            q.set_name(final_name);
        }
        let fwd = prepare_forward(&alias_req);
        let Ok(bytes) = fwd.to_vec() else {
            return failed();
        };
        let (upstream, via) = self.exchange_with_breaker(&bytes, &alias_req).await;
        let Some(upstream) = upstream else {
            return HostAliasReply {
                bytes: self.servfail_response(req),
                action: "失败",
                detail: format!("Host·别名 · {} · 上游无响应", via),
            };
        };
        let Ok(msg) = Message::from_vec(&upstream) else {
            return failed();
        };
        // 别名查上游也必须复用标准应答校验：普通查询和拨号前解析都会
        // 检查 rebind，别名分支只看 CNAME 会把内网地址直接交给客户端，
        // 并写入反查表。
        if self.rebind_protection && is_rebind(&upstream, qname, &filter) {
            logging::warn("dns", format!("rebind 防护拦截(Host 别名) {}", qname));
            self.stats.dns_cname_blocked.fetch_add(1, Ordering::Relaxed);
            return HostAliasReply {
                bytes: self.blocked_response(req, qtype),
                action: "拦截",
                detail: "Host·别名 · rebind 防护".to_string(),
            };
        }
        // 上游应答里的 CNAME 目标仍要查（别名链本身已在进入本地/上游分支前查过）。
        if !filter.is_explicit_allow(qname) {
            if let Some((target, meta)) = blocked_cname_target(&upstream, &filter, qtype, qname) {
                self.stats.dns_cname_blocked.fetch_add(1, Ordering::Relaxed);
                self.account_block(count_query, accounting, Some(&meta.identity()), &target);
                logging::info(
                    "dns",
                    format!("CNAME 伪装拦截(Host 别名) {} -> {}", qname, target),
                );
                return HostAliasReply {
                    bytes: self.blocked_response(req, qtype),
                    action: "拦截",
                    detail: format!("CNAME 伪装 · {}", block_source_label(&meta)),
                };
            }
        }
        let mut out = Message::new();
        out.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(msg.recursion_available())
            .set_response_code(msg.response_code());
        for q in req.queries() {
            out.add_query(q.clone());
        }
        for (owner, target) in &chain {
            if let Ok(name) = Name::from_ascii(target) {
                out.add_answer(Record::from_rdata(
                    owner.clone(),
                    HOST_TTL,
                    RData::CNAME(CNAME(name)),
                ));
            }
        }
        out.add_answers(msg.answers().iter().cloned());
        out.add_name_servers(msg.name_servers().iter().cloned());
        // 别名查上游拿到的真实地址也要登记反查，否则后续 UDP 流只看到 IP。
        self.remember_reverse_answers(qname, &msg);
        let bytes = out.to_vec().unwrap_or_else(|_| self.servfail_response(req));
        HostAliasReply {
            bytes,
            action: "放行",
            detail: format!("Host·别名 · {} · {}", via, rcode_label(msg.response_code())),
        }
    }

    fn fake_response(&self, req: &Message, qtype: RecordType, qname: &str) -> Vec<u8> {
        // 分配池与反查表在同一段临界区里更新：否则池刚淘汰的地址可能在
        // 反查删除前被另一个查询重新分配，旧域名映射会把新流带错。
        let mut pool = self.fake_pool.lock().unwrap_or_else(|p| p.into_inner());
        let (ip, evicted) = pool.allocate(qname, qtype, FAKE_TTL);
        let mut rev = self.fake_reverse.lock().unwrap_or_else(|p| p.into_inner());
        for old in evicted {
            rev.remove_ip(old);
        }
        // 每次应答都刷新 TTL：重复查询会把热门域名的有效期往后推，
        // 保存时按最近应答时间优先保留它。
        rev.insert(ip, qname, FAKE_TTL);
        drop(rev);
        drop(pool);
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        if let Some(q) = req.queries().first() {
            match ip {
                IpAddr::V4(v4) => {
                    resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(v4))))
                }
                IpAddr::V6(v6) => resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(AAAA(v6)),
                )),
            };
        }
        resp.to_vec().unwrap_or_default()
    }

    /// 空 NOERROR（AAAA 过滤用）：应答存在但无记录，App 会回落到 v4。
    fn empty_response(&self, req: &Message) -> Vec<u8> {
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        resp.to_vec().unwrap_or_default()
    }

    /// 客户端级拦截计数只由顶层查询记一次；ANY 子查询把结果交给外层合并，
    /// 不再各自累加 dns_blocked / 命中历史，避免一次查询被记成两次拦截。
    fn account_block(
        &self,
        count_query: bool,
        accounting: Option<&QueryBlockAccounting>,
        identity: Option<&crate::hits::RuleIdentity>,
        target: &str,
    ) {
        if count_query {
            self.stats.dns_blocked.fetch_add(1, Ordering::Relaxed);
            self.stats.hits.record_blocked();
            if let Some(identity) = identity {
                self.stats.hits.record_hit(identity, target, "block");
            }
        }
        if let Some(acc) = accounting {
            acc.blocked.store(true, Ordering::Release);
            if let Some(identity) = identity {
                if let Ok(mut hit) = acc.hit.lock() {
                    if hit.is_none() {
                        *hit = Some((identity.clone(), target.to_string()));
                    }
                }
            }
        }
    }

    fn blocked_response(&self, req: &Message, qtype: RecordType) -> Vec<u8> {
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        if self.block_mode == "zero" && (qtype == RecordType::A || qtype == RecordType::AAAA) {
            resp.set_response_code(ResponseCode::NoError);
            if let Some(q) = req.queries().first() {
                if qtype == RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        self.block_ttl,
                        RData::A(A(Ipv4Addr::UNSPECIFIED)),
                    ));
                } else {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        self.block_ttl,
                        RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                    ));
                }
            }
        } else {
            resp.set_response_code(ResponseCode::NXDomain);
            // RFC 2308 否定缓存：NXDOMAIN 必须带 SOA，客户端才会按 TTL 缓存。
            // 之前只返回空 NXDOMAIN，广告 SDK 会每几十毫秒重试一次。
            if let Some(q) = req.queries().first() {
                let soa = SOA::new(
                    Name::from_ascii("block.namu.dns.").expect("static SOA mname"),
                    Name::from_ascii("hostmaster.namu.dns.").expect("static SOA rname"),
                    1,
                    60,
                    30,
                    3600,
                    self.block_ttl,
                );
                let mut rec = Record::from_rdata(q.name().clone(), self.block_ttl, RData::SOA(soa));
                rec.set_record_type(RecordType::SOA);
                resp.add_name_server(rec);
            }
        }
        resp.to_vec().unwrap_or_default()
    }

    fn servfail_response(&self, req: &Message) -> Vec<u8> {
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(true)
            .set_response_code(ResponseCode::ServFail);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        resp.to_vec().unwrap_or_default()
    }
}

/// 应答校验（dnsproxy/sing-box 同款）：ID、question、opcode、QR 都必须与请求一致，
/// 防止错配/伪造应答进缓存或回到客户端。
fn validate_response(bytes: &[u8], req: &Message) -> Option<Vec<u8>> {
    let msg = Message::from_vec(bytes).ok()?;
    if msg.message_type() != MessageType::Response {
        return None;
    }
    if msg.id() != req.id() || msg.op_code() != req.op_code() {
        return None;
    }
    // SERVFAIL/REFUSED 等是上游明确失败，不是「查到了空结果」。若当成普通应答：
    // 同组竞速会由它先赢、主备串行不会去查备用、熔断计数也永远归零。
    // NXDOMAIN 与空 NOERROR 是合法 DNS 结论，必须保留原语义。
    if matches!(
        msg.response_code(),
        ResponseCode::ServFail
            | ResponseCode::Refused
            | ResponseCode::FormErr
            | ResponseCode::NotImp
    ) {
        return None;
    }
    if msg.queries().len() != req.queries().len() {
        return None;
    }
    for (a, b) in msg.queries().iter().zip(req.queries().iter()) {
        if a.name() != b.name()
            || a.query_type() != b.query_type()
            || a.query_class() != b.query_class()
        {
            return None;
        }
    }
    Some(bytes.to_vec())
}

/// 按客户端声明的 UDP 载荷裁剪应答：超长时置 TC 位并只留问题段，
/// 让客户端按标准改走 TCP（我们已内置 TCP DNS 服务端），避免被 stub 直接丢弃。
pub fn fit_udp_response(req: &[u8], resp: Vec<u8>) -> Vec<u8> {
    fit_udp_response_limited(req, resp, 4096)
}

/// `path_limit` 是 TUN MTU 允许的 UDP 载荷上限；最终取客户端 EDNS 声明
/// 与该值的较小者。客户端声明 4096 但路径只有 1500 时，超过 1472 的应答
/// 必须置 TC，让客户端走 DNS TCP，而不是被 TUN 静默丢弃。
pub fn fit_udp_response_limited(req: &[u8], resp: Vec<u8>, path_limit: usize) -> Vec<u8> {
    let Ok(req_msg) = Message::from_vec(req) else {
        return resp;
    };
    let max = req_msg
        .extensions()
        .as_ref()
        .map(|e| e.max_payload() as usize)
        .unwrap_or(512)
        .clamp(512, 4096)
        .min(path_limit.clamp(512, 4096));
    if resp.len() <= max {
        return resp;
    }
    let Ok(resp_msg) = Message::from_vec(&resp) else {
        return resp;
    };
    let mut out = Message::new();
    out.set_id(req_msg.id())
        .set_message_type(MessageType::Response)
        .set_op_code(req_msg.op_code())
        .set_recursion_desired(req_msg.recursion_desired())
        .set_recursion_available(true)
        .set_truncated(true)
        .set_response_code(resp_msg.response_code());
    for q in req_msg.queries() {
        out.add_query(q.clone());
    }
    out.to_vec().unwrap_or(resp)
}

/// DNS rebind 防护（dnsmasq stop-dns-rebind / AdGuard 同款）：
/// 公网域名解析出私网/环回/链路本地等保留地址视为投毒，白名单域豁免。
/// 检查上游应答的 CNAME 链目标是否命中拦截规则。
///
/// 拦截日志的来源标注：用规则身份里的归属名（规则源/「本地广告域名」/模块名），
/// 让 DNS 日志能分清「本地规则」与「哪份规则集命中」。仅影响展示，匹配行为不变。
fn block_source_label(meta: &crate::hits::RuleIdentity) -> String {
    let name = meta.source_name.trim();
    // 本机手写规则 / 无身份的兜底仍然叫「本地规则」，与旧口径保持一致。
    if name.is_empty() || meta.source_id.eq_ignore_ascii_case("config") {
        return "本地规则".to_string();
    }
    name.to_string()
}

/// 广告主常用「第一方域名 CNAME 到广告域名」的伪装：查询名本身正常，
/// 只查 qname 会整条放过去。这里对链上每个 CNAME 目标再过一遍规则。
///
/// 只对 A/AAAA 查询生效：其他类型（MX/TXT/SRV）没有「连接目标」语义，
/// 拦截它们只会造成误伤。
fn blocked_cname_target(
    bytes: &[u8],
    filter: &FilterEngine,
    qtype: RecordType,
    qname: &str,
) -> Option<(String, crate::hits::RuleIdentity)> {
    if qtype != RecordType::A && qtype != RecordType::AAAA {
        return None;
    }
    // 原查询名在首轮已明确放行（`@@` 白名单或本地 DIRECT）：链上目标不能再用
    // 普通广告规则把它拦回去（$important 的高优先级语义仍由外层维持）。
    if filter.is_explicit_allow(qname) {
        return None;
    }
    let msg = Message::from_vec(bytes).ok()?;
    for ans in msg.answers() {
        let Some(RData::CNAME(c)) = ans.data() else {
            continue;
        };
        let target = c.0.to_utf8().trim_end_matches('.').to_ascii_lowercase();
        if target.is_empty() {
            continue;
        }
        let m = filter.match_detail(&target);
        if m.is_block() {
            return Some((target, m.meta));
        }
    }
    None
}

fn is_rebind(bytes: &[u8], qname: &str, filter: &FilterEngine) -> bool {
    if filter.is_allowed(qname) {
        return false;
    }
    let Ok(msg) = Message::from_vec(bytes) else {
        return false;
    };
    msg.answers().iter().any(|a| match a.data() {
        Some(RData::A(a)) => {
            let ip = a.0;
            let o = ip.octets();
            ip.is_private() || ip.is_loopback() || ip.is_link_local()
                || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast()
                // CGNAT 100.64/10 与基准测试段 198.18/15（后者与 Fake-IP 段重叠）
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        Some(RData::AAAA(a)) => {
            let ip = a.0;
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xFF00) == 0xFF00 // 组播 ff00::/8
        }
        _ => false,
    })
}

/// Fake-IP 基线排除表（mihomo fake-ip-filter 同款）：
/// 局域网、系统联网探测、NTP/STUN 必须拿真实地址，否则会被 Fake-IP 误判。
fn default_fake_filter() -> Vec<String> {
    [
        "*.lan",
        "*.local",
        "*.localdomain",
        "*.home.arpa",
        "local",
        "localhost",
        "*.localhost",
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "*.msftncsi.com",
        "www.msftconnecttest.com",
        "*.msftconnecttest.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "captive.apple.com",
        "time.*.com",
        "ntp.*.com",
        "*.ntp.org",
        "stun.*",
        "*.stun.*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// 域名通配符匹配，只支持 `*`（mihomo fake-ip-filter 的常见写法），大小写不敏感。
/// Fake-IP 排除条目：含 * / ? 走 glob；裸域为后缀语义（含自身与全部子域，
/// 与 Loon always-real-ip / skip-proxy 一致），预计算 ".后缀" 避免热路径分配。
struct FakeFilterEntry {
    pattern: String,
    dot: String,
    glob: bool,
}

impl FakeFilterEntry {
    fn new(pattern: String) -> Self {
        // mihomo fake-ip-filter 的 `+.` 前缀 = 后缀语义，归一化成裸域。
        let pattern = pattern
            .strip_prefix("+.")
            .map(|r| r.to_string())
            .unwrap_or(pattern);
        let glob = pattern.contains('*') || pattern.contains('?');
        let dot = format!(".{}", pattern);
        Self { pattern, dot, glob }
    }

    fn matches(&self, qname: &str) -> bool {
        if self.glob {
            wildcard_match(&self.pattern, qname)
        } else {
            qname == self.pattern || qname.ends_with(self.dot.as_str())
        }
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_bogus_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_bogus_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xFF00) == 0xFF00
}

fn v4_in_ranges(ip: Ipv4Addr, ranges: &[(u32, u32)]) -> bool {
    let n = u32::from(ip);
    let mut lo = 0usize;
    let mut hi = ranges.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (start, end) = ranges[mid];
        if n < start {
            hi = mid;
        } else if n > end {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    false
}

/// fallback 复核结果是否可用：至少有一条非保留 A/AAAA。
fn has_usable_answer(resp: &[u8]) -> bool {
    let Ok(msg) = Message::from_vec(resp) else {
        return false;
    };
    msg.answers().iter().any(|a| match a.data() {
        Some(RData::A(v)) => !is_bogus_v4(v.0),
        Some(RData::AAAA(v)) => !is_bogus_v6(v.0),
        _ => false,
    })
}

/// 转发前准备：剥掉 EDNS Client Subnet（AdGuard/dnsproxy 默认），
/// 并把 EDNS UDP 载荷抬到 1232，减少大应答被截断后回退 TCP（sing-box/dnsproxy 同款）。
fn prepare_forward(req: &Message) -> Message {
    let mut fwd = req.clone();
    match fwd.extensions_mut() {
        Some(edns) => {
            edns.options_mut().remove(EdnsCode::Subnet);
            if edns.max_payload() < 1232 {
                edns.set_max_payload(1232);
            }
        }
        None => {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            fwd.set_edns(edns);
        }
    }
    fwd
}

fn parse_upstream(cfg: &DnsConfig) -> Vec<UpstreamKind> {
    let mut values: Vec<UpstreamKind> = cfg
        .upstream
        .split([',', '\n'])
        .filter_map(|raw| {
            build_upstream(cfg, raw, true)
                .or_else(|| parse_host_port(raw.trim(), 53).map(|(h, p)| UpstreamKind::Udp(h, p)))
        })
        .collect();
    if values.is_empty() {
        // 主上游为空时整条 fallback 顶上当主用，此时它才该带鉴权头。
        values = cfg
            .fallback
            .split([',', '\n'])
            .filter_map(|raw| build_upstream(cfg, raw, true))
            .collect();
    }
    values
}

fn parse_fallback(cfg: &DnsConfig) -> Vec<UpstreamKind> {
    if cfg.fallback.trim().is_empty() {
        return Vec::new();
    }
    cfg.fallback
        .split([',', '\n'])
        .filter_map(|raw| {
            build_upstream(cfg, raw, false)
                .or_else(|| parse_host_port(raw.trim(), 53).map(|(h, p)| UpstreamKind::Udp(h, p)))
        })
        .collect()
}

fn build_upstream(cfg: &DnsConfig, raw: &str, auth: bool) -> Option<UpstreamKind> {
    let u = raw.trim();
    if u.is_empty() {
        return None;
    }
    if u.starts_with("https://") || u.starts_with("http://") {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .use_rustls_tls();
        let bootstrap = cfg.bootstrap.trim();
        if !bootstrap.is_empty() {
            // 旧实现把 Bootstrap IP 直接塞进 reqwest 的 resolve(host, ip)，
            // 实际连接目标变成了 Bootstrap 服务器本身；Bootstrap 与 DoH
            // 不在同一地址时必然失败。这里只替换「域名→地址」解析，
            // URL 主机名原样保留，TLS SNI/证书校验仍针对 DoH 域名。
            builder = builder.dns_resolver(Arc::new(BootstrapResolver {
                bootstrap: bootstrap.to_string(),
            }));
        }
        // 自定义鉴权头只属于主上游链。备用、域名策略和 Host 指定的上游可能是
        // 完全另一个服务商，把凭据发过去等于泄露；跨源的条件请求也由调用方自理。
        let mut headers = HeaderMap::new();
        for (k, v) in cfg.headers.iter().filter(|_| auth) {
            match (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                (Ok(name), Ok(value)) => {
                    headers.insert(name, value);
                }
                _ => logging::warn("dns", format!("忽略无效 DoH Header: {}", k)),
            }
        }
        let client = builder.build().unwrap_or_else(|_| reqwest::Client::new());
        return Some(UpstreamKind::Doh(client, u.to_string(), headers));
    }
    if let Some(rest) = u
        .strip_prefix("tls://")
        .or_else(|| u.strip_prefix("dot://"))
    {
        let (host, port) = parse_host_port(rest, 853).unwrap_or((rest.to_string(), 853));
        if host.is_empty() {
            return None;
        }
        return Some(UpstreamKind::Dot(host, port));
    }
    let rest = u.strip_prefix("udp://").unwrap_or(u);
    let (host, port) = parse_host_port(rest, 53)?;
    if host.is_empty() {
        return None;
    }
    Some(UpstreamKind::Udp(host, port))
}

fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let end = s.find(']')?;
        let host = s[1..end].to_string();
        let port = s[end + 1..]
            .trim_start_matches(':')
            .trim()
            .parse::<u16>()
            .unwrap_or(default_port);
        return Some((host, port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((s.to_string(), default_port))
}

/// reqwest 的域名解析器：DoH 域名只用 Bootstrap DNS 解析，绝不把
/// Bootstrap 服务器地址当成 DoH 服务器地址。TLS 仍按 URL 域名校验。
struct BootstrapResolver {
    bootstrap: String,
}

impl reqwest::dns::Resolve for BootstrapResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let bootstrap = self.bootstrap.clone();
        Box::pin(async move {
            let ip = if let Ok(ip) = host.parse::<IpAddr>() {
                ip
            } else {
                let from_bootstrap = if let Ok(bs) = bootstrap.trim().parse::<IpAddr>() {
                    bootstrap_lookup(bs, &host).await
                } else {
                    None
                };
                match from_bootstrap {
                    Some(ip) => ip,
                    None => tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                        .map(|a| a.ip())
                        .ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                format!("Bootstrap 无法解析 DoH 域名 {host}"),
                            )
                        })?,
                }
            };
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

async fn resolve_host(host: &str, port: u16, bootstrap: &str) -> Option<SocketAddr> {
    // Android 下发的链路本地 IPv6 DNS 形如 fe80::1%wlan0：必须把接口名
    // 解析成 scope_id，否则内核不知道从哪张网卡发出，send 会直接失败。
    if let Some(addr) = scoped_literal(host, port) {
        return Some(addr);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    // 上游写域名时，用 bootstrap DNS 真正解析它，而不是直接把 bootstrap 当上游地址连（原实现的 bug）。
    if let Ok(bs) = bootstrap.trim().parse::<IpAddr>() {
        if let Some(ip) = bootstrap_lookup(bs, host).await {
            return Some(SocketAddr::new(ip, port));
        }
    }
    let target = format!("{}:{}", host, port);
    let mut addrs = tokio::net::lookup_host(target).await.ok()?;
    addrs.next()
}

/// 解析带接口作用域的 IPv6 字面量：`fe80::1%wlan0` 或 `fe80::1%3`。
/// 接口名通过 if_nametoindex 转成 scope_id；数字直接当 scope_id 使用。
fn scoped_literal(host: &str, port: u16) -> Option<SocketAddr> {
    let (ip_text, zone) = host.split_once('%')?;
    let ip: Ipv6Addr = ip_text.trim().parse().ok()?;
    let scope = if let Ok(n) = zone.parse::<u32>() {
        n
    } else {
        let name = std::ffi::CString::new(zone).ok()?;
        let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if idx == 0 {
            return None;
        }
        idx
    };
    Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)))
}

async fn bootstrap_query_one(bs: IpAddr, ok_name: &Name, qtype: RecordType) -> Option<IpAddr> {
    let mut msg = Message::new();
    let salt = if qtype == RecordType::AAAA {
        0x1337u16
    } else {
        0u16
    };
    msg.set_id(((crate::stats::now_ms() & 0xffff) as u16) ^ salt)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(ok_name.clone(), qtype));
    let bytes = msg.to_vec().ok()?;
    let bind: SocketAddr = if bs.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(SocketAddr::new(bs, 53)).await.ok()?;
    sock.send(&bytes).await.ok()?;
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    let resp = Message::from_vec(&buf).ok()?;
    if resp.id() != msg.id() || resp.message_type() != MessageType::Response {
        return None;
    }
    let question_ok = resp
        .queries()
        .first()
        .map(|q| q.name() == ok_name && q.query_type() == qtype)
        .unwrap_or(false);
    if !question_ok {
        return None;
    }
    for a in resp.answers() {
        match a.data() {
            Some(RData::A(v)) => return Some(IpAddr::V4(v.0)),
            Some(RData::AAAA(v)) => return Some(IpAddr::V6(v.0)),
            _ => {}
        }
    }
    None
}

/// 向 bootstrap DNS 并发竞速查 A / AAAA，任一族先返回有效 IP 即返回。
pub(crate) async fn bootstrap_lookup(bs: IpAddr, host: &str) -> Option<IpAddr> {
    let ok_name = Name::from_ascii(host).ok()?;
    let f4 = bootstrap_query_one(bs, &ok_name, RecordType::A);
    let f6 = bootstrap_query_one(bs, &ok_name, RecordType::AAAA);
    tokio::pin!(f4);
    tokio::pin!(f6);
    let mut done4 = false;
    let mut done6 = false;
    loop {
        tokio::select! {
            res = &mut f4, if !done4 => {
                done4 = true;
                if let Some(ip) = res {
                    return Some(ip);
                }
            }
            res = &mut f6, if !done6 => {
                done6 = true;
                if let Some(ip) = res {
                    return Some(ip);
                }
            }
            else => return None,
        }
    }
}

async fn dot_exchange(conn: &mut DotConn, req_bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    if req_bytes.len() > 0xFFFF {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DoT 查询超过 65535 字节",
        ));
    }
    let mut out = Vec::with_capacity(req_bytes.len() + 2);
    out.extend_from_slice(&(req_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(req_bytes);
    conn.stream.write_all(&out).await?;
    conn.stream.flush().await?;
    let mut len_buf = [0u8; 2];
    conn.stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    conn.stream.read_exact(&mut resp).await?;
    Ok(resp)
}

async fn udp_query(addr: SocketAddr, req: &[u8], orig: &Message, stats: &Stats) -> Option<Vec<u8>> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    sock.send(req).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    // TC 截断必须转 TCP 重查（sing-box/dnsproxy 同款），否则大应答被截断后缓存脏数据。
    if let Ok(msg) = Message::from_vec(&buf) {
        if msg.truncated() {
            stats.dns_tcp_retry.fetch_add(1, Ordering::Relaxed);
            return tcp_query(addr, req, orig).await;
        }
    }
    validate_response(&buf, orig)
}

async fn tcp_query(addr: SocketAddr, req: &[u8], orig: &Message) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut tcp = TcpStream::connect(addr).await.ok()?;
        tcp.set_nodelay(true).ok();
        // DoT 连接池里的空闲连接同样会被 NAT 清掉：统一开保活，别等 2 小时默认探测。
        crate::outbound::tune_tcp(&tcp);

        let mut out = Vec::with_capacity(req.len() + 2);
        out.extend_from_slice(&(req.len() as u16).to_be_bytes());
        out.extend_from_slice(req);
        tcp.write_all(&out).await.ok()?;
        let mut len_buf = [0u8; 2];
        tcp.read_exact(&mut len_buf).await.ok()?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len > 65535 {
            return None;
        }
        let mut resp = vec![0u8; len];
        tcp.read_exact(&mut resp).await.ok()?;
        validate_response(&resp, orig)
    })
    .await
    .ok()?
}

fn root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[cfg(test)]
mod tests {
    #[test]
    fn doh_auth_headers_stay_on_primary_chain() {
        use super::{build_upstream, UpstreamKind};
        use crate::config::DnsConfig;
        let mut cfg = DnsConfig::default();
        cfg.headers
            .insert("Authorization".into(), "Bearer secret".into());
        match build_upstream(&cfg, "https://dns.example.com/dns-query", true)
            .expect("主上游应可解析")
        {
            UpstreamKind::Doh(_, _, h) => assert_eq!(
                Some("Bearer secret"),
                h.get("authorization").and_then(|v| v.to_str().ok())
            ),
            _ => panic!("主上游应为 DoH"),
        }
        // 备用、域名策略和 Host 指定的上游可能是另一家服务商，绝不能带主上游凭据。
        match build_upstream(&cfg, "https://dns.other.net/dns-query", false)
            .expect("备用应可解析")
        {
            UpstreamKind::Doh(_, _, h) => assert!(h.is_empty(), "备用上游带上了鉴权头"),
            _ => panic!("备用应为 DoH"),
        }
    }

    #[test]
    fn scoped_ipv6_literal_keeps_interface_scope() {
        use super::scoped_literal;
        use std::net::{IpAddr, Ipv6Addr, SocketAddr};
        // 链路本地 IPv6 DNS：必须带 scope_id，否则 fe80:: 无路由域。
        let got = scoped_literal("fe80::1%3", 53).expect("数字作用域应解析");
        match got {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.ip(), &Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
                assert_eq!(v6.scope_id(), 3);
            }
            other => panic!("应为 IPv6，实际 {:?}", other),
        }
        // 普通字面量不走作用域分支。
        assert!(scoped_literal("1.1.1.1", 53).is_none());
        assert!(scoped_literal("fe80::1", 53).is_none());
    }

    #[test]
    fn dns_cache_scope_binds_system_network_identity() {
        use super::dns_cache_scope;
        use crate::config::DnsConfig;
        let base = DnsConfig {
            upstream: "udp://192.168.1.1:53".into(),
            cache_network: "100/wlan0".into(),
            ..DnsConfig::default()
        };
        let other = DnsConfig {
            cache_network: "101/wlan0".into(),
            ..base.clone()
        };
        assert_ne!(
            dns_cache_scope(&base),
            dns_cache_scope(&other),
            "同一 DNS 地址在不同网络下必须使用不同缓存作用域"
        );
    }

    #[test]
    fn dns_does_not_add_a_public_fallback() {
        use super::{parse_fallback, parse_upstream, HostEntry, HostMap, UpstreamKind};
        use crate::config::DnsConfig;

        let mut cfg: DnsConfig =
            serde_json::from_str(r#"{"upstream":""}"#).expect("valid DNS config");
        assert!(DnsConfig::default().fallback.is_empty());
        assert!(parse_upstream(&cfg).is_empty());
        assert!(parse_fallback(&cfg).is_empty());

        cfg.hosts
            .insert("internal.example".into(), "192.0.2.10".into());
        let hosts = HostMap::from_config(&cfg, None, None);
        assert!(matches!(
            hosts.lookup("internal.example"),
            Some((HostEntry::Ip(_), _))
        ));

        cfg.fallback = "udp://192.0.2.53:53".into();
        assert!(
            matches!(&parse_upstream(&cfg)[..], [UpstreamKind::Udp(host, 53)] if host == "192.0.2.53")
        );
    }

    #[test]
    fn host_map_classifies_ip_alias_server_and_wildcard() {
        use super::{HostEntry, HostMap, UpstreamKind};
        use crate::config::DnsConfig;
        let mut cfg = DnsConfig::default();
        cfg.hosts
            .insert("ip.example".into(), "1.2.3.4, 2001:db8::1".into());
        cfg.hosts
            .insert("*.wild.example".into(), "alias.example".into());
        cfg.hosts
            .insert("server.example".into(), "server:1.1.1.1".into());
        cfg.hosts
            .insert("bad.example".into(), "server:system".into());
        let primary = UpstreamKind::Udp("192.0.2.53".into(), 53);
        let map = HostMap::from_config(&cfg, Some(&primary), None);
        assert!(matches!(map.lookup("ip.example"), Some((HostEntry::Ip(v), _)) if v.len() == 2));
        assert!(
            matches!(map.lookup("a.wild.example"), Some((HostEntry::Alias(v), _)) if v == "alias.example")
        );
        assert!(map.lookup("wild.example").is_none(), "*. 不匹配 apex");
        assert!(matches!(
            map.lookup("server.example"),
            Some((HostEntry::Server(_), _))
        ));
        assert!(map.lookup("bad.example").is_none());
        assert!(map.rejected.iter().any(|s| s.contains("server:system")));
    }

    #[tokio::test]
    async fn race_upstreams_returns_fast_winner_without_waiting_slow_loser() {
        // 4.0.8：主/备/策略上游多地址必须并发，串行会把 DoH(6s)+DoT(8s) 拉满。
        let e = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let ups = vec![
            UpstreamKind::Dot("192.0.2.1".into(), 853),
            UpstreamKind::Dot("192.0.2.2".into(), 853),
        ];
        // 构造两个永不成功的上游（TEST-NET 不可达），竞速应在有限时间内全部失败返回，
        // 而不是一个接一个地把超时串起来。这里只验证「不会 panic、结果为 None」。
        let msg = Message::new();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            e.race_upstreams(&ups, &[0u8; 12], &msg),
        )
        .await;
        assert!(r.is_ok(), "竞速自身不得挂死");
        assert!(r.unwrap().is_none());
    }

    #[test]
    fn dns_policy_longest_suffix_wins_and_hijack_flag() {
        let cfg = DnsConfig {
            policies: vec![
                crate::config::DnsPolicyConf {
                    pattern: "example.com".into(),
                    servers: "1.1.1.1".into(),
                },
                crate::config::DnsPolicyConf {
                    pattern: "*.ads.example.com".into(),
                    servers: "8.8.8.8,9.9.9.9".into(),
                },
            ],
            ..Default::default()
        };
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let hit = e
            .policy_servers("x.ads.example.com")
            .expect("最长后缀应命中");
        assert_eq!(hit.len(), 2, "策略列表内有序重试");
        assert!(e.policy_servers("example.com").is_some(), "裸域含自身");
        assert!(e.policy_servers("a.example.com").is_some(), "裸域含子域");
        assert!(e.policy_servers("other.com").is_none());
        assert!(e.hijack_enabled(), "hijack 默认开");
        let cfg2 = DnsConfig {
            hijack: false,
            ..Default::default()
        };
        let e2 = DnsEngine::new(
            &cfg2,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        assert!(!e2.hijack_enabled());
    }

    #[test]
    fn fake_filter_bare_domain_is_suffix() {
        let cfg = DnsConfig {
            fake_ip_filter: vec![
                "example.com".into(),
                "*.glob.com".into(),
                "+.plus.org".into(),
            ],
            ..Default::default()
        };
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        assert!(e.is_fake_filtered("example.com"), "裸域含自身");
        assert!(
            e.is_fake_filtered("a.example.com"),
            "裸域含子域（Loon always-real-ip 语义）"
        );
        assert!(!e.is_fake_filtered("notexample.com"));
        assert!(e.is_fake_filtered("x.glob.com"), "glob 子域命中");
        assert!(!e.is_fake_filtered("glob.com"), "glob 不含裸域");
        assert!(e.is_fake_filtered("a.plus.org"), "+. 前缀归一为后缀");
        assert!(e.is_fake_filtered("plus.org"), "+. 前缀含裸域");
    }

    #[test]
    fn host_server_gate_uses_existing_upstream_protocols() {
        use super::{HostEntry, HostMap, UpstreamKind};
        use crate::config::DnsConfig;
        let mut cfg = DnsConfig::default();
        cfg.hosts.insert(
            "doh.example".into(),
            "server:https://dns.example/dns-query".into(),
        );
        cfg.hosts
            .insert("udp.example".into(), "server:1.1.1.1".into());
        let doh = UpstreamKind::Doh(
            reqwest::Client::new(),
            "https://dns.alidns.com/dns-query".into(),
            reqwest::header::HeaderMap::new(),
        );
        let map = HostMap::from_config(&cfg, Some(&doh), None);
        assert!(matches!(
            map.lookup("doh.example"),
            Some((HostEntry::Server(UpstreamKind::Doh(..)), _))
        ));
        assert!(map.lookup("udp.example").is_none());
        assert!(map.rejected.iter().any(|s| s.contains("没有 udp 客户端")));
    }

    #[test]
    fn host_ip_response_does_not_bypass_aaaa_or_fake_ip() {
        use super::{DnsEngine, HOST_TTL};
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        let mut cfg = DnsConfig::default();
        cfg.hosts
            .insert("ip.example".into(), "1.2.3.4, 2001:db8::1".into());
        let engine = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            false,
        );
        let mut req = query(11, "ip.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let bytes = engine.host_ip_response(
            &req,
            RecordType::A,
            "ip.example",
            &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
        );
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.answers().len(), 1);
        assert_eq!(msg.answers()[0].ttl(), HOST_TTL);
        assert!(
            matches!(msg.answers()[0].data(), Some(RData::A(a)) if a.0 == Ipv4Addr::new(1, 2, 3, 4))
        );
        // Host 静态 IP 必须登记反查，后续 UDP 只有目的 IP 时才能重新套域名规则。
        assert_eq!(
            engine
                .reverse
                .lock()
                .unwrap()
                .lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
                .as_deref(),
            Some("ip.example")
        );
        // 关闭 AAAA 时，即使 Host 有 v6 也不返回。
        let engine_blocked = DnsEngine::new(
            &DnsConfig {
                policies: Vec::new(),
                hijack: true,
                block_aaaa: true,
                ..DnsConfig::default()
            },
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            false,
        );
        let bytes = engine_blocked.host_ip_response(
            &req,
            RecordType::ANY,
            "ip.example",
            &[IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))],
        );
        let msg = Message::from_vec(&bytes).unwrap();
        assert!(msg.answers().is_empty());
    }

    #[test]
    fn cache_hit_rebuilds_id_question_and_recursion_desired() {
        // 缓存键按规范化域名共享：第二条查询的大小写拼写与 RD 都不同，
        // 命中后必须按当前查询重建外壳（RFC 1035：应答复制当前查询的 RD）。
        let engine = DnsEngine::new(
            &crate::config::DnsConfig::default(),
            Arc::new(crate::engine::FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let first = query(1, "example.com");
        let mut cached = response_of(&first);
        cached.add_answer(Record::from_rdata(
            Name::from_str("example.com").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(9, 9, 9, 9))),
        ));
        engine
            .cache
            .lock()
            .unwrap()
            .put("example.com|1".into(), cached.to_vec().unwrap(), 300);

        let mut second = query(7, "example.com");
        second.queries_mut()[0].set_name(Name::from_ascii("EXAMPLE.com").unwrap());
        second.set_recursion_desired(false);
        let (bytes, stale) = engine
            .cache
            .lock()
            .unwrap()
            .get_for("example.com|1", 7, Some(&second))
            .expect("cache hit");
        assert!(!stale);
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.id(), 7);
        assert!(!msg.recursion_desired());
        assert_eq!(msg.queries().len(), 1);
        assert_eq!(msg.queries()[0].name().to_utf8(), "EXAMPLE.com.");
        assert_eq!(msg.queries()[0].query_type(), RecordType::A);
        assert_eq!(msg.answers().len(), 1);
    }

    #[test]
    fn cache_hit_caps_answer_ttl_to_remaining_lifetime() {
        let mut c = Cache::new(8, 60);
        let req = query(1, "cap.example.com");
        let mut resp = response_of(&req);
        resp.add_answer(Record::from_rdata(
            Name::from_str("cap.example.com").unwrap(),
            600,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 30))),
        ));
        c.put("cap".into(), resp.to_vec().unwrap(), 600);
        let (bytes, stale) = c.get("cap", 1).expect("cache hit");
        assert!(!stale);
        let msg = Message::from_vec(&bytes).unwrap();
        let ttl = msg.answers()[0].ttl();
        assert!(
            ttl <= 60,
            "命中 TTL {ttl}s 不能超过条目剩余有效期（max_ttl=60s）"
        );
    }

    #[test]
    fn cname_check_exempts_whitelisted_query_name() {
        // @@ 白名单是「明确放行」：首次匹配已放行，链上目标不能再用普通广告规则拦回去。
        let mut filter = FilterEngine::new();
        filter.add_line("||ads.example.com^");
        filter.add_line("@@||first.example.com^");
        let mut resp = Message::new();
        resp.set_message_type(MessageType::Response);
        resp.add_query(Query::query(
            Name::from_str("first.example.com").unwrap(),
            RecordType::A,
        ));
        resp.add_answer(Record::from_rdata(
            Name::from_str("first.example.com").unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_str("ads.example.com").unwrap())),
        ));
        let bytes = resp.to_vec().unwrap();
        assert!(
            blocked_cname_target(&bytes, &filter, RecordType::A, "first.example.com").is_none()
        );
        // 没有白名单时仍拦链上目标。
        assert!(
            blocked_cname_target(&bytes, &filter, RecordType::A, "other.example.com").is_some()
        );
    }

    #[test]
    fn cache_key_isolates_query_semantics() {
        use hickory_proto::rr::{DNSClass, RecordType};
        let plain = cache_key("a.example", RecordType::A, DNSClass::IN, false, false);
        let dnssec = cache_key("a.example", RecordType::A, DNSClass::IN, true, false);
        let cd = cache_key("a.example", RecordType::A, DNSClass::IN, false, true);
        let aaaa = cache_key("a.example", RecordType::AAAA, DNSClass::IN, false, false);
        assert_ne!(plain, dnssec, "DO 位不同不能共用缓存");
        assert_ne!(plain, cd, "CD 位不同不能共用缓存");
        assert_ne!(plain, aaaa);
    }

    use crate::engine::FilterEngine;

    #[test]
    fn cache_persists_across_restart() {
        let dir = std::env::temp_dir().join(format!("namu-cache-{}", crate::stats::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.json").to_string_lossy().to_string();
        let cfg = DnsConfig::default();
        let mut e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        e.set_cache_path(Some(path.clone()));
        let bytes = response_of(&query(1, "warm.example.com")).to_vec().unwrap();
        e.cache
            .lock()
            .unwrap()
            .put("warm.example.com|1".into(), bytes, 600);
        e.save_cache();
        let mut e2 = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        e2.set_cache_path(Some(path));
        let mut c = e2.cache.lock().unwrap();
        assert!(c.get("warm.example.com|1", 1).is_some());
        drop(c);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cache_save_retries_after_directory_returns() {
        let dir = std::env::temp_dir().join(format!(
            "namu-cache-retry-{}-{}",
            std::process::id(),
            crate::stats::now_ms()
        ));
        let missing = dir.join("missing");
        let path = missing.join("c.json").to_string_lossy().to_string();
        let cfg = DnsConfig::default();
        let mut e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        e.set_cache_path(Some(path.clone()));
        let bytes = response_of(&query(1, "retry.example.com"))
            .to_vec()
            .unwrap();
        e.cache
            .lock()
            .unwrap()
            .put("retry.example.com|1".into(), bytes, 600);
        // 目录不存在：首次写盘失败，但不能把 dirty 清掉。
        e.save_cache();
        assert!(e.cache.lock().unwrap().dirty, "写盘失败必须保留待保存状态");
        std::fs::create_dir_all(&missing).unwrap();
        e.save_cache();
        assert!(
            !e.cache.lock().unwrap().dirty,
            "恢复目录后重试成功应清 dirty"
        );
        let saved = std::fs::read_to_string(&path).expect("目录恢复后必须重新落盘");
        assert!(saved.contains("retry.example.com"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn late_reverse_write_from_old_engine_is_discarded_after_adoption() {
        let cfg = DnsConfig::default();
        let old = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        old.reverse
            .lock()
            .unwrap()
            .insert("1.2.3.4".parse().unwrap(), "early.example", 60);
        let mut new = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        new.adopt_reverse_from(&old);
        assert_ne!(new.generation(), old.generation());
        // 查询在旧引擎上发起、热重载后才完成：旧引擎已被丢弃，
        // 这条应答没有交付给客户端，不能污染新引擎共享的反查表。
        let mut msg = Message::new();
        msg.add_answer(Record::from_rdata(
            Name::from_ascii("late.example").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(5, 6, 7, 8))),
        ));
        old.remember_reverse_answers("late.example", &msg);
        assert_eq!(
            new.reverse
                .lock()
                .unwrap()
                .lookup("5.6.7.8".parse().unwrap()),
            None
        );
        // 已经交付过的旧映射仍保留。
        assert_eq!(
            new.reverse
                .lock()
                .unwrap()
                .lookup("1.2.3.4".parse().unwrap())
                .as_deref(),
            Some("early.example")
        );
    }

    #[test]
    fn servfail_is_retryable_error_but_nxdomain_is_result() {
        let req = query(7, "rcode.example.com");
        let mut resp = response_of(&req);
        resp.set_response_code(ResponseCode::ServFail);
        assert!(
            validate_response(&resp.to_vec().unwrap(), &req).is_none(),
            "SERVFAIL 不能当成成功应答"
        );
        resp.set_response_code(ResponseCode::Refused);
        assert!(validate_response(&resp.to_vec().unwrap(), &req).is_none());
        resp.set_response_code(ResponseCode::NXDomain);
        assert!(
            validate_response(&resp.to_vec().unwrap(), &req).is_some(),
            "NXDOMAIN 是正常 DNS 结论，不能按失败重试"
        );
        resp.set_response_code(ResponseCode::NoError);
        assert!(validate_response(&resp.to_vec().unwrap(), &req).is_some());
    }

    #[test]
    fn oversized_udp_response_truncated() {
        let req = query(3, "big.example.com");
        let mut resp = response_of(&req);
        for i in 0..120u8 {
            resp.add_answer(Record::from_rdata(
                Name::from_str("big.example.com").unwrap(),
                300,
                RData::A(A(Ipv4Addr::new(1, 2, 3, i))),
            ));
        }
        let bytes = resp.to_vec().unwrap();
        assert!(bytes.len() > 512);
        let out = fit_udp_response(&req.to_vec().unwrap(), bytes);
        let msg = Message::from_vec(&out).unwrap();
        assert!(msg.truncated());
        assert!(msg.answers().is_empty());
        assert_eq!(msg.id(), 3);
    }

    #[test]
    fn client_edns_4096_is_still_capped_by_tun_path() {
        let mut req = query(9, "big.example.com");
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        req.set_edns(edns);
        let mut resp = response_of(&req);
        for i in 0..120u8 {
            resp.add_answer(Record::from_rdata(
                Name::from_str("big.example.com").unwrap(),
                300,
                RData::A(A(Ipv4Addr::new(1, 2, 3, i))),
            ));
        }
        let bytes = resp.to_vec().unwrap();
        assert!(bytes.len() > 1472);
        // 客户端声明 4096，但 TUN MTU 1500 只允许 1472 的 UDP 载荷：
        // 仍须置 TC，让客户端改走 TCP，而不是把超限包直接丢进 TUN。
        let out = fit_udp_response_limited(&req.to_vec().unwrap(), bytes, 1472);
        assert!(out.len() <= 1472);
        let msg = Message::from_vec(&out).unwrap();
        assert!(msg.truncated());
        assert!(msg.answers().is_empty());
        assert_eq!(msg.id(), 9);
    }

    #[test]
    fn ipv6_dns_path_reserves_48_bytes_of_header() {
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        engine.set_udp_payload_limit(1500);
        assert_eq!(engine.udp_payload_limit_for(false), 1472);
        assert_eq!(engine.udp_payload_limit_for(true), 1452);

        let mut req = query(10, "v6big.example.com");
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        req.set_edns(edns);
        let mut resp = response_of(&req);
        for i in 0..88u8 {
            resp.add_answer(Record::from_rdata(
                Name::from_str("v6big.example.com").unwrap(),
                300,
                RData::A(A(Ipv4Addr::new(1, 2, 3, i))),
            ));
        }
        let bytes = resp.to_vec().unwrap();
        assert!(
            bytes.len() > 1452 && bytes.len() < 1472,
            "len={}",
            bytes.len()
        );
        let v4 = engine.fit_udp_response_for(&req.to_vec().unwrap(), bytes.clone(), false);
        assert!(!Message::from_vec(&v4).unwrap().truncated());
        let v6 = engine.fit_udp_response_for(&req.to_vec().unwrap(), bytes, true);
        let msg = Message::from_vec(&v6).unwrap();
        assert!(msg.truncated());
        assert!(msg.answers().is_empty());
    }

    #[test]
    fn ttl_zero_late_family_is_handed_to_current_dial_once() {
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        engine.record_real_handoff(7, "late.example", 443, &[v6]);
        let got = engine.take_real_handoff(7, "late.example", 443, &[]);
        assert_eq!(got, vec![SocketAddr::new(v6, 443)]);
        // 一次性：同一拨号不能重复拿到同一条晚到结果。
        assert!(engine
            .take_real_handoff(7, "late.example", 443, &[])
            .is_empty());
    }

    #[test]
    fn cname_chain_target_is_blocked() {
        let mut filter = FilterEngine::new();
        filter.add_line("||adserver.example^");
        let mut resp = Message::new();
        resp.set_message_type(MessageType::Response);
        resp.add_answer(Record::from_rdata(
            Name::from_utf8("first-party.example").unwrap(),
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_utf8("adserver.example").unwrap(),
            )),
        ));
        let bytes = resp.to_vec().unwrap();
        assert_eq!(
            blocked_cname_target(&bytes, &filter, RecordType::A, "cname.example.com")
                .map(|(t, _)| t)
                .as_deref(),
            Some("adserver.example"),
            "查询名正常、CNAME 目标命中规则时必须拦截"
        );
        // 非 A/AAAA 查询没有连接目标语义，不检查 CNAME，避免误伤 MX/TXT。
        assert!(
            blocked_cname_target(&bytes, &filter, RecordType::MX, "cname.example.com").is_none()
        );
    }

    #[test]
    fn cname_to_clean_target_is_not_blocked() {
        let mut filter = FilterEngine::new();
        filter.add_line("||adserver.example^");
        let mut resp = Message::new();
        resp.set_message_type(MessageType::Response);
        resp.add_answer(Record::from_rdata(
            Name::from_utf8("www.example.com").unwrap(),
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_utf8("cdn.example.net").unwrap(),
            )),
        ));
        let bytes = resp.to_vec().unwrap();
        assert!(
            blocked_cname_target(&bytes, &filter, RecordType::A, "cname.example.com").is_none()
        );
    }

    #[test]
    fn forward_query_advertises_1232() {
        let req = query(3, "a.com");
        let fwd = prepare_forward(&req);
        assert_eq!(fwd.extensions().as_ref().unwrap().max_payload(), 1232);
        // 客户端没带 OPT 时也要补上，保证大应答不被 512 字节截断
        let kept = fwd.extensions().as_ref().unwrap().max_payload();
        assert_eq!(kept, 1232);
    }

    #[test]
    fn keyword_rules_use_aho_corasick() {
        let mut f = FilterEngine::new();
        f.load_singbox_source(r#"{"version":3,"rules":[{"domain_keyword":["adserv","tracker"]}]}"#);
        assert!(f.is_blocked("x.adserv.com"));
        assert!(f.is_blocked("ADTracker.example.com"));
        assert!(!f.is_blocked("example.com"));
    }

    #[test]
    fn aaaa_filtered_when_disabled() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cfg = DnsConfig {
                policies: Vec::new(),
                hijack: true,
                block_aaaa: true,
                ..Default::default()
            };
            let e = Arc::new(DnsEngine::new(
                &cfg,
                Arc::new(FilterEngine::new()),
                Arc::new(Stats::new()),
                "nxdomain",
                true,
                false,
                false,
            ));
            let mut req = query(9, "v6.example.com");
            if let Some(q) = req.queries_mut().first_mut() {
                q.set_query_type(RecordType::AAAA);
            }
            let resp = e.resolve(&req.to_vec().unwrap()).await.expect("resp");
            let msg = Message::from_vec(&resp).unwrap();
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert!(msg.answers().is_empty());
        });
    }

    #[test]
    fn important_overrides_allow() {
        let mut f = FilterEngine::new();
        f.add_line("@@||example.com^");
        f.add_line("||ads.example.com^$important");
        assert!(!f.is_blocked("www.example.com"));
        assert!(f.is_blocked("ads.example.com"));
    }

    #[test]
    fn lru_touch_on_hit() {
        let mut c = Cache {
            map: HashMap::new(),
            clock: 0,
            cap: 2,
            max_ttl: 600,
            stale_window: Duration::from_secs(3600),
            refreshing: HashSet::new(),
            dirty: false,
            dirty_seq: 0,
        };
        let bytes = query(1, "a.com").to_vec().unwrap();
        c.put("a.com|1".into(), bytes.clone(), 600);
        c.put("b.com|1".into(), bytes.clone(), 600);
        assert!(c.get("a.com|1", 1).is_some());
        c.put("c.com|1".into(), bytes, 600);
        assert!(c.get("a.com|1", 1).is_some());
        assert!(c.get("b.com|1", 1).is_none());
    }

    #[test]
    fn prefetch_due_for_hot_entries() {
        let mut c = Cache::new(8, 600);
        let bytes = query(1, "hot.com").to_vec().unwrap();
        c.put("hot.com|1".into(), bytes, 100);
        for _ in 0..3 {
            assert!(c.get("hot.com|1", 1).is_some());
        }
        assert!(!c.prefetch_due("hot.com|1"));
        if let Some(e) = c.map.get_mut("hot.com|1") {
            e.expire = Instant::now() + Duration::from_secs(10);
        }
        assert!(c.prefetch_due("hot.com|1"));
    }

    #[test]
    fn breaker_opens_after_three_failures() {
        let cfg = DnsConfig {
            policies: Vec::new(),
            hijack: true,
            upstream: "udp://127.0.0.1:1".into(),
            ..Default::default()
        };
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        for _ in 0..3 {
            e.record_breaker(false);
        }
        assert!(e.breaker.lock().unwrap().open_until.is_some());
        e.record_breaker(true);
        assert!(e.breaker.lock().unwrap().open_until.is_none());
    }

    #[test]
    fn rebind_detection_and_whitelist() {
        let f = FilterEngine::new();
        let req = query(7, "pub.example.com");
        let mut resp = response_of(&req);
        resp.add_answer(Record::from_rdata(
            Name::from_str("pub.example.com").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                192, 168, 1, 1,
            ))),
        ));
        let bytes = resp.to_vec().unwrap();
        assert!(is_rebind(&bytes, "pub.example.com", &f));
        let mut allow = FilterEngine::new();
        allow.add_line("@@||example.com^");
        assert!(!is_rebind(&bytes, "pub.example.com", &allow));
        let mut ok = response_of(&req);
        ok.add_answer(Record::from_rdata(
            Name::from_str("pub.example.com").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                93, 184, 216, 34,
            ))),
        ));
        assert!(!is_rebind(&ok.to_vec().unwrap(), "pub.example.com", &f));
    }

    #[test]
    fn rebind_covers_reserved_ranges() {
        let f = FilterEngine::new();
        let req = query(7, "pub.example.com");
        for bad in [
            "0.0.0.0",
            "100.64.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let mut resp = response_of(&req);
            resp.add_answer(Record::from_rdata(
                Name::from_str("pub.example.com").unwrap(),
                300,
                RData::A(bad.parse().unwrap()),
            ));
            assert!(
                is_rebind(&resp.to_vec().unwrap(), "pub.example.com", &f),
                "应拦截 {}",
                bad
            );
        }
    }

    #[test]
    fn cache_restore_skips_rebind_answers_and_reverse_mapping() {
        use base64::Engine as _;
        let mut engine = DnsEngine::new(
            &crate::config::DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let req = query(31, "pub.example.com");
        let mut resp = response_of(&req);
        resp.add_answer(Record::from_rdata(
            Name::from_str("pub.example.com").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(10, 0, 0, 1))),
        ));
        let now = crate::stats::now_ms() / 1000;
        let path = std::env::temp_dir().join(format!(
            "namu-rebind-cache-{}-{}.json",
            std::process::id(),
            now
        ));
        std::fs::write(
            &path,
            serde_json::json!({
                "v": 2,
                "scope": engine.cache_scope,
                "entries": [{
                    "k": "pub.example.com|1",
                    "b": base64::engine::general_purpose::STANDARD.encode(resp.to_vec().unwrap()),
                    "e": now + 60,
                }],
            })
            .to_string(),
        )
        .unwrap();
        engine.set_cache_path(Some(path.to_string_lossy().to_string()));
        let cache = engine.cache.lock().unwrap();
        assert!(
            !cache.map.contains_key("pub.example.com|1"),
            "重绑定答案不能从磁盘恢复"
        );
        drop(cache);
        assert!(
            engine
                .reverse
                .lock()
                .unwrap()
                .lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .is_none(),
            "失效缓存不能补建 IP 反查映射"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cache_reload_does_not_inflate_ttl() {
        // 手工构造落盘文件：剩余有效期 10s，但报文内 TTL 是 600s。
        let mut msg = Message::new();
        msg.set_id(0).set_message_type(MessageType::Response);
        msg.add_query(Query::query(
            Name::from_str("ttl.example.com").unwrap(),
            RecordType::A,
        ));
        msg.add_answer(Record::from_rdata(
            Name::from_str("ttl.example.com").unwrap(),
            600,
            RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                1, 2, 3, 4,
            ))),
        ));
        let bytes = msg.to_vec().unwrap();
        let now = crate::stats::now_ms() / 1000;
        let body = serde_json::json!({
            "v": 2,
            "scope": dns_cache_scope(&DnsConfig::default()),
            "entries": [{
                "k": "ttl.example.com|1",
                "b": base64::engine::general_purpose::STANDARD.encode(&bytes),
                "e": now + 10,
            }]
        });
        let dir = std::env::temp_dir().join(format!("namu-ttl-test-{}", crate::stats::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.json");
        std::fs::write(&path, body.to_string()).unwrap();

        let mut dns = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        dns.set_cache_path(Some(path.to_string_lossy().to_string()));
        // 缓存恢复必须同时补建真实 IP→域名映射，否则无嗅探 UDP 会从拦截退化成直连。
        assert_eq!(
            dns.reverse
                .lock()
                .unwrap()
                .lookup(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)))
                .as_deref(),
            Some("ttl.example.com")
        );
        let cached = dns
            .cache
            .lock()
            .unwrap()
            .get("ttl.example.com|1", 9)
            .unwrap();
        let parsed = Message::from_vec(&cached.0).unwrap();
        // 重载后下发的 TTL 必须 ≤ 剩余有效期，而不是原始 600s
        assert!(
            parsed.answers()[0].ttl() <= 10,
            "TTL 膨胀: {}",
            parsed.answers()[0].ttl()
        );
        let changed = DnsConfig {
            upstream: "udp://127.0.0.1:5353".into(),
            ..DnsConfig::default()
        };
        let mut fresh = DnsEngine::new(
            &changed,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        fresh.set_cache_path(Some(path.to_string_lossy().to_string()));
        assert!(fresh.cache.lock().unwrap().map.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
    use hickory_proto::rr::rdata::SOA;
    use std::str::FromStr;

    fn query(id: u16, name: &str) -> Message {
        let mut m = Message::new();
        m.set_id(id)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn response_of(req: &Message) -> Message {
        let mut r = req.clone();
        r.set_message_type(MessageType::Response);
        r
    }

    #[test]
    fn rejects_mismatched_id() {
        let req = query(7, "a.com");
        let mut resp = response_of(&req);
        resp.set_id(8);
        assert!(validate_response(&resp.to_vec().unwrap(), &req).is_none());
    }

    #[test]
    fn rejects_mismatched_question() {
        let req = query(7, "a.com");
        let mut resp = response_of(&req);
        resp.queries_mut()[0].set_name(Name::from_str("b.com").unwrap());
        assert!(validate_response(&resp.to_vec().unwrap(), &req).is_none());
    }

    #[test]
    fn accepts_matching_response() {
        let req = query(7, "a.com");
        let resp = response_of(&req);
        assert!(validate_response(&resp.to_vec().unwrap(), &req).is_some());
    }

    #[test]
    fn strips_edns_client_subnet() {
        let mut req = query(9, "a.com");
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "1.2.3.4".parse().unwrap(),
                24,
                0,
            )));
        req.set_edns(edns);
        let fwd = prepare_forward(&req);
        assert!(fwd
            .extensions()
            .as_ref()
            .unwrap()
            .option(EdnsCode::Subnet)
            .is_none());
    }

    #[test]
    fn blocked_nxdomain_carries_soa() {
        let cfg = DnsConfig {
            policies: Vec::new(),
            hijack: true,
            block_ttl: 42,
            ..Default::default()
        };
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let req = query(7, "ads.example.com");
        let bytes = e.blocked_response(&req, RecordType::A);
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::NXDomain);
        assert!(msg.answers().is_empty());
        let soa = msg.name_servers().iter().find_map(|r| match r.data() {
            Some(RData::SOA(s)) => Some((r.ttl(), s.minimum())),
            _ => None,
        });
        assert_eq!(soa, Some((42, 42)));
        assert_eq!(negative_ttl(&msg), Some(42));
    }

    #[test]
    fn negative_cache_uses_soa_minimum() {
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let req = query(1, "nx.example.com");
        let mut resp = response_of(&req);
        resp.set_response_code(ResponseCode::NXDomain);
        let soa = SOA::new(
            Name::from_str("ns.example.com").unwrap(),
            Name::from_str("hostmaster.example.com").unwrap(),
            1,
            3600,
            600,
            86400,
            60,
        );
        let mut rec =
            Record::from_rdata(Name::from_str("example.com").unwrap(), 300, RData::SOA(soa));
        rec.set_record_type(RecordType::SOA);
        resp.add_name_server(rec);
        let key = cache_key("nx.example.com", RecordType::A, DNSClass::IN, false, false);
        engine.cache_and_reverse(
            &key,
            "nx.example.com",
            RecordType::A,
            &resp.to_vec().unwrap(),
        );
        let c = engine.cache.lock().unwrap();
        let key = cache_key("nx.example.com", RecordType::A, DNSClass::IN, false, false);
        let entry = c.map.get(&key).expect("negative cached");
        // SOA 记录 TTL=300、MINIMUM=60：负缓存必须取较小值 60，而不是 300。
        assert!(entry.expire.duration_since(entry.created) <= Duration::from_secs(60));
    }

    #[test]
    fn negative_cache_zero_ttl_not_stored() {
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let req = query(1, "zero.example.com");
        let mut resp = response_of(&req);
        resp.set_response_code(ResponseCode::NXDomain);
        let soa = SOA::new(
            Name::from_str("ns.example.com").unwrap(),
            Name::from_str("hostmaster.example.com").unwrap(),
            1,
            3600,
            600,
            86400,
            60,
        );
        let mut rec =
            Record::from_rdata(Name::from_str("example.com").unwrap(), 0, RData::SOA(soa));
        rec.set_record_type(RecordType::SOA);
        resp.add_name_server(rec);
        let key = cache_key(
            "zero.example.com",
            RecordType::A,
            DNSClass::IN,
            false,
            false,
        );
        engine.cache_and_reverse(
            &key,
            "zero.example.com",
            RecordType::A,
            &resp.to_vec().unwrap(),
        );
        let c = engine.cache.lock().unwrap();
        assert!(!c.map.contains_key(&key), "TTL=0 must not be cached");
    }

    #[test]
    fn reload_keeps_short_ttl_exact() {
        let mut engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let bytes = query(1, "short.example.com").to_vec().unwrap();
        let encoded = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(&bytes)
        };
        let now = crate::stats::now_ms() / 1000;
        let path = std::env::temp_dir().join(format!("namu_cache_test_{}.json", now));
        std::fs::write(
            &path,
            format!(
                r#"{{"scope":"{}","entries":[{{"k":"short","b":"{}","e":{}}}]}}"#,
                engine.cache_scope,
                encoded,
                now + 2
            ),
        )
        .unwrap();
        engine.set_cache_path(Some(path.to_string_lossy().to_string()));
        {
            let c = engine.cache.lock().unwrap();
            let entry = c.map.get("short").expect("reloaded short entry");
            assert!(entry.orig_ttl <= 2, "reload must not raise TTL above 2s");
            assert!(entry.expire.duration_since(entry.created) <= Duration::from_secs(2));
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn short_negative_ttl_not_served_stale() {
        let mut c = Cache::new(8, 600);
        let bytes = query(1, "short.example.com").to_vec().unwrap();
        c.put("short".into(), bytes, 2);
        if let Some(e) = c.map.get_mut("short") {
            e.expire = Instant::now() - Duration::from_secs(1);
        }
        assert!(
            c.get("short", 2).is_none(),
            "2s TTL must not be extended by stale window"
        );
    }

    #[test]
    fn stale_entry_served_within_window() {
        let mut cache = Cache::new(64, 600);
        let bytes = query(1, "a.com").to_vec().unwrap();
        cache.put("k".into(), bytes.clone(), 30);
        if let Some(e) = cache.map.get_mut("k") {
            e.expire = Instant::now() - Duration::from_secs(5);
        }
        let (_, stale) = cache.get("k", 2).expect("stale served");
        assert!(stale);
        cache.put("k".into(), bytes, 300);
        let (_, stale) = cache.get("k", 3).expect("fresh served");
        assert!(!stale);
    }

    #[test]
    fn fake_filter_wildcards_and_defaults() {
        assert!(wildcard_match("*.msftncsi.com", "dns.msftncsi.com"));
        assert!(wildcard_match("time.*.com", "time.google.com"));
        assert!(!wildcard_match("time.*.com", "ntp.google.com"));
        assert!(wildcard_match("*.lan", "router.lan"));
        assert!(!wildcard_match("*.lan", "example.com"));

        let cfg = DnsConfig::default();
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            false,
        );
        assert!(e.is_fake_filtered("www.msftconnecttest.com"));
        assert!(e.is_fake_filtered("dns.msftncsi.com"));
        assert!(e.is_fake_filtered("printer.lan"));
        assert!(e.is_fake_filtered("stun.example.com"));
        assert!(!e.is_fake_filtered("www.google.com"));
    }

    #[test]
    fn fallback_filter_flags_non_cn_and_bogus() {
        // 默认只复核明显异常，不把境外 IP 当污染。
        let cfg = DnsConfig {
            policies: Vec::new(),
            hijack: true,
            fallback_filter: true,
            ..Default::default()
        };
        let e = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        // 1.0.0.0/8 作为测试用 CN 段
        e.set_cn_ips(vec![(0x0100_0000, 0x01FF_FFFF)]);

        let req = query(1, "a.example.com");
        let mut cn = response_of(&req);
        cn.add_answer(Record::from_rdata(
            Name::from_str("a.example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
        ));
        assert!(!e.should_use_fallback(&cn.to_vec().unwrap()));

        let mut foreign = response_of(&req);
        foreign.add_answer(Record::from_rdata(
            Name::from_str("a.example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(8, 8, 8, 8))),
        ));
        assert!(!e.should_use_fallback(&foreign.to_vec().unwrap()));
        assert!(has_usable_answer(&foreign.to_vec().unwrap()));

        let mut bogus = response_of(&req);
        bogus.add_answer(Record::from_rdata(
            Name::from_str("a.example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::UNSPECIFIED)),
        ));
        assert!(e.should_use_fallback(&bogus.to_vec().unwrap()));

        // 显式开启 geo check 后，非 CN 才进入复核。
        let cfg_geo = DnsConfig {
            policies: Vec::new(),
            hijack: true,
            fallback_filter: true,
            fallback_geo_check: true,
            ..Default::default()
        };
        let e_geo = DnsEngine::new(
            &cfg_geo,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        e_geo.set_cn_ips(vec![(0x0100_0000, 0x01FF_FFFF)]);
        assert!(e_geo.should_use_fallback(&foreign.to_vec().unwrap()));
        assert!(!has_usable_answer(&bogus.to_vec().unwrap()));
    }

    #[test]
    fn reverse_map_inherits_unexpired_entries_and_ambiguity() {
        use super::*;
        let mut old = ReverseMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
        old.insert(ip, "a.example.com", 60);
        old.insert(ip, "b.example.com", 60);
        let mut fresh = ReverseMap::new();
        fresh.inherit_unexpired(&old);
        assert_eq!(fresh.lookup(ip).as_deref(), Some("b.example.com"));
        assert!(
            fresh.lookup_confident(ip).is_none(),
            "共享 IP 的歧义标记必须跨热重载保留"
        );
    }

    #[test]
    fn reverse_ttl_uses_shortest_cname_chain() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        use std::str::FromStr;
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let ip = Ipv4Addr::new(203, 0, 113, 12);
        let mut msg = Message::new();
        msg.add_answer(Record::from_rdata(
            Name::from_str("short.example.com").unwrap(),
            2,
            RData::CNAME(CNAME(Name::from_str("target.example.com").unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            Name::from_str("target.example.com").unwrap(),
            30,
            RData::A(A(ip)),
        ));
        engine.remember_reverse_answers("short.example.com", &msg);
        let rev = engine.reverse.lock().unwrap();
        let entry = rev.map.get(&IpAddr::V4(ip)).expect("reverse entry");
        assert!(
            entry.domains[0].expires <= Instant::now() + Duration::from_secs(2),
            "反查有效期必须取 CNAME 链最短 TTL，不能抬到 60 秒"
        );
    }

    #[tokio::test]
    async fn host_alias_applies_target_host_and_multi_level_chain() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        let mut cfg = DnsConfig::default();
        cfg.hosts
            .insert("alias.example".into(), "target.example".into());
        cfg.hosts.insert("target.example".into(), "5.6.7.8".into());
        cfg.hosts
            .insert("multi.example".into(), "mid.example".into());
        cfg.hosts
            .insert("mid.example".into(), "target.example".into());
        let engine = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            false,
        );
        let mut req = query(31, "alias.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let bytes = engine
            .host_alias_response(
                &req,
                RecordType::A,
                "alias.example",
                "target.example",
                true,
                None,
            )
            .await
            .bytes;
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert_eq!(msg.answers().len(), 2, "CNAME + A");
        assert!(matches!(msg.answers()[0].data(), Some(RData::CNAME(_))));
        assert!(
            matches!(msg.answers()[1].data(), Some(RData::A(a)) if a.0 == Ipv4Addr::new(5, 6, 7, 8))
        );
        assert_eq!(
            engine
                .reverse
                .lock()
                .unwrap()
                .lookup(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)))
                .as_deref(),
            Some("alias.example")
        );

        let mut req = query(32, "multi.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let bytes = engine
            .host_alias_response(
                &req,
                RecordType::A,
                "multi.example",
                "mid.example",
                true,
                None,
            )
            .await
            .bytes;
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::NoError);
        let cnames = msg
            .answers()
            .iter()
            .filter(|a| matches!(a.data(), Some(RData::CNAME(_))))
            .count();
        assert_eq!(cnames, 2, "多级别名必须补齐完整 CNAME 链");
    }

    #[tokio::test]
    async fn host_alias_cycle_returns_servfail_not_loop() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        let mut cfg = DnsConfig::default();
        cfg.hosts.insert("x.example".into(), "y.example".into());
        cfg.hosts.insert("y.example".into(), "x.example".into());
        let engine = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            false,
        );
        let mut req = query(33, "x.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let bytes = engine
            .host_alias_response(&req, RecordType::A, "x.example", "y.example", true, None)
            .await
            .bytes;
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn dial_path_follows_multi_level_host_alias_to_local_ip() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        let mut cfg = DnsConfig::default();
        cfg.hosts
            .insert("dial-alias.example".into(), "dial-mid.example".into());
        cfg.hosts
            .insert("dial-mid.example".into(), "dial-target.example".into());
        cfg.hosts
            .insert("dial-target.example".into(), "5.6.7.8".into());
        let engine = Arc::new(DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        ));
        let addrs = engine
            .resolve_real("dial-alias.example", 443)
            .await
            .expect("多级别名必须解析到最终本地 IP");
        assert_eq!(addrs, vec!["5.6.7.8:443".parse().unwrap()]);
    }

    #[test]
    fn expired_short_ttl_cache_removal_marks_dirty() {
        use super::*;
        let mut c = Cache::new(8, 60);
        c.put("k".into(), vec![0u8, 0], 0);
        assert!(c.dirty, "put 必须先标脏");
        c.dirty = false;
        assert!(c.get("k", 1).is_none());
        assert!(c.map.is_empty());
        assert!(c.dirty, "最后一条短 TTL 记录被删后必须标脏，保证空快照落盘");
    }

    #[tokio::test]
    async fn race_mode_waits_for_fallback_when_primary_is_bogus() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;

        async fn spawn_dns(ip: Ipv4Addr, delay: Duration) -> SocketAddr {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let Ok(req) = Message::from_vec(&buf[..n]) else {
                        continue;
                    };
                    tokio::time::sleep(delay).await;
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(req.op_code())
                        .set_recursion_desired(req.recursion_desired())
                        .set_recursion_available(true)
                        .set_response_code(ResponseCode::NoError);
                    for q in req.queries() {
                        resp.add_query(q.clone());
                        resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
                    }
                    let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            });
            addr
        }

        // 主上游先回私网地址（必须复核），备用晚 60ms 才回可用地址。
        let primary = spawn_dns(Ipv4Addr::new(10, 1, 2, 3), Duration::ZERO).await;
        let fallback = spawn_dns(Ipv4Addr::new(93, 184, 216, 34), Duration::from_millis(60)).await;
        let cfg = DnsConfig {
            upstream: format!("udp://{}", primary),
            fallback: format!("udp://{}", fallback),
            race: true,
            fallback_filter: true,
            cache_file: String::new(),
            ..DnsConfig::default()
        };
        let engine = DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let mut req = query(91, "race.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let fwd = prepare_forward(&req);
        let bytes = fwd.to_vec().unwrap();
        let started = Instant::now();
        let (resp, label) = engine.race_query(&bytes, &req).await;
        let elapsed = started.elapsed();
        assert_eq!(label, "备用·污染复核", "主上游可疑时必须等备用复核");
        assert!(elapsed >= Duration::from_millis(50), "不能提前采纳主上游");
        let msg = Message::from_vec(&resp.expect("fallback response")).unwrap();
        assert!(matches!(
            msg.answers().first().and_then(|a| a.data()),
            Some(RData::A(a)) if a.0 == Ipv4Addr::new(93, 184, 216, 34)
        ));
    }

    #[test]
    fn short_ttl_domain_does_not_drop_long_ttl_domain() {
        let mut rev = ReverseMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21));
        rev.insert_exact(ip, "long.example.com", 120);
        rev.insert_exact(ip, "short.example.com", 1);
        // 手动把短 TTL 条目推到过期，验证只清理它自己。
        if let Some(e) = rev.map.get_mut(&ip) {
            if let Some(d) = e
                .domains
                .iter_mut()
                .find(|d| d.domain == "short.example.com")
            {
                d.expires = Instant::now() - Duration::from_secs(1);
            }
        }
        assert_eq!(
            rev.lookup_confident(ip).as_deref(),
            Some("long.example.com")
        );
        assert_eq!(rev.lookup(ip).as_deref(), Some("long.example.com"));
    }

    #[test]
    fn zero_ttl_refresh_removes_old_cache_entry() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        use std::str::FromStr;
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let key = "zero-refresh.example|1";
        engine
            .cache
            .lock()
            .unwrap()
            .put(key.into(), vec![0u8; 12], 60);
        assert!(engine.cache.lock().unwrap().map.contains_key(key));
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        msg.add_query(Query::query(
            Name::from_str("zero-refresh.example").unwrap(),
            RecordType::A,
        ));
        msg.add_answer(Record::from_rdata(
            Name::from_str("zero-refresh.example").unwrap(),
            0,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 22))),
        ));
        engine.cache_and_reverse(
            key,
            "zero-refresh.example",
            RecordType::A,
            &msg.to_vec().unwrap(),
        );
        assert!(!engine.cache.lock().unwrap().map.contains_key(key));
    }

    #[test]
    fn cname_nxdomain_uses_soa_negative_ttl_not_alias_ttl() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        use std::str::FromStr;
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let key = "nx-cname.example|1";
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NXDomain);
        msg.add_query(Query::query(
            Name::from_str("nx-cname.example").unwrap(),
            RecordType::A,
        ));
        msg.add_answer(Record::from_rdata(
            Name::from_str("nx-cname.example").unwrap(),
            120,
            RData::CNAME(CNAME(Name::from_str("alias.example").unwrap())),
        ));
        msg.add_name_server(Record::from_rdata(
            Name::from_str("example").unwrap(),
            1,
            RData::SOA(SOA::new(
                Name::from_str("ns.example").unwrap(),
                Name::from_str("hostmaster.example").unwrap(),
                1,
                3600,
                600,
                86400,
                1,
            )),
        ));
        engine.cache_and_reverse(
            key,
            "nx-cname.example",
            RecordType::A,
            &msg.to_vec().unwrap(),
        );
        let c = engine.cache.lock().unwrap();
        let e = c.map.get(key).expect("negative cached");
        assert!(
            e.orig_ttl <= 1,
            "NXDOMAIN 必须取 SOA 负缓存 TTL，并受 CNAME 链约束"
        );
    }

    #[test]
    fn cname_only_answer_is_negative_for_queried_type() {
        use super::*;
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        use std::str::FromStr;
        let engine = DnsEngine::new(
            &DnsConfig::default(),
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            false,
        );
        let key = cache_key(
            "cname-only.example",
            RecordType::AAAA,
            DNSClass::IN,
            false,
            false,
        );
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        msg.add_query(Query::query(
            Name::from_str("cname-only.example").unwrap(),
            RecordType::AAAA,
        ));
        msg.add_answer(Record::from_rdata(
            Name::from_str("cname-only.example").unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_str("alias.example").unwrap())),
        ));
        msg.add_name_server(Record::from_rdata(
            Name::from_str("example").unwrap(),
            120,
            RData::SOA(SOA::new(
                Name::from_str("ns.example").unwrap(),
                Name::from_str("hostmaster.example").unwrap(),
                1,
                3600,
                600,
                86400,
                2,
            )),
        ));
        engine.cache_and_reverse(
            &key,
            "cname-only.example",
            RecordType::AAAA,
            &msg.to_vec().unwrap(),
        );
        let c = engine.cache.lock().unwrap();
        let e = c.map.get(&key).expect("NODATA cached");
        assert!(
            e.orig_ttl <= 2,
            "仅 CNAME、末端无 AAAA 的 NoError 应答必须按 SOA 负缓存 2s，而不是 CNAME 的 300s"
        );
    }

    #[test]
    fn reverse_map_marks_shared_ip_ambiguous() {
        let mut rev = ReverseMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        rev.insert(ip, "a.example.com", 60);
        assert_eq!(rev.lookup_confident(ip).as_deref(), Some("a.example.com"));
        rev.insert(ip, "b.example.com", 60);
        assert_eq!(rev.lookup(ip).as_deref(), Some("b.example.com"));
        assert!(
            rev.lookup_confident(ip).is_none(),
            "shared IP must not drive destructive QUIC policy"
        );
    }

    #[test]
    fn restored_reverse_mapping_keeps_remaining_ttl() {
        let mut rev = ReverseMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        rev.insert_restored(ip, "short.example.com", 2);
        let expires = rev.map.get(&ip).unwrap().domains[0].expires;
        assert!(
            expires <= Instant::now() + Duration::from_secs(2),
            "恢复映射不能套 5 秒下限，必须沿用条目剩余 TTL"
        );
    }

    #[test]
    fn local_direct_exempts_cname_alias_target() {
        let mut meta = crate::hits::RuleMeta::config_fallback("route", "local-direct", 1);
        meta.source_id = "__local_rules__".into();
        meta.source_name = "本地规则".into();
        let mut f = FilterEngine::new();
        assert!(f.add_route_order("DOMAIN", "direct.example.test", false, true, Some(&meta)));
        f.load_text("||ads.example.test^");

        let req = query(21, "direct.example.test");
        let mut resp = response_of(&req);
        resp.add_answer(Record::from_rdata(
            Name::from_str("direct.example.test").unwrap(),
            60,
            RData::CNAME(CNAME(Name::from_str("ads.example.test").unwrap())),
        ));
        let bytes = resp.to_vec().unwrap();
        assert!(
            blocked_cname_target(&bytes, &f, RecordType::A, "direct.example.test").is_none(),
            "本地精确 DIRECT 放行后，CNAME 别名目标不能再被广告表拦回"
        );

        let mut g = FilterEngine::new();
        g.load_text("||ads.example.test^");
        assert!(
            blocked_cname_target(&bytes, &g, RecordType::A, "direct.example.test").is_some(),
            "没有本地放行时别名目标仍应被拦截"
        );
    }
    fn test_dns_engine(fake: bool) -> DnsEngine {
        let cfg = DnsConfig::default();
        DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            fake,
            false,
        )
    }

    fn temp_fake_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "namu-dns-{}-{}-{}",
            tag,
            std::process::id(),
            unix_secs()
        ))
    }

    /// 热重载必须共用同一个 Fake-IP 池：旧引擎已发出的地址，新引擎不能
    /// 从磁盘快照回退游标后再发一次。
    #[test]
    fn hot_reload_shares_fake_pool_and_keeps_allocated_addresses() {
        let dir = temp_fake_path("hot-reload");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.json");
        // 模拟旧版本快照：游标停在池首地址。
        let seed = serde_json::json!({
            "by_domain": {"4|seed.example": "198.18.0.1"},
            "next4": FAKE_V4_FIRST,
            "next6": 1,
        });
        std::fs::write(&path, seed.to_string()).unwrap();

        let mut old = test_dns_engine(true);
        old.set_fake_path(Some(path.to_string_lossy().into_owned()));
        let (old_ip, _) = match old.fake_pool.lock() {
            Ok(mut p) => p.allocate("old.example", RecordType::A, FAKE_TTL),
            Err(p) => p
                .into_inner()
                .allocate("old.example", RecordType::A, FAKE_TTL),
        };
        // fake_response 会同步写反查；这里直接操作池，补上同一步。
        old.fake_reverse
            .lock()
            .unwrap()
            .insert(old_ip, "old.example", FAKE_TTL);
        old.save_state();

        let mut fresh = test_dns_engine(true);
        fresh.adopt_reverse_from(&old);
        fresh.set_fake_path(Some(path.to_string_lossy().into_owned()));
        let (new_ip, _) = match fresh.fake_pool.lock() {
            Ok(mut p) => p.allocate("new.example", RecordType::A, FAKE_TTL),
            Err(p) => p
                .into_inner()
                .allocate("new.example", RecordType::A, FAKE_TTL),
        };
        fresh
            .fake_reverse
            .lock()
            .unwrap()
            .insert(new_ip, "new.example", FAKE_TTL);
        assert_ne!(old_ip, new_ip, "旧引擎已发出的 Fake-IP 不能被新引擎重发");
        assert_ne!(old_ip, "198.18.0.1".parse::<IpAddr>().unwrap());
        let guard = fresh.fake_reverse.lock().unwrap();
        assert_eq!(guard.lookup(old_ip).as_deref(), Some("old.example"));
        assert_eq!(guard.lookup(new_ip).as_deref(), Some("new.example"));
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fake-IP 反查独立成池容量表：超过真实反查 8192 条也不能清空旧映射。
    #[test]
    fn fake_reverse_keeps_valid_entries_after_real_cache_size() {
        let engine = test_dns_engine(true);
        let mut rev = engine.fake_reverse.lock().unwrap();
        let first = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        for i in 0..8_194u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC6120001 + i));
            rev.insert(ip, &format!("d{}.example", i), FAKE_TTL);
        }
        assert!(
            rev.lookup(first).is_some(),
            "第 8194 条插入后旧映射仍在 TTL 内"
        );
        assert_eq!(rev.map.len(), 8_194);
        drop(rev);
        assert!(
            engine.reverse.lock().unwrap().map.is_empty(),
            "真实反查表不能被 Fake-IP 污染"
        );
    }

    /// IPv6 游标回卷后跳过仍被占用的地址，不能把同一地址发给两个域名。
    #[test]
    fn ipv6_cursor_wrap_skips_occupied_address() {
        let mut pool = FakeIpPool::new();
        pool.used6.insert(1);
        pool.next6 = 0xFFFE;
        let (first, _) = pool.allocate("first.example", RecordType::AAAA, FAKE_TTL);
        let (second, _) = pool.allocate("second.example", RecordType::AAAA, FAKE_TTL);
        assert_ne!(first, second);
        match first {
            IpAddr::V6(v6) => assert_eq!(v6.segments()[7], 0xFFFE),
            _ => panic!("expected IPv6"),
        }
        match second {
            IpAddr::V6(v6) => assert_eq!(v6.segments()[7], 2, "回卷后跳过 1，不能重发"),
            _ => panic!("expected IPv6"),
        }
    }

    /// 写盘失败（rename 失败）必须保留 dirty；目录恢复后再保存能补上快照。
    #[test]
    fn fake_snapshot_retries_after_rename_failure() {
        let dir = temp_fake_path("save-retry");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.json");
        // 目标路径先做成非空目录，write 成功但 rename 必然失败。
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("occupied"), b"x").unwrap();

        let mut pool = FakeIpPool::new();
        let _ = pool.allocate("retry.example", RecordType::A, FAKE_TTL);
        pool.save(path.to_string_lossy().as_ref());
        assert!(pool.dirty, "rename 失败后不能清待写标记");
        assert!(
            !path.with_extension("json.tmp").exists(),
            "失败后要清掉临时文件"
        );

        std::fs::remove_dir_all(&path).unwrap();
        pool.save(path.to_string_lossy().as_ref());
        assert!(!pool.dirty);
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 达到 8192 条保存上限时，仍在 TTL 内的热门域名优先于更早的冷条目。
    #[test]
    fn fake_snapshot_prefers_live_recent_domains() {
        let dir = temp_fake_path("save-live");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.json");
        let mut pool = FakeIpPool::new();
        let _ = pool.allocate("hot.example", RecordType::A, FAKE_TTL);
        for i in 0..8_200 {
            let _ = pool.allocate(&format!("cold{}.example", i), RecordType::A, FAKE_TTL);
        }
        let now = unix_secs();
        for (key, entry) in pool.by_domain.iter_mut() {
            if key.ends_with("|hot.example") {
                entry.last_seen = now;
                entry.ttl = FAKE_TTL;
            } else {
                entry.last_seen = now.saturating_sub(120);
                entry.ttl = FAKE_TTL;
            }
        }
        pool.save(path.to_string_lossy().as_ref());
        let text = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&str> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["key"].as_str())
            .collect();
        assert!(
            keys.contains(&"4|hot.example"),
            "热门域名不能因首次分配早而被挤掉"
        );
        assert_eq!(keys.len(), FAKE_SAVE_LIMIT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 重启加载后沿用已有分配，游标回卷也不会重复发放。
    /// 反查表达到容量上限时只能逐项淘汰最接近过期的地址，
    /// 不能像旧实现那样整表清空仍有效的映射。
    #[test]
    fn reverse_map_at_capacity_evicts_only_oldest() {
        let mut rev = ReverseMap::new_with_cap(2);
        let first = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1));
        let second = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 2));
        let third = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 3));
        rev.insert_restored(first, "first.example", 1);
        rev.insert_restored(second, "second.example", 60);
        rev.insert_restored(third, "third.example", 60);
        assert_eq!(rev.map.len(), 2);
        assert!(rev.lookup(first).is_none(), "最早过期的一条应被回收");
        assert_eq!(rev.lookup(second).as_deref(), Some("second.example"));
        assert_eq!(rev.lookup(third).as_deref(), Some("third.example"));
    }

    #[test]
    fn fake_snapshot_roundtrip_preserves_allocations() {
        let dir = temp_fake_path("roundtrip");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.json");
        let mut pool = FakeIpPool::new();
        let (hot_ip, _) = pool.allocate("hot.example", RecordType::A, FAKE_TTL);
        let _ = pool.allocate("other.example", RecordType::A, FAKE_TTL);
        pool.save(path.to_string_lossy().as_ref());

        let mut restored = FakeIpPool::new();
        restored.load(path.to_string_lossy().as_ref());
        let (again, _) = restored.allocate("hot.example", RecordType::A, FAKE_TTL);
        assert_eq!(again, hot_ip);
        let (fresh_ip, _) = restored.allocate("fresh.example", RecordType::A, FAKE_TTL);
        assert_ne!(fresh_ip, hot_ip);
        assert_eq!(restored.by_domain.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Host 别名拦截只能产生一条日志：不能同时出现「A/AAAA 拦截」和「A 放行」。
    #[tokio::test]
    async fn host_alias_block_logs_exactly_once_with_original_qtype() {
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        dns_log::clear();
        let mut cfg = DnsConfig::default();
        cfg.hosts
            .insert("alias-log.example".into(), "blocked-log.example".into());
        let mut filter = FilterEngine::new();
        filter.load_text("||blocked-log.example^");
        let engine = Arc::new(DnsEngine::new(
            &cfg,
            Arc::new(filter),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            true,
        ));
        let mut req = query(71, "alias-log.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let resp = engine.resolve(&req.to_vec().unwrap()).await.unwrap();
        let msg = Message::from_vec(&resp).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::NXDomain);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&dns_log::json_snapshot()).unwrap();
        let mine: Vec<&serde_json::Value> = rows
            .iter()
            .filter(|r| r["domain"] == "alias-log.example")
            .collect();
        assert_eq!(mine.len(), 1, "一次 A 查询只能有一条日志");
        assert_eq!(mine[0]["qtype"], "A");
        assert_eq!(mine[0]["action"], "拦截");
        assert!(mine[0]["detail"].as_str().unwrap().contains("Host·别名"));
    }

    /// 备用上游返回 NXDOMAIN 时，日志必须保留「备用」来源和 NXDOMAIN 响应码。
    #[tokio::test]
    async fn fallback_nxdomain_log_keeps_source_and_rcode() {
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        dns_log::clear();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(req.op_code())
                    .set_recursion_desired(req.recursion_desired())
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NXDomain);
                for q in req.queries() {
                    resp.add_query(q.clone());
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        let cfg = DnsConfig {
            // 未监听端口：主上游失败后进入备用。
            upstream: "udp://127.0.0.1:1".into(),
            fallback: format!("udp://{}", fallback),
            race: false,
            fallback_filter: false,
            cache_file: String::new(),
            ..DnsConfig::default()
        };
        let engine = Arc::new(DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            false,
            true,
        ));
        let mut req = query(72, "fallback-nxdomain.example");
        req.queries_mut()[0].set_query_type(RecordType::A);
        let resp = engine.resolve(&req.to_vec().unwrap()).await.unwrap();
        let msg = Message::from_vec(&resp).unwrap();
        assert_eq!(msg.response_code(), ResponseCode::NXDomain);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&dns_log::json_snapshot()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["domain"] == "fallback-nxdomain.example")
            .expect("必须有日志");
        assert_eq!(row["action"], "放行");
        let detail = row["detail"].as_str().unwrap();
        assert!(detail.contains("备用"), "detail={detail}");
        assert!(detail.contains("NXDOMAIN"), "detail={detail}");
    }

    /// Fake-IP 直连前的真实解析必须单独记日志并进耗时分布，
    /// 不能只留下一条 Fake-IP 应答。
    #[tokio::test]
    async fn direct_real_resolution_logs_upstream_latency_and_result() {
        use crate::config::DnsConfig;
        use crate::engine::FilterEngine;
        use crate::stats::Stats;
        dns_log::clear();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(req.op_code())
                    .set_recursion_desired(req.recursion_desired())
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NoError);
                for q in req.queries() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        let cfg = DnsConfig {
            upstream: format!("udp://{}", upstream),
            fallback: String::new(),
            block_aaaa: true,
            cache_file: String::new(),
            ..DnsConfig::default()
        };
        let engine = Arc::new(DnsEngine::new(
            &cfg,
            Arc::new(FilterEngine::new()),
            Arc::new(Stats::new()),
            "nxdomain",
            true,
            true,
            true,
        ));
        let addrs = engine
            .resolve_real("direct-log.example", 443)
            .await
            .expect("直连真实解析必须返回地址");
        assert_eq!(addrs, vec!["93.184.216.34:443".parse().unwrap()]);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&dns_log::json_snapshot()).unwrap();
        let row = rows
            .iter()
            .find(|r| r["domain"] == "direct-log.example")
            .expect("直连解析必须有日志");
        assert_eq!(row["action"], "放行");
        let detail = row["detail"].as_str().unwrap();
        assert!(detail.contains("直连解析"), "detail={detail}");
        assert!(detail.contains("上游"), "detail={detail}");
        assert!(detail.contains("NOERROR"), "detail={detail}");
        assert!(row["ms"].as_u64().is_some());
    }
}
