//! 活跃连接快照：给壳层「实时连接」页用。
//!
//! 只记录判断连接所需的元数据（归属 UID、目标、域名、动作、命中规则），
//! 不做字节计数——那需要改中继路径，代价远大于收益。连接关闭时整条移除，
//! 表本身有上限，漏删的条目会被最旧淘汰兜住，不会无界增长。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// 与 TUN 连接上限一致：活跃连接最多 1024 条，快照表不需要比它大。
const MAX_ENTRIES: usize = 1024;
/// 增量事件环上限：UI 每秒拉一次；溢出时返回全量，绝不静默丢关闭/出口变更。
const EVENT_CAP: usize = 4096;

/// 每连接流量计：主循环只做原子累加（无锁），快照时读一次交给壳层算速率。
#[derive(Debug, Default)]
pub struct ConnMeter {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub id: u64,
    /// 传输层：tcp / udp。实时连接页据此区分 TCP 与 UDP/QUIC 会话。
    pub proto: &'static str,
    pub uid: Option<u32>,
    pub domain: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    /// 客户端侧地址/端口；页面展示归属时用它异步回查 UID，不阻塞首包。
    pub src_ip: String,
    pub src_port: u16,
    pub action: String,
    pub rule: String,
    /// 实际选中的出口节点（策略组已展开）；DIRECT/BLOCK 等也写最终动作。
    pub node: String,
    /// 决策时的首选节点；真正拨号发生回退时与 node 不同。
    pub preferred_node: String,
    /// 策略组解析链，例如 Proxy → HK。
    pub chain: String,
    /// 选路说明：解析成功、无可用节点回落、引用失效等。
    pub note: String,
    pub mitm: bool,
    pub started: Instant,
    pub meter: Arc<ConnMeter>,
    /// 内核 10s 采样算出的速率（B/s），壳层直接显示，不再自己做差分。
    pub up_bps: u64,
    pub down_bps: u64,
    /// 上一次增量快照已下发的值；只有变化过的活跃连接才需要重发。
    last_emit_uid: Option<u32>,
    last_emit_up: u64,
    last_emit_down: u64,
    last_emit_up_bps: u64,
    last_emit_down_bps: u64,
    /// 出口/动作/回退说明的修改序号。字节和速率不变时也必须让增量快照重发。
    route_rev: u64,
    last_emit_route_rev: u64,
}

/// 输出给 JNI 的扁平结构，`age_ms` 在取快照时计算，避免壳层处理 Instant。
#[derive(Debug, Clone)]
pub struct ConnOut {
    pub id: u64,
    pub proto: String,
    pub uid: Option<u32>,
    pub domain: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    /// 客户端侧地址/端口；页面展示归属时用它异步回查 UID，不阻塞首包。
    pub src_ip: String,
    pub src_port: u16,
    pub action: String,
    pub rule: String,
    /// 实际选中的出口节点（策略组已展开）；DIRECT/BLOCK 等也写最终动作。
    pub node: String,
    /// 决策时的首选节点；真正拨号发生回退时与 node 不同。
    pub preferred_node: String,
    /// 策略组解析链，例如 Proxy → HK。
    pub chain: String,
    /// 选路说明：解析成功、无可用节点回落、引用失效等。
    pub note: String,
    pub mitm: bool,
    pub age_ms: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

/// 增量事件：内容变更与关闭各有独立序号，客户端按游标重放。
#[derive(Debug, Clone)]
enum ConnEvent {
    Upsert(ConnOut),
    Closed(u64),
}

#[derive(Debug, Clone)]
struct ConnEventEntry {
    seq: u64,
    event: ConnEvent,
}

/// 会话代际：每次新建 ConnTable（内核重启/重建连接表）都换一个号。
/// 壳层看到号变了就必须丢掉旧游标重读全量——新表的 id 从 1 开始，
/// 若沿用旧游标，新连接全部落在 `id > since` 之外，增量永远看不到它们。
static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub struct ConnTable {
    session: u64,
    next_id: u64,
    items: HashMap<u64, ConnInfo>,
    /// 独立于连接 id 的事件序号：关闭/出口变更/字节变化都进同一事件流。
    next_event: u64,
    events: VecDeque<ConnEventEntry>,
    /// 事件环溢出后壳层游标可能落在窗口外，下一轮直接返回全量。
    event_overflow: bool,
}

impl Default for ConnTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnTable {
    pub fn new() -> Self {
        Self {
            session: SESSION_SEQ.fetch_add(1, Ordering::Relaxed) + 1,
            next_id: 1,
            items: HashMap::new(),
            next_event: 1,
            events: VecDeque::new(),
            event_overflow: false,
        }
    }

    pub fn session(&self) -> u64 {
        self.session
    }

    /// 预留一个连接 id；运行日志、连接表、慢连接榜必须共用它。
    pub fn reserve_id(&mut self) -> u64 {
        self.alloc_id()
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn push_event(&mut self, event: ConnEvent) {
        let seq = self.next_event;
        self.next_event = self.next_event.wrapping_add(1).max(1);
        if self.events.len() >= EVENT_CAP {
            self.events.pop_front();
            self.event_overflow = true;
        }
        self.events.push_back(ConnEventEntry { seq, event });
    }

    fn note_closed(&mut self, id: u64) {
        self.push_event(ConnEvent::Closed(id));
    }

    /// 插入一条 TCP 连接（旧调用点/测试用，不带客户端地址）。
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        uid: Option<u32>,
        domain: Option<String>,
        dst_ip: String,
        dst_port: u16,
        action: String,
        rule: String,
        node: String,
        chain: String,
        note: String,
        mitm: bool,
    ) -> (u64, Arc<ConnMeter>) {
        self.insert_tracked(
            None,
            "tcp",
            uid,
            domain,
            dst_ip,
            dst_port,
            String::new(),
            0,
            action,
            rule,
            node,
            chain,
            note,
            mitm,
        )
    }

    /// 插入一条 UDP/QUIC 会话。
    #[allow(clippy::too_many_arguments)]
    pub fn insert_udp(
        &mut self,
        uid: Option<u32>,
        domain: Option<String>,
        dst_ip: String,
        dst_port: u16,
        src_ip: String,
        src_port: u16,
        action: String,
        rule: String,
        node: String,
        chain: String,
        note: String,
    ) -> (u64, Arc<ConnMeter>) {
        self.insert_tracked(
            None, "udp", uid, domain, dst_ip, dst_port, src_ip, src_port, action, rule, node,
            chain, note, false,
        )
    }

    /// 指定 id（预留后）或自动分配；`proto` 为 tcp/udp。
    #[allow(clippy::too_many_arguments)]
    pub fn insert_tracked(
        &mut self,
        id: Option<u64>,
        proto: &'static str,
        uid: Option<u32>,
        domain: Option<String>,
        dst_ip: String,
        dst_port: u16,
        src_ip: String,
        src_port: u16,
        action: String,
        rule: String,
        node: String,
        chain: String,
        note: String,
        mitm: bool,
    ) -> (u64, Arc<ConnMeter>) {
        if self.items.len() >= MAX_ENTRIES {
            if let Some(oldest) = self
                .items
                .iter()
                .min_by_key(|(_, v)| v.started)
                .map(|(k, _)| *k)
            {
                self.items.remove(&oldest);
                self.note_closed(oldest);
            }
        }
        let id = id.unwrap_or_else(|| self.alloc_id());
        let meter = Arc::new(ConnMeter::default());
        self.items.insert(
            id,
            ConnInfo {
                id,
                proto,
                uid,
                domain,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                action,
                rule,
                preferred_node: node.clone(),
                node,
                chain,
                note,
                mitm,
                started: Instant::now(),
                meter: meter.clone(),
                up_bps: 0,
                down_bps: 0,
                last_emit_uid: uid,
                last_emit_up: 0,
                last_emit_down: 0,
                last_emit_up_bps: 0,
                last_emit_down_bps: 0,
                route_rev: 0,
                last_emit_route_rev: 0,
            },
        );
        let out = conn_out(self.items.get(&id).expect("just inserted"), Instant::now());
        self.push_event(ConnEvent::Upsert(out));
        (id, meter)
    }

    /// 拨号成功且实际出口与决策不一致时修正归因。
    /// `preferred_node` 保留决策时的首选，界面才能同时展示首选/实际。
    pub fn update_route(&mut self, id: u64, action: String, node: String, note: Option<String>) {
        let out = {
            let Some(c) = self.items.get_mut(&id) else {
                return;
            };
            let mut changed = false;
            if c.action != action {
                c.action = action;
                changed = true;
            }
            if c.node != node {
                c.node = node;
                changed = true;
            }
            if let Some(note) = note.filter(|n| !n.is_empty()) {
                if c.note.is_empty() {
                    c.note = note;
                } else {
                    c.note.push_str("；");
                    c.note.push_str(&note);
                }
                changed = true;
            }
            if !changed {
                return;
            }
            c.route_rev = c.route_rev.wrapping_add(1);
            conn_out(c, Instant::now())
        };
        self.push_event(ConnEvent::Upsert(out));
    }

    /// 写入内核采样出的每连接速率（10s 一次，主循环持有写锁时调用）。
    pub fn set_rates(&mut self, id: u64, up_bps: u64, down_bps: u64) {
        let out = {
            let Some(c) = self.items.get_mut(&id) else {
                return;
            };
            if c.up_bps == up_bps && c.down_bps == down_bps {
                return;
            }
            c.up_bps = up_bps;
            c.down_bps = down_bps;
            conn_out(c, Instant::now())
        };
        self.push_event(ConnEvent::Upsert(out));
    }

    pub fn remove(&mut self, id: Option<u64>) {
        if let Some(id) = id {
            if self.items.remove(&id).is_some() {
                self.note_closed(id);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 页面展示归属用：只为仍未知的连接异步补查 UID，不参与选路等待。
    pub fn refresh_uids<F>(&mut self, mut resolve: F)
    where
        F: FnMut(&ConnInfo) -> Option<u32>,
    {
        for c in self.items.values_mut() {
            if c.uid.is_some() {
                continue;
            }
            if let Some(uid) = resolve(c) {
                c.uid = Some(uid);
            }
        }
    }

    /// 最近的 `max` 条，按开始时间倒序（最新在前）。
    pub fn snapshot(&self, max: usize) -> Vec<ConnOut> {
        let now = Instant::now();
        let mut rows: Vec<ConnOut> = self.items.values().map(|c| conn_out(c, now)).collect();
        // 用 id 倒序而不是 age_ms：同一毫秒内建立的连接 age_ms 相等，排序会不稳定。
        rows.sort_by(|a, b| b.id.cmp(&a.id));
        rows.truncate(max);
        rows
    }

    /// 全量基线：记录已下发值，避免下一轮把整表当成「字节变化」重发。
    fn baseline_all(&mut self) {
        for c in self.items.values_mut() {
            c.last_emit_uid = c.uid;
            c.last_emit_up = c.meter.up.load(Ordering::Relaxed);
            c.last_emit_down = c.meter.down.load(Ordering::Relaxed);
            c.last_emit_up_bps = c.up_bps;
            c.last_emit_down_bps = c.down_bps;
            c.last_emit_route_rev = c.route_rev;
        }
    }

    /// 把字节/速率/出口变化写成事件；同一轮只写一次。
    fn emit_changed(&mut self) {
        let now = Instant::now();
        let mut events = Vec::new();
        for c in self.items.values_mut() {
            let up = c.meter.up.load(Ordering::Relaxed);
            let down = c.meter.down.load(Ordering::Relaxed);
            if c.uid == c.last_emit_uid
                && up == c.last_emit_up
                && down == c.last_emit_down
                && c.up_bps == c.last_emit_up_bps
                && c.down_bps == c.last_emit_down_bps
                && c.route_rev == c.last_emit_route_rev
            {
                continue;
            }
            c.last_emit_uid = c.uid;
            c.last_emit_up = up;
            c.last_emit_down = down;
            c.last_emit_up_bps = c.up_bps;
            c.last_emit_down_bps = c.down_bps;
            c.last_emit_route_rev = c.route_rev;
            events.push(conn_out(c, now));
        }
        for ev in events {
            self.push_event(ConnEvent::Upsert(ev));
        }
    }

    /// 增量快照：`since=0` 取全量；否则按事件序号重放变更/关闭。
    /// 游标落在事件窗口外（或来自旧会话）时返回全量并置 `reset=true`，
    /// 壳层清空列表后从新游标继续，不会永远漏掉关闭事件。
    pub fn json_since(&mut self, since: u64) -> String {
        let now = Instant::now();
        if since != 0 {
            // 必须先追加本轮变更，再判断游标是否还在有效窗口内。若反过来，
            // 追加时挤掉最早的关闭记录后仍会推进游标，页面永远收不到那条关闭。
            self.emit_changed();
        }
        let current = self.next_event.saturating_sub(1);
        let oldest = self
            .events
            .front()
            .map(|e| e.seq)
            .unwrap_or(self.next_event);
        let reset = since != 0 && (since > current || since.saturating_add(1) < oldest);
        let full = since == 0 || reset;
        let mut rows: Vec<ConnOut> = Vec::new();
        let mut closed: Vec<u64> = Vec::new();
        // 先记录溢出标记；全量分支会清掉它，不能清完再读。
        let overflow = self.event_overflow;
        if full {
            rows = self.items.values().map(|c| conn_out(c, now)).collect();
            rows.sort_by(|a, b| b.id.cmp(&a.id));
            self.baseline_all();
            // 全量已经覆盖所有状态，旧事件没有保留价值；避免下一次游标
            // 刚好落在旧窗口里又重放一遍。
            self.events.clear();
            self.event_overflow = false;
        } else {
            let mut replay: std::collections::BTreeMap<u64, Option<ConnOut>> =
                std::collections::BTreeMap::new();
            for entry in self.events.iter().filter(|e| e.seq > since) {
                match &entry.event {
                    ConnEvent::Upsert(out) => {
                        replay.insert(out.id, Some(out.clone()));
                    }
                    ConnEvent::Closed(id) => {
                        replay.insert(*id, None);
                    }
                }
            }
            for (id, out) in replay {
                match out {
                    Some(out) => rows.push(out),
                    None => closed.push(id),
                }
            }
        }
        let last = self.next_event.saturating_sub(1);
        self.event_overflow = false;
        format!(
            "{{\"items\":{},\"closed\":[{}],\"last\":{},\"total\":{},\"session\":{},\"overflow\":{},\"reset\":{}}}",
            to_json_array(&rows),
            closed.iter().map(u64::to_string).collect::<Vec<_>>().join(","),
            last,
            self.items.len(),
            self.session,
            overflow,
            reset
        )
    }

    /// 周期回收：UDP 会话销毁后同步移除其展示行，避免 QUIC 行永远停留。
    pub fn retain_udp(&mut self, active: &std::collections::HashSet<u64>) {
        let stale: Vec<u64> = self
            .items
            .values()
            .filter(|c| c.proto == "udp" && !active.contains(&c.id))
            .map(|c| c.id)
            .collect();
        for id in stale {
            self.items.remove(&id);
            self.note_closed(id);
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.events.clear();
        self.event_overflow = false;
    }
}

fn conn_out(c: &ConnInfo, now: Instant) -> ConnOut {
    ConnOut {
        id: c.id,
        proto: c.proto.to_string(),
        uid: c.uid,
        domain: c.domain.clone(),
        dst_ip: c.dst_ip.clone(),
        dst_port: c.dst_port,
        src_ip: c.src_ip.clone(),
        src_port: c.src_port,
        action: c.action.clone(),
        rule: c.rule.clone(),
        node: c.node.clone(),
        preferred_node: c.preferred_node.clone(),
        chain: c.chain.clone(),
        note: c.note.clone(),
        mitm: c.mitm,
        age_ms: now.duration_since(c.started).as_millis() as u64,
        up_bytes: c.meter.up.load(Ordering::Relaxed),
        down_bytes: c.meter.down.load(Ordering::Relaxed),
        up_bps: c.up_bps,
        down_bps: c.down_bps,
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

impl ConnOut {
    fn to_json(&self) -> String {
        let domain = match &self.domain {
            Some(d) if !d.is_empty() => format!("\"{}\"", escape(d)),
            _ => "null".to_string(),
        };
        let uid = match self.uid {
            Some(u) => u.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"id\":{},\"proto\":\"{}\",\"uid\":{},\"domain\":{},\"ip\":\"{}\",\"port\":{},\"action\":\"{}\",\"rule\":\"{}\",\"node\":\"{}\",\"preferred\":\"{}\",\"chain\":\"{}\",\"note\":\"{}\",\"mitm\":{},\"ageMs\":{},\"up\":{},\"down\":{},\"upBps\":{},\"downBps\":{}}}",
            self.id,
            escape(&self.proto),
            uid,
            domain,
            escape(&self.dst_ip),
            self.dst_port,
            escape(&self.action),
            escape(&self.rule),
            escape(&self.node),
            escape(&self.preferred_node),
            escape(&self.chain),
            escape(&self.note),
            self.mitm,
            self.age_ms,
            self.up_bytes,
            self.down_bytes,
            self.up_bps,
            self.down_bps
        )
    }
}

/// 整表序列化成 JSON 数组；壳层按数组解析，不需要知道内部结构。
pub fn to_json_array(rows: &[ConnOut]) -> String {
    let body = rows
        .iter()
        .map(|r| r.to_json())
        .collect::<Vec<_>>()
        .join(",");
    format!("[{}]", body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_num(json: &str, key: &str) -> u64 {
        let pat = format!("\"{}\":", key);
        let start = json.find(&pat).expect("key") + pat.len();
        json[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .expect("number")
    }

    fn add(t: &mut ConnTable, uid: u32, domain: &str, action: &str) -> u64 {
        t.insert(
            Some(uid),
            Some(domain.to_string()),
            "1.1.1.1".into(),
            443,
            action.into(),
            "命中第 3 条规则 DOMAIN-SUFFIX ads.com → 拦截".into(),
            "DIRECT".into(),
            String::new(),
            "规则直接直连".into(),
            false,
        )
        .0
    }

    #[test]
    fn insert_snapshot_and_remove() {
        let mut t = ConnTable::new();
        let a = add(&mut t, 10086, "api.bilibili.com", "直连");
        let b = add(&mut t, 10010, "ads.example.com", "拦截");
        assert_eq!(t.len(), 2);
        let rows = t.snapshot(10);
        assert_eq!(rows.len(), 2);
        // 最新在前
        assert_eq!(rows[0].id, b);
        assert_eq!(rows[1].id, a);
        assert_eq!(rows[0].uid, Some(10010));
        assert_eq!(rows[0].action, "拦截");
        t.remove(Some(a));
        assert_eq!(t.len(), 1);
        assert_eq!(t.snapshot(10)[0].id, b);
        // None 不应 panic，也不应误删
        t.remove(None);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn unknown_uid_and_domain_render_null() {
        let mut t = ConnTable::new();
        t.insert(
            None,
            None,
            "10.0.0.1".into(),
            80,
            "直连".into(),
            String::new(),
            "DIRECT".into(),
            String::new(),
            "规则直连".into(),
            false,
        );
        let json = to_json_array(&t.snapshot(10));
        assert!(json.contains("\"uid\":null"));
        assert!(json.contains("\"domain\":null"));
        assert!(json.contains("\"ip\":\"10.0.0.1\""));
    }

    #[test]
    fn table_is_bounded_by_oldest_eviction() {
        let mut t = ConnTable::new();
        for i in 0..(MAX_ENTRIES + 3) {
            add(&mut t, 10000 + i as u32, "a.example.com", "直连");
        }
        assert_eq!(t.len(), MAX_ENTRIES);
        // 最新插入的一定在快照里
        let rows = t.snapshot(MAX_ENTRIES);
        assert_eq!(rows.len(), MAX_ENTRIES);
    }

    #[test]
    fn json_since_only_returns_new_rows() {
        let mut t = ConnTable::new();
        let a = add(&mut t, 1, "a.example.com", "直连");
        let first = t.json_since(0);
        assert!(first.contains("\"last\":1"));
        assert!(first.contains("\"total\":1"));
        assert!(first.contains("a.example.com"));
        let b = add(&mut t, 2, "b.example.com", "直连");
        let second = t.json_since(a);
        assert!(second.contains("\"last\":2"));
        assert!(second.contains("b.example.com"));
        assert!(!second.contains("a.example.com"));
        // 没有新记录时 last 保持游标
        assert!(t.json_since(b).contains("\"last\":2"));
    }

    #[test]
    fn delta_reports_changed_active_and_closed_ids() {
        let mut t = ConnTable::new();
        let (a, meter_a) = t.insert(
            Some(1),
            Some("long.example.com".into()),
            "1.1.1.1".into(),
            443,
            "直连".into(),
            "规则 A".into(),
            "DIRECT".into(),
            String::new(),
            "规则直连".into(),
            false,
        );
        let b = add(&mut t, 2, "short.example.com", "直连");
        let first = t.json_since(0);
        assert!(first.contains("\"last\":2"));
        assert!(first.contains("long.example.com"));
        assert!(first.contains("short.example.com"));

        // 长连 A 仍在传输：不产生新 id，但字节变化必须重发。
        meter_a.up.store(4096, Ordering::Relaxed);
        let second = t.json_since(b);
        assert!(second.contains("\"id\":1"));
        assert!(second.contains("\"up\":4096"));
        assert!(!second.contains("short.example.com"));
        assert!(second.contains("\"closed\":[]"));

        // 出口回退但流量不变：增量快照仍必须重发这一行。
        t.update_route(
            a,
            "代理".into(),
            "HK-02".into(),
            Some("首选节点失败，已回退".into()),
        );
        let route_delta = t.json_since(json_num(&second, "last"));
        assert!(route_delta.contains("\"id\":1"));
        assert!(route_delta.contains("HK-02"));
        assert!(route_delta.contains("已回退"));
        assert!(!route_delta.contains("short.example.com"));

        // B 先关闭：必须按 id 删除，不能用 total 猜最旧。
        t.remove(Some(b));
        let third = t.json_since(json_num(&route_delta, "last"));
        assert!(third.contains("\"closed\":[2]"));
        assert_eq!(t.len(), 1);
        assert_eq!(t.snapshot(10)[0].id, a);
        // 游标推进后，下一轮不能重复下发已确认的关闭事件。
        let fourth = t.json_since(json_num(&third, "last"));
        assert!(fourth.contains("\"closed\":[]"));
    }

    /// 只更新旧连接时游标不能倒退：否则下一轮会把已显示的连接重复下发。
    #[test]
    fn cursor_never_moves_backwards_on_update_only_round() {
        let mut t = ConnTable::new();
        let (a, meter_a) = t.insert(
            Some(1),
            Some("long.example.com".into()),
            "1.1.1.1".into(),
            443,
            "直连".into(),
            "规则 A".into(),
            "DIRECT".into(),
            String::new(),
            "规则直连".into(),
            false,
        );
        let b = add(&mut t, 2, "short.example.com", "直连");
        assert!(t.json_since(0).contains("\"last\":2"));
        // 只更新第 1 条（长连接字节变化），本轮最大 id 是 1，游标必须仍是 2。
        meter_a.up.store(4096, Ordering::Relaxed);
        let second = t.json_since(b);
        assert!(second.contains("\"id\":1"));
        assert!(
            json_num(&second, "last") >= 2,
            "游标不能从 2 退回 1：{}",
            second
        );
        // 下一轮不会重复下发第 1 条。
        let third = t.json_since(json_num(&second, "last"));
        assert!(!third.contains("\"id\":1"));
        assert_eq!(json_num(&third, "last"), json_num(&second, "last"));
        let _ = a;
    }

    /// 每次重建连接表（内核重启/停止再启动）都要换会话号：
    /// 壳层沿用旧游标时新连接 id 全落在游标之外，增量永远看不到它们。
    #[test]
    fn session_changes_when_table_is_rebuilt() {
        let mut a = ConnTable::new();
        let b = ConnTable::new();
        assert_ne!(a.session(), b.session());
        let json = a.json_since(0);
        assert!(json.contains(&format!("\"session\":{}", a.session())));
        assert!(json.contains("\"overflow\":false"));
    }

    /// 追加本轮变更后才检查游标窗口：若追加动作本身挤掉了游标之后的
    /// 一条关闭记录，必须立刻回全量，不能让页面带着新游标永久漏掉它。
    #[test]
    fn overflow_caused_by_this_round_forces_full_snapshot() {
        let mut t = ConnTable::new();
        let keep = add(&mut t, 1, "keep.test", "直连");
        let base = t.json_since(0);
        let _ = keep;
        for i in 0..EVENT_CAP {
            t.push_event(ConnEvent::Closed(10_000 + i as u64));
        }
        let oldest = t.events.front().expect("window").seq;
        // 游标停在窗口第一帧之前：旧逻辑在追加前看到 since+1 >= oldest，
        // 会误判为不需要全量；追加后 oldest 被挤掉，正好漏掉这一帧。
        let cursor = oldest.saturating_sub(1);
        t.push_event(ConnEvent::Closed(99_999));
        let json = t.json_since(cursor);
        assert!(json.contains("\"reset\":true"), "{}", json);
        assert!(json.contains("\"overflow\":true"), "{}", json);
        assert!(json.contains("keep.test"));
    }

    #[test]
    fn uid_backfill_is_included_in_delta_condition() {
        let mut t = ConnTable::new();
        let (id, _) = t.insert(
            None,
            Some("idle.example.com".into()),
            "1.1.1.1".into(),
            443,
            "直连".into(),
            String::new(),
            "DIRECT".into(),
            String::new(),
            String::new(),
            false,
        );
        let base = t.json_since(0);
        let cursor = json_num(&base, "last");
        // 流量与出口都没变，只有 UID 补查成功；增量必须重发这一行。
        t.refresh_uids(|_| Some(10086));
        let delta = t.json_since(cursor);
        assert!(delta.contains(&format!("\"id\":{}", id)), "{}", delta);
        assert!(delta.contains("\"uid\":10086"), "{}", delta);
        // 下一轮已确认，不再重复。
        let next = t.json_since(json_num(&delta, "last"));
        assert!(!next.contains(&format!("\"id\":{}", id)), "{}", next);
    }

    /// 关闭事件超过上限时丢最早的，同时必须置溢出标记让壳层整表重读；
    /// 标记只报一次，避免每个轮询周期都让页面重读全量。
    #[test]
    fn closed_overflow_is_reported_once() {
        let mut t = ConnTable::new();
        let keep = add(&mut t, 1, "keep.test", "直连");
        let base = t.json_since(0);
        let cursor = json_num(&base, "last");
        // 生成超过事件环上限的「建立 + 关闭」事件，旧游标必然落在窗口外。
        for i in 0..(EVENT_CAP / 2 + 3) {
            let id = add(&mut t, (i + 2) as u32, "x.test", "直连");
            t.remove(Some(id));
        }
        let first = t.json_since(cursor);
        assert!(first.contains("\"overflow\":true"), "{}", first);
        assert!(first.contains("\"reset\":true"));
        // 全量重建后只保留仍存活的那条。
        assert!(first.contains("keep.test"));
        let second = t.json_since(json_num(&first, "last"));
        assert!(second.contains("\"overflow\":false"));
        assert!(second.contains("\"closed\":[]"));
        let _ = keep;
    }

    /// 页面漏掉一帧后，只要游标还在事件窗口内，关闭事件必须能重放。
    #[test]
    fn closed_event_replays_for_skipped_client_frame() {
        let mut t = ConnTable::new();
        let a = add(&mut t, 1, "a.test", "直连");
        let b = add(&mut t, 2, "b.test", "直连");
        let base = t.json_since(0);
        let seen = json_num(&base, "last");
        t.remove(Some(b));
        // 客户端上一次成功应用的是 seen；这一轮它没收到，下一轮仍用 seen。
        let missed = t.json_since(seen);
        assert!(missed.contains("\"closed\":[2]"), "{}", missed);
        let replay = t.json_since(seen);
        assert!(
            replay.contains("\"closed\":[2]"),
            "关闭事件必须可重放：{}",
            replay
        );
        let applied = t.json_since(json_num(&replay, "last"));
        assert!(applied.contains("\"closed\":[]"));
        let _ = a;
    }

    /// UDP/QUIC 会话必须进入同一张连接表；会话销毁后按 id 关闭。
    #[test]
    fn udp_sessions_are_visible_and_retire_with_owner() {
        let mut t = ConnTable::new();
        let (id, meter) = t.insert_udp(
            Some(10086),
            Some("quic.example.com".into()),
            "1.1.1.1".into(),
            443,
            "10.0.0.2".into(),
            53000,
            "代理".into(),
            String::new(),
            "HK-01".into(),
            "Proxy → HK".into(),
            String::new(),
        );
        meter.up.store(3, Ordering::Relaxed);
        let json = t.json_since(0);
        assert!(json.contains("\"proto\":\"udp\""));
        assert!(json.contains("quic.example.com"));
        assert!(json.contains("\"up\":3"));
        let cursor = json_num(&json, "last");
        t.retain_udp(&std::collections::HashSet::new());
        let closed = t.json_since(cursor);
        assert!(closed.contains(&format!("\"closed\":[{}]", id)));
        assert!(t.is_empty());
    }

    #[test]
    fn json_escapes_quotes_and_newlines() {
        let mut t = ConnTable::new();
        t.insert(
            Some(42),
            Some("quo\"te.example.com".into()),
            "1.2.3.4".into(),
            443,
            "直连\n换行".into(),
            "来源：\"模块\"".into(),
            "DIRECT".into(),
            String::new(),
            "规则直连".into(),
            true,
        );
        let json = to_json_array(&t.snapshot(10));
        assert!(json.contains("quo\\\"te"));
        assert!(!json.contains('\n'));
    }
}
