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
/// 关闭事件环形缓冲：UI 每秒拉一次，2048 条足够覆盖一次密集短连接关闭。
const CLOSED_CAP: usize = 2048;

/// 每连接流量计：主循环只做原子累加（无锁），快照时读一次交给壳层算速率。
#[derive(Debug, Default)]
pub struct ConnMeter {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub id: u64,
    pub uid: Option<u32>,
    pub domain: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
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
    pub uid: Option<u32>,
    pub domain: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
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

/// 会话代际：每次新建 ConnTable（内核重启/重建连接表）都换一个号。
/// 壳层看到号变了就必须丢掉旧游标重读全量——新表的 id 从 1 开始，
/// 若沿用旧游标，新连接全部落在 `id > since` 之外，增量永远看不到它们。
static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub struct ConnTable {
    session: u64,
    next_id: u64,
    items: HashMap<u64, ConnInfo>,
    closed: VecDeque<u64>,
    /// 关闭事件环溢出：最老的关闭事件被丢弃，壳层必须重读全量，
    /// 否则那些已关闭的连接会永远留在列表里。
    closed_overflow: bool,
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
            closed: VecDeque::new(),
            closed_overflow: false,
        }
    }

    pub fn session(&self) -> u64 {
        self.session
    }

    fn note_closed(&mut self, id: u64) {
        if self.closed.len() >= CLOSED_CAP {
            // 丢一条最早的关闭事件就必须让壳层整表重读，不能静默丢。
            self.closed.pop_front();
            self.closed_overflow = true;
        }
        self.closed.push_back(id);
    }

    /// 插入一条连接，返回快照 id；满时先淘汰开始时间最早的一条。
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
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let meter = Arc::new(ConnMeter::default());
        self.items.insert(
            id,
            ConnInfo {
                id,
                uid,
                domain,
                dst_ip,
                dst_port,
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
                last_emit_up: 0,
                last_emit_down: 0,
                last_emit_up_bps: 0,
                last_emit_down_bps: 0,
                route_rev: 0,
                last_emit_route_rev: 0,
            },
        );
        (id, meter)
    }

    /// 拨号成功且实际出口与决策不一致时修正归因。
    /// `preferred_node` 保留决策时的首选，界面才能同时展示首选/实际。
    pub fn update_route(
        &mut self,
        id: u64,
        action: String,
        node: String,
        note: Option<String>,
    ) {
        if let Some(c) = self.items.get_mut(&id) {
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
            if changed {
                c.route_rev = c.route_rev.wrapping_add(1);
            }
        }
    }

    /// 写入内核采样出的每连接速率（10s 一次，主循环持有写锁时调用）。
    pub fn set_rates(&mut self, id: u64, up_bps: u64, down_bps: u64) {
        if let Some(c) = self.items.get_mut(&id) {
            c.up_bps = up_bps;
            c.down_bps = down_bps;
        }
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

    /// 最近的 `max` 条，按开始时间倒序（最新在前）。
    pub fn snapshot(&self, max: usize) -> Vec<ConnOut> {
        let now = Instant::now();
        let mut rows: Vec<ConnOut> = self
            .items
            .values()
            .map(|c| ConnOut {
                id: c.id,
                uid: c.uid,
                domain: c.domain.clone(),
                dst_ip: c.dst_ip.clone(),
                dst_port: c.dst_port,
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
            })
            .collect();
        // 用 id 倒序而不是 age_ms：同一毫秒内建立的连接 age_ms 相等，排序会不稳定。
        rows.sort_by(|a, b| b.id.cmp(&a.id));
        rows.truncate(max);
        rows
    }

    /// 增量快照：返回 id > `since` 的新连接、字节/速率有变化的活跃连接，
    /// 以及关闭连接 id。壳层第一次传 0 拿到全表，之后按 id 更新/删除，
    /// 不再靠 total 猜哪条被关闭。`last` 仍只推进到新 id，变化重发不会重复建条目。
    pub fn json_since(&mut self, since: u64) -> String {
        let now = Instant::now();
        let mut rows: Vec<ConnOut> = Vec::new();
        for c in self.items.values_mut() {
            let up = c.meter.up.load(Ordering::Relaxed);
            let down = c.meter.down.load(Ordering::Relaxed);
            let changed = c.id > since
                || up != c.last_emit_up
                || down != c.last_emit_down
                || c.up_bps != c.last_emit_up_bps
                || c.down_bps != c.last_emit_down_bps
                || c.route_rev != c.last_emit_route_rev;
            if !changed {
                continue;
            }
            c.last_emit_up = up;
            c.last_emit_down = down;
            c.last_emit_up_bps = c.up_bps;
            c.last_emit_down_bps = c.down_bps;
            c.last_emit_route_rev = c.route_rev;
            rows.push(ConnOut {
                id: c.id,
                uid: c.uid,
                domain: c.domain.clone(),
                dst_ip: c.dst_ip.clone(),
                dst_port: c.dst_port,
                action: c.action.clone(),
                rule: c.rule.clone(),
                node: c.node.clone(),
                preferred_node: c.preferred_node.clone(),
                chain: c.chain.clone(),
                note: c.note.clone(),
                mitm: c.mitm,
                age_ms: now.duration_since(c.started).as_millis() as u64,
                up_bytes: up,
                down_bytes: down,
                up_bps: c.up_bps,
                down_bps: c.down_bps,
            });
        }
        rows.sort_by_key(|r| r.id);
        // 游标只能前进：某轮只重发了已存在的旧连接（字节变化）时，本轮的
        // 最大 id 会小于旧游标，若直接回写，下一轮会把中间已显示的连接再发一遍。
        let last = rows.last().map(|r| r.id).unwrap_or(0).max(since);
        // 关闭事件只回一次：UI 每秒拉取，若把整个环一直重复下发，2048 个 id
        // 会每秒占满一次快照，还会让旧事件掩盖本轮新关闭。这里取走即清空。
        let closed = self
            .closed
            .drain(..)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        // 溢出标记只报一次：壳层收到后重读全量，标记随之复位。
        let overflow = self.closed_overflow;
        self.closed_overflow = false;
        format!(
            "{{\"items\":{},\"closed\":[{}],\"last\":{},\"total\":{},\"session\":{},\"overflow\":{}}}",
            to_json_array(&rows),
            closed,
            last,
            self.items.len(),
            self.session,
            overflow
        )
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.closed.clear();
        self.closed_overflow = false;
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
            "{{\"id\":{},\"uid\":{},\"domain\":{},\"ip\":\"{}\",\"port\":{},\"action\":\"{}\",\"rule\":\"{}\",\"node\":\"{}\",\"preferred\":\"{}\",\"chain\":\"{}\",\"note\":\"{}\",\"mitm\":{},\"ageMs\":{},\"up\":{},\"down\":{},\"upBps\":{},\"downBps\":{}}}",
            self.id,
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
        let route_delta = t.json_since(b);
        assert!(route_delta.contains("\"id\":1"));
        assert!(route_delta.contains("HK-02"));
        assert!(route_delta.contains("已回退"));
        assert!(!route_delta.contains("short.example.com"));

        // B 先关闭：必须按 id 删除，不能用 total 猜最旧。
        t.remove(Some(b));
        let third = t.json_since(b);
        assert!(third.contains("\"closed\":[2]"));
        assert_eq!(t.len(), 1);
        assert_eq!(t.snapshot(10)[0].id, a);
        // 关闭事件取走即清空，下一轮不能重复下发 2048 个旧 id。
        let fourth = t.json_since(b);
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
        assert!(second.contains("\"last\":2"), "游标不能从 2 退回 1：{}", second);
        // 下一轮不会重复下发第 1 条。
        let third = t.json_since(2);
        assert!(!third.contains("\"id\":1"));
        assert!(third.contains("\"last\":2"));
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

    /// 关闭事件超过上限时丢最早的，同时必须置溢出标记让壳层整表重读；
    /// 标记只报一次，避免每个轮询周期都让页面重读全量。
    #[test]
    fn closed_overflow_is_reported_once() {
        let mut t = ConnTable::new();
        let mut ids = Vec::new();
        for i in 0..(CLOSED_CAP + 3) {
            ids.push(add(&mut t, i as u32, "x.test", "直连"));
        }
        for id in &ids {
            t.remove(Some(*id));
        }
        let first = t.json_since(0);
        assert!(first.contains("\"overflow\":true"));
        // 只保留最后一圈，最早的 1/2/3 被丢掉。
        assert!(first.contains("\"closed\":[4,"));
        let second = t.json_since(0);
        assert!(second.contains("\"overflow\":false"));
        assert!(second.contains("\"closed\":[]"));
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
