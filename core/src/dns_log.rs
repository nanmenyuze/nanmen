use once_cell::sync::Lazy;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Serialize)]
pub struct DnsLogItem {
    pub id: u64,
    pub ts: u64,
    pub domain: String,
    pub qtype: String,
    pub action: String,
    pub detail: String,
    pub ms: u64,
    /// 合并窗口内的最大单次耗时：平均值会把偶发慢查询抹平。
    pub max_ms: u64,
    /// 时间窗口内同一域名/动作的合并次数；1 表示单条。
    pub count: u64,
}

#[derive(Clone)]
struct Pending {
    domain: String,
    qtype: String,
    action: String,
    detail: String,
    first: Instant,
    count: u64,
    ms_sum: u64,
    ms_max: u64,
    ts: u64,
}

#[derive(Clone)]
struct Inner {
    seq: u64,
    items: VecDeque<DnsLogItem>,
    pending: HashMap<String, Pending>,
}

const WINDOW: Duration = Duration::from_secs(5);

static LOG: Lazy<Mutex<Inner>> = Lazy::new(|| {
    Mutex::new(Inner {
        seq: 0,
        items: VecDeque::with_capacity(500),
        pending: HashMap::new(),
    })
});

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn key(domain: &str, qtype: &str, action: &str, detail: &str) -> String {
    format!("{}|{}|{}|{}", domain, qtype, action, detail)
}

fn push_item(inner: &mut Inner, p: Pending) {
    inner.seq += 1;
    let id = inner.seq;
    if inner.items.len() >= 500 {
        inner.items.pop_front();
    }
    let ms = if p.count == 0 { 0 } else { p.ms_sum / p.count };
    inner.items.push_back(DnsLogItem {
        id,
        ts: p.ts,
        domain: p.domain,
        qtype: p.qtype,
        action: p.action,
        detail: p.detail,
        ms,
        max_ms: p.ms_max,
        count: p.count,
    });
}

/// 合并 5 秒窗口内同一域名/类型/动作/原因的重复查询：
/// - 窗口未结束时只累计 count，不写新日志；
/// - 窗口到期（或被下一次查询/快照触发）时写一条汇总，count 保留准确次数。
fn flush_due(inner: &mut Inner, now: Instant, force: bool) {
    let mut keys: Vec<(String, Instant)> = inner
        .pending
        .iter()
        .filter(|(_, p)| force || now.duration_since(p.first) >= WINDOW)
        .map(|(k, p)| (k.clone(), p.first))
        .collect();
    // 首次全量落盘时 HashMap 顺序是乱的；按窗口起点排序，保证日志时间顺序。
    keys.sort_by_key(|(_, first)| *first);
    for (k, _) in keys {
        if let Some(p) = inner.pending.remove(&k) {
            push_item(inner, p);
        }
    }
}

/// A lightweight, bounded DNS query log. It is deliberately separate from the
/// general run log so a busy resolver cannot evict connection diagnostics.
pub fn add(domain: &str, qtype: &str, action: &str, detail: &str, ms: u64) {
    let mut inner = match LOG.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let now = Instant::now();
    // 先把到期的窗口落盘，保证日志按时间顺序输出。
    flush_due(&mut inner, now, false);
    let k = key(domain, qtype, action, detail);
    if let Some(p) = inner.pending.get_mut(&k) {
        if now.duration_since(p.first) < WINDOW {
            p.count += 1;
            p.ms_sum += ms;
            p.ms_max = p.ms_max.max(ms);
            return;
        }
    }
    if let Some(p) = inner.pending.remove(&k) {
        push_item(&mut inner, p);
    }
    // 极端情况下防止 pending 无界增长：直接落盘最老的一半。
    if inner.pending.len() >= 1024 {
        flush_due(&mut inner, now, true);
    }
    inner.pending.insert(
        k,
        Pending {
            domain: domain.to_string(),
            qtype: qtype.to_string(),
            action: action.to_string(),
            detail: detail.to_string(),
            first: now,
            count: 1,
            ms_sum: ms,
            ms_max: ms,
            ts: now_ms(),
        },
    );
}

pub fn json_since(since: u64) -> String {
    // 锁内只做「到期合并 + 复制引用数据」；序列化可能遍历数百条记录，
    // 必须放到锁外，不能让持锁期间的新查询排队等日志格式化。
    let items: Vec<DnsLogItem> = {
        let mut inner = match LOG.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // UI 每秒拉取一次；没有新查询时也要把到期窗口落盘，避免最后一条永远不出现。
        // since=0 是首次加载/导出全量，先把还没到 5 秒的窗口也落盘，避免页面上暂时空白。
        flush_due(&mut inner, Instant::now(), since == 0);
        inner
            .items
            .iter()
            .filter(|it| it.id > since)
            .cloned()
            .collect()
    };
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
}

pub fn clear() {
    let mut inner = match LOG.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    inner.items.clear();
    inner.pending.clear();
}

/// 导出口径的完整快照：已落盘条目 + 仍在 5 秒合并窗口里的待写条目。
///
/// 导出不能复用页面的 `json_since`：那需要推进游标、并按"窗口到期"节流，
/// 刚发生、还在 pending 里的查询读不到。这里只在**副本**上物化 pending，
/// 不改全局 seq / items / pending——页面的游标和合并周期完全不受影响。
pub fn json_snapshot() -> String {
    // 快照在锁内只 clone 一份（500 条上限），排序与 JSON 序列化在锁外完成。
    let inner = {
        let guard = match LOG.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.clone()
    };
    snapshot_of(&inner)
}

/// 纯函数版本：所有物化都发生在副本上，便于单测确认「导出不动全局状态」。
fn snapshot_of(inner: &Inner) -> String {
    let mut seq = inner.seq;
    let mut items: Vec<DnsLogItem> = inner.items.iter().cloned().collect();
    let mut pending: Vec<&Pending> = inner.pending.values().collect();
    // pending 是 HashMap，按首次出现时间排序，保证导出的时间顺序。
    pending.sort_by_key(|p| p.first);
    for p in pending {
        seq += 1;
        items.push(DnsLogItem {
            id: seq,
            ts: p.ts,
            domain: p.domain.clone(),
            qtype: p.qtype.clone(),
            action: p.action.clone(),
            detail: p.detail.clone(),
            ms: if p.count == 0 { 0 } else { p.ms_sum / p.count },
            max_ms: p.ms_max,
            count: p.count,
        });
    }
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: u64, domain: &str) -> DnsLogItem {
        DnsLogItem {
            id,
            ts: 1,
            domain: domain.into(),
            qtype: "A".into(),
            action: "拦截".into(),
            detail: "规则".into(),
            ms: 3,
            max_ms: 3,
            count: 1,
        }
    }

    fn pending(domain: &str, first: Instant, count: u64) -> Pending {
        Pending {
            domain: domain.into(),
            qtype: "A".into(),
            action: "拦截".into(),
            detail: "规则".into(),
            first,
            count,
            ms_sum: 6,
            ms_max: 6,
            ts: 2,
        }
    }

    /// 导出必须包含还在 5 秒合并窗口里的查询：页面增量读不到它们，
    /// 但用户点「导出」时这些正是刚刚发生的拦截。
    #[test]
    fn snapshot_materializes_pending_without_touching_state() {
        let now = Instant::now();
        let mut inner = Inner {
            seq: 1,
            items: VecDeque::from(vec![item(1, "old.test")]),
            pending: HashMap::new(),
        };
        inner.pending.insert(
            key("a.test", "A", "拦截", "规则"),
            pending("a.test", now, 1),
        );
        inner.pending.insert(
            key("b.test", "A", "拦截", "规则"),
            pending("b.test", now + Duration::from_millis(1), 4),
        );
        let json = snapshot_of(&inner);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(rows.len(), 3);
        // 已落盘条目在前，pending 按首次出现时间追加，序号连续。
        assert_eq!(rows[0]["domain"], "old.test");
        assert_eq!(rows[1]["domain"], "a.test");
        assert_eq!(rows[2]["domain"], "b.test");
        assert_eq!(rows[2]["count"], 4);
        assert_eq!(rows[2]["id"], 3);
        // 全局状态完全没动：seq 仍是 1，pending 仍两条。
        assert_eq!(inner.seq, 1);
        assert_eq!(inner.items.len(), 1);
        assert_eq!(inner.pending.len(), 2);
    }

    #[test]
    fn snapshot_of_empty_log_is_empty_array() {
        let inner = Inner {
            seq: 0,
            items: VecDeque::new(),
            pending: HashMap::new(),
        };
        assert_eq!(snapshot_of(&inner), "[]");
    }

    /// 8 次 10ms + 1 次 1530ms：平均值 178ms 会掩盖慢查询，最大值必须保留。
    #[test]
    fn merged_window_keeps_average_and_max() {
        let now = Instant::now();
        let mut inner = Inner {
            seq: 0,
            items: VecDeque::new(),
            pending: HashMap::new(),
        };
        let mut p = pending("slow.test", now, 9);
        p.ms_sum = 8 * 10 + 1_530;
        p.ms_max = 1_530;
        push_item(&mut inner, p);
        assert_eq!(inner.items.len(), 1);
        let item = &inner.items[0];
        assert_eq!(item.count, 9);
        assert_eq!(item.ms, 178);
        assert_eq!(item.max_ms, 1_530);

        inner.pending.insert(
            key("slow.test", "A", "拦截", "规则"),
            Pending {
                domain: "slow.test".into(),
                qtype: "A".into(),
                action: "拦截".into(),
                detail: "规则".into(),
                first: now,
                count: 9,
                ms_sum: 1_610,
                ms_max: 1_530,
                ts: 2,
            },
        );
        let rows: Vec<serde_json::Value> = serde_json::from_str(&snapshot_of(&inner)).unwrap();
        assert_eq!(rows[1]["max_ms"], 1_530);
    }
}
