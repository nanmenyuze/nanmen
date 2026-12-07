//! 命中归因与观测数据（D0–D3）。
//!
//! 口径：
//! - 一次请求只记一条生效规则（调用方保证传入选中的最小 order）；
//! - bypass / 无规则不进入这里；
//! - 今日计数按设备本地时区自然日清零，累计计数不清；
//! - 最近命中内存 200 条、落盘 50 条，只含域名/模块/时间/动作；
//! - 小时桶保留 168 + 当前，原子写；损坏后重建并在快照里暴露 error。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const RING_CAP: usize = 200;
pub const RING_PERSIST: usize = 50;
pub const HOUR_KEEP: usize = 168;

/// 配置下发的稳定规则身份。section/key 只用于编译期查找，不进入最近命中。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleMeta {
    #[serde(default)]
    pub section: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub source_type: String,
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub source_name: String,
    #[serde(default)]
    pub order: i64,
}

impl RuleMeta {
    pub fn identity(&self) -> RuleIdentity {
        RuleIdentity {
            rule_id: std::sync::Arc::from(self.rule_id.as_str()),
            source_type: std::sync::Arc::from(self.source_type.as_str()),
            source_id: std::sync::Arc::from(self.source_id.as_str()),
            source_name: std::sync::Arc::from(self.source_name.as_str()),
            order: self.order,
        }
    }

    /// 配置里没有显式 meta 时的兜底：仍能归到「当前配置」，但不伪造 rule id。
    pub fn config_fallback(section: &str, key: &str, order: i64) -> Self {
        Self {
            section: section.to_string(),
            key: key.to_string(),
            rule_id: short_rule_id("config", section, key),
            source_type: section.to_string(),
            source_id: "config".to_string(),
            source_name: "当前配置".to_string(),
            order,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleIdentity {
    #[serde(default)]
    pub rule_id: std::sync::Arc<str>,
    #[serde(default)]
    pub source_type: std::sync::Arc<str>,
    #[serde(default)]
    pub source_id: std::sync::Arc<str>,
    #[serde(default)]
    pub source_name: std::sync::Arc<str>,
    #[serde(default)]
    pub order: i64,
}

impl RuleIdentity {
    pub fn unknown(order: i64) -> Self {
        Self {
            rule_id: std::sync::Arc::from("unknown"),
            source_type: std::sync::Arc::from("unknown"),
            source_id: std::sync::Arc::from("unknown"),
            source_name: std::sync::Arc::from("未归因"),
            order,
        }
    }

    pub fn is_unknown(&self) -> bool {
        self.source_type.trim().is_empty()
            || self.source_type.eq_ignore_ascii_case("unknown")
            || self.source_id.trim().is_empty()
    }

    /// 编译产物本身就是 identity：命中时只 clone 引用计数，不再 malloc 字符串。
    pub fn identity(&self) -> RuleIdentity {
        self.clone()
    }

    /// 与 RuleMeta::config_fallback 同口径的兜底身份（编译期临时用）。
    pub fn config_fallback(section: &str, key: &str, order: i64) -> Self {
        Self {
            rule_id: std::sync::Arc::from(short_rule_id("config", section, key).as_str()),
            source_type: std::sync::Arc::from(section),
            source_id: std::sync::Arc::from("config"),
            source_name: std::sync::Arc::from("当前配置"),
            order,
        }
    }

    fn source_key(&self) -> String {
        if self.is_unknown() {
            "unknown|unknown".into()
        } else {
            format!(
                "{}|{}",
                self.source_type.trim().to_ascii_lowercase(),
                self.source_id.trim()
            )
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HitEvent {
    pub seq: u64,
    pub ts: u64,
    pub domain: String,
    pub action: String,
    pub rule_id: String,
    pub source_type: String,
    pub source_id: String,
    pub source_name: String,
    pub order: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourBucket {
    pub hour_ts: i64,
    pub queries: u64,
    pub blocked: u64,
    pub cache_lookups: u64,
    pub cache_hit: u64,
    pub per_source_hits: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HistoryFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    buckets: Vec<HourBucket>,
    #[serde(default)]
    ring: Vec<HitEvent>,
    /// 按来源的今日/累计计数必须一起落盘：只恢复 seq 会让「今日命中」
    /// 与来源列表在重启后归零，用户看到的是「累计 2、今日 0、列表为空」。
    #[serde(default)]
    day: i64,
    #[serde(default)]
    sources: HashMap<String, SourceCounter>,
    #[serde(default)]
    rules: HashMap<String, String>,
    /// 命中序号上限。重启后必须接着旧序号编号，否则新记录会拿到比旧记录
    /// 更小的 seq，页面按 seq 排序时把刚发生的命中排到最底下。
    #[serde(default)]
    seq: u64,
    /// 累计命中。历史文件早期版本没有这个字段，加载时按最大 seq 回填。
    #[serde(default)]
    total_hits: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SourceCounter {
    hits_today: u64,
    hits_total: u64,
    source_name: String,
    order: i64,
}

struct SourceStore {
    day: i64,
    sources: HashMap<String, SourceCounter>,
    /// 同一 source 下首次见到的 ruleId，仅用于诊断展示。
    rules: HashMap<String, String>,
}

impl Default for SourceStore {
    fn default() -> Self {
        Self {
            day: local_day_key(),
            sources: HashMap::new(),
            rules: HashMap::new(),
        }
    }
}

pub struct HitStore {
    inner: Mutex<SourceStore>,
    ring: Mutex<VecDeque<HitEvent>>,
    history: Mutex<Vec<HourBucket>>,
    seq: AtomicU64,
    total_hits: AtomicU64,
    history_path: Mutex<Option<PathBuf>>,
    history_dirty: AtomicBool,
    /// 待落盘状态的变更序号：写盘期间有新命中时，不能被旧快照清掉 dirty。
    history_seq: AtomicU64,
    /// 最后一次成功写盘覆盖到的变更序号。与 `history_dirty` 双保险：
    /// 写盘成功后若新命中的「比较序号 / 清标记」两步之间被调度，
    /// 下一次保存仍能靠 seq != saved 发现漏写。
    history_saved_seq: AtomicU64,
    history_error: AtomicBool,
    last_error: Mutex<String>,
    /// 落盘串行化：定期落盘与「清空」不能交叉，否则清空成功后旧快照可能
    /// 又被写回磁盘，重启后旧记录复活。
    io_lock: Mutex<()>,
    /// D2 关闭后不写盘；内存仍可查看，重新打开后的首个 dirty 周期补写。
    persist_enabled: AtomicBool,
}

impl Default for HitStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(SourceStore::default()),
            ring: Mutex::new(VecDeque::new()),
            history: Mutex::new(Vec::new()),
            seq: AtomicU64::new(0),
            total_hits: AtomicU64::new(0),
            history_path: Mutex::new(None),
            history_dirty: AtomicBool::new(false),
            history_seq: AtomicU64::new(0),
            history_saved_seq: AtomicU64::new(0),
            history_error: AtomicBool::new(false),
            last_error: Mutex::new(String::new()),
            io_lock: Mutex::new(()),
            persist_enabled: AtomicBool::new(true),
        }
    }
}

impl HitStore {
    pub fn set_persist_enabled(&self, enabled: bool) {
        self.persist_enabled.store(enabled, Ordering::Relaxed);
        if enabled && self.history_needs_save() {
            let _ = self.persist();
        }
    }

    pub fn persist_enabled(&self) -> bool {
        self.persist_enabled.load(Ordering::Relaxed)
    }

    pub fn set_history_path(&self, path: Option<String>) {
        let p = path
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty());
        *self.history_path.lock().unwrap_or_else(|p| p.into_inner()) = p.clone();
        if let Some(p) = p {
            self.load_history(&p);
        }
    }

    fn load_history(&self, path: &Path) {
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        match serde_json::from_str::<HistoryFile>(&text) {
            Ok(v) => {
                let mut buckets = v.buckets;
                // 4.6.1 及更早的落盘只有小时桶与最近记录，没有按来源的累计。
                let backfilled = v.sources.is_empty() && !buckets.is_empty();
                // 2.9.2 早期测试包用本地小时写盘；v3 起改存 UTC。
                // 读完立刻按当前偏移校正，并在下面落盘为 v3；否则用户在写盘前改时区会二次校正。
                let migrated_v2 = v.version < 3;
                if migrated_v2 {
                    let offset = utc_offset_secs();
                    for b in &mut buckets {
                        b.hour_ts -= offset;
                    }
                }
                buckets.sort_by_key(|b| b.hour_ts);
                buckets.retain(|b| b.hour_ts >= 0);
                let now_hour = utc_hour_ts();
                buckets.retain(|b| b.hour_ts >= now_hour - (HOUR_KEEP as i64) * 3600);
                while buckets.len() > HOUR_KEEP + 1 {
                    buckets.remove(0);
                }
                *self.history.lock().unwrap_or_else(|p| p.into_inner()) = buckets.clone();
                // 序号必须接着旧文件的最大值：早期文件没有 seq/totalHits 字段，
                // 用 ring 里的最大 seq 兜底，至少保证新命中不会排到旧命中前面。
                // 来源统计同样要恢复：今日计数只在同一天有效，跨天读取按 0 起算，
                // 但累计、名称与顺序必须保留，否则来源列表会整块消失。
                {
                    let today = local_day_key();
                    let same_day = v.day == today;
                    // 4.6.1 及更早的落盘只有小时桶与最近记录，没有按来源的累计。
                    // 升级后不能直接显示「今日 0 / 来源 0」：从小时桶回填可恢复的
                    // 计数，再用最近记录补来源名称与排序。回填的今日计数本身
                    // 就按本地自然日过滤，无需再受 same_day 清零。
                    let mut sources = if backfilled {
                        backfill_sources(&buckets, &v.ring)
                    } else {
                        v.sources
                    };
                    let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    inner.day = today;
                    if !same_day && !backfilled {
                        for c in sources.values_mut() {
                            c.hits_today = 0;
                        }
                    }
                    inner.sources = sources;
                    inner.rules = v.rules;
                }
                let max_ring_seq = v.ring.iter().map(|e| e.seq).max().unwrap_or(0);
                let restored = v.seq.max(v.total_hits).max(max_ring_seq);
                self.seq.store(restored, Ordering::Relaxed);
                self.total_hits.store(restored, Ordering::Relaxed);
                {
                    let mut ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
                    ring.clear();
                    for mut e in v.ring.into_iter().rev().take(RING_PERSIST).rev() {
                        if e.source_type.trim().is_empty() {
                            e.source_type = "unknown".into();
                            e.source_id = "unknown".into();
                            e.source_name = "未归因".into();
                        }
                        ring.push_back(e);
                    }
                }
                // v2→v3 的校正必须在本次加载内落盘，避免下次启动再用新时区偏移校一次。
                // 这是一次性迁移，不受运行期“关闭摘要停写盘”门控；否则用户关闭摘要后
                // 每次启动都会重复校正（v2 文件一直升不到 v3）。
                if migrated_v2 {
                    let _ = self.persist_inner();
                }
                self.history_error.store(false, Ordering::Relaxed);
                self.last_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clear();
            }
            Err(e) => {
                self.history_error.store(true, Ordering::Relaxed);
                *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) =
                    format!("历史文件损坏，已重建：{e}");
                *self.history.lock().unwrap_or_else(|p| p.into_inner()) = Vec::new();
                self.ring.lock().unwrap_or_else(|p| p.into_inner()).clear();
                // 立即用空历史覆盖坏文件，避免每次启动都报同一个错。
                let _ = self.persist();
            }
        }
    }

    /// 把计数、ring 与历史一起落盘；临时文件 + rename 原子替换。
    pub fn persist(&self) -> bool {
        if !self.persist_enabled.load(Ordering::Relaxed) {
            return false;
        }
        self.persist_inner()
    }

    fn persist_inner(&self) -> bool {
        let _io = self.io_lock.lock().unwrap_or_else(|p| p.into_inner());
        // 先取变更序号再读快照：写盘期间若有新命中，序号变化会让 dirty 保留，
        // 下一轮必须重写，不能把新记录的待写标记一起清掉。
        let seq_at_start = self.history_seq.load(Ordering::Relaxed);
        let path = self
            .history_path
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(path) = path else { return false };
        let buckets = self
            .history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let ring = self
            .ring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .rev()
            .take(RING_PERSIST)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>();
        let (day, sources, rules) = {
            let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            (inner.day, inner.sources.clone(), inner.rules.clone())
        };
        let body = HistoryFile {
            version: 3,
            buckets,
            ring,
            day,
            sources,
            rules,
            seq: self.seq.load(Ordering::Relaxed),
            total_hits: self.total_hits.load(Ordering::Relaxed),
        };
        let Ok(text) = serde_json::to_string(&body) else {
            return false;
        };
        match write_atomic(&path, &text) {
            Ok(()) => {
                // 这次写盘只覆盖到 seq_at_start。先记下已保存序号，再按
                // 当前序号决定 dirty：即使新命中恰好发生在两步之间，
                // 只要 seq != saved，下一轮 flush_if_dirty 仍会补写。
                self.history_saved_seq
                    .store(seq_at_start, Ordering::Release);
                let current = self.history_seq.load(Ordering::Acquire);
                self.history_dirty
                    .store(current != seq_at_start, Ordering::Release);
                true
            }
            Err(e) => {
                self.note_error(format!("历史写入失败：{e}"));
                false
            }
        }
    }

    fn history_needs_save(&self) -> bool {
        self.history_dirty.load(Ordering::Acquire)
            || self.history_seq.load(Ordering::Acquire)
                != self.history_saved_seq.load(Ordering::Acquire)
    }

    pub fn flush_if_dirty(&self) {
        if self.history_needs_save() {
            let _ = self.persist();
        }
    }

    /// 用户点「重试」：清掉损坏标记并重建空历史，下一次统计继续写盘。
    pub fn repair(&self) -> bool {
        self.history_error.store(false, Ordering::Relaxed);
        self.last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.ring.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.persist()
    }

    /// 清空命中历史。先写空状态到磁盘，成功后才确认清空内存：
    /// 写盘失败时内存保持原样、错误标记置位，由 JNI 把 false 传回页面重试，
    /// 不会出现「界面已清空、重启旧记录又回来」。
    pub fn clear(&self) -> bool {
        let _io = self.io_lock.lock().unwrap_or_else(|p| p.into_inner());
        let path = self
            .history_path
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(path) = path {
            let body = HistoryFile {
                version: 3,
                buckets: Vec::new(),
                ring: Vec::new(),
                day: local_day_key(),
                sources: HashMap::new(),
                rules: HashMap::new(),
                seq: 0,
                total_hits: 0,
            };
            let Ok(text) = serde_json::to_string(&body) else {
                self.note_error("清空失败：历史序列化失败".into());
                return false;
            };
            if let Err(e) = write_atomic(&path, &text) {
                self.note_error(format!("清空失败：历史写入失败：{e}"));
                return false;
            }
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.sources.clear();
        inner.rules.clear();
        inner.day = local_day_key();
        drop(inner);
        self.ring.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.total_hits.store(0, Ordering::Relaxed);
        self.seq.store(0, Ordering::Relaxed);
        self.history_seq.store(0, Ordering::Relaxed);
        self.history_saved_seq.store(0, Ordering::Relaxed);
        self.history_dirty.store(false, Ordering::Relaxed);
        self.history_error.store(false, Ordering::Relaxed);
        self.last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        true
    }

    fn note_error(&self, message: String) {
        self.history_error.store(true, Ordering::Relaxed);
        *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = message;
    }

    fn ensure_day(inner: &mut SourceStore) {
        let today = local_day_key();
        if inner.day != today {
            inner.day = today;
            for v in inner.sources.values_mut() {
                v.hits_today = 0;
            }
        }
    }

    /// 记录一次生效规则命中。`action` 取 block / rewrite / route。
    pub fn record_hit(&self, identity: &RuleIdentity, domain: &str, action: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return;
        }
        let key = identity.source_key();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_day(&mut inner);
        let order = identity.order.max(-1);
        let entry = inner
            .sources
            .entry(key.clone())
            .or_insert_with(|| SourceCounter {
                order,
                ..Default::default()
            });
        entry.hits_today = entry.hits_today.saturating_add(1);
        entry.hits_total = entry.hits_total.saturating_add(1);
        if entry.source_name.is_empty() || identity.is_unknown() {
            entry.source_name = if identity.is_unknown() {
                "未归因".into()
            } else {
                identity.source_name.to_string()
            };
        }
        if entry.order < 0 || (order >= 0 && order < entry.order) {
            entry.order = order;
        }
        inner
            .rules
            .entry(key.clone())
            .or_insert_with(|| identity.rule_id.to_string());
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.total_hits.fetch_add(1, Ordering::Relaxed);
        drop(inner);

        let ev = HitEvent {
            seq,
            ts: now_ms(),
            domain,
            action: action.to_string(),
            rule_id: identity.rule_id.to_string(),
            source_type: if identity.is_unknown() {
                "unknown".into()
            } else {
                identity.source_type.to_string()
            },
            source_id: if identity.is_unknown() {
                "unknown".into()
            } else {
                identity.source_id.to_string()
            },
            source_name: if identity.is_unknown() {
                "未归因".into()
            } else {
                identity.source_name.to_string()
            },
            order,
        };
        {
            let mut ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
            if ring.len() >= RING_CAP {
                ring.pop_front();
            }
            ring.push_back(ev);
        }
        self.bucket_mut(|b| {
            *b.per_source_hits.entry(key).or_insert(0) += 1;
        });
        self.mark_history_dirty();
    }

    fn mark_history_dirty(&self) {
        self.history_dirty.store(true, Ordering::Relaxed);
        self.history_seq.fetch_add(1, Ordering::Relaxed);
    }

    /// 一次 DNS 查询（含被拦截、缓存、上游）。
    pub fn record_query(&self, blocked: bool) {
        self.bucket_mut(|b| {
            b.queries = b.queries.saturating_add(1);
            if blocked {
                b.blocked = b.blocked.saturating_add(1);
            }
        });
    }

    /// 已由 record_query 计过 queries 时，只补 blocked 桶。
    pub fn record_blocked(&self) {
        self.bucket_mut(|b| b.blocked = b.blocked.saturating_add(1));
    }

    /// 进入缓存查询路径：lookups 必加，命中时再记 cache_hit。
    pub fn record_cache_lookup(&self, hit: bool) {
        self.bucket_mut(|b| {
            b.cache_lookups = b.cache_lookups.saturating_add(1);
            if hit {
                b.cache_hit = b.cache_hit.saturating_add(1);
            }
        });
    }

    fn bucket_mut(&self, f: impl FnOnce(&mut HourBucket)) {
        let hour = utc_hour_ts();
        let mut buckets = self.history.lock().unwrap_or_else(|p| p.into_inner());
        if buckets.last().map(|b| b.hour_ts) != Some(hour) {
            buckets.push(HourBucket {
                hour_ts: hour,
                ..Default::default()
            });
            let cutoff = hour - (HOUR_KEEP as i64) * 3600;
            buckets.retain(|b| b.hour_ts >= cutoff);
            while buckets.len() > HOUR_KEEP + 1 {
                buckets.remove(0);
            }
        }
        if let Some(b) = buckets.last_mut() {
            f(b);
        }
        self.mark_history_dirty();
    }

    pub fn snapshot_json(&self, since_seq: i64) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_day(&mut inner);
        let sources = inner
            .sources
            .iter()
            .map(|(key, v)| {
                let (source_type, source_id) = key.split_once('|').unwrap_or((key, ""));
                json!({
                    "sourceType": source_type,
                    "sourceId": source_id,
                    "sourceName": if v.source_name.is_empty() { "未归因" } else { v.source_name.as_str() },
                    "hitsToday": v.hits_today,
                    "hitsTotal": v.hits_total,
                    "order": v.order,
                    // 来源是聚合口径，不能把首条命中规则的 ID 挂在总命中数旁边；
                    // 逐条归因由 ring 里的最近命中记录提供。
                })
            })
            .collect::<Vec<Value>>();
        let day = inner.day;
        // 今日命中 = 各来源 today 之和（跨日清零）；hitsTotal 是会话/累计口径，
        // 报告里不能再拿它当「今日命中」。
        let hits_today: u64 = inner.sources.values().map(|v| v.hits_today).sum();
        drop(inner);
        let ring = self
            .ring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|e| since_seq < 0 || e.seq > since_seq as u64)
            .cloned()
            .collect::<Vec<_>>();
        let buckets = self
            .history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let err = self.history_error.load(Ordering::Relaxed);
        let msg = self
            .last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        json!({
            "available": true,
            "seq": self.seq.load(Ordering::Relaxed),
            "day": day,
            "dayStartMs": local_day_start_ms(),
            "hitsTotal": self.total_hits.load(Ordering::Relaxed),
            "hitsToday": hits_today,
            "sources": sources,
            "ring": ring,
            "ringCapacity": RING_CAP,
            "ringPersisted": RING_PERSIST,
            "history": {
                "buckets": buckets,
                "retainedHours": HOUR_KEEP,
                "error": err,
                "message": msg,
            },
            "serverNowMs": now_ms(),
        })
        .to_string()
    }
}

/// 临时文件 + rename 原子替换；失败时清掉临时文件并返回原因。
fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    if let Err(e) = fs::write(&tmp, text) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

pub fn empty_snapshot() -> String {
    json!({
        "available": false,
        "seq": 0,
        "day": local_day_key(),
        "dayStartMs": local_day_start_ms(),
        "hitsTotal": 0,
        "hitsToday": 0,
        "sources": [],
        "ring": [],
        "ringCapacity": RING_CAP,
        "ringPersisted": RING_PERSIST,
        "history": { "buckets": [], "retainedHours": HOUR_KEEP, "error": false, "message": "" },
        "serverNowMs": now_ms(),
    })
    .to_string()
}

pub fn short_rule_id(source_id: &str, section: &str, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(source_id.as_bytes());
    h.update(b"|");
    h.update(section.as_bytes());
    h.update(b"|");
    h.update(key.as_bytes());
    let d = h.finalize();
    d[..6]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 设备本地自然日 key：YYYYMMDD，用于跨日清零。
pub fn local_day_key() -> i64 {
    let tm = local_tm();
    (tm.tm_year as i64 + 1900) * 10000 + (tm.tm_mon as i64 + 1) * 100 + tm.tm_mday as i64
}

pub fn local_day_start_ms() -> i64 {
    let mut tm = local_tm();
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    unsafe { (libc::mktime(&mut tm) as i64) * 1000 }
}

/// D3 冻结口径：小时桶一律 UTC 整点对齐，显示层再按设备时区转换。
/// 这样跨时区旅行不会改变桶边界，也不会出现同一小时重复/漏记。
pub fn utc_hour_ts() -> i64 {
    (now_ms() / 1000 / 3600) as i64 * 3600
}

/// 设备当前相对 UTC 的偏移秒数（东区为正）；仅用于迁移旧本地小时桶。
fn utc_offset_secs() -> i64 {
    unsafe {
        let mut t: libc::time_t = 0;
        libc::time(&mut t);
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm.tm_gmtoff as i64
    }
}

fn local_tm() -> libc::tm {
    unsafe {
        let mut t: libc::time_t = 0;
        libc::time(&mut t);
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    }
}

/// 旧版本历史文件没有按来源的计数：用小时桶回填累计与今日，
/// 用最近命中补名称与 order。只用于升级一次性恢复，运行期仍以 record_hit 为准。
fn backfill_sources(buckets: &[HourBucket], ring: &[HitEvent]) -> HashMap<String, SourceCounter> {
    let day_start_hour = (local_day_start_ms() / 1000 / 3600) * 3600;
    let mut out: HashMap<String, SourceCounter> = HashMap::new();
    let mut next_order = 0i64;
    for bucket in buckets {
        for (key, hits) in &bucket.per_source_hits {
            let entry = out.entry(key.clone()).or_insert_with(|| {
                next_order += 1;
                SourceCounter {
                    order: next_order,
                    ..Default::default()
                }
            });
            entry.hits_total = entry.hits_total.saturating_add(*hits);
            if bucket.hour_ts >= day_start_hour {
                entry.hits_today = entry.hits_today.saturating_add(*hits);
            }
        }
    }
    // ring 越靠后越新：用最近一条记录的名称覆盖，并取最小 order。
    for ev in ring.iter().rev() {
        let key = format!(
            "{}|{}",
            ev.source_type.trim().to_ascii_lowercase(),
            ev.source_id.trim()
        );
        if let Some(entry) = out.get_mut(&key) {
            if entry.source_name.is_empty() && !ev.source_name.is_empty() {
                entry.source_name = ev.source_name.clone();
            }
            if ev.order >= 0 && (entry.order < 0 || ev.order < entry.order) {
                entry.order = ev.order;
            }
        }
    }
    for entry in out.values_mut() {
        if entry.source_name.is_empty() {
            entry.source_name = "未归因".into();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(id: &str, order: i64, name: &str) -> RuleIdentity {
        RuleIdentity {
            rule_id: std::sync::Arc::from(format!("r{id}").as_str()),
            source_type: std::sync::Arc::from("dns"),
            source_id: std::sync::Arc::from(id),
            source_name: std::sync::Arc::from(name),
            order,
        }
    }

    #[test]
    fn history_dirty_seq_catches_records_during_snapshot() {
        let store = HitStore::default();
        let before = store.history_seq.load(Ordering::Relaxed);
        store.record_query(false);
        assert!(store.history_dirty.load(Ordering::Relaxed));
        assert!(
            store.history_seq.load(Ordering::Relaxed) > before,
            "每次标脏都必须推进变更序号，写盘结束才能判断快照是否过期"
        );
    }

    #[test]
    fn saved_seq_closes_dirty_clear_race() {
        let store = HitStore::default();
        store.history_seq.store(7, Ordering::Relaxed);
        store.history_saved_seq.store(7, Ordering::Relaxed);
        store.history_dirty.store(false, Ordering::Relaxed);
        // 写盘成功、比较序号和清 dirty 之间又落进一条新命中：
        // 即使 dirty 被错误清掉，seq != saved 仍会让下一轮补写。
        store.history_seq.fetch_add(1, Ordering::Relaxed);
        assert!(store.history_needs_save());
    }

    #[test]
    fn hour_bucket_is_utc_aligned() {
        let hour = utc_hour_ts();
        assert_eq!(hour % 3600, 0);
        let now = (now_ms() / 1000) as i64;
        assert!((now - hour).abs() < 3600, "桶必须是当前 UTC 整点");
        assert!((now - hour) >= 0);
    }

    #[test]
    fn counts_per_source_and_ring_cap() {
        let s = HitStore::default();
        for i in 0..(RING_CAP + 5) {
            s.record_hit(
                &identity(if i % 2 == 0 { "a" } else { "b" }, i as i64, "模块"),
                "x.test",
                "block",
            );
        }
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["ring"].as_array().unwrap().len(), RING_CAP);
        assert_eq!(v["ring"][0]["seq"], 6);
        let sources = v["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(v["hitsTotal"], RING_CAP + 5);
    }

    #[test]
    fn since_seq_returns_increment_only() {
        let s = HitStore::default();
        s.record_hit(&identity("a", 1, "A"), "a.test", "block");
        s.record_hit(&identity("a", 1, "A"), "b.test", "block");
        let v: Value = serde_json::from_str(&s.snapshot_json(1)).unwrap();
        assert_eq!(v["ring"].as_array().unwrap().len(), 1);
        assert_eq!(v["ring"][0]["domain"], "b.test");
    }

    #[test]
    fn history_atomic_write_and_corrupt_rebuild() {
        let dir = std::env::temp_dir().join(format!("namu-hits-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        s.record_query(true);
        s.record_query(false);
        s.record_cache_lookup(true);
        s.record_hit(&identity("a", 1, "A"), "a.test", "block");
        assert!(s.persist());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"queries\":2"));
        assert!(!path.with_extension("json.tmp").exists());
        fs::write(&path, "{bad").unwrap();
        let s2 = HitStore::default();
        s2.set_history_path(Some(path.to_string_lossy().into_owned()));
        let v: Value = serde_json::from_str(&s2.snapshot_json(-1)).unwrap();
        assert_eq!(v["history"]["error"], true);
        assert!(s2.repair());
        let v2: Value = serde_json::from_str(&s2.snapshot_json(-1)).unwrap();
        assert_eq!(v2["history"]["error"], false);
    }

    #[test]
    fn v2_local_buckets_are_upgraded_once_and_rewritten_as_v3() {
        let dir = std::env::temp_dir().join(format!("namu-hits-v2-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let local_hour = utc_hour_ts() + utc_offset_secs();
        let file = serde_json::json!({
            "version": 2,
            "buckets": [{
                "hourTs": local_hour,
                "queries": 3,
                "blocked": 1,
                "cacheLookups": 0,
                "cacheHit": 0,
                "perSourceHits": {}
            }],
            "ring": []
        });
        fs::write(&path, file.to_string()).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        let rewritten: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rewritten["version"], 3);
        assert_eq!(
            rewritten["buckets"][0]["hourTs"],
            local_hour - utc_offset_secs()
        );
        // 再加载一次不能再减偏移。
        let again = HitStore::default();
        again.set_history_path(Some(path.to_string_lossy().into_owned()));
        let v: Value = serde_json::from_str(&again.snapshot_json(-1)).unwrap();
        assert_eq!(
            v["history"]["buckets"][0]["hourTs"],
            local_hour - utc_offset_secs()
        );
    }

    #[test]
    fn v2_local_buckets_are_upgraded_even_when_persist_disabled() {
        let dir = std::env::temp_dir().join(format!("namu-hits-v2-nop-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let local_hour = utc_hour_ts() + utc_offset_secs();
        let file = serde_json::json!({
            "version": 2,
            "buckets": [{
                "hourTs": local_hour,
                "queries": 1,
                "blocked": 0,
                "cacheLookups": 0,
                "cacheHit": 0,
                "perSourceHits": {}
            }],
            "ring": []
        });
        fs::write(&path, file.to_string()).unwrap();
        let s = HitStore::default();
        // 用户关闭轻量摘要时运行期不写盘，但 v2→v3 是一次性迁移，必须写回，
        // 否则每次启动都会拿新时区偏移再校一次。
        s.set_persist_enabled(false);
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        let rewritten: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rewritten["version"], 3);
        assert_eq!(
            rewritten["buckets"][0]["hourTs"],
            local_hour - utc_offset_secs()
        );
    }

    /// 重启后续号：历史文件里的 seq/total_hits 必须被接上，
    /// 否则新命中拿到 1、2 这样的小序号，按 seq 排序会排到旧记录前面。
    #[test]
    fn reload_continues_seq_and_total_hits() {
        let dir = std::env::temp_dir().join(format!("namu-hits-seq-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let file = serde_json::json!({
            "version": 3,
            "buckets": [],
            "ring": [],
            "seq": 7,
            "total_hits": 7
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        s.record_hit(&identity("a", 1, "A"), "new.test", "block");
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["seq"], 8);
        assert_eq!(v["hitsTotal"], 8);
        assert_eq!(v["ring"][0]["seq"], 8);
        assert_eq!(v["ring"][0]["domain"], "new.test");
    }

    /// 老文件没有 seq/totalHits 字段：用 ring 里的最大序号兜底，
    /// 至少保证新命中不会「回到 1」排到旧记录前。
    #[test]
    fn legacy_history_without_seq_backfills_from_ring() {
        let dir = std::env::temp_dir().join(format!("namu-hits-seq-old-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let file = serde_json::json!({
            "version": 3,
            "buckets": [],
            "ring": [
                {"seq": 1, "ts": 1, "sourceType": "dns", "sourceId": "a", "sourceName": "A",
                 "ruleId": "r", "order": 0, "domain": "a.test", "action": "block"},
                {"seq": 2, "ts": 2, "sourceType": "dns", "sourceId": "a", "sourceName": "A",
                 "ruleId": "r", "order": 0, "domain": "b.test", "action": "block"}
            ]
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        let before: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(before["hitsTotal"], 2);
        s.record_hit(&identity("a", 1, "A"), "c.test", "block");
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["seq"], 3);
        assert_eq!(v["hitsTotal"], 3);
        // 分页按 seq 倒序时，新记录必须排最前。
        assert_eq!(v["ring"].as_array().unwrap().last().unwrap()["seq"], 3);
    }

    /// 重启后不仅要续号，按天/按来源统计也必须一起回来：
    /// 只恢复 seq 会让界面出现「累计 2、今日 0、来源列表为空」。
    #[test]
    fn reload_restores_sources_and_hits_today() {
        let dir = std::env::temp_dir().join(format!("namu-hits-src-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        s.record_hit(&identity("a", 1, "模块 A"), "a.test", "block");
        s.record_hit(&identity("b", 2, "模块 B"), "b.test", "route");
        assert!(s.persist());

        let s2 = HitStore::default();
        s2.set_history_path(Some(path.to_string_lossy().into_owned()));
        let v: Value = serde_json::from_str(&s2.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsTotal"], 2);
        assert_eq!(v["hitsToday"], 2);
        let sources = v["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        // 名称、累计与今日都保留，列表不是空的。
        let names: Vec<&str> = sources
            .iter()
            .map(|s| s["sourceName"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"模块 A"));
        assert!(names.contains(&"模块 B"));
        assert!(sources.iter().all(|s| s["hitsToday"] == 1));
        // 新命中继续接号。
        s2.record_hit(&identity("a", 1, "模块 A"), "c.test", "block");
        let v2: Value = serde_json::from_str(&s2.snapshot_json(-1)).unwrap();
        assert_eq!(v2["seq"], 3);
        assert_eq!(v2["hitsToday"], 3);
    }

    /// 同模块两条规则各命中一次：来源汇总只显示总次数，不能把两次
    /// 都挂到首条规则 ID 旁边；逐条归因仍由最近命中环提供。
    #[test]
    fn source_summary_does_not_attach_first_rule_id() {
        let store = HitStore::default();
        let mut first = identity("a", 1, "模块 A");
        first.rule_id = std::sync::Arc::from("r1");
        let mut second = identity("a", 2, "模块 A");
        second.rule_id = std::sync::Arc::from("r2");
        store.record_hit(&first, "one.test", "block");
        store.record_hit(&second, "two.test", "block");
        let v: Value = serde_json::from_str(&store.snapshot_json(-1)).unwrap();
        assert_eq!(v["sources"][0]["hitsToday"], 2);
        assert!(v["sources"][0]["ruleId"].is_null());
        let ring = v["ring"].as_array().unwrap();
        assert_eq!(ring.len(), 2);
        assert!(ring.iter().any(|e| e["ruleId"] == "r1"));
        assert!(ring.iter().any(|e| e["ruleId"] == "r2"));
    }

    /// 跨天读取：今日计数归零，但来源与累计保留。
    #[test]
    fn reload_across_day_resets_today_but_keeps_sources() {
        let dir = std::env::temp_dir().join(format!("namu-hits-day-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let file = serde_json::json!({
            "version": 3,
            "buckets": [],
            "ring": [],
            "day": local_day_key() - 1,
            "sources": {
                "dns|a": {"hits_today": 5, "hits_total": 9, "source_name": "A", "order": 1}
            },
            "rules": {"dns|a": "r1"},
            "seq": 9,
            "total_hits": 9
        });
        std::fs::write(&path, file.to_string()).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsToday"], 0);
        assert_eq!(v["hitsTotal"], 9);
        assert_eq!(v["sources"][0]["hitsTotal"], 9);
        // 来源是聚合口径：不能在总命中数旁边挂首条规则的 ID。
        assert!(v["sources"][0]["ruleId"].is_null());
    }

    #[test]
    fn clear_writes_empty_history_before_dropping_memory() {
        let dir = std::env::temp_dir().join(format!("namu-hits-clear-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        s.record_hit(&identity("a", 1, "A"), "a.test", "block");
        assert!(s.persist());
        assert!(s.clear());
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsTotal"], 0);
        assert_eq!(v["seq"], 0);
        assert_eq!(v["history"]["error"], false);
        // 落盘也是空：重启不会复活旧记录。
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved["total_hits"], 0);
        assert_eq!(saved["seq"], 0);
        assert!(saved["ring"].as_array().unwrap().is_empty());
    }

    /// 清空时写盘失败必须如实返回 false 并保留内存：否则界面已空、
    /// 重启旧记录又回来，用户会以为清空成功了。
    #[test]
    fn clear_fails_loudly_when_history_is_not_writable() {
        let dir = std::env::temp_dir().join(format!("namu-hits-clear-fail-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        // 让写入目标是一个目录：临时文件写不进去，rename 也不可能成功。
        let path = dir.join("history.json");
        fs::create_dir_all(&path).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        s.record_hit(&identity("a", 1, "A"), "a.test", "block");
        assert!(!s.clear());
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsTotal"], 1);
        assert_eq!(v["history"]["error"], true);
        assert!(v["history"]["message"]
            .as_str()
            .unwrap()
            .contains("清空失败"));
    }

    #[test]
    fn snapshot_reports_hits_today_separately_from_total() {
        let s = HitStore::default();
        s.record_hit(&identity("a", 1, "A"), "a.test", "block");
        s.record_hit(&identity("b", 2, "B"), "b.test", "route");
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsToday"], 2);
        assert_eq!(v["hitsTotal"], 2);
    }

    #[test]
    fn empty_identity_goes_unknown() {
        let s = HitStore::default();
        s.record_hit(&RuleIdentity::default(), "x.test", "block");
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["sources"][0]["sourceType"], "unknown");
    }

    /// 4.6.1 及更早的 history.json 只有小时桶与 ring，没有 day/sources。
    /// 升级后必须从桶里回填今日与累计，并用最近记录补来源名称，
    /// 否则界面会显示「累计 2、今日 0、来源 0 项」。
    #[test]
    fn legacy_history_backfills_sources_from_buckets() {
        let dir = std::env::temp_dir().join(format!("namu-hits-legacy-{}", now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let hour = utc_hour_ts();
        let mut per_source = BTreeMap::new();
        per_source.insert("dns|mod1".to_string(), 2u64);
        let legacy = json!({
            "version": 3,
            "buckets": [{
                "hourTs": hour,
                "queries": 10,
                "blocked": 2,
                "cacheLookups": 3,
                "cacheHit": 1,
                "perSourceHits": per_source,
            }],
            "ring": [{
                "seq": 2,
                "ts": now_ms(),
                "domain": "ads.test",
                "action": "block",
                "ruleId": "r1",
                "sourceType": "dns",
                "sourceId": "mod1",
                "sourceName": "模块A",
                "order": 3,
            }],
            "seq": 2,
            "totalHits": 2,
        });
        fs::write(&path, serde_json::to_string(&legacy).unwrap()).unwrap();
        let s = HitStore::default();
        s.set_history_path(Some(path.to_string_lossy().into_owned()));
        let v: Value = serde_json::from_str(&s.snapshot_json(-1)).unwrap();
        assert_eq!(v["hitsToday"], 2, "今日应从小时桶回填");
        assert_eq!(v["hitsTotal"], 2);
        let sources = v["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0]["sourceName"], "模块A", "名称应从最近记录补");
        assert_eq!(sources[0]["hitsToday"], 2);
    }
}
