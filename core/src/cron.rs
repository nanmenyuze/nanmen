//! 5 段 cron 解析与本地时区下次触发计算。
//!
//! 只做调度，不执行脚本；执行由 mitm 脚本引擎承担。支持 `*`、`*/n`、
//! `a-b`、`a-b/n`、逗号列表；DOW 允许 0-7（0/7 都是周日）。不支持秒级、
//! `@reboot`、时区后缀、L/W/# 等扩展。

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

/// 停止信号：调度循环平时可以睡到下一个 cron 时刻，停机时必须立刻醒，
/// 否则 `shutdown_timeout(3s)` 会一直等到超时。`notify_one` 会保留 permit，
/// 不会出现「通知早于等待」的丢唤醒。
pub static SCHED_STOP: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);
/// 配置/策略热重载后唤醒调度循环，让新增或改写的 cron 规则立即生效。
/// 用 watch 而不是 Notify：cron 与自动测速两个循环各自持有一个接收端，
/// `notify_one` 只够唤醒其中一个，另一个会漏掉这次热重载。
pub static SCHED_WAKE: Lazy<tokio::sync::watch::Sender<u64>> =
    Lazy::new(|| tokio::sync::watch::channel(0).0);

/// 广播一次调度配置变化。watch 会保留最新版本，晚订阅的循环也能看到变化。
pub fn wake_scheduler() {
    SCHED_WAKE.send_modify(|version| *version = version.wrapping_add(1));
}

/// cron 与 network-changed/generic 共用的串行闸：同一脚本上一轮未完成时跳过。
static INFLIGHT: Lazy<Mutex<std::collections::HashSet<String>>> =
    Lazy::new(|| Mutex::new(std::collections::HashSet::new()));

/// 串行闸的 RAII 持有者：任务被取消（VPN 重建、停机 abort）时 future 直接被 drop，
/// 之前靠任务尾部手动 remove，取消路径永远不会执行，同一脚本会被旧标记永久挡在门外。
struct InflightGuard(String);

impl InflightGuard {
    /// 入队前就抢占标记。标记不能等任务第一次 poll 才创建：future 若在首次
    /// poll 前被取消（VPN 重建 abort），async 块体根本不会执行，标记就永久残留。
    fn claim(key: String) -> Option<Self> {
        let mut set = INFLIGHT.lock().unwrap_or_else(|p| p.into_inner());
        if set.insert(key.clone()) {
            Some(Self(key))
        } else {
            None
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        INFLIGHT
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.0);
    }
}

/// 无解 cron 表达式的复查间隔；表达式本身不会变，复查只是给系统时区/时钟调整留余地。
const UNSOLVABLE_RECHECK_SECS: u64 = 6 * 60 * 60;

/// 由 nativeStart 启动、nativeStop 取消的定时/事件调度循环。
/// 不注册系统服务、不持 WakeLock/AlarmManager：VPN 关闭即随 tokio runtime 退出。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CronNext {
    /// 有效表达式算出的实际触发时刻。
    At(u64),
    /// 无解日期的复查时刻：到期只重算，绝不能直接触发。
    Recheck(u64),
}

impl CronNext {
    fn at(self) -> u64 {
        match self {
            Self::At(v) | Self::Recheck(v) => v,
        }
    }
}

pub async fn run_cron_loop(
    shutdown: Arc<AtomicBool>,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
) {
    let mut next: HashMap<String, CronNext> = HashMap::new();
    let mut wake = SCHED_WAKE.subscribe();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let state = mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
        let rules: Vec<_> = state
            .engine
            .scripts
            .rules
            .iter()
            .filter(|r| r.cron_spec.is_some() && state.engine.scripts.rule_enabled(r))
            .cloned()
            .collect();
        let now = now_secs();
        // cron 表达式变更后 schedule_key 会变；清掉不再对应任何规则的旧键，
        // 避免旧时间在下一轮继续命中。
        next.retain(|key, _| rules.iter().any(|r| r.schedule_key() == *key));
        for rule in rules {
            let Some(spec) = rule.cron_spec.as_ref() else {
                continue;
            };
            let schedule_key = rule.schedule_key();
            let due_at = match next.get(&schedule_key).copied() {
                Some(CronNext::At(v)) => v,
                Some(CronNext::Recheck(v)) => {
                    if v > now {
                        continue;
                    }
                    // 复查到期只重算有效日期：算出真实时刻就排入 At，
                    // 仍无解（2 月 30 日）就继续等下一次复查，不能触发。
                    match spec.next_after(now) {
                        Some(v) => {
                            next.insert(schedule_key, CronNext::At(v));
                        }
                        None => {
                            next.insert(
                                schedule_key,
                                CronNext::Recheck(now + UNSOLVABLE_RECHECK_SECS),
                            );
                        }
                    }
                    continue;
                }
                None => match spec.next_after(now) {
                    Some(v) => {
                        next.insert(schedule_key, CronNext::At(v));
                        continue;
                    }
                    None => {
                        // 2 月 30 日这类无解表达式：记下复查时间，别每秒重扫 527040 分钟。
                        next.insert(
                            schedule_key,
                            CronNext::Recheck(now + UNSOLVABLE_RECHECK_SECS),
                        );
                        continue;
                    }
                },
            };
            if due_at > now {
                continue;
            }
            // 已经到期的这一分钟必须先触发，再安排下一次。闰日表达式在下一次
            // 触发超过一年时 `next_after` 会返回 None；旧实现先算下一次，
            // 把本次已经到期的任务一起跳过。先更新表项再 spawn，避免同一分钟
            // 被下一轮循环重复入队。
            match spec.next_after(now) {
                Some(mut following) => {
                    if following < now + 30 {
                        following = now + 30;
                    }
                    next.insert(schedule_key, CronNext::At(following));
                }
                None => {
                    next.insert(
                        schedule_key,
                        CronNext::Recheck(now + UNSOLVABLE_RECHECK_SECS),
                    );
                }
            }
            let jitter = 5 + (now % 26);
            spawn_trigger(rule, shutdown.clone(), jitter as u64, mitm.clone());
        }
        // 后台省电：原来固定 1s 醒一次，空闲时等于每秒把 CPU 从 idle 拉出来。
        // 有 cron 脚本时按最近到期时间醒（上限 30s），没有时 30s 扫一次即可；
        // 新增/改写的 cron 规则由热重载路径直接唤醒，不受这 30s 影响。
        // 空表不轮询：挂起等配置变化或停机；有任务时睡到最近到期（上限 30s，
        // cron 精度是分钟级，30s 只影响「新加规则」的发现速度，热重载会主动唤醒）。
        match next.values().map(|v| v.at()).min() {
            Some(nearest) => {
                let secs = nearest.saturating_sub(now_secs()).clamp(1, 30);
                tokio::select! {
                    _ = SCHED_STOP.notified() => break,
                    _ = wake.changed() => {}
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                }
            }
            None => {
                tokio::select! {
                    _ = SCHED_STOP.notified() => break,
                    _ = wake.changed() => {}
                }
            }
        }
    }
}

/// network-changed / generic 共用入口：选择 trigger 匹配的脚本，串行执行。
pub fn trigger_scripts(
    kind: &str,
    mitm: &Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    shutdown: &Arc<AtomicBool>,
    debounce_secs: u64,
) -> usize {
    let state = mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
    let rules: Vec<_> = state
        .engine
        .scripts
        .rules
        .iter()
        .filter(|r| {
            let t = if r.trigger.is_empty() {
                if !r.cron.is_empty() {
                    "cron"
                } else {
                    "generic"
                }
            } else {
                r.trigger.as_str()
            };
            t.eq_ignore_ascii_case(kind)
        })
        .filter(|r| state.engine.scripts.rule_enabled(r))
        .cloned()
        .collect();
    let mut started = 0;
    for rule in rules {
        if let Some(guard) = InflightGuard::claim(rule.key.clone()) {
            spawn_trigger_inner(rule, shutdown.clone(), debounce_secs, mitm.clone(), guard);
            started += 1;
        }
    }
    started
}

fn spawn_trigger(
    rule: crate::script::CompiledScriptRule,
    shutdown: Arc<AtomicBool>,
    delay_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
) {
    if let Some(guard) = InflightGuard::claim(rule.key.clone()) {
        spawn_trigger_inner(rule, shutdown, delay_secs, mitm, guard);
    }
}

fn spawn_trigger_inner(
    rule: crate::script::CompiledScriptRule,
    shutdown: Arc<AtomicBool>,
    delay_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    guard: InflightGuard,
) {
    tokio::spawn(async move {
        // 标记与任务同生命周期：正常结束、提前返回、被取消（含首次 poll 前）
        // 都由 Drop 释放。
        let _inflight = guard;
        tokio::time::sleep(Duration::from_secs(delay_secs.max(1))).await;
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        // 延迟队列里持有的是入队时的脚本快照。执行前必须回到当前脚本表校验：
        // 脚本被删除/停用、cron 改写或正文被热替换时，旧任务不能按旧时间再跑一次。
        let latest = mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(current) = latest
            .engine
            .scripts
            .rules
            .iter()
            .find(|r| {
                r.key == rule.key
                    && r.cron == rule.cron
                    && r.trigger == rule.trigger
                    && r.source == rule.source
            })
            .cloned()
        else {
            crate::logging::warn(
                "cron",
                format!("触发任务已过期，跳过: {} ({})", rule.name, rule.key),
            );
            return;
        };
        // 入队时开启、延迟期间被关掉（enable 开关）的脚本，实际执行前再拦一次。
        if !latest.engine.scripts.rule_enabled(&current) {
            crate::logging::info("cron", format!("脚本已关闭，跳过: {}", current.name));
            return;
        }
        let state2 = latest;
        let rule2 = current;
        let result = tokio::task::spawn_blocking(move || state2.run_trigger_rule(&rule2)).await;
        match result {
            Ok(errors) => {
                for e in errors {
                    crate::logging::warn("cron", e);
                }
            }
            Err(e) => crate::logging::warn("cron", format!("触发任务 join 失败: {}", e)),
        }
    });
}

#[derive(Clone, Debug)]
pub struct CronSpec {
    minute: [bool; 60],
    hour: [bool; 24],
    dom: [bool; 32],
    month: [bool; 13],
    dow: [bool; 7],
    dom_wildcard: bool,
    dow_wildcard: bool,
    source: String,
}

fn parse_field(raw: &str, min: u32, max: u32, wildcard: bool) -> Option<(Vec<u32>, bool)> {
    let mut out = Vec::new();
    // 只有整个字段就是 `*` 才算「未限定」；`*/2` 是步长集合，不能当通配，
    // 否则 DOM/DOW 组合会退化成每天触发。
    let any_wildcard = wildcard && raw.trim() == "*";
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<u32>().ok()?;
                if step == 0 {
                    return None;
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (a.parse().ok()?, b.parse().ok()?)
        } else {
            let v = range.parse::<u32>().ok()?;
            (v, v)
        };
        if start < min || end > max || start > end {
            return None;
        }
        let mut v = start;
        while v <= end {
            out.push(v);
            v += step;
        }
    }
    out.sort_unstable();
    out.dedup();
    Some((out, any_wildcard))
}

impl CronSpec {
    pub fn parse(expr: &str) -> Option<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return None;
        }
        let (minutes, _) = parse_field(fields[0], 0, 59, false)?;
        let (hours, _) = parse_field(fields[1], 0, 23, false)?;
        let (doms, dom_wildcard) = parse_field(fields[2], 1, 31, fields[2].trim() == "*")?;
        let (months, _) = parse_field(fields[3], 1, 12, false)?;
        let (dows, dow_wildcard) = parse_field(fields[4], 0, 7, fields[4].trim() == "*")?;
        let mut minute = [false; 60];
        for v in minutes {
            minute[v as usize] = true;
        }
        let mut hour = [false; 24];
        for v in hours {
            hour[v as usize] = true;
        }
        let mut dom = [false; 32];
        for v in doms {
            dom[v as usize] = true;
        }
        let mut month = [false; 13];
        for v in months {
            month[v as usize] = true;
        }
        let mut dow = [false; 7];
        for v in dows {
            dow[(v % 7) as usize] = true;
        }
        Some(Self {
            minute,
            hour,
            dom,
            month,
            dow,
            dom_wildcard,
            dow_wildcard,
            source: expr.trim().to_string(),
        })
    }

    pub fn matches_local(&self, secs: u64) -> bool {
        let Some(t) = local_fields(secs) else {
            return false;
        };
        if !self.minute[t.minute as usize]
            || !self.hour[t.hour as usize]
            || !self.month[t.month as usize]
        {
            return false;
        }
        let dom_ok = self.dom[t.day as usize];
        let dow_ok = self.dow[t.wday as usize];
        if self.dom_wildcard && self.dow_wildcard {
            true
        } else if self.dom_wildcard {
            dow_ok
        } else if self.dow_wildcard {
            dom_ok
        } else {
            // Vixie cron：DOM/DOW 同时受限时取并集。
            dom_ok || dow_ok
        }
    }

    /// 下一次触发（严格晚于 from），按本地时区计算；无解时返回 None。
    pub fn next_after(&self, from: u64) -> Option<u64> {
        let mut t = from.saturating_sub(from % 60) + 60;
        // 普通表达式 366 天内必有一次；只有 2 月 29 日会跨 4/8 年，
        // 扫描窗口必须覆盖到下一个闰日，否则到期后算不出下一次。
        let days = if self.month[2] && self.dom[29] {
            366 * 8
        } else {
            366
        };
        for _ in 0..(days * 24 * 60) {
            if self.matches_local(t) {
                return Some(t);
            }
            t += 60;
        }
        None
    }

    pub fn source(&self) -> &str {
        &self.source
    }
}

#[derive(Clone, Copy, Debug)]
struct LocalTime {
    minute: u32,
    hour: u32,
    day: u32,
    month: u32,
    wday: u32,
}

fn local_fields(secs: u64) -> Option<LocalTime> {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let raw = secs as libc::time_t;
    let ok = unsafe { libc::localtime_r(&raw, &mut tm) };
    if ok.is_null() {
        return None;
    }
    Some(LocalTime {
        minute: tm.tm_min as u32,
        hour: tm.tm_hour as u32,
        day: tm.tm_mday as u32,
        month: (tm.tm_mon + 1) as u32,
        wday: tm.tm_wday as u32,
    })
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_five_fields_and_rejects_invalid() {
        assert!(CronSpec::parse("* * * * *").is_some());
        assert!(CronSpec::parse("*/5 0-6 1,15 * 1-5").is_some());
        assert!(CronSpec::parse("0 9 * * * *").is_none());
        assert!(CronSpec::parse("60 * * * *").is_none());
        assert!(CronSpec::parse("* 24 * * *").is_none());
        assert!(CronSpec::parse("* * 0 * *").is_none());
        assert!(CronSpec::parse("* * * 13 *").is_none());
        assert!(CronSpec::parse("* * * * 8").is_none());
        assert!(CronSpec::parse("* * * *").is_none());
        assert!(CronSpec::parse("@reboot").is_none());
        assert!(CronSpec::parse("* * * * * Asia/Shanghai").is_none());
    }

    #[test]
    fn every_minute_is_exactly_one_minute_later() {
        let spec = CronSpec::parse("* * * * *").unwrap();
        let from = 1_700_000_040;
        assert_eq!(spec.next_after(from), Some(from + 60));
        assert!(spec.matches_local(from + 60));
    }

    #[test]
    fn rejects_unsatisfiable_calendar_date() {
        // 2 月 30 日永远不会到来；扫描一年后返回 None，而不是死循环。
        let spec = CronSpec::parse("0 0 30 2 *").unwrap();
        assert_eq!(spec.next_after(now_secs()), None);
    }

    fn local_epoch(year: i32, month: i32, day: i32, hour: i32, minute: i32) -> u64 {
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = year - 1900;
        tm.tm_mon = month - 1;
        tm.tm_mday = day;
        tm.tm_hour = hour;
        tm.tm_min = minute;
        tm.tm_isdst = -1;
        let v = unsafe { libc::mktime(&mut tm) };
        assert!(v > 0);
        v as u64
    }

    #[test]
    fn leap_day_after_due_is_still_scheduled() {
        let spec = CronSpec::parse("0 0 29 2 *").unwrap();
        let due = local_epoch(2028, 2, 29, 0, 0);
        assert_eq!(spec.next_after(due - 60), Some(due));
        // 到期后再算下一次必须跨到 2032，而不是因为一年内无解就丢掉闰日任务。
        assert_eq!(spec.next_after(due), Some(local_epoch(2032, 2, 29, 0, 0)));
    }

    #[test]
    fn day_of_month_step_is_not_treated_as_wildcard() {
        let spec = CronSpec::parse("0 9 */2 * *").unwrap();
        assert!(spec.matches_local(local_epoch(2026, 12, 1, 9, 0)));
        assert!(!spec.matches_local(local_epoch(2026, 12, 2, 9, 0)));
        assert!(spec.matches_local(local_epoch(2026, 12, 3, 9, 0)));
        assert_eq!(
            spec.next_after(local_epoch(2026, 12, 2, 9, 0)),
            Some(local_epoch(2026, 12, 3, 9, 0))
        );
    }

    #[test]
    fn dom_and_dow_both_restricted_use_union() {
        // Vixie cron：DOM/DOW 都限定时取并集；2026-12-01 是周二。
        let spec = CronSpec::parse("0 9 1 * 1").unwrap();
        assert!(spec.matches_local(local_epoch(2026, 12, 1, 9, 0)));
        // 12-07 是周一，但日期不是 1 号。
        assert!(spec.matches_local(local_epoch(2026, 12, 7, 9, 0)));
        // 12-08 周二且不是 1 号。
        assert!(!spec.matches_local(local_epoch(2026, 12, 8, 9, 0)));
    }
}
