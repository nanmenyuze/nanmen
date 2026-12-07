//! 5 段 cron 解析与本地时区下次触发计算。
//!
//! 只做调度，不执行脚本；执行由 mitm 脚本引擎承担。支持 `*`、`*/n`、
//! `a-b`、`a-b/n`、逗号列表；DOW 允许 0-7（0/7 都是周日）。不支持秒级、
//! `@reboot`、时区后缀、L/W/# 等扩展。

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// 已经到点、但可能还没真正开始执行的 cron 任务。
///
/// VPN 重建会销毁旧 tokio runtime，延迟队列里的任务随之消失；新调度循环如果
/// 只从当前时间算下一次，就会跳过刚刚到点的这一分钟。这里按 schedule_key
/// 保留到期时刻，新循环接手后只补跑一次；真正开始执行时原子领取并移除，
/// 新旧任务同时存在也只有一个能跑。
#[derive(Clone)]
struct PendingCron {
    due_at: u64,
    loop_generation: u64,
    scheduled: bool,
}

static PENDING_CRON: Lazy<Mutex<HashMap<String, PendingCron>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static CRON_LOOP_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
const CRON_CATCHUP_MAX_SECS: u64 = 120;

/// 普通调度与切网接手共用：只有到期 120 秒内的任务才补跑；
/// 休眠唤醒/时钟前跳后遇到的远古任务只计算下一次触发，不能排队执行。
fn within_catchup_window(due_at: u64, now: u64) -> bool {
    now.saturating_sub(due_at) <= CRON_CATCHUP_MAX_SECS
}

fn next_cron_after(spec: &CronSpec, now: u64) -> CronNext {
    match spec.next_after(now) {
        Some(mut following) => {
            if following < now + 30 {
                following = now + 30;
            }
            CronNext::At(following)
        }
        None => CronNext::Recheck(now + UNSOLVABLE_RECHECK_SECS),
    }
}

fn claim_cron_due(key: &str, due_at: u64, loop_generation: u64) -> bool {
    let mut pending = PENDING_CRON.lock().unwrap_or_else(|p| p.into_inner());
    if pending
        .get(key)
        .map(|p| (p.due_at, p.loop_generation))
        == Some((due_at, loop_generation))
    {
        pending.remove(key);
        true
    } else {
        false
    }
}

fn discard_cron_due(key: &str, due_at: u64, loop_generation: u64) {
    let mut pending = PENDING_CRON.lock().unwrap_or_else(|p| p.into_inner());
    if pending
        .get(key)
        .map(|p| (p.due_at, p.loop_generation))
        == Some((due_at, loop_generation))
    {
        pending.remove(key);
    }
}

/// 事件触发（network-changed / generic）的合并队列。
/// 同一脚本执行中/去抖中再收到事件时只保留最新一条，执行完继续处理，
/// 不能像旧实现那样直接返回 0 把后续事件丢掉。
struct PendingEvent {
    rule: crate::script::CompiledScriptRule,
    at: Instant,
    seq: u64,
}

struct EventState {
    running: bool,
    pending: Option<PendingEvent>,
    /// 事件队列所属的调度会话。runtime 重建后旧 worker 可能被 abort，
    /// 但 EventState 仍留着 running=true；新会话必须能接管，而不是一直返回 0。
    session: u64,
}

static EVENT_STATES: Lazy<Mutex<HashMap<String, EventState>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static EVENT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static EVENT_SESSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// 明确停止（nativeStop/用户断开）为 true；切网重建为 false。
/// spawn 出来的延迟任务醒来时据此决定是丢弃补跑记录还是留给接手方。
static EXPLICIT_STOP: AtomicBool = AtomicBool::new(false);

pub fn mark_explicit_stop() {
    EXPLICIT_STOP.store(true, Ordering::SeqCst);
}

pub fn mark_transient_stop() {
    EXPLICIT_STOP.store(false, Ordering::SeqCst);
}

/// 手动断开：当前会话不会再被新 runtime 接手，待补跑记录与待处理事件
/// 都必须丢弃；切网重建走 mark_transient_stop，不会调用这里。
pub fn clear_pending_on_explicit_stop() {
    // 先让旧代次失效，再清记录：延迟任务醒来时即使还没看到表为空，
    // 也会因为代次/会话不匹配而放弃，不会把上一轮的手动停止当成切网接手。
    CRON_LOOP_GENERATION.fetch_add(1, Ordering::SeqCst);
    EVENT_SESSION.fetch_add(1, Ordering::SeqCst);
    PENDING_CRON
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    let mut states = EVENT_STATES.lock().unwrap_or_else(|p| p.into_inner());
    for state in states.values_mut() {
        // 手动停止没有「等旧 runtime 自己跑完」的必要；下一次连接应能立即接管。
        state.pending = None;
        state.running = false;
    }
}

fn is_explicit_stop() -> bool {
    EXPLICIT_STOP.load(Ordering::SeqCst)
}

fn load_current_rule(
    mitm: &Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    expected: &crate::script::CompiledScriptRule,
) -> Option<(Arc<crate::mitm::MitmState>, crate::script::CompiledScriptRule)> {
    let latest = mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
    let current = latest
        .engine
        .scripts
        .rules
        .iter()
        .find(|r| {
            r.key == expected.key
                && r.cron == expected.cron
                && r.trigger == expected.trigger
                && r.source == expected.source
        })
        .cloned()?;
    if !latest.engine.scripts.rule_enabled(&current) {
        return None;
    }
    Some((latest, current))
}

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
    let loop_generation = CRON_LOOP_GENERATION
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    // 新 runtime 的事件会话：旧 worker 的 EVENT_STATES 由新事件入队时接管。
    EVENT_SESSION.fetch_add(1, Ordering::SeqCst);
    EXPLICIT_STOP.store(false, Ordering::SeqCst);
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
        let valid_keys: std::collections::HashSet<String> =
            rules.iter().map(|r| r.schedule_key()).collect();
        // cron 表达式变更后 schedule_key 会变；清掉不再对应任何规则的旧键，
        // 避免旧时间在下一轮继续命中。
        next.retain(|key, _| valid_keys.contains(key));
        PENDING_CRON
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, pending| {
                valid_keys.contains(key)
                    && (pending.loop_generation == loop_generation
                        || now.saturating_sub(pending.due_at) <= CRON_CATCHUP_MAX_SECS
                        || pending.due_at > now)
            });
        for rule in rules {
            let Some(spec) = rule.cron_spec.as_ref() else {
                continue;
            };
            let schedule_key = rule.schedule_key();

            // 上一轮 runtime 留下的到期任务：新循环接手时只补跑一次。
            // 同一 loop_generation 内已经排队的任务不重复 spawn。
            let inherited = PENDING_CRON
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&schedule_key)
                .cloned();
            if let Some(mut pending) = inherited {
                if pending.loop_generation == loop_generation {
                    if pending.scheduled {
                        // 已在本轮队列里；如果执行前被取消，靠下一次重建接手。
                        next.insert(schedule_key, next_cron_after(spec, now));
                        continue;
                    }
                } else if pending.due_at > now {
                    // 新循环接手一个尚未到点的旧任务：重新按剩余延迟排队。
                    pending.loop_generation = loop_generation;
                    pending.scheduled = true;
                    let due_at = pending.due_at;
                    PENDING_CRON
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(schedule_key.clone(), pending);
                    next.insert(schedule_key.clone(), next_cron_after(spec, due_at));
                    spawn_trigger(
                        rule,
                        shutdown.clone(),
                        due_at.saturating_sub(now).max(1),
                        mitm.clone(),
                        Some(due_at),
                        loop_generation,
                    );
                    continue;
                } else if now.saturating_sub(pending.due_at) <= CRON_CATCHUP_MAX_SECS {
                    // 到点后 5-30 秒内重建：保留这一分钟，立即补跑。
                    pending.loop_generation = loop_generation;
                    pending.scheduled = true;
                    let due_at = pending.due_at;
                    PENDING_CRON
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(schedule_key.clone(), pending);
                    next.insert(schedule_key.clone(), next_cron_after(spec, now));
                    spawn_trigger(
                        rule,
                        shutdown.clone(),
                        1,
                        mitm.clone(),
                        Some(due_at),
                        loop_generation,
                    );
                    continue;
                } else {
                    // 停机太久：旧任务已经失效，不能补跑。
                    PENDING_CRON
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&schedule_key);
                }
            }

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
            if !within_catchup_window(due_at, now) {
                // 超窗旧任务只推进到下一次，不写 pending、不 spawn；否则休眠唤醒
                // 或时钟前跳会把上一次甚至上一天的任务全部补跑。
                next.insert(schedule_key, next_cron_after(spec, now));
                continue;
            }
            // 已经到期的这一分钟必须先触发，再安排下一次。先写 pending 和 next，
            // 再 spawn：下一次循环不会重复入队，runtime 被销毁时 pending 仍在。
            next.insert(schedule_key.clone(), next_cron_after(spec, now));
            PENDING_CRON
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(
                    schedule_key,
                    PendingCron {
                        due_at,
                        loop_generation,
                        scheduled: true,
                    },
                );
            let jitter = 5 + (now % 26);
            spawn_trigger(
                rule,
                shutdown.clone(),
                jitter as u64,
                mitm.clone(),
                Some(due_at),
                loop_generation,
            );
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
/// 同一脚本已有任务在跑或去抖时，只保留最新事件，等工作线程结束后继续处理。
/// 空 trigger 只表示「没有显式事件类型」：有 cron 的归 cron，其余普通
/// request/response 脚本不得被 generic 入口误跑。
fn trigger_matches(trigger: &str, cron: &str, kind: &str) -> bool {
    if trigger.is_empty() {
        !cron.is_empty() && kind.eq_ignore_ascii_case("cron")
    } else {
        trigger.eq_ignore_ascii_case(kind)
    }
}

pub fn trigger_scripts(
    kind: &str,
    mitm: &Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    shutdown: &Arc<AtomicBool>,
    debounce_secs: u64,
) -> (usize, usize) {
    let state = mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
    let rules: Vec<_> = state
        .engine
        .scripts
        .rules
        .iter()
        .filter(|r| trigger_matches(&r.trigger, &r.cron, kind))
        .filter(|r| state.engine.scripts.rule_enabled(r))
        .cloned()
        .collect();
    let total = rules.len();
    let mut started = 0;
    for rule in rules {
        if enqueue_event(rule, shutdown.clone(), debounce_secs, mitm.clone()) {
            started += 1;
        }
    }
    // 已经有一条在跑时，其余命中脚本进入 pending；界面必须同时看到这两类结果，
    // 不能把「已排队」当成「0 条触发」。
    (started, total.saturating_sub(started))
}

/// 新会话接管旧 runtime 留下的事件状态。旧 worker 之后看到 session 不符会退出。
fn take_over_event_session(state: &mut EventState, session: u64) {
    if state.session != session {
        state.session = session;
        state.running = false;
        state.pending = None;
    }
}

fn enqueue_event(
    rule: crate::script::CompiledScriptRule,
    shutdown: Arc<AtomicBool>,
    debounce_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
) -> bool {
    let key = rule.key.clone();
    let session = EVENT_SESSION.load(Ordering::SeqCst);
    let event = PendingEvent {
        rule,
        at: Instant::now(),
        seq: EVENT_SEQ.fetch_add(1, Ordering::Relaxed),
    };
    let mut states = EVENT_STATES.lock().unwrap_or_else(|p| p.into_inner());
    let state = states.entry(key.clone()).or_insert_with(|| EventState {
        running: false,
        pending: None,
        session,
    });
    // 旧 runtime 的 worker 已随 runtime 销毁，但状态可能仍是 running=true。
    // 新会话接管时清掉旧状态；旧 worker 若还活着，看到 session 不符会自行退出。
    take_over_event_session(state, session);
    state.pending = Some(event);
    if state.running {
        return false;
    }
    state.running = true;
    drop(states);
    tokio::spawn(event_worker(
        key,
        session,
        shutdown,
        debounce_secs,
        mitm,
    ));
    true
}

async fn event_worker(
    key: String,
    session: u64,
    shutdown: Arc<AtomicBool>,
    debounce_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
) {
    let engine_session = crate::ENGINE_SESSION.load(Ordering::SeqCst);
    loop {
        let mut event = {
            let mut states = EVENT_STATES.lock().unwrap_or_else(|p| p.into_inner());
            let Some(state) = states.get_mut(&key) else {
                return;
            };
            if state.session != session {
                return;
            }
            match state.pending.take() {
                Some(event) => event,
                None => {
                    state.running = false;
                    states.remove(&key);
                    return;
                }
            }
        };
        // 去抖期间如果又有事件到达，用最新的触发时间重新等，不能丢掉后一条。
        loop {
            let due = event.at + Duration::from_secs(debounce_secs.max(1));
            let now = Instant::now();
            if due > now {
                tokio::time::sleep(due - now).await;
            }
            if crate::ENGINE_SESSION.load(Ordering::SeqCst) != engine_session
                || EVENT_SESSION.load(Ordering::SeqCst) != session
            {
                return;
            }
            if shutdown.load(Ordering::Relaxed) {
                let mut states = EVENT_STATES.lock().unwrap_or_else(|p| p.into_inner());
                if states
                    .get(&key)
                    .map(|s| s.session == session)
                    .unwrap_or(false)
                {
                    states.remove(&key);
                }
                return;
            }
            let newer = {
                let mut states = EVENT_STATES.lock().unwrap_or_else(|p| p.into_inner());
                let Some(state) = states.get_mut(&key) else {
                    return;
                };
                if state.session != session {
                    return;
                }
                state.pending.take()
            };
            if let Some(next) = newer {
                if next.seq > event.seq {
                    event = next;
                    continue;
                }
            }
            break;
        }

        let expected = event.rule;
        let mitm_for_run = mitm.clone();
        let validate: Arc<dyn Fn() -> bool + Send + Sync> = {
            let m = mitm_for_run.clone();
            let e = expected.clone();
            Arc::new(move || {
                crate::ENGINE_SESSION.load(Ordering::SeqCst) == engine_session
                    && EVENT_SESSION.load(Ordering::SeqCst) == session
                    && load_current_rule(&m, &e).is_some()
            })
        };
        let result = tokio::task::spawn_blocking(move || {
            if crate::ENGINE_SESSION.load(Ordering::SeqCst) != engine_session
                || EVENT_SESSION.load(Ordering::SeqCst) != session
            {
                return Vec::new();
            }
            // 延迟结束到工作线程真正开始之间还有排队窗口；进入脚本前再按
            // 当前规则表核对一次，删除/改写后的旧规则不能继续执行。
            let Some((latest, current)) = load_current_rule(&mitm_for_run, &expected) else {
                return vec![format!(
                    "触发任务已过期，跳过: {} ({})",
                    expected.name, expected.key
                )];
            };
            latest.run_trigger_rule_checked(&current, Some(validate))
        })
        .await;
        match result {
            Ok(errors) => {
                for e in errors {
                    crate::logging::warn("cron", e);
                }
            }
            Err(e) => crate::logging::warn("cron", format!("触发任务 join 失败: {}", e)),
        }
    }
}

fn spawn_trigger(
    rule: crate::script::CompiledScriptRule,
    shutdown: Arc<AtomicBool>,
    delay_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    due_at: Option<u64>,
    loop_generation: u64,
) {
    if let Some(guard) = InflightGuard::claim(rule.key.clone()) {
        spawn_trigger_inner(
            rule,
            shutdown,
            delay_secs,
            mitm,
            guard,
            due_at,
            loop_generation,
        );
    } else if let Some(due) = due_at {
        // 同一脚本已经被别的触发占用：本次不补跑，移除 pending 防止每秒重试。
        discard_cron_due(&rule.schedule_key(), due, loop_generation);
    }
}

fn spawn_trigger_inner(
    rule: crate::script::CompiledScriptRule,
    shutdown: Arc<AtomicBool>,
    delay_secs: u64,
    mitm: Arc<RwLock<Arc<crate::mitm::MitmState>>>,
    guard: InflightGuard,
    due_at: Option<u64>,
    loop_generation: u64,
) {
    let schedule_key = rule.schedule_key();
    // 入队时捕获内核会话；停止/重建后旧任务即使还排在 runtime 队列里，
    // 也不能进入下一会话的脚本线程池。
    let engine_session = crate::ENGINE_SESSION.load(Ordering::SeqCst);
    tokio::spawn(async move {
        // 标记与任务同生命周期：正常结束、提前返回、被取消（含首次 poll 前）
        // 都由 Drop 释放。
        let _inflight = guard;
        tokio::time::sleep(Duration::from_secs(delay_secs.max(1))).await;
        if crate::ENGINE_SESSION.load(Ordering::SeqCst) != engine_session {
            return;
        }
        if shutdown.load(Ordering::Relaxed) {
            // 临时重建（切网）只退出 runtime，补跑记录留给新循环接手；
            // 只有用户明确停止才丢弃，否则旧任务会把新循环的待补跑记录删掉。
            if is_explicit_stop() {
                if let Some(due) = due_at {
                    discard_cron_due(&schedule_key, due, loop_generation);
                }
            }
            return;
        }
        // 延迟队列里持有的是入队时的脚本快照。执行前必须回到当前脚本表校验：
        // 脚本被删除/停用、cron 改写或正文被热替换时，旧任务不能按旧时间再跑一次。
        let Some((_latest, current)) = load_current_rule(&mitm, &rule) else {
            if let Some(due) = due_at {
                discard_cron_due(&schedule_key, due, loop_generation);
            }
            crate::logging::warn(
                "cron",
                format!("触发任务已过期，跳过: {} ({})", rule.name, rule.key),
            );
            return;
        };
        let expected = current;
        let mitm_for_run = mitm.clone();
        let validate: Arc<dyn Fn() -> bool + Send + Sync> = {
            let m = mitm_for_run.clone();
            let e = expected.clone();
            Arc::new(move || {
                crate::ENGINE_SESSION.load(Ordering::SeqCst) == engine_session
                    && load_current_rule(&m, &e).is_some()
            })
        };
        let result = tokio::task::spawn_blocking(move || {
            // 真正进入脚本前的最后一道核对：排队窗口内规则被换掉或会话已换代都不能执行。
            if crate::ENGINE_SESSION.load(Ordering::SeqCst) != engine_session {
                return Vec::new();
            }
            if let Some(due) = due_at {
                if !claim_cron_due(&schedule_key, due, loop_generation) {
                    return Vec::new();
                }
            }
            let Some((latest2, current2)) = load_current_rule(&mitm_for_run, &expected) else {
                return vec![format!(
                    "触发任务已过期，跳过: {} ({})",
                    expected.name, expected.key
                )];
            };
            latest2.run_trigger_rule_checked(&current2, Some(validate))
        })
        .await;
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
    fn overdue_cron_only_catches_up_within_window() {
        assert!(within_catchup_window(1_000, 1_120));
        assert!(!within_catchup_window(1_000, 1_121));
        assert!(!within_catchup_window(1_000, 86_401));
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
    fn cron_due_claim_is_atomic_across_rebuilds() {
        let key = format!("test|atomic|{}", now_secs());
        let due = now_secs();
        PENDING_CRON
            .lock()
            .unwrap()
            .insert(
                key.clone(),
                PendingCron {
                    due_at: due,
                    loop_generation: 1,
                    scheduled: true,
                },
            );
        assert!(claim_cron_due(&key, due, 1));
        assert!(!claim_cron_due(&key, due, 1));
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

    #[test]
    fn generic_trigger_only_accepts_explicit_generic() {
        assert!(!trigger_matches("", "", "generic"));
        assert!(!trigger_matches("", "0 9 * * *", "generic"));
        assert!(trigger_matches("generic", "", "generic"));
        assert!(trigger_matches("", "0 9 * * *", "cron"));
        assert!(!trigger_matches("network-changed", "", "cron"));
    }

    #[test]
    fn new_event_session_takes_over_stale_running_state() {
        let mut state = EventState {
            running: true,
            pending: None,
            session: 7,
        };
        take_over_event_session(&mut state, 8);
        assert_eq!(state.session, 8);
        assert!(!state.running, "新会话必须能接管旧 runtime 的 running 状态");
        // 同一会话再次入队不能被清掉运行标记。
        state.running = true;
        take_over_event_session(&mut state, 8);
        assert!(state.running);
    }
}
