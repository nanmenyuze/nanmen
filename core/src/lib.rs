#![recursion_limit = "512"]

pub mod config;
pub mod conns;
pub mod cron;
pub mod dns;
pub mod dns_log;
pub mod engine;
pub mod finance;
pub mod geoip;
pub mod hits;
pub mod logging;
pub mod mitm;
pub mod netstack;
pub mod outbound;
pub mod proto;
pub mod quic;
pub mod ruleset;
pub mod script;
pub mod sniff;
pub mod stats;
pub mod strategy;
pub mod subscribe;
pub mod udp;
pub mod uidmap;

use crate::config::Config;
use crate::dns::DnsEngine;
use crate::engine::{build_filter, load_cn_ips, Action, ConnKind, FilterEngine, RuleEngine};
use crate::netstack::Ctx;
use crate::stats::Stats;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use once_cell::sync::Lazy;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Engine {
    rt: tokio::runtime::Runtime,
    shutdown: Arc<AtomicBool>,
    stats: Arc<Stats>,
    ctx: Arc<Ctx>,
}

static ENGINE: Lazy<Mutex<Option<Engine>>> = Lazy::new(|| Mutex::new(None));

/// 手动节点选择代次。热重载可能先读到旧 JSON、后拿到 ENGINE 锁；
/// 用代次判断提交前是否需要把更新的 live 选择合并回候选配置。
static SELECTION_REVISION: AtomicU64 = AtomicU64::new(0);
/// 每次手动选择只记录受影响组的增量，避免整张 group_selections 覆盖掉
/// 热重载里同批生效的其他方案变更。空组名代表默认组。
static SELECTION_CHANGES: Lazy<Mutex<std::collections::HashMap<String, (u64, String)>>> =
    Lazy::new(|| Mutex::new(std::collections::HashMap::new()));

fn record_selection_change(group: &str, value: &str, revision: u64) -> bool {
    // 壳层和内核共用同一个进程内计数；带上点击时的序号后，失败的点击
    // 不会让两边错位，也不会让旧点击的退避补发覆盖更新的选择。
    if revision < SELECTION_REVISION.load(Ordering::Acquire) {
        return false;
    }
    SELECTION_REVISION.store(revision, Ordering::Release);
    let mut changes = SELECTION_CHANGES.lock().unwrap_or_else(|p| p.into_inner());
    changes.insert(group.to_string(), (revision, value.to_string()));
    // 长时间运行会积累很多历史组；只保留最近一段，足够覆盖一次热重载窗口。
    if changes.len() > 64 {
        let mut revisions: Vec<u64> = changes.values().map(|(r, _)| *r).collect();
        revisions.sort_unstable();
        let cutoff = revisions[revisions.len() - 64];
        changes.retain(|_, (r, _)| *r >= cutoff);
    }
    true
}

fn selection_revision_of_json(json: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|v| v.get("_selection_revision").and_then(|x| x.as_u64()))
        .unwrap_or(0)
}

fn stop_engine(explicit: bool) {
    // 明确停止与切网重建共用停止路径，但 cron 补跑语义不同：
    // 明确停止丢弃待补跑任务，重建必须留给新 runtime 接手。
    if explicit {
        crate::cron::mark_explicit_stop();
        // 手动断开后不会再有新 runtime 接手，当前会话的待补跑记录必须
        // 在这里清掉；否则下次连接会把上次已断开会话的 cron 误补跑。
        crate::cron::clear_pending_on_explicit_stop();
    } else {
        crate::cron::mark_transient_stop();
    }
    // 会话换代、待应用表、引擎安装/提交共用一把门锁：检查与提交之间
    // 不允许插进一次 stop/start，否则旧会话的检查通过后仍能写进新会话。
    let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
    // 归属记录绑定 VPN 会话：停止即换代并丢掉待应用表。
    UID_SESSION.fetch_add(1, Ordering::Relaxed);
    *UID_TABLE_PENDING.lock().unwrap_or_else(|p| p.into_inner()) = None;
    let mut guard = match ENGINE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(engine) = guard.take() {
        ENGINE_SESSION.fetch_add(1, Ordering::Relaxed);
        logging::info("core", "正在停止：通知协议栈释放 TUN");
        engine.shutdown.store(true, Ordering::Relaxed);
        engine
            .ctx
            .dns
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .save_state();
        engine.stats.hits.persist();
        // 冻结统计时点：停止后 nativeStats 仍返回本次会话的汇总，uptime 不再增长。
        engine
            .stats
            .stopped_at
            .store(crate::stats::now_ms() as i64, Ordering::Relaxed);
        engine.stats.running.store(false, Ordering::Release);
        ENGINE_STATS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone_from(&engine.stats);
        // 常驻 WireGuard runtime 不随内核停止：必须显式通知旧隧道退出，
        // 否则 VPN 已断开，旧隧道仍在 rekey/保活发包。
        crate::proto::wg_tunnel::shutdown_all();
        // 调度循环可能正睡到下一个 cron 时刻，先唤醒再等运行时收尾。
        crate::cron::SCHED_STOP.notify_waiters();
        engine.rt.shutdown_timeout(Duration::from_secs(3));
        if explicit {
            // shutdown 期间仍可能有已到点任务写入队列，收尾再清一次。
            crate::cron::clear_pending_on_explicit_stop();
        }
        logging::info("core", "已停止：运行时与 TUN 资源已释放");
    }
}

static ENGINE_STATS: Lazy<Mutex<Arc<Stats>>> = Lazy::new(|| Mutex::new(Arc::new(Stats::new())));

/// 壳层最近一次下发的 UID 表（紧凑 JSON）及其会话号。
/// nativeSetUidMap 在没有运行中的内核时先存这里，等 nativeStart 建好会话再应用；
/// 会话号防止停止/重启窗口里旧线程的表被新会话误用。
struct PendingUidTable {
    session: u64,
    json: String,
}
static UID_TABLE_PENDING: Lazy<Mutex<Option<PendingUidTable>>> = Lazy::new(|| Mutex::new(None));

/// UID 会话门锁：会话换代、取待查队列、提交整表/覆盖层、安装引擎全部串行化。
/// 锁顺序固定为 UID_GATE → ENGINE → UID_TABLE_PENDING，禁止反向持有。
static UID_GATE: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

/// UID 归属表的会话代际：停止内核即 +1 并清空待应用表。
/// 壳层轮询线程带上会话号，旧线程迟到的结果会被拒收，不会把已停止
/// 会话的旧表重新灌进新会话（旧表会让原本合法的 UDP 被旧归属误拦）。
static UID_SESSION: AtomicU64 = AtomicU64::new(1);

/// 壳层声明「当前配置需要归属 UID」：按 App 分流、按 App MITM、金融保护任一开启。
/// 内核据此把查不到归属的新流排进待查询清单——只看 UID 规则会漏掉后两者。
pub(crate) static UID_DEMAND: AtomicBool = AtomicBool::new(false);
/// 连接页展示归属：只驱动异步补填，绝不参与选路等待。
pub(crate) static UID_UI_DEMAND: AtomicBool = AtomicBool::new(false);

fn read_string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    let js = env.get_string(s).ok()?;
    Some(String::from(js))
}

/// fallback 污染复核用的 CN IP 段，与分流共用同一份 cnip.txt。
fn cn_ips_for(cfg: &Config) -> Vec<(u32, u32)> {
    cfg.cn_ip_file
        .as_ref()
        .map(|p| load_cn_ips(p))
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, text: String) -> jstring {
    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Validate the same payload accepted by nativeStart without changing the running engine.
/// 启动失败的具体原因：壳层拿不到细节时只能提示「VPN 建立失败」，
/// MITM CA 这类可修复问题必须能把原因带到界面上。
static LAST_START_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn set_start_error(msg: impl Into<String>) {
    *LAST_START_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.into());
}

/// 每次 JNI 入口先清空：上一次 CA 失败的文案不能被这一次 JSON 解析失败顶出来。
fn clear_start_error() {
    *LAST_START_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 预检、冷启动、热重载共用的 WireGuard 校验（拨号层另有防御性检查）。
fn validate_wireguard_nodes(cfg: &Config) -> Result<(), String> {
    for node in &cfg.nodes {
        if node.kind.eq_ignore_ascii_case("wireguard") || node.kind.eq_ignore_ascii_case("wg") {
            crate::proto::wireguard::params(node)
                .map_err(|e| format!("WireGuard 节点 {} 配置无效：{}", node.name, e))?;
        }
    }
    Ok(())
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStartError<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let msg = catch_unwind(AssertUnwindSafe(|| {
        LAST_START_ERROR
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_default()
    }))
    .unwrap_or_default();
    to_jstring(&mut env, msg)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeValidateConfig<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
) -> jboolean {
    let result = catch_unwind(AssertUnwindSafe(|| {
        clear_start_error();
        let Some(json) = read_string(&mut env, &config_json) else {
            return false;
        };
        match config::parse_lenient(&json) {
            Ok(cfg) => {
                // 预检必须和启动/热重载同口径：规则集读取/UTF-8/格式/实际编译
                // 条数都要在拆旧 TUN 前拒绝，不能只做 MITM 与 WG 校验。
                if let Err(e) = crate::engine::validate_referenced_rule_sets(&cfg) {
                    logging::error("core", format!("配置校验规则集失败: {e}"));
                    set_start_error(e);
                    return false;
                }
                // 冷启动/切网重建/热重载共用同一套 MITM 校验：启用 MITM 且确有
                // 解密域名时，CA 不可用必须在这里就拒绝，而不是拆完旧 TUN 才发现。
                let mitm = crate::mitm::MitmState::build(&cfg.mitm);
                if mitm.ca_unavailable() {
                    logging::error(
                        "mitm",
                        "配置校验失败：启用 MITM 且存在解密域名，但 CA 不可用（重新生成或导入 CA）",
                    );
                    set_start_error("MITM 证书加载失败：请重新生成或导入 CA");
                    false
                } else {
                    // 预检 / 冷启动 / 热重载共用同一套判断：
                    // 显式写错的 allowed-ips 必须在这里拒绝，不能等到拨号才发现。
                    match validate_wireguard_nodes(&cfg) {
                        Ok(()) => true,
                        Err(e) => {
                            logging::error("core", format!("配置校验失败: {e}"));
                            set_start_error(e);
                            false
                        }
                    }
                }
            }
            Err(e) => {
                logging::error(
                    "core",
                    format!("配置校验失败: {} {}", e, config::error_context(&json, &e)),
                );
                false
            }
        }
    }));
    matches!(result, Ok(true)) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    fd: jint,
    config_json: JString<'local>,
) -> jboolean {
    let result = catch_unwind(AssertUnwindSafe(|| -> bool {
        clear_start_error();
        let json = match read_string(&mut env, &config_json) {
            Some(s) => s,
            None => return false,
        };
        let t_parse = std::time::Instant::now();
        let mut cfg: Config = match config::parse_lenient(&json) {
            Ok(c) => c,
            Err(e) => {
                logging::error(
                    "core",
                    format!("配置解析失败: {} {}", e, config::error_context(&json, &e)),
                );
                return false;
            }
        };
        // 冷启动可能重放上一版成功快照；手动选择发生在快照生成之后时，
        // 启动也必须合并这次点击，不能先按旧快照把内核切回 A。
        let json_selection_revision = selection_revision_of_json(&json);
        if SELECTION_REVISION.load(Ordering::Acquire) > json_selection_revision {
            let changes = SELECTION_CHANGES.lock().unwrap_or_else(|p| p.into_inner());
            for (group, (revision, value)) in changes.iter() {
                if *revision <= json_selection_revision {
                    continue;
                }
                if group.is_empty() {
                    cfg.selected = Some(value.clone());
                } else {
                    cfg.group_selections.insert(group.clone(), value.clone());
                }
            }
        }
        logging::info(
            "core",
            format!(
                "配置解析 {} ms（{} 字节）",
                t_parse.elapsed().as_millis(),
                json.len()
            ),
        );
        // 停止旧内核之前先校验：非法网段不能以「配置已应用」的姿态活到拨号。
        if let Err(e) = validate_wireguard_nodes(&cfg) {
            logging::error("core", format!("配置校验失败: {e}"));
            set_start_error(e);
            return false;
        }
        // 规则集/广告源预检与两套索引在这里一次完成：坏文件必须在停旧内核
        // 之前拒绝；展开结果同时供 DNS 过滤与分流使用，不能再读第二遍。
        let prepared = match crate::engine::prepare_rules(&cfg) {
            Ok(p) => p,
            Err(e) => {
                logging::error("core", format!("规则集预检失败: {e}"));
                set_start_error(e);
                return false;
            }
        };
        if fd <= 0 {
            logging::error("core", "无效的 TUN fd");
            return false;
        }
        // CA 必须在停旧内核之前加载并校验：坏 CA 不能先把仍在工作的旧引擎
        // 停掉再报错。这里构建的 MitmState（含 MitmCa 与叶证书缓存）会一直
        // 复用到后面的引擎安装，不能重新读一次 CA。
        let stats: Arc<Stats> = Arc::new(Stats::new());
        stats.hits.set_history_path(cfg.hit_history_file.clone());
        stats.hits.set_persist_enabled(cfg.hit_history_enabled);
        let mitm_state = Arc::new(std::sync::RwLock::new(Arc::new(
            mitm::MitmState::build_with_stats(&cfg.mitm, Some(stats.clone())),
        )));
        // 冷启动不能「先报成功、再发现没解密」：与热重载同一判据。
        if mitm_state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .ca_unavailable()
        {
            logging::error(
                "mitm",
                "启动失败：启用 MITM 且存在解密域名，但 CA 不可用（重新生成或导入 CA）",
            );
            set_start_error("MITM 证书加载失败：请重新生成或导入 CA");
            return false;
        }
        stop_engine(false);

        let filter: Arc<FilterEngine> = Arc::new(prepared.filter);
        let rules: Arc<RuleEngine> = Arc::new(prepared.rules);
        let strategy = Arc::new(strategy::StrategySet::from_config(&cfg));
        if strategy.has_errors() {
            for issue in strategy.issues() {
                logging::warn(
                    "strategy",
                    format!(
                        "策略诊断 {}{}：{}",
                        if issue.group.is_empty() {
                            "全局".to_string()
                        } else {
                            issue.group.clone()
                        },
                        if issue.code.is_empty() {
                            "".to_string()
                        } else {
                            format!("/{}", issue.code)
                        },
                        issue.message
                    ),
                );
            }
        }
        crate::outbound::set_tuning(cfg.bbr, stats.clone());
        stats
            .filter_rules
            .store(filter.rule_count() as u64, Ordering::Relaxed);
        stats
            .route_rules
            .store(rules.rule_count as u64, Ordering::Relaxed);
        stats
            .filter_skipped
            .store(filter.skipped as u64, Ordering::Relaxed);
        *stats.rule_sources.lock().unwrap_or_else(|p| p.into_inner()) = rules
            .loaded_by_source
            .iter()
            .map(|(k, v)| (k.clone(), *v as u64))
            .collect();
        *stats.ads_sources.lock().unwrap_or_else(|p| p.into_inner()) =
            ads_source_counts(&cfg, &filter);
        outbound::set_bootstrap(cfg.dns.bootstrap.clone());
        let mut dns_cfg = cfg.dns.clone();
        dns_cfg.block_aaaa = cfg.dns.block_aaaa || !cfg.ipv6;
        let mut dns = DnsEngine::new(
            &dns_cfg,
            filter.clone(),
            stats.clone(),
            &cfg.block_mode,
            cfg.block_enabled,
            cfg.fake_ip && cfg.mode != "dns_only" && cfg.mode != "filter_only",
            cfg.dns.query_log,
        );
        dns.set_prefer_ipv6(cfg.prefer_ipv6);
        dns.set_udp_payload_limit(cfg.mtu);
        dns.set_fake_path(if cfg.fake_ip && cfg.mode != "dns_only" {
            cfg.fake_ip_file.clone()
        } else {
            None
        });
        dns.set_cache_scope_tag(cn_ip_stamp(&cfg));
        dns.set_cache_path(if cfg.dns.cache_file.trim().is_empty() {
            None
        } else {
            Some(cfg.dns.cache_file.clone())
        });
        dns.set_cn_ips(cn_ips_for(&cfg));
        dns.set_loaded_rule_stamp(external_rule_stamp(&cfg));
        let dns: Arc<DnsEngine> = Arc::new(dns);
        logging::info(
            "core",
            format!(
                "启动 mode={} 广告规则={} 分流规则={} 节点={} DNS={}",
                cfg.mode,
                filter.rule_count(),
                rules.rule_count,
                cfg.nodes.len(),
                cfg.dns.upstream
            ),
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let nodes = cfg.nodes.clone();
        let selected = cfg.selected.clone();
        let health = Arc::new(strategy::HealthRegistry::new());
        // mitm_state 在停旧引擎之前已经构建并校验，这里直接复用同一份 CA。
        // 壳层可能在 nativeStart 之前就下发过 UID 表（服务启动顺序不保证）。
        // 这里先留空，等引擎安装前在 UID_GATE + ENGINE 下重放 pending，
        // 避免「先读 pending、后装引擎」窗口里新下发的表被覆盖。
        let uid_map = Arc::new(std::sync::RwLock::new(crate::uidmap::UidMap::default()));
        // 启动窗口内已经下发的表先应用一次，避免协议栈刚跑起来的一小段把
        // 有 UID 规则的连接当未知；安装引擎前还会在 gate+ENGINE 下重放。
        {
            let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(pending) = UID_TABLE_PENDING
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
            {
                if pending.session == UID_SESSION.load(Ordering::Relaxed) {
                    let (rows, _) = crate::uidmap::UidMap::parse_json(&pending.json);
                    uid_map
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .replace(rows);
                }
            }
        }
        // 在 cfg 移入 Ctx 之前冻结本次实际加载的路由指纹；后续热重载以它为基线。
        let started_udp_route_stamp = udp_route_stamp(&cfg);
        let ctx = Arc::new(Ctx {
            cfg: std::sync::RwLock::new(cfg),
            rules: Arc::new(std::sync::RwLock::new(rules)),
            dns: Arc::new(std::sync::RwLock::new(dns)),
            stats: stats.clone(),
            shutdown: shutdown.clone(),
            nodes: Arc::new(std::sync::RwLock::new(Arc::new(nodes))),
            selected: Arc::new(std::sync::RwLock::new(selected)),
            strategy: Arc::new(std::sync::RwLock::new(strategy)),
            health: health.clone(),
            decision: Arc::new(std::sync::RwLock::new(())),
            mitm: mitm_state,
            mitm_changed: tokio::sync::watch::channel(()).0,
            mitm_reload_version: std::sync::atomic::AtomicU64::new(1),
            mitm_route_generation: std::sync::atomic::AtomicU64::new(1),
            udp_route_generation: std::sync::atomic::AtomicU64::new(1),
            uid_map: uid_map.clone(),
            uid_pending: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            uid_waits: Arc::new(Mutex::new(std::collections::HashMap::new())),
            uid_wake: Arc::new(tokio::sync::Notify::new()),
            conns: Arc::new(std::sync::RwLock::new(crate::conns::ConnTable::new())),
            quic_clear: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .thread_name("namu-core")
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                logging::error("core", format!("运行时创建失败: {}", e));
                return false;
            }
        };
        let ctx2 = ctx.clone();
        let health_ctx = ctx.clone();
        netstack::STACK_READY.store(false, Ordering::Release);
        netstack::STACK_FAILED.store(false, Ordering::Release);
        let stack_task = rt.spawn(async move {
            if let Err(e) = netstack::run(fd as i32, ctx2).await {
                logging::error("tun", format!("协议栈异常退出: {}", e));
            }
        });
        let hs = health_ctx.shutdown.clone();
        let hstrat = health_ctx.strategy.clone();
        let hnodes = health_ctx.nodes.clone();
        let hhealth = health.clone();
        rt.spawn(async move {
            strategy::run_health_loop(hs, hstrat, hnodes, hhealth).await;
        });
        // cron / network-changed / generic 共用同一个随 VPN 生命周期存活的调度循环。
        let cron_shutdown = ctx.shutdown.clone();
        let cron_mitm = ctx.mitm.clone();
        rt.spawn(async move {
            cron::run_cron_loop(cron_shutdown, cron_mitm).await;
        });
        // MITM 上游连接池空闲回收：必须挂在真实运行时上——MitmState 可能在
        // 同步路径构造，那里 Handle::try_current() 拿不到上下文，会静默不挂。
        let pool_shutdown = ctx.shutdown.clone();
        let pool_mitm = ctx.mitm.clone();
        rt.spawn(async move {
            loop {
                // 15s 一次足够：sweep 只清理过期空闲连接，不影响在用连接。
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if pool_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let state = pool_mitm.read().unwrap_or_else(|p| p.into_inner()).clone();
                state.pool.sweep_idle();
            }
        });
        // 等协议栈真正就绪再返回 true，避免界面先显示「已连接」但流量还没人接。
        // 每轮 10ms、最多 300 轮（约 3s）；fd 无效时 `netstack::run` 会立刻返回 Err：这种情况必须判启动失败，
        // 不能靠「超时就先当成功」把控制权交回壳层（否则界面显示已连接、流量无人处理）。
        let mut waited = 0u32;
        while !netstack::STACK_READY.load(Ordering::Acquire) && waited < 3000 {
            if stack_task.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            waited += 10;
        }
        if !netstack::STACK_READY.load(Ordering::Acquire) {
            set_start_error("协议栈未能启动（TUN 无效或被系统回收）");
            logging::error(
                "core",
                if stack_task.is_finished() {
                    "协议栈在就绪前退出（TUN 无效或注册失败），启动失败"
                } else {
                    "协议栈 3s 内未就绪，启动失败"
                },
            );
            // 必须先通知常驻循环退出并限时停机，避免 Runtime::drop 阻塞当前 JNI 线程。
            shutdown.store(true, Ordering::Relaxed);
            crate::cron::SCHED_STOP.notify_waiters();
            rt.shutdown_timeout(Duration::from_secs(3));
            return false;
        }
        // Fake-IP 映射定期落盘（mihomo/sing-box cache_file 同款）
        let ctx_flush = ctx.clone();
        let shut_flush = shutdown.clone();
        rt.spawn(async move {
            // 30s 一落盘：重启用到的映射窗口从 60s 缩到 30s（停止/热重载另有即时落盘）。
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                if shut_flush.load(Ordering::Relaxed) {
                    break;
                }
                ctx_flush
                    .dns
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .save_state();
                ctx_flush.stats.hits.flush_if_dirty();
            }
        });

        let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let mut guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // 安装前重放启动窗口内下发的表；会话不符的旧表直接丢弃。
        if let Some(pending) = UID_TABLE_PENDING
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            if pending.session == UID_SESSION.load(Ordering::Relaxed) {
                let (rows, bad) = crate::uidmap::UidMap::parse_json(&pending.json);
                if bad > 0 {
                    logging::warn("uid", format!("UID 表启动应用：{} 条无效已跳过", bad));
                }
                ctx.uid_map
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .replace(rows);
            }
        }
        *guard = Some(Engine {
            rt,
            shutdown,
            stats: stats.clone(),
            ctx: ctx.clone(),
        });
        let session = ENGINE_SESSION.fetch_add(1, Ordering::Relaxed) + 1;
        stats.session.store(session, Ordering::Release);
        stats.running.store(true, Ordering::Release);
        *ENGINE_STATS.lock().unwrap_or_else(|p| p.into_inner()) = stats;
        LAST_UDP_ROUTE_STAMP.store(started_udp_route_stamp, Ordering::Relaxed);
        logging::info("core", "服务已启动");
        true
    }));
    match result {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => {
            logging::error("core", "启动时发生内部错误");
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStop<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| stop_engine(true)));
}

/// 切网/重建专用停止：保留 cron 待补跑记录，交给紧接着启动的新 runtime。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStopForRebuild<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| stop_engine(false)));
}

/// 统计快照。`include_groups=false` 时跳过策略组健康表：那部分一次约 119 KiB
/// （980 个成员条目），后台每 5 秒轮询只需要流量与运行计数，不该反复序列化它。
fn engine_stats_json(include_groups: bool) -> String {
    let guard = match ENGINE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match guard.as_ref() {
        Some(engine) => {
            let snapshot = engine.ctx.mitm().engine.bypass_snapshot();
            let history = engine.ctx.mitm().engine.bypass_history_snapshot();
            let pinned = engine.ctx.mitm().engine.pinned_snapshot();
            let stats_json = engine.stats.to_json_full(&snapshot, &history, &pinned);
            let groups = if include_groups {
                engine
                    .ctx
                    .strategy_snapshot()
                    .health_json(&engine.ctx.health)
            } else {
                serde_json::Value::Array(Vec::new())
            };
            let (cache_hits, cache_misses, cache_len) = engine
                .ctx
                .rules
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .decision_cache_snapshot();
            match serde_json::from_str::<serde_json::Value>(&stats_json) {
                Ok(mut value) => {
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("groups".to_string(), groups);
                        obj.insert(
                            "decisionCache".to_string(),
                            serde_json::json!({"hits": cache_hits, "misses": cache_misses, "entries": cache_len}),
                        );
                        let stack_failed = netstack::STACK_FAILED.load(Ordering::Relaxed);
                        obj.insert(
                            "stackReady".to_string(),
                            serde_json::json!(netstack::STACK_READY.load(Ordering::Relaxed)),
                        );
                        obj.insert("stackFailed".to_string(), serde_json::json!(stack_failed));
                        obj.insert(
                            "needsRebuild".to_string(),
                            serde_json::json!(
                                stack_failed && !engine.shutdown.load(Ordering::Relaxed)
                            ),
                        );
                    }
                    serde_json::to_string(&value).unwrap_or(stats_json)
                }
                Err(_) => stats_json,
            }
        }
        // 停止后返回本次会话的最终统计（uptime 已冻结），不再清空。
        None => ENGINE_STATS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .to_json(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStats<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| engine_stats_json(true)))
        .unwrap_or_else(|_| "{}".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStatsLight<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| engine_stats_json(false)))
        .unwrap_or_else(|_| "{}".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeHits<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    since: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let stats = match guard.as_ref() {
            Some(engine) => engine.stats.clone(),
            None => ENGINE_STATS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        };
        stats.hits.snapshot_json(since)
    }))
    .unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeHitsRepair<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        let stats = ENGINE_STATS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if stats.hits.repair() {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetHitHistoryEnabled<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    enabled: jboolean,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        let on = enabled != 0;
        let stats = ENGINE_STATS.lock().unwrap_or_else(|p| p.into_inner());
        stats.hits.set_persist_enabled(on);
        on as jboolean
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeClearHits<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        let ok = ENGINE_STATS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .hits
            .clear();
        ok as jboolean
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeLogs<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    since: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(
        || logging::json_since(since.max(0) as u64),
    ))
    .unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeDnsLogs<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    since: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(
        || dns_log::json_since(since.max(0) as u64),
    ))
    .unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeDnsLogsSnapshot<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let json =
        catch_unwind(AssertUnwindSafe(dns_log::json_snapshot)).unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeClearDnsLogs<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(dns_log::clear));
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeClearLogs<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(logging::clear));
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeParseSubscription<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let raw = read_string(&mut env, &text).unwrap_or_default();
        subscribe::parse_to_json(&raw)
    }))
    .unwrap_or_else(|_| "{\"nodes\":[],\"rules\":[],\"groups\":[],\"unsupported\":0}".into());
    to_jstring(&mut env, json)
}

/// 正在探测的「节点名 + URL」集合：跨 JNI 调用共享，保证同一探测不会并发跑两遍。
static PROBE_INFLIGHT: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn probe_inflight() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    PROBE_INFLIGHT.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

fn probe_key(name: &str, url: &str) -> String {
    format!("{}\u{1}{}", name, url)
}

fn claim_probe(name: &str, url: &str) -> bool {
    let mut set = probe_inflight().lock().unwrap_or_else(|p| p.into_inner());
    set.insert(probe_key(name, url))
}

struct ProbeInflightGuard {
    key: String,
}

impl Drop for ProbeInflightGuard {
    fn drop(&mut self) {
        let mut set = probe_inflight().lock().unwrap_or_else(|p| p.into_inner());
        set.remove(&self.key);
    }
}

/// 端到端节点测速：经真实代理协议转发一个测速 URL 的 GET，量到首个响应字节。
/// 壳层旧测速只对入口做 TCP/TLS 握手——入口快但转发不通的节点会被误选。
/// 入参 {"nodes":[Node...],"url":"...","timeoutMs":5000}；
/// 出参 {"results":[{"name","ok","ms","error"}]}。并发上限 6，独立小运行时，
/// 不依赖 VPN 是否已启动。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeProbeNodes<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload: JString<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(
        || -> Result<String, Box<dyn std::error::Error>> {
            let raw = read_string(&mut env, &payload).unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            let nodes: Vec<config::Node> = serde_json::from_value(v["nodes"].clone())?;
            let url = v["url"]
                .as_str()
                .unwrap_or("http://www.gstatic.com/generate_204")
                .to_string();
            let timeout_ms = v["timeoutMs"].as_u64().unwrap_or(5000).clamp(500, 15000);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            let results = rt.block_on(async move {
                let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(10));
                let mut set = tokio::task::JoinSet::new();
                for node in nodes {
                    // 同一节点 + 同一 URL 正在探测时直接跳过这次：两个策略组会同时
                    // 命中同一个成员，重复拨号既费流量也会让两批结果互相覆盖。
                    // 跳过的节点不出现在结果里，UI 保留上一次延迟。
                    if !claim_probe(&node.name, &url) {
                        continue;
                    }
                    let sem = sem.clone();
                    let url = url.clone();
                    let node_name_for_guard = node.name.clone();
                    let url_for_guard = url.clone();
                    set.spawn(async move {
                        let _guard = ProbeInflightGuard {
                            key: format!("{}\u{1}{}", node_name_for_guard, url_for_guard),
                        };
                        let _permit = sem.acquire().await.ok();
                        // 总 deadline 仍是 timeoutMs：http 拿 2/3，回退 https 只花剩余时间，
                        // 不再对半切（旧法慢节点第二轮 TLS 没握完就被判死）。
                        let total = std::time::Duration::from_millis(timeout_ms);
                        let deadline = std::time::Instant::now() + total;
                        let mut via = "direct";
                        // 只计「最后一段」耗时：回退节点不再把第一轮死等算进显示延迟。
                        let mut attempt_start = std::time::Instant::now();
                        // 只有 http 才有 https 回退，HTTPS 目标没有第二轮可跑——
                        // 给它 2/3 预算等于凭空砍掉 1/3，冷启动 QUIC/TLS 握不完就误判超时。
                        let first_budget = if url.starts_with("http://") {
                            total * 2 / 3
                        } else {
                            total
                        };
                        let mut r = outbound::probe_node(&node, &url, first_budget).await;
                        if let Err(e) = &r {
                            // 仅连接层错误才回退；4xx/解析失败直接出结果，不白跑第二轮。
                            if e.connect_layer() && url.starts_with("http://") {
                                let remain =
                                    deadline.saturating_duration_since(std::time::Instant::now());
                                if remain > std::time::Duration::from_millis(200) {
                                    let alt = url.replacen("http://", "https://", 1);
                                    via = "https-fallback";
                                    attempt_start = std::time::Instant::now();
                                    r = outbound::probe_node(&node, &alt, remain).await;
                                }
                            }
                        }
                        let ms = attempt_start.elapsed().as_millis() as u64;
                        match r {
                            Ok(_) => serde_json::json!({
                                "name": node.name, "ok": true, "ms": ms, "error": "", "via": via, "reason": "",
                            }),
                            Err(e) => {
                                crate::logging::info(
                                    "health",
                                    format!("{} 失败 {} ({})", node.name, e.kind.as_str(), e.msg),
                                );
                                serde_json::json!({
                                    "name": node.name, "ok": false, "ms": ms,
                                    "error": e.msg, "via": via, "reason": e.kind.as_str(),
                                })
                            }
                        }
                    });
                }
                let mut out = Vec::new();
                while let Some(joined) = set.join_next().await {
                    if let Ok(v) = joined {
                        out.push(v);
                    }
                }
                out
            });
            let mut fail_by_reason = serde_json::Map::new();
            for r in &results {
                if !r["ok"].as_bool().unwrap_or(false) {
                    let reason = r["reason"].as_str().unwrap_or("connect");
                    let e = fail_by_reason
                        .entry(reason.to_string())
                        .or_insert(serde_json::Value::from(0u64));
                    *e = serde_json::json!(e.as_u64().unwrap_or(0) + 1);
                }
            }
            Ok(serde_json::json!({ "results": results, "failByReason": fail_by_reason }).to_string())
        },
    ))
    .unwrap_or_else(|_| Ok("{\"results\":[]}".to_string()))
    .unwrap_or_else(|_| "{\"results\":[]}".to_string());
    to_jstring(&mut env, json)
}

/// 按内核分流规则同一套编译路径，返回这份文本真正能装入的条数。
/// 壳层订阅覆盖前用它预检，避免「Kotlin 认为有效、内核只留 FINAL」。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeCountRouteRules<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
    domain_set: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| -> i32 {
        let raw = match read_string(&mut env, &text) {
            Some(s) => s,
            None => return 0,
        };
        crate::engine::count_route_rules(&raw, domain_set != 0)
    }))
    .unwrap_or(0)
}

/// 按内核 DNS 过滤器同一套解析口径，返回这份文本真正能装进拦截表的条数。
///
/// 壳层（导入 / 换源 / 日常同步）各有一套 Kotlin 手工计数，正则与 `$` 条件
/// 语义和 Rust 内核不可能完全一致：`||a^$third-party` 内核会 skip、
/// `\Q…\E` 会被 Rust regex 拒绝，Kotlin 却都算「可用」，于是
/// 「换源成功、实际装入 0 条」。统一让内核自己回答，Kotlin 侧只在
/// native 不可用时回退手工计数。
/// 兼容 sing-box source JSON（走与内核 load_file 同一分支）。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeCountDnsRules<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| -> i32 {
        let raw = match read_string(&mut env, &text) {
            Some(s) => s,
            None => return 0,
        };
        let body = raw.trim_start_matches('\u{feff}').trim();
        if body.is_empty() {
            return 0;
        }
        let mut eng = crate::engine::FilterEngine::new();
        if body.starts_with('{') {
            eng.load_singbox_source(body);
        } else {
            eng.load_text(body);
        }
        eng.lines as i32
    }))
    .unwrap_or(0)
}

/// 壳层下发「五元组 → 归属 UID」整表（第 6 项为 tcp/udp）。返回接受的条数；
/// -1 参数错误，-2 会话已换代（旧轮询线程迟到的结果，必须丢弃）。
/// 无 root 时壳层下发空表，等价于关闭 UID 规则（不会退化成按 UID 0 匹配）。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetUidMap<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    table_json: JString<'local>,
    session: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| -> i32 {
        let json = match read_string(&mut env, &table_json) {
            Some(s) => s,
            None => return -1,
        };
        // JSON 解析放在锁外，校验与提交在同一把门锁内完成。
        let (rows, bad) = crate::uidmap::UidMap::parse_json(&json);
        let count = rows.len() as i32;
        let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let current = UID_SESSION.load(Ordering::Relaxed) as i64;
        if session != current {
            logging::warn(
                "uid",
                format!("UID 表来自旧会话（{} != {}），已丢弃", session, current),
            );
            return -2;
        }
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(engine) = guard.as_ref() {
            engine
                .ctx
                .uid_map
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .replace(rows);
            engine.ctx.uid_wake.notify_one();
        }
        // 缓存与会话号绑定：stop_engine 会清空，不会跨会话残留。
        *UID_TABLE_PENDING.lock().unwrap_or_else(|p| p.into_inner()) = Some(PendingUidTable {
            session: current as u64,
            json,
        });
        if bad > 0 {
            logging::warn(
                "uid",
                format!("UID 表下发：{} 条无效已跳过，接受 {} 条", bad, count),
            );
        }
        count
    }))
    .unwrap_or(-1)
}

/// 壳层声明当前配置是否需要归属 UID（分流、按 App MITM、金融保护）。
/// 内核据此决定是否为新流排队反查——只看 UID 规则会漏掉按 App MITM/金融保护。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetUidDemand<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    needed: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        UID_DEMAND.store(needed != 0, Ordering::Relaxed)
    }));
}

/// 备份恢复覆盖 scripts/store.json 后重载共享存储，让运行中的脚本立即看到新状态。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeReloadScriptStore<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
) -> jboolean {
    let Some(path) = read_string(&mut env, &path) else {
        return 0;
    };
    catch_unwind(AssertUnwindSafe(|| {
        crate::script::reload_script_store(&path) as jboolean
    }))
    .unwrap_or(0)
}

/// 连接页是否正在展示归属。与 nativeSetUidDemand 分开，避免打开页面拖慢首包。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetUidUiDemand<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    needed: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        UID_UI_DEMAND.store(needed != 0, Ordering::Relaxed)
    }));
}

/// 当前 UID 会话号。壳层轮询线程启动时取一次，每次下发都带上；
/// 号变了说明内核已停止/重启，旧线程应自行退出。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeUidSession<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| {
        UID_SESSION.load(Ordering::Relaxed) as jlong
    }))
    .unwrap_or(0)
}

/// 编译后的规则是否真的需要 UID（含模块规则与 AND/NOT 嵌套条件）。
/// 壳层据此启停采集，不再用「本地规则里有没有 App 规则」的手工近似。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeUidRulesNeeded<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match guard.as_ref() {
            Some(engine) => engine
                .ctx
                .rules
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .has_uid_rules() as jboolean,
            None => 0,
        }
    }))
    .unwrap_or(0)
}

/// 取走「查不到归属」的新连接清单，供无 root 设备逐条调用
/// `ConnectivityManager.getConnectionOwnerUid()`。每条连接只出现一次。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeUidPendingFlows<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        // 旧线程不得取走新会话的查询：会话不符只返回空，不清队列。
        // 否则旧线程取走后回传 -2，新线程再来时队列已空，原本该拦的包被放行。
        let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let current = UID_SESSION.load(Ordering::Relaxed) as i64;
        if session != current {
            return "[]".to_string();
        }
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(engine) = guard.as_ref() else {
            return "[]".to_string();
        };
        let rows = engine.ctx.take_uid_pending();
        let arr = rows
            .into_iter()
            .map(|f| {
                serde_json::json!({
                    "proto": f.proto.as_str(),
                    "lip": f.client_ip.to_string(),
                    "lp": f.client_port,
                    "rip": f.server_ip.to_string(),
                    "rp": f.server_port,
                })
            })
            .collect::<Vec<_>>();
        serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
    }))
    .unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, json)
}

/// 下发无 root 时按连接查到的精确归属（覆盖层）。整表替换，不覆盖 root 全量表。
/// 返回接受的条数，-1 参数错误，-2 会话已换代。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetUidOverlay<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    table_json: JString<'local>,
    session: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| -> i32 {
        let json = match read_string(&mut env, &table_json) {
            Some(s) => s,
            None => return -1,
        };
        let (rows, bad) = crate::uidmap::UidMap::parse_overlay_json(&json);
        let count = rows.len() as i32;
        let _gate = UID_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let current = UID_SESSION.load(Ordering::Relaxed) as i64;
        if session != current {
            return -2;
        }
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(engine) = guard.as_ref() {
            engine
                .ctx
                .uid_map
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .replace_overlay(rows);
            engine.ctx.uid_wake.notify_one();
        }
        if bad > 0 {
            logging::warn("uid", format!("UID 覆盖层：{} 条无效已跳过", bad));
        }
        count
    }))
    .unwrap_or(-1)
}

/// 连接列表增量快照：`since` 是上次拿到的游标，首次传 0。
/// 返回 `{"items":[...],"last":n,"total":n}`；内核未运行时给空表。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeConnections<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    since: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match guard.as_ref() {
            Some(engine) => {
                let mut table = engine.ctx.conns.write().unwrap_or_else(|p| p.into_inner());
                // 页面展示归属走异步补填：只看当前映射表，绝不在这里等待新流。
                let ctx = &engine.ctx;
                table.refresh_uids(|c| {
                    let src: std::net::IpAddr = c.src_ip.parse().ok()?;
                    let dst: std::net::IpAddr = c.dst_ip.parse().ok()?;
                    let proto = if c.proto == "udp" {
                        crate::uidmap::UidProto::Udp
                    } else {
                        crate::uidmap::UidProto::Tcp
                    };
                    ctx.peek_uid(proto, src, c.src_port, dst, c.dst_port)
                });
                table.json_since(since.max(0) as u64)
            }
            None => {
                "{\"items\":[],\"last\":0,\"total\":0,\"session\":0,\"overflow\":false,\"reset\":false}".to_string()
            }
        }
    }))
    .unwrap_or_else(|_| {
        "{\"items\":[],\"last\":0,\"total\":0,\"session\":0,\"overflow\":false,\"reset\":false}".to_string()
    });
    to_jstring(&mut env, json)
}

/// 壳层切网后调用：置位后主循环在下一轮清空 QUIC 黑洞判定（旧网络结论作废）。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeClearQuicBlackhole(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(engine) = guard.as_ref() {
            engine
                .ctx
                .quic_clear
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }));
}

/// 选择槽热切换：只替换指定组的出口快照，规则、DNS、TUN 和既有连接均保持原样。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSelectNode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    group: JString<'local>,
    node_id: JString<'local>,
    revision: jlong,
) -> jboolean {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (Some(group), Some(node_id)) = (
            read_string(&mut env, &group),
            read_string(&mut env, &node_id),
        ) else {
            return false;
        };
        let revision = revision.max(0) as u64;
        // 旧点击的退避补发不能覆盖更新的选择。
        if revision < SELECTION_REVISION.load(Ordering::Acquire) {
            return false;
        }
        let guard = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(engine) = guard.as_ref() else {
            return false;
        };
        let _decision = engine
            .ctx
            .decision
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if group.is_empty() || group == "PROXY" {
            // 默认组只能选节点；子组引用仅对策略组有意义。
            if !engine
                .ctx
                .nodes_snapshot()
                .iter()
                .any(|n| n.node_id == node_id)
            {
                return false;
            }
            let mut selected = engine
                .ctx
                .selected
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let changed = selected.as_deref() != Some(node_id.as_str());
            if changed {
                *selected = Some(node_id.clone());
                engine
                    .ctx
                    .mitm_route_generation
                    .fetch_add(1, Ordering::Relaxed);
                let epoch = engine
                    .ctx
                    .udp_route_generation
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                engine.ctx.health.set_epoch(epoch);
            }
            drop(selected);
            engine
                .ctx
                .cfg
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .selected = Some(node_id.clone());
            // 即使运行状态已经是这个节点，也要记录一次点击：设置层可能早已是 B，
            // 而上一轮热重载刚把内核切回 A；不记录的话在途的旧 JSON 仍能再次覆盖。
            record_selection_change("", &node_id, revision);
            // 运行状态可能已变：下一次同配置热重载必须重新提交，不能命中旧去重记录。
            invalidate_reload_dedupe();
            return true;
        }
        let current = engine
            .ctx
            .strategy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // 选择值同时接受节点 ID/名称与子策略组名。成员校验交给
        // with_node_selection：它按父组 members 校验，子组引用不再被节点表
        // 预检查误拒，也不会被强转成某个节点。
        let Some(next) = current.with_node_selection(&group, &node_id) else {
            return false;
        };
        *engine
            .ctx
            .strategy
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(next);
        engine
            .ctx
            .cfg
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .group_selections
            .insert(group.clone(), node_id.clone());
        let epoch = engine
            .ctx
            .udp_route_generation
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        engine.ctx.health.set_epoch(epoch);
        engine
            .ctx
            .mitm_route_generation
            .fetch_add(1, Ordering::Relaxed);
        // 同上：成功应用后就记录本次点击，不能因为 cfg 里已是 B 就省略。
        record_selection_change(&group, &node_id, revision);
        invalidate_reload_dedupe();
        true
    }));
    matches!(result, Ok(true)) as jboolean
}

/// 当前引擎里某组的真实选择值（默认组返回 selected，策略组返回 group_selections）。
/// JNI 切换被拒后壳层用它把界面回滚到实际生效值。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSelection<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    group: JString<'local>,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let group = read_string(&mut env, &group).unwrap_or_default();
        let guard = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(engine) = guard.as_ref() else {
            return String::new();
        };
        let cfg = engine.ctx.cfg.read().unwrap_or_else(|p| p.into_inner());
        if group.is_empty() || group == "PROXY" {
            cfg.selected.clone().unwrap_or_default()
        } else {
            cfg.group_selections
                .get(&group)
                .cloned()
                .unwrap_or_default()
        }
    }));
    to_jstring(&mut env, result.unwrap_or_default())
}

/// UDP 现有五元组是否需要重新选出口的路由输入指纹。
/// 刻意不含 DNS 查询日志、MTU、BBR 等只影响观测/性能的字段：它们变化会重建
/// DNS 引擎或刷新配置，但不改变「这条流该走哪个出口」。
fn udp_route_stamp(cfg: &Config) -> u64 {
    use std::hash::{Hash, Hasher};
    let value = serde_json::json!({
        "mode": cfg.mode,
        "final": cfg.final_policy,
        "rules": cfg.rules,
        "groups": cfg.proxy_groups,
        "groupSelections": cfg.group_selections,
        "nodes": cfg.nodes,
        "selected": cfg.selected,
        "blockEnabled": cfg.block_enabled,
        "blockMode": cfg.block_mode,
        "cnDirect": cfg.cn_direct,
        "blockWhenNoNode": cfg.block_when_no_node,
        "lanDirect": cfg.lan_direct,
        "skipProxy": cfg.skip_proxy,
        "blockDot": cfg.block_dot,
        "ipv6": cfg.ipv6,
        "preferIpv6": cfg.prefer_ipv6,
        "fakeIp": cfg.fake_ip,
        "sniff": cfg.sniff,
        "adsFiles": cfg.ads_files,
        "adsLabels": cfg.ads_file_labels,
        "adsIds": cfg.ads_file_ids,
        "cnDomains": cfg.cn_domains_file,
        "cnIp": cfg.cn_ip_file,
        "geoip": cfg.geoip_db_file,
        "asn": cfg.asn_db_file,
        "externalStamp": external_rule_stamp(cfg),
        "cnIpStamp": cn_ip_stamp(cfg),
    });
    let mut h = std::collections::hash_map::DefaultHasher::new();
    value.to_string().hash(&mut h);
    h.finish()
}

/// 比较“上次实际加载成功”的路由指纹与候选配置；不能重新计算旧配置。
fn udp_route_stamp_changed(loaded: u64, candidate: &Config) -> bool {
    udp_route_stamp(candidate) != loaded
}

/// 外部规则文件版本戳：CNIP / GEOIP / ASN / 域名库 / 广告源 / 规则集路径。
/// 内容替换但配置 JSON 不变时，热重载去重必须看见文件版本变化。
/// Fake-IP 状态文件只是运行期映射快照，定期落盘会改 mtime/inode，不能算规则变化；
/// Fake-IP 开关与路径本身已由 dns_config_reusable 单独比较。
fn external_rule_stamp(cfg: &Config) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let mut paths: Vec<&str> = Vec::new();
    for p in [
        cfg.cn_ip_file.as_deref(),
        cfg.cn_domains_file.as_deref(),
        cfg.geoip_db_file.as_deref(),
        cfg.asn_db_file.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        paths.push(p);
    }
    for p in &cfg.ads_files {
        paths.push(p);
    }
    for rc in &cfg.rules {
        let k = rc.kind.to_ascii_uppercase();
        if (k == "RULE-SET" || k == "DOMAIN-SET") && rc.value.starts_with('/') {
            paths.push(&rc.value);
        }
    }
    paths.sort_unstable();
    paths.dedup();
    for p in paths {
        p.hash(&mut h);
        match std::fs::metadata(p) {
            Ok(m) => {
                m.len().hash(&mut h);
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
                    .hash(&mut h);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    m.dev().hash(&mut h);
                    m.ino().hash(&mut h);
                }
            }
            Err(_) => 0u8.hash(&mut h),
        }
    }
    // 地理库/ASN 库常由下载器原地覆写；极端情况下 size/mtime/inode 都可能
    // 保持原值（保留时间戳的 copy -p）。路由指纹必须再看实际内容，否则
    // 同路径换库后存量 UDP 流仍会走旧出口。
    for p in [cfg.geoip_db_file.as_deref(), cfg.asn_db_file.as_deref()]
        .into_iter()
        .flatten()
    {
        hash_file_content(p, &mut h);
    }
    h.finish()
}

fn hash_file_content(path: &str, h: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    match std::fs::File::open(path) {
        Ok(mut f) => {
            let mut buf = [0u8; 64 * 1024];
            let mut any = false;
            loop {
                match std::io::Read::read(&mut f, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        any = true;
                        buf[..n].hash(h);
                    }
                    Err(_) => {
                        0u8.hash(h);
                        break;
                    }
                }
            }
            if !any {
                0u8.hash(h);
            }
        }
        Err(_) => 0u8.hash(h),
    }
}

/// CNIP 库版本：只跟这一个文件的身份，用于 DNS 答案缓存作用域。
/// 内容原地替换时 mtime/size/inode 任一变化都能识别；反查映射不参与。
fn cn_ip_stamp(cfg: &Config) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    cfg.cn_ip_file.as_deref().unwrap_or("").hash(&mut h);
    if let Some(p) = cfg.cn_ip_file.as_deref() {
        match std::fs::metadata(p) {
            Ok(m) => {
                m.len().hash(&mut h);
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
                    .hash(&mut h);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    m.dev().hash(&mut h);
                    m.ino().hash(&mut h);
                }
            }
            Err(_) => 0u8.hash(&mut h),
        }
    }
    h.finish()
}

/// 热重载能否直接复用旧 DNS 实例：DNS 配置、过滤规则与过滤输入都没变时，
/// DNS 规则源实际加载条数按稳定来源 ID 上报；快照路径只用于兼容旧壳层。
fn ads_source_counts(
    cfg: &Config,
    filter: &crate::engine::FilterEngine,
) -> std::collections::HashMap<String, u64> {
    let mut out = std::collections::HashMap::new();
    for (path, count) in &filter.loaded_by_file {
        let key = cfg
            .ads_file_ids
            .get(path)
            .filter(|id| !id.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| path.clone());
        *out.entry(key).or_insert(0) += *count as u64;
    }
    out
}

/// 新建实例只会把旧实例的应答缓存/反查映射复制一遍，并给在途查询制造
/// 「旧引擎写映射、新引擎决策」的窗口。节点/策略组等无关配置变化应保持实例。
fn dns_config_reusable(cfg: &Config, previous: &Config, previous_loaded_stamp: u64) -> bool {
    fn same_json<T: serde::Serialize>(a: &T, b: &T) -> bool {
        serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
    }
    same_json(&cfg.dns, &previous.dns)
        && same_json(&cfg.rules, &previous.rules)
        && same_json(&cfg.rule_meta, &previous.rule_meta)
        && same_json(&cfg.ads_files, &previous.ads_files)
        && cfg.ads_file_labels == previous.ads_file_labels
        && cfg.ads_file_ids == previous.ads_file_ids
        && cfg.block_enabled == previous.block_enabled
        && cfg.block_mode == previous.block_mode
        && cfg.ipv6 == previous.ipv6
        && cfg.prefer_ipv6 == previous.prefer_ipv6
        && cfg.fake_ip == previous.fake_ip
        && cfg.fake_ip_file == previous.fake_ip_file
        && cfg.mode == previous.mode
        // 关键：候选指纹 = 现在磁盘上的文件；旧指纹 = 旧引擎创建时实际
        // 加载的那一版。不能用「旧配置现在重读一次」比较，否则同路径
        // 原地替换后两边都是新版本，旧引擎会被错误复用。
        && external_rule_stamp(cfg) == previous_loaded_stamp
}

/// MITM CA 内容版本：热重载去重必须看见「JSON 相同但 CA 文件被原子替换」。
/// 只比 mtime/长度会漏掉等长且保留时间戳的替换，所以这里读实际 DER 指纹。
fn mitm_ca_stamp(cfg: &Config) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    cfg.mitm.ca_file.hash(&mut h);
    match crate::mitm::ca::fingerprint_from_pem_file(&cfg.mitm.ca_file) {
        Ok(fp) => fp.hash(&mut h),
        Err(_) => 0u8.hash(&mut h),
    }
    h.finish()
}

/// 规则热重载（sing-box serviceReload 同款）：只换过滤/分流引擎，TUN 与连接不中断。
/// 同一份配置在短时间内的重复应用（保存动作触发的两次热重载）只解析一次。
/// 规则集内容未变时还会命中 `ruleset::load_shared` 的进程内缓存。
static LAST_RELOAD: std::sync::Mutex<Option<(u64, std::time::Instant, u64)>> =
    std::sync::Mutex::new(None);

/// 内核会话代际：每次启动/停止自增。
/// 热重载去重必须绑定会话——否则「应用 A → 重启启用 B → 2 秒内再提交 A」
/// 会命中上一会话的记录，返回成功但内核仍跑 B。
pub(crate) static ENGINE_SESSION: AtomicU64 = AtomicU64::new(0);

/// 上一次实际加载成功的 UDP 路由指纹。热重载比较必须用“已加载”而不是
/// 再读一次磁盘：同路径规则文件更新后，新旧配置都会读到新文件，直接比较
/// 两份 Config 会误判为没有变化，旧五元组继续走旧出口。
static LAST_UDP_ROUTE_STAMP: AtomicU64 = AtomicU64::new(0);

/// 热切节点等运行状态变更后作废去重记录：下一次同配置热重载必须真正提交，
/// 不能拿「上一次配置已应用」的记录冒充当前状态。
fn invalidate_reload_dedupe() {
    if let Ok(mut last) = LAST_RELOAD.lock() {
        *last = None;
    }
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeReloadRules<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| -> jint {
        clear_start_error();
        let json = match read_string(&mut env, &config_json) {
            Some(s) => s,
            None => return 0,
        };
        let cfg: Config = match config::parse_lenient(&json) {
            Ok(c) => c,
            Err(e) => {
                logging::error(
                    "core",
                    format!(
                        "热重载配置解析失败: {} {}",
                        e,
                        config::error_context(&json, &e)
                    ),
                );
                return -2;
            }
        };
        // JSON 是壳层生成时的选择快照。拿到 ENGINE 锁后若已有更新的手动切换，
        // 只把晚于该快照的增量合并进来，避免后台热重载把 B 又切回 A。
        let json_selection_revision = selection_revision_of_json(&json);
        let mut cfg = cfg;
        if let Err(e) = validate_wireguard_nodes(&cfg) {
            logging::error("core", format!("热重载配置校验失败: {e}"));
            set_start_error(e);
            return -2;
        }
        // 规则集损坏必须在换引擎前拒绝：否则 reload 会返回成功，
        // 但该规则集实际装入 0 条，整组域名从拦截列表里静默消失。
        // 展开结果同时喂给 DNS 过滤与分流，热重载也不再读第二遍规则集。
        let expanded = match crate::engine::expand_rule_sets(&cfg, true) {
            Ok(expanded) => expanded,
            Err(e) => {
                logging::error("core", format!("热重载规则集预检失败: {e}"));
                set_start_error(e);
                return -2;
            }
        };
        // 去重同时绑定配置 JSON 与外部规则文件版本：CNIP/GEOIP 等替换后
        // 即便 2 秒内提交同一份 JSON，也必须真正重编译，不能直接返回成功。
        let digest = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            json.hash(&mut h);
            external_rule_stamp(&cfg).hash(&mut h);
            mitm_ca_stamp(&cfg).hash(&mut h);
            h.finish()
        };
        let session = ENGINE_SESSION.load(Ordering::Relaxed);
        // 运行状态检查、去重判断和后续提交必须共用 ENGINE 锁：
        // 否则热切节点可以插在「去重命中」与「返回成功」之间，导致
        // 明明重放了旧配置却仍选着刚热切的节点。
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(engine) = guard.as_ref() else {
            return 0;
        };
        // 去重之前合并选择增量：同一份旧 JSON 在手动切换后重放，也必须真正
        // 提交一次，不能命中上次的 LAST_RELOAD 直接返回成功。
        let mut selection_merged = false;
        if SELECTION_REVISION.load(Ordering::Acquire) > json_selection_revision {
            let changes = SELECTION_CHANGES.lock().unwrap_or_else(|p| p.into_inner());
            for (group, (revision, value)) in changes.iter() {
                if *revision <= json_selection_revision {
                    continue;
                }
                if group.is_empty() {
                    if cfg.selected.as_deref() != Some(value.as_str()) {
                        cfg.selected = Some(value.clone());
                        selection_merged = true;
                    }
                } else if cfg.group_selections.get(group) != Some(value) {
                    cfg.group_selections.insert(group.clone(), value.clone());
                    selection_merged = true;
                }
            }
        }
        // 候选配置的路由指纹必须在提交前只计算一次；文件内容更新后不能再用
        // 磁盘现状重新计算旧配置的指纹，否则新旧两边都会读到新文件而误判未变。
        // 选择增量合并后重算，避免 MITM/UDP 代次按旧选择判断“未变化”。
        let candidate_udp_route_stamp = udp_route_stamp(&cfg);
        // TUN 协议栈已因致命读写错误退出：热重载不能返回成功，否则壳层会
        // 以为规则已生效，而实际 DNS/转发全部无人处理。返回 -3 让服务重建。
        if crate::netstack::STACK_FAILED.load(Ordering::Acquire)
            && !engine.ctx.shutdown.load(Ordering::Relaxed)
        {
            logging::error("core", "热重载拒绝：TUN 协议栈已失效，需要重建");
            set_start_error("TUN 协议栈已失效，需要重建");
            return -3;
        }
        if !selection_merged {
            if let Ok(last) = LAST_RELOAD.lock() {
                if let Some((d, at, s)) = last.as_ref() {
                    if *d == digest
                        && *s == session
                        && at.elapsed() < std::time::Duration::from_millis(2000)
                    {
                        logging::info(
                            "core",
                            "热重载合并：同一会话、同一配置与外部库版本在 2 秒内重复提交，复用上次应用结果",
                        );
                        return 1;
                    }
                }
            }
        }
        let old_mitm = engine.ctx.mitm();
        let old_dns = engine
            .ctx
            .dns
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let (reuse_mitm, reuse_dns) = {
            let previous = engine.ctx.cfg.read().unwrap_or_else(|p| p.into_inner());
            (
                old_mitm.can_reuse(&cfg.mitm, &previous.mitm),
                dns_config_reusable(&cfg, &previous, old_dns.loaded_rule_stamp()),
            )
        };
        // 与“上次实际加载成功的指纹”比较，而不是重新计算上一份 Config：
        // 规则文件同路径原地更新时，两次磁盘读取都会看到新内容。
        let udp_route_changed =
            udp_route_stamp_changed(LAST_UDP_ROUTE_STAMP.load(Ordering::Relaxed), &cfg);
        let new_mitm = if reuse_mitm {
            // 复用实例保留 CA/连接池/脚本编译结果，但参数覆盖必须回到本次
            // 提交的配置，否则刚才热改的参数会继续冒充新配置。
            old_mitm.sync_script_arguments(&cfg.mitm);
            old_mitm
        } else {
            let candidate =
                mitm::MitmState::build_with_stats(&cfg.mitm, Some(engine.stats.clone()));
            if candidate.ca_unavailable() {
                logging::warn("mitm", "热重载未应用：无法加载 MITM CA，继续使用原配置");
                return -1;
            }
            Arc::new(candidate)
        };
        let rules = Arc::new(RuleEngine::from_expanded(&cfg, &expanded));
        let old_strategy = engine
            .ctx
            .strategy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // 只改过滤规则时策略组定义/成员没变：继承当前成员、切换时间与轮询状态，
        // 不能因为整颗策略快照重建就把自动选路冷却清零、立刻换节点。
        let strategy = Arc::new(strategy::StrategySet::from_config_inheriting(
            &cfg,
            Some(old_strategy.as_ref()),
        ));
        if strategy.has_errors() {
            for issue in strategy.issues() {
                logging::warn(
                    "strategy",
                    format!("热重载策略诊断 {}：{}", issue.group, issue.message),
                );
            }
        }
        // 旧引擎状态先落盘，新引擎从盘加载，Fake-IP 与缓存都不丢
        outbound::set_bootstrap(cfg.dns.bootstrap.clone());
        let filter = if reuse_dns {
            // DNS 配置与过滤输入完全没变：继续用同一颗 DNS 引擎，反查映射、
            // 应答缓存与在途查询都在同一实例里，不会出现旧查询写旧映射。
            old_dns.filter_snapshot()
        } else {
            match crate::engine::build_filter_from_expanded(&cfg, &expanded, true) {
                Ok(filter) => Arc::new(filter),
                Err(e) => {
                    logging::error("core", format!("热重载过滤规则构建失败: {e}"));
                    set_start_error(e);
                    return -2;
                }
            }
        };
        let new_dns: Arc<DnsEngine> = if reuse_dns {
            old_dns.clone()
        } else {
            // 旧引擎状态先落盘，新引擎从盘加载，Fake-IP 与缓存都不丢
            old_dns.save_state();
            let mut new_dns_cfg = cfg.dns.clone();
            new_dns_cfg.block_aaaa = cfg.dns.block_aaaa || !cfg.ipv6;
            let mut new_dns = DnsEngine::new(
                &new_dns_cfg,
                filter.clone(),
                engine.stats.clone(),
                &cfg.block_mode,
                cfg.block_enabled,
                cfg.fake_ip && cfg.mode != "dns_only" && cfg.mode != "filter_only",
                cfg.dns.query_log,
            );
            new_dns.set_prefer_ipv6(cfg.prefer_ipv6);
            new_dns.set_udp_payload_limit(cfg.mtu);
            // 先接续旧引擎的反查表，再恢复 Fake-IP 持久分配：
            // 反过来 set_fake_path 写入的持久映射会被 adopt_reverse_from
            // 整表替换掉，热重载后客户端缓存的旧地址仍然查不到域名。
            new_dns.adopt_reverse_from(&old_dns);
            new_dns.set_fake_path(if cfg.fake_ip && cfg.mode != "dns_only" {
                cfg.fake_ip_file.clone()
            } else {
                None
            });
            new_dns.set_cache_scope_tag(cn_ip_stamp(&cfg));
            new_dns.set_cache_path(if cfg.dns.cache_file.trim().is_empty() {
                None
            } else {
                Some(cfg.dns.cache_file.clone())
            });
            new_dns.set_cn_ips(cn_ips_for(&cfg));
            new_dns.set_loaded_rule_stamp(external_rule_stamp(&cfg));
            Arc::new(new_dns)
        };
        // 复用旧 DNS 实例时 MTU 也可能改过，统一按本次配置刷新上限。
        new_dns.set_udp_payload_limit(cfg.mtu);
        // 与 netstack 的新连接决策读锁配对：新连接要么看到旧快照，要么看到新快照。
        // 已有连接不参与该锁，热更新不会中断它们。
        let _decision_guard = engine
            .ctx
            .decision
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if udp_route_changed {
            let epoch = engine
                .ctx
                .udp_route_generation
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            // 在发布新节点表之前推进健康代次：旧代在途拨号的结果从这一刻起
            // 就不能写回，避免与新端口配置混在一起。
            engine.ctx.health.set_epoch(epoch);
        }
        crate::outbound::set_tuning(cfg.bbr, engine.stats.clone());
        engine
            .stats
            .filter_rules
            .store(filter.rule_count() as u64, Ordering::Relaxed);
        engine
            .stats
            .route_rules
            .store(rules.rule_count as u64, Ordering::Relaxed);
        engine
            .stats
            .filter_skipped
            .store(filter.skipped as u64, Ordering::Relaxed);
        *engine
            .stats
            .rule_sources
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = rules
            .loaded_by_source
            .iter()
            .map(|(k, v)| (k.clone(), *v as u64))
            .collect();
        *engine
            .stats
            .ads_sources
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = ads_source_counts(&cfg, &filter);
        if let Ok(mut d) = engine.ctx.dns.write() {
            *d = new_dns;
        }
        if let Ok(mut r) = engine.ctx.rules.write() {
            *r = rules;
        }
        if let Ok(mut st) = engine.ctx.strategy.write() {
            *st = strategy;
        }
        // 运行配置/节点/选中线路一并热更：sniff、无节点策略、节点参数修改
        // 都走热重载路径，只换 DNS/规则引擎会让这些改动静默失效。
        let mut mitm_route_changed = false;
        if let Ok(mut n) = engine.ctx.nodes.write() {
            mitm_route_changed = n.as_slice() != cfg.nodes.as_slice();
            // 连接参数（地址/端口/密码/UUID/传输）变了的节点，旧健康记录作废：
            // 否则新配置从没测过，却继承旧端口的「健康」结论。
            for old in n.iter() {
                let changed = cfg
                    .nodes
                    .iter()
                    .find(|x| x.name == old.name)
                    .map(|x| serde_json::to_string(old).ok() != serde_json::to_string(x).ok())
                    .unwrap_or(true);
                if changed {
                    engine.ctx.health.forget(&old.name);
                }
            }
            *n = Arc::new(cfg.nodes.clone());
        }
        if let Ok(mut s) = engine.ctx.selected.write() {
            mitm_route_changed |= *s != cfg.selected;
            *s = cfg.selected.clone();
        }
        if mitm_route_changed {
            engine
                .ctx
                .mitm_route_generation
                .fetch_add(1, Ordering::Relaxed);
        }
        // MITM 规则变化时让旧 HTTP 长连接完成已接收的请求，再按协议退场。
        engine.ctx.replace_mitm(new_mitm);
        if let Ok(mut c) = engine.ctx.cfg.write() {
            *c = cfg;
        }
        // 配置、节点和脚本表全部发布完才唤醒调度器：先 wake 会让 cron 在
        // 旧空表上重新挂起，空表热加载后的第一条定时脚本要等下一轮才发现。
        crate::cron::wake_scheduler();
        // 规则/策略/节点选择/过滤输入实际变化时，现有 UDP 五元组下一包才需要
        // 按新规则重判；代次已在发布新快照前推进（见上方 decision 锁内）。
        // 只有本次提交真正成功后才推进“已加载”指纹；失败/回滚不会走到这里。
        LAST_UDP_ROUTE_STAMP.store(candidate_udp_route_stamp, Ordering::Relaxed);
        // 本次 JSON 已包含的选择增量无需再保留；晚于它的仍留给下一次旧快照重放。
        SELECTION_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, (revision, _)| *revision > json_selection_revision);
        if let Ok(mut last) = LAST_RELOAD.lock() {
            *last = Some((digest, std::time::Instant::now(), session));
        }
        logging::info("core", "配置热重载完成，TUN 保持运行");
        1
    }));
    result.unwrap_or(0)
}

/// 脚本参数运行期热更新：只替换 `$argument` 注入值，不重编译脚本，
/// 也不替换 MITM 引擎；已进入执行队列的脚本持有自己的参数快照。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeSetScriptArguments<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload_json: JString<'local>,
) -> jboolean {
    let result = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Some(json) = read_string(&mut env, &payload_json) else {
            return false;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) else {
            logging::warn("script", "参数热更新 JSON 解析失败");
            return false;
        };
        let Some(key) = v.get("key").and_then(|x| x.as_str()) else {
            return false;
        };
        let Some(values) = v.get("values").and_then(|x| x.as_object()) else {
            return false;
        };
        let map: std::collections::HashMap<String, String> = values
            .iter()
            .filter_map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(engine) = guard.as_ref() else {
            return false;
        };
        let mitm = engine.ctx.mitm();
        mitm.engine.scripts.set_argument_values(key, map);
        // 参数热改成功后必须让 2 秒去重失效：否则「提交 A → 热改 B →
        // 立即重放 A」会命中上一次 A 的去重记录直接返回成功，B 继续生效。
        invalidate_reload_dedupe();
        // 参数更新可能刚启用/改写定时脚本；空任务表的调度器正挂起等信号，
        // 这里必须主动唤醒它重算时间表，否则第一个定时脚本永远不会被调度。
        crate::cron::wake_scheduler();
        logging::info("script", format!("脚本参数已热更新: {}", key));
        true
    }));
    match result {
        Ok(true) => 1,
        _ => 0,
    }
}

/// network-changed / generic 手动触发：与 cron 共用同一套串行执行设施。
/// network-changed 由壳层在网络稳定后调用；这里再做 4 秒去抖兜底。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeTriggerScripts<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    kind: JString<'local>,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| -> String {
        let Some(kind) = read_string(&mut env, &kind) else {
            return "{\"started\":-1,\"queued\":0}".into();
        };
        let debounce = if kind.eq_ignore_ascii_case("network-changed") {
            4
        } else {
            1
        };
        let guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(engine) = guard.as_ref() else {
            return "{\"started\":-1,\"queued\":0}".into();
        };
        // JNI 可能从 Android ConnectivityManager 回调线程进入，那里没有
        // Tokio 运行时上下文；直接 tokio::spawn 会 panic「no reactor running」。
        // 显式进入内核自己的 Handle，脚本任务仍落在随 VPN 生命周期存活的 runtime 上。
        let handle = engine.rt.handle().clone();
        let _enter = handle.enter();
        let (started, queued) =
            cron::trigger_scripts(&kind, &engine.ctx.mitm, &engine.ctx.shutdown, debounce);
        logging::info(
            "cron",
            format!("触发 {}：启动 {} 条脚本，排队 {} 条", kind, started, queued),
        );
        format!("{{\"started\":{},\"queued\":{}}}", started, queued)
    }));
    to_jstring(
        &mut env,
        result.unwrap_or_else(|_| "{\"started\":-1,\"queued\":0}".into()),
    )
}

/// 规则测试：与运行时完全同一套判定（含模块合并规则、CN 直连、模式覆盖、
/// 无节点策略），由内核算出结果，避免 Kotlin 侧另写一套匹配逻辑产生偏差。
struct RuleTransportResult {
    label: String,
    node: String,
    chain: Vec<String>,
    note: String,
}

fn node_udp_supported(cfg: &Config, name: &str) -> Option<bool> {
    cfg.nodes
        .iter()
        .find(|n| n.name == name)
        .map(|n| n.udp_supported())
}

/// 规则测试按传输层分别展开；TCP 的结果不会替 UDP 背书。
fn resolve_rule_transport(
    action: &Action,
    transport: strategy::Transport,
    cfg: &Config,
    strategy: &strategy::StrategySet,
    health: &strategy::HealthRegistry,
    rules: &RuleEngine,
) -> RuleTransportResult {
    let mut action = action.clone();
    let mut chain: Vec<String> = Vec::new();
    let mut note = String::new();
    if let Action::Group(name) = &action {
        match strategy.resolve_group(name, transport, health) {
            Ok(r) => {
                chain = r.chain.clone();
                note = format!("策略组解析：{} → {}", r.chain.join(" → "), r.node);
                action = Action::Node(r.node);
            }
            Err(e) => {
                chain = e.chain.clone();
                let policy = e.policy.chosen(cfg.block_when_no_node);
                let final_label = match policy {
                    strategy::NoNodePolicy::Direct => "DIRECT",
                    _ => "BLOCK",
                };
                note = format!(
                    "策略组解析失败：{}（链：{}）；无可用节点 → {}",
                    e.message,
                    if e.chain.is_empty() {
                        "无".to_string()
                    } else {
                        e.chain.join(" → ")
                    },
                    final_label
                );
                action = match policy {
                    strategy::NoNodePolicy::Direct => Action::Direct,
                    _ => Action::Block,
                };
            }
        }
    }
    if let Action::Missing(name) = &action {
        note = format!(
            "引用失效：{} 不存在；运行时不回落到当前选中节点，按 BLOCK 处理",
            name
        );
        chain.push(format!("MISSING:{}", name));
        action = Action::Block;
    }
    if matches!(action, Action::Proxy) {
        let selected = cfg
            .selected
            .as_ref()
            .and_then(|id| cfg.nodes.iter().find(|n| n.node_id == *id || n.name == *id))
            .map(|n| n.name.clone())
            .or_else(|| cfg.nodes.first().map(|n| n.name.clone()));
        match selected {
            Some(node) => {
                if transport == strategy::Transport::Udp
                    && node_udp_supported(cfg, &node) == Some(false)
                {
                    let kind = cfg
                        .nodes
                        .iter()
                        .find(|n| n.name == node)
                        .map(|n| n.kind.as_str())
                        .unwrap_or("unknown");
                    note = format!("节点 {}（{}）不支持 UDP，UDP 流量不会发给它", node, kind);
                    return RuleTransportResult {
                        label: "UDP_UNSUPPORTED".to_string(),
                        node,
                        chain: vec![],
                        note,
                    };
                }
                action = Action::Node(node);
            }
            None => {
                action = if cfg.block_when_no_node {
                    Action::Block
                } else {
                    Action::Direct
                };
                note = if cfg.block_when_no_node {
                    "没有可用节点，按无节点策略拦截".to_string()
                } else {
                    "没有可用节点，回落直连".to_string()
                };
            }
        }
    }
    if let Action::Node(node) = &action {
        if transport == strategy::Transport::Udp && node_udp_supported(cfg, node) == Some(false) {
            let kind = cfg
                .nodes
                .iter()
                .find(|n| n.name == *node)
                .map(|n| n.kind.as_str())
                .unwrap_or("unknown");
            return RuleTransportResult {
                label: "UDP_UNSUPPORTED".to_string(),
                node: node.clone(),
                chain,
                note: format!("节点 {}（{}）不支持 UDP，UDP 流量不会发给它", node, kind),
            };
        }
        if chain.is_empty() {
            chain.push(node.clone());
        }
    }
    RuleTransportResult {
        label: rules.decision_label(&action),
        node: match &action {
            Action::Node(n) => n.clone(),
            Action::Direct => "DIRECT".to_string(),
            Action::Block => "BLOCK".to_string(),
            Action::Proxy => cfg.selected.clone().unwrap_or_default(),
            Action::Group(n) => format!("GROUP:{}", n),
            Action::Missing(n) => format!("MISSING:{}", n),
        },
        chain,
        note,
    }
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeTestRule<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    input: JString<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let (Some(cfg_text), Some(raw_input)) =
            (read_string(&mut env, &config_json), read_string(&mut env, &input))
        else {
            return r#"{"action":"错误","detail":"读取参数失败"}"#.to_string();
        };
        let cfg: Config = match config::parse_lenient(&cfg_text) {
            Ok(c) => c,
            Err(e) => {
                return serde_json::json!({"action": "错误", "detail": format!("配置解析失败: {}", e)}).to_string();
            }
        };
        let input = raw_input.trim().to_ascii_lowercase();
        if input.is_empty() {
            return r#"{"action":"错误","detail":"输入为空"}"#.to_string();
        }
        let rules = RuleEngine::from_config(&cfg);
        let strategy = strategy::StrategySet::from_config(&cfg);
        let health = strategy::HealthRegistry::new();
        let (domain, ip, ip_known) = match input.parse::<std::net::IpAddr>() {
            Ok(ip) => (None, ip, true),
            Err(_) => (
                Some(input.as_str()),
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                false,
            ),
        };
        let filter = build_filter(&cfg);
        let decide = |kind| {
            let input = engine::MatchInput {
                domain,
                ip,
                port: 0,
                source_port: None,
                kind,
                uid: None,
            };
            let decision = rules.decide_connection(&cfg.mode, &input, false, None);
            engine::connection_filter_overlay_for_mode(
                &cfg.mode,
                decision,
                domain,
                &filter,
                false,
            )
        };
        let (tcp_action, mut detail, _, _) = decide(ConnKind::Tcp);
        let (udp_action, _, _, _) = decide(ConnKind::Udp);
        let rule_action = rules.decision_label(&tcp_action);
        let tcp = resolve_rule_transport(
            &tcp_action,
            strategy::Transport::Tcp,
            &cfg,
            &strategy,
            &health,
            &rules,
        );
        let udp = resolve_rule_transport(
            &udp_action,
            strategy::Transport::Udp,
            &cfg,
            &strategy,
            &health,
            &rules,
        );
        if !tcp.note.is_empty() {
            detail.push_str(&format!("\nTCP：{}", tcp.note));
        }
        if !udp.note.is_empty() {
            detail.push_str(&format!("\nUDP：{}", udp.note));
        }
        let mut issues: Vec<String> = Vec::new();
        // 测试入口只拿域名/IP，没有真实端口、UID、进程和运行中的健康表。
        // 不能把这些条件当成「已判定」，否则会把模拟结果误显示成实际使用。
        if rules.has_port_rules() {
            issues.push("测试未提供目的端口（按 0 判定），PORT/DST-PORT 规则未参与判定".into());
        }
        if rules.has_uid_rules() {
            issues.push("测试未提供 UID，按应用（UID）规则未参与判定".into());
        }
        if !ip_known && rules.has_ip_rules() {
            issues.push("测试未提供目标 IP；IP-CIDR/GEOIP 条件待判定，未参与匹配".into());
        }
        if !cfg.nodes.is_empty() {
            issues.push("测试使用空节点健康表，运行中的节点回退/熔断结果未参与判定".into());
        }
        issues.extend(
            strategy
                .issues()
                .iter()
                .filter(|i| {
                    i.group.is_empty()
                        || tcp.chain.iter().any(|c| c == &i.group)
                        || udp.chain.iter().any(|c| c == &i.group)
                })
                .map(|i| format!("{}：{}", if i.group.is_empty() { "全局" } else { i.group.as_str() }, i.message)),
        );
        serde_json::json!({
            "source": "kernel",
            "order": "预匹配拦截 → 普通规则 → 国内／局域网直连 → FINAL；连接过滤使用同一份 DNS 规则",
            "action": tcp.label,
            "ruleAction": rule_action,
            "detail": detail,
            "node": tcp.node,
            "simulated": true,
            "ipKnown": ip_known,
            "nodeLabel": "模拟出口",
            "chain": tcp.chain,
            "tcpAction": tcp.label,
            "tcpNote": tcp.note,
            "udpAction": udp.label,
            "udpNode": udp.node,
            "udpChain": udp.chain,
            "udpNote": udp.note,
            "issues": issues
        })
        .to_string()
    }))
    .unwrap_or_else(|_| r#"{"action":"错误","detail":"内部错误"}"#.to_string());
    to_jstring(&mut env, json)
}

/// 导出 MITM CA 证书（未连接也可用）：生成/加载 ca_file，
/// 在 out_dir 写 namu-ca.pem 与 namu-ca.crt（DER，供系统安装意图使用）。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeMitmExportCa<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    ca_file: JString<'local>,
    out_dir: JString<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let (Some(ca_path), Some(out)) = (
            read_string(&mut env, &ca_file),
            read_string(&mut env, &out_dir),
        ) else {
            return r#"{"ok":false,"error":"读取参数失败"}"#.to_string();
        };
        match mitm::ca::export_ca(&ca_path, &out) {
            Ok((pem, der, name)) => {
                serde_json::json!({"ok": true, "pem": pem, "der": der, "system_name": name})
                    .to_string()
            }
            Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
        }
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"内部错误"}"#.to_string());
    to_jstring(&mut env, json)
}

/// 返回 null 表示语法通过；否则返回错误文本。只编译，不执行脚本。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeValidateScript<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    source: JString<'local>,
) -> jstring {
    let src: String = match env.get_string(&source) {
        Ok(value) => value.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    match catch_unwind(AssertUnwindSafe(|| crate::script::validate_source(&src))) {
        Ok(Ok(())) => std::ptr::null_mut(),
        Ok(Err(message)) => env
            .new_string(message)
            .map(|value| value.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(_) => env
            .new_string("脚本校验内部异常")
            .map(|value| value.into_raw())
            .unwrap_or(std::ptr::null_mut()),
    }
}

/// 已确认的证书绑定通道（`host|ip`），壳层定期落盘并在下次启动时通过
/// `mitm.pinned_channels` 回传：证书绑定是 App 的稳定属性，不该每次冷启
/// 都让用户先撞两次「请检查网络」再自己恢复。
#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeMitmPinned<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let list = ENGINE
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|e| e.ctx.mitm().engine.pinned_snapshot()))
        .unwrap_or_default();
    let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string());
    match env.new_string(json) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeStackFailed<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        if netstack::STACK_FAILED.load(Ordering::Relaxed)
            && !ENGINE
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map_or(true, |e| e.shutdown.load(Ordering::Relaxed))
        {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_namu_dns_NativeCore_nativeVersion<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    to_jstring(&mut env, "1.4.1".into())
}

/// 给发布产物做独立校验用：即使 JNI 入口被裁剪，`llvm-strings` 仍能在
/// libnanmen_core.so 里读到 `nanmen_core-1.20.25`，不必只信清单文件。
#[no_mangle]
pub static NAMU_CORE_VERSION: [u8; 17] = *b"nanmen_core-1.4.1";

#[cfg(test)]
mod rule_test_transport_tests {
    use super::*;

    #[test]
    fn rule_test_reports_udp_unsupported_without_claiming_tcp_node() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "nodes":[{"name":"仅TCP","type":"trojan","udp":false}],
                "proxy_groups":[{
                    "name":"分组","type":"fallback","members":["仅TCP"],
                    "no_node_action":"block"
                }]
            }"#,
        )
        .unwrap();
        let rules = RuleEngine::from_config(&cfg);
        let strategy = strategy::StrategySet::from_config(&cfg);
        let health = strategy::HealthRegistry::new();
        let action = Action::Group("分组".to_string());
        let tcp = resolve_rule_transport(
            &action,
            strategy::Transport::Tcp,
            &cfg,
            &strategy,
            &health,
            &rules,
        );
        let udp = resolve_rule_transport(
            &action,
            strategy::Transport::Udp,
            &cfg,
            &strategy,
            &health,
            &rules,
        );
        assert_eq!(tcp.label, "仅TCP");
        assert!(tcp.chain.contains(&"仅TCP".to_string()));
        assert_eq!(udp.label, "BLOCK");
        assert!(udp.note.contains("不支持 UDP"));
    }

    #[test]
    fn udp_route_change_uses_loaded_baseline_not_current_config() {
        let loaded_cfg = Config::default();
        let loaded = udp_route_stamp(&loaded_cfg);
        // 同一份磁盘文件被原地改成路由变化后，候选指纹必须不同于“上次已加载”。
        let mut candidate = loaded_cfg.clone();
        candidate.final_policy = "direct".to_string();
        assert!(udp_route_stamp_changed(loaded, &candidate));
        // 只改日志不切换出口。
        let mut log_only = loaded_cfg.clone();
        log_only.dns.query_log = !loaded_cfg.dns.query_log;
        assert!(!udp_route_stamp_changed(loaded, &log_only));
    }

    #[test]
    fn fake_ip_state_save_does_not_change_external_rule_stamp() {
        let dir = std::env::temp_dir().join(format!("namu-fake-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.json");
        std::fs::write(&path, b"v1").unwrap();
        let mut cfg = Config::default();
        cfg.fake_ip = true;
        cfg.fake_ip_file = Some(path.to_string_lossy().to_string());
        let loaded = external_rule_stamp(&cfg);
        // 定期落盘只改运行期映射快照，不能把路由指纹一起改掉。
        std::fs::write(&path, b"version-two-larger").unwrap();
        assert_eq!(
            loaded,
            external_rule_stamp(&cfg),
            "Fake-IP 状态文件变化不应触发 DNS 引擎重建"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn udp_route_stamp_detects_same_path_geo_db_content_change() {
        let dir = std::env::temp_dir().join(format!("namu-geo-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let geo = dir.join("geoip.db");
        std::fs::write(&geo, b"geo-v1").unwrap();
        let mut cfg = Config::default();
        cfg.geoip_db_file = Some(geo.to_string_lossy().to_string());
        let loaded = udp_route_stamp(&cfg);
        // 同路径原地覆写：即使 size/mtime 未变，内容指纹也必须让候选不同。
        std::fs::write(&geo, b"geo-v2").unwrap();
        assert!(udp_route_stamp_changed(loaded, &cfg));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn udp_route_stamp_ignores_query_log_but_sees_route_changes() {
        let mut a = Config::default();
        a.dns.query_log = false;
        let mut b = a.clone();
        b.dns.query_log = true;
        assert_eq!(udp_route_stamp(&a), udp_route_stamp(&b));

        b.final_policy = "direct".to_string();
        assert_ne!(udp_route_stamp(&a), udp_route_stamp(&b));
    }
}
