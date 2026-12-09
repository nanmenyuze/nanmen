//! MITM 去广告：SNI 命中列表的 TLS 连接在本地终止，按 URL 规则拒绝广告请求、
//! 改写响应体，其余请求经现有直连/代理出站重新加密转发。
//!
//! 兜底策略（不断网优先）：
//! - 本地 TLS 握手失败（cert pinning / 只支持 h2）→ 域名临时放行，App 重试走透明转发；
//! - 响应体超过改写上限 / br 等无法解码 → 原样透传；
//! - 上游连接失败 → 回 502，只影响这一条请求。

pub mod ca;
pub mod grpc;
pub mod h2;
pub mod host_stats;
pub mod http1;
pub mod jq;
pub mod loon;
pub mod pool;
pub mod rewrite;
pub mod ws;

pub use crate::script::{
    ScriptBatchResult, ScriptMessage, ScriptPhase, ScriptPoolHealth, ScriptWorkerPool,
};
pub use loon::{LoonAction, LoonPhase, LoonRule};
pub use rewrite::{MitmConfig, MitmEngine, MitmRuleConf, RewriteAction, RewriteRule};

use crate::config::Target;
use crate::logging;
use crate::netstack::{Ctx, MitmRoute};
use crate::outbound;
use ca::MitmCa;
use http1::{Buffered, Framing, Headers, RequestHead, TINY_GIF};
use loon::{BodyOp, HeaderOp, MockSpec, RejectKind};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// 同时参与 h2 正文改写的内存预算。
///
/// 一条响应在改写期间至少同时持有「原始字节 + 解压结果 + 改写结果」三份，
/// 因此每条流按 `body_limit * 3` 预留；总量只允许 2 条流并发改写，
/// 其余流在额度不足时直接原样流式转发，避免多流叠加把 PSS 推高。
pub const REWRITE_BUFFER_COPIES: usize = 3;
pub const MAX_CONCURRENT_REWRITE_STREAMS: usize = 2;
/// 脚本配额排队的额外余量：在单脚本超时之上再等这么久才判排队失败。
const SCRIPT_SLOT_QUEUE_GRACE_MS: u64 = 250;
/// 正文直通硬上限：超过 8 MiB 的响应绝不进改写缓冲，哪怕 body_limit 配得更大。
/// 2 MiB 旧值会把 B 站 splash/皮肤这类正常偏大的包整条直通漏广告；提到 8 MiB
/// 后大部分超限直通消失。内存由 rewrite_permit 限流（2 条并发 × body_limit×3
/// ≈ 48 MiB 虚拟口径，惰性零页物理随真实流量增长），可控。
pub const BODY_PASSTHROUGH_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyBypass {
    NonText,
    TooLarge,
    /// 事件流（SSE 等）：逐条推送的长连接，缓冲到结束等于扣住首条消息。
    EventStream,
    /// 206 分段响应：正文必须与 Content-Range 一致，不能进改写。
    PartialContent,
}

/// 逐条推送/长连接媒体类型：这类正文必须边收边转，缓冲到结束等于扣住首条消息。
/// H1 与 H2 共用同一判断，避免只在一边补类型（NDJSON 曾经只在 H2 被识别）。
/// RFC 9110：204/205/304 一律不得携带正文（H1 与 H2 共用同一判定，
/// 避免两种协议一边清长度一边照发）。
pub(crate) fn h1_bodyless(status: u16) -> bool {
    matches!(status, 204 | 205 | 304)
}

/// 脚本覆盖的最终响应状态只接受 200..=599。1xx 是中间响应，不能当作
/// 最终响应带正文发送（H1 会发出带正文的 103，H2 直接 PROTOCOL_ERROR）。
pub(crate) fn script_final_status(status: u16) -> Option<u16> {
    (200..=599).contains(&status).then_some(status)
}

/// 无正文响应不能继续携带描述旧正文的摘要/校验头。
pub(crate) fn strip_body_digest_headers(headers: &mut Headers) {
    for name in ["content-digest", "digest", "content-md5"] {
        http1::remove_header(headers, name);
    }
}

fn is_digest_trailer_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-digest")
        || name.eq_ignore_ascii_case("digest")
        || name.eq_ignore_ascii_case("content-md5")
}

/// 尾字段保留时，Trailer 声明也必须只列实际发得出来的字段；
/// 转成定长响应时由调用方直接删除整条 Trailer。
fn sync_trailer_header(headers: &mut Headers, trailers: &[(String, String)]) {
    if http1::get_header(headers, "trailer").is_none() {
        return;
    }
    if trailers.is_empty() {
        http1::remove_header(headers, "Trailer");
        return;
    }
    let names = trailers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    http1::set_header(headers, "Trailer", &names);
}

pub fn is_streaming_content_type(ctype: &str) -> bool {
    let ctype = ctype.trim().to_ascii_lowercase();
    ctype.contains("text/event-stream")
        || ctype.starts_with("multipart/")
        || ctype.contains("application/x-ndjson")
        || ctype.contains("application/ndjson")
        || ctype.contains("application/jsonl")
        || ctype.contains("application/json-seq")
        || ctype.contains("application/stream+json")
}

/// 大响应提前直通判定（纯函数，便于单测）。
/// 只有本来会命中正文规则时才调用；`binary_response_scripts` 存在时允许二进制
/// 正文进入脚本路径，否则 video/audio/octet-stream 等直接透传。
pub fn body_bypass_reason(
    text_like: bool,
    binary_response_scripts: bool,
    content_length: Option<usize>,
    body_limit: usize,
) -> Option<BodyBypass> {
    if let Some(n) = content_length {
        if n > BODY_PASSTHROUGH_LIMIT.min(body_limit) {
            return Some(BodyBypass::TooLarge);
        }
    }
    if !text_like && !binary_response_scripts {
        return Some(BodyBypass::NonText);
    }
    None
}

/// Run the shared response transforms without copying the body on a no-op path.
fn rewrite_response_body(
    mut body: Vec<u8>,
    surge: &[&RewriteRule],
    loon: &[BodyOp],
    limit: usize,
) -> Option<(Vec<u8>, bool)> {
    let mut changed = false;
    if !surge.is_empty() {
        (body, changed) = rewrite::apply_body_rules_limited(&body, surge, limit)?;
    }
    if !loon.is_empty() {
        let ops: Vec<&BodyOp> = loon.iter().collect();
        let (out, loon_changed) = loon::apply_body_ops(&body, &ops, limit)?;
        body = out;
        changed |= loon_changed;
    }
    Some((body, changed))
}

/// 单条 MITM 连接的观测计数：请求数 / 无规则命中数 / 已记录过诊断的路径。
/// h2 与 h1 共用同一份，连接结束时汇总一条日志，避免逐请求刷屏。
#[derive(Default)]
pub struct ConnTrace {
    pub reqs: AtomicU64,
    pub no_rule: AtomicU64,
    /// 已留痕的请求路径（上限 8 条）。旧实现只有一个 bool，只能记连接里的第一条
    /// 未改写请求，同连接后续接口全部静默；按路径去重才能既覆盖不同接口又不刷屏。
    pub noted_paths: std::sync::Mutex<Vec<String>>,
}

impl ConnTrace {
    /// 该路径第一次出现时返回 true；超过上限或重复路径返回 false。
    pub fn note_path(&self, path: &str) -> bool {
        let mut paths = self.noted_paths.lock().unwrap_or_else(|p| p.into_inner());
        if paths.iter().any(|p| p == path) {
            return false;
        }
        if paths.len() >= 8 {
            return false;
        }
        paths.push(path.to_string());
        true
    }
}

pub struct RewriteBudget {
    total: usize,
    used: AtomicUsize,
    available: tokio::sync::Notify,
}

impl RewriteBudget {
    pub fn new(total: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            used: AtomicUsize::new(0),
            available: tokio::sync::Notify::new(),
        })
    }

    pub async fn acquire_within(
        self: &Arc<Self>,
        amount: usize,
        wait: Duration,
    ) -> Option<RewritePermit> {
        if amount == 0 || amount > self.total {
            return None;
        }
        tokio::time::timeout(wait, async {
            loop {
                let available = self.available.notified();
                if let Some(permit) = self.try_acquire(amount) {
                    return permit;
                }
                available.await;
            }
        })
        .await
        .ok()
    }

    pub fn try_acquire(self: &Arc<Self>, amount: usize) -> Option<RewritePermit> {
        if amount == 0 || amount > self.total {
            return None;
        }
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let next = used.checked_add(amount)?;
            if next > self.total {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Some(RewritePermit {
                        budget: self.clone(),
                        amount,
                    })
                }
                Err(current) => used = current,
            }
        }
    }
}

pub struct RewritePermit {
    budget: Arc<RewriteBudget>,
    amount: usize,
}

impl Drop for RewritePermit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.amount, Ordering::Relaxed);
        self.budget.available.notify_waiters();
    }
}

pub struct MitmState {
    pub engine: Arc<MitmEngine>,
    pub ca: Option<Arc<MitmCa>>,
    ca_fingerprint: Option<[u8; 32]>,
    pub rewrite_budget: Arc<RewriteBudget>,
    /// 限制并发脚本数：拿不到许可时排队等待（有上限），不跳过脚本。
    /// 并发是内部实现细节，不能改变模块应得的改写结果。
    pub script_slots: Arc<tokio::sync::Semaphore>,
    /// WebSocket 帧改写独立并发闸，不与 h2 短正文改写共享预算。
    pub ws_slots: Arc<tokio::sync::Semaphore>,
    /// 专用脚本工作线程池；每个线程独立持有 QuickJS Runtime。
    pub script_pool: Arc<ScriptWorkerPool>,
    /// 上游连接池：灰度开关关闭时所有 acquire 都 miss，不改变原路径。
    pub pool: Arc<pool::MitmPool>,
}

/// 响应头脚本的执行结果。中止必须与「未命中/未改动」区分开：
/// 前者要求调用方立即关闭 h1 连接或 reset h2 流，不能先把响应头写出去。
enum HeaderScriptOutcome {
    Unchanged,
    Status(u16),
    Aborted,
}

impl HeaderScriptOutcome {
    fn status(&self) -> Option<u16> {
        match self {
            Self::Status(s) => Some(*s),
            _ => None,
        }
    }

    fn aborted(&self) -> bool {
        matches!(self, Self::Aborted)
    }
}

impl MitmState {
    pub fn ca_unavailable(&self) -> bool {
        self.engine.enabled && !self.engine.hosts.is_empty() && self.ca.is_none()
    }

    pub fn can_reuse(&self, cfg: &MitmConfig, previous: &MitmConfig) -> bool {
        !self.ca_unavailable()
            && (self.ca.is_none()
                || (self.ca_fingerprint.is_some()
                    && self.ca_fingerprint == ca::fingerprint_from_pem_file(&cfg.ca_file).ok()))
            && serde_json::to_value(cfg).expect("MITM configuration is serializable")
                == serde_json::to_value(previous).expect("MITM configuration is serializable")
    }

    /// 复用 MITM 实例时，把本次配置里的脚本参数同步进旧实例。
    /// `can_reuse` 只证明静态配置相同；运行期覆盖可能被 `nativeSetScriptArguments`
    /// 单独热改过，不能让它盖过本次完整配置提交的参数。
    pub fn sync_script_arguments(&self, cfg: &MitmConfig) {
        let mut overrides = std::collections::HashMap::new();
        for s in &cfg.scripts {
            if s.argument_values.is_empty() {
                continue;
            }
            let name = if s.name.trim().is_empty() {
                s.pattern.trim()
            } else {
                s.name.trim()
            };
            let key = if s.id.trim().is_empty() {
                format!(
                    "{}|{}|{}",
                    s.phase.trim().to_ascii_lowercase(),
                    s.pattern.trim(),
                    name
                )
            } else {
                s.id.trim().to_string()
            };
            overrides.insert(key, s.argument_values.clone());
        }
        self.engine.scripts.replace_argument_overrides(overrides);
    }

    pub fn build(cfg: &MitmConfig) -> Self {
        Self::build_with_stats(cfg, None)
    }

    pub fn build_with_stats(cfg: &MitmConfig, stats: Option<Arc<crate::stats::Stats>>) -> Self {
        let mut engine_built = MitmEngine::from_config(cfg);
        engine_built.stats = stats.clone();
        let engine = Arc::new(engine_built);
        let ca = if cfg.enabled && !cfg.ca_file.trim().is_empty() && !engine.hosts.is_empty() {
            match MitmCa::load_or_generate(&cfg.ca_file) {
                Ok(c) => {
                    logging::info(
                        "mitm",
                        format!(
                            "MITM 就绪：{} 个域名模式（规则驱动收敛，剔除 {} 个无规则域名{}），{} 条 Surge 改写规则，{} 条 Loon 重写（Loon 不支持 {} 条，脚本不支持 {} 条，跳过 {} 条非法规则）",
                            engine.hosts.count(),
                            engine.scope_dropped.len(),
                            if engine.scope_dropped.is_empty() {
                                String::new()
                            } else {
                                format!("：{}", engine.scope_dropped.join("、"))
                            },
                            engine.rules.len(),
                            engine.loon_rules.len(),
                            engine.loon_unsupported.len(),
                            engine.scripts.unsupported.len(),
                            engine.skipped_rules
                        ),
                    );
                    // 收敛是否真的生效，必须能一眼看出来：全局规则会让收敛整体让位。
                    logging::info(
                        "mitm",
                        format!(
                            "MITM 作用域：{} 条规则参与推导，{} 个域名提示{}",
                            engine.scope_rules,
                            engine.rule_host_patterns.len(),
                            if engine.scope_global {
                                "（存在无法定位域名的规则，本次不做收敛）"
                            } else if engine.scope_dropped.is_empty() {
                                "（无可剔除域名）"
                            } else {
                                ""
                            }
                        ),
                    );
                    let c = Arc::new(c);
                    if let Some(st) = stats.clone() {
                        c.set_stats(st);
                    }
                    Some(c)
                }
                Err(e) => {
                    logging::warn("mitm", format!("CA 加载/生成失败，MITM 不生效: {}", e));
                    None
                }
            }
        } else {
            None
        };
        let rewrite_budget = RewriteBudget::new(
            engine
                .body_limit
                .saturating_mul(REWRITE_BUFFER_COPIES)
                .saturating_mul(MAX_CONCURRENT_REWRITE_STREAMS),
        );
        let script_workers = if engine.scripts.rules.is_empty() {
            0
        } else {
            4
        };
        let ca_fingerprint = ca.as_ref().map(|c| c.fingerprint());
        Self {
            engine,
            ca,
            ca_fingerprint,
            rewrite_budget,
            script_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            ws_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            script_pool: Arc::new(ScriptWorkerPool::new(script_workers)),
            // 空闲回收任务不在这里挂：MitmState 可能在无 tokio 上下文的同步路径构造，
            // Handle::try_current() 拿不到运行时，池超期也不会关连接。改由
            // nativeStart 在 VPN 运行时里挂（随 shutdown 退出）。
            pool: Arc::new(pool::MitmPool::new(
                cfg.pool_enabled,
                cfg.pool_idle_secs,
                stats,
            )),
        }
    }

    pub fn active(&self) -> bool {
        self.engine.enabled && self.ca.is_some()
    }

    /// 定时/事件触发脚本：只执行指定规则，不走 URL `hits`，避免把其它
    /// `.*` 脚本在同一时刻重复跑一遍。阻塞调用，调度器放在 spawn_blocking 中。
    pub fn run_trigger_rule(&self, rule: &crate::script::CompiledScriptRule) -> Vec<String> {
        self.run_trigger_rule_checked(rule, None)
    }

    pub fn run_trigger_rule_checked(
        &self,
        rule: &crate::script::CompiledScriptRule,
        validate: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Vec<String> {
        let mut msg = crate::script::ScriptMessage::default();
        msg.url = format!("cron://{}", rule.name);
        msg.method = "CRON".to_string();
        let opts = crate::script::ScriptOptions {
            request_context: None,
            timeout_ms: rule.timeout_ms,
            allow_private_network: false,
            arguments: rule.arguments.clone(),
            argument_types: rule.argument_types.clone(),
            argument_values: self.engine.scripts.effective_argument_values(rule),
            argument_text: rule.argument_text.clone(),
            store: Some(self.engine.scripts.store.clone()),
            script_name: rule.name.clone(),
            binary_body_mode: rule.binary_body_mode,
            environment: self.engine.environment.clone(),
            notification_file: self.engine.notification_file.clone(),
            validate,
        };
        let out = self.script_pool.run(&rule.source, rule.phase, &msg, &opts);
        let mut errors = Vec::new();
        if let Some(e) = out.error {
            errors.push(format!("{}: {}", rule.name, e));
        }
        for n in out.notifications {
            logging::info("cron", format!("{}: {}", rule.name, n));
        }
        errors
    }

    pub fn script_health(&self) -> ScriptPoolHealth {
        self.script_pool.health()
    }

    pub fn should_mitm(&self, host: &str) -> bool {
        self.active() && self.engine.should_mitm(host)
    }

    /// 带 App 归属的判定（TCP 443 有 socket 表时可精确到 UID）。
    pub fn should_mitm_uid(&self, host: &str, uid: Option<u32>) -> bool {
        self.active() && self.engine.should_mitm_uid(host, uid)
    }

    /// 归属 + 目的 IP：被 pin 的通道只放行自己那条，同域名其他地址照常解密。
    pub fn should_mitm_uid_ip(
        &self,
        host: &str,
        uid: Option<u32>,
        dst: std::net::IpAddr,
    ) -> bool {
        self.active() && self.engine.should_mitm_uid_ip(host, uid, Some(dst))
    }

    pub fn app_allows(&self, uid: Option<u32>) -> bool {
        self.engine.app_allows(uid)
    }

    /// 依次执行命中的脚本。QuickJS 固定在专用工作线程上，MITM 路径同步等待；
    /// 外层用 blocking 线程池和信号量限制并发，避免拖住 tokio worker。
    pub async fn run_scripts(
        &self,
        phase: ScriptPhase,
        url: &str,
        message: &ScriptMessage,
    ) -> ScriptBatchResult {
        self.run_scripts_with_context(phase, url, message, None, true, true)
            .await
    }

    async fn run_scripts_with_context(
        &self,
        phase: ScriptPhase,
        url: &str,
        message: &ScriptMessage,
        request: Option<ScriptMessage>,
        request_body_known: bool,
        body_known: bool,
    ) -> ScriptBatchResult {
        let request_headers = request
            .as_ref()
            .map(|request| request.headers.as_slice())
            .unwrap_or_default();
        let request_body: &[u8] = request
            .as_ref()
            .map(|request| request.body_bytes())
            .unwrap_or(&[]);
        let mut hits: Vec<_> = self
            .engine
            .scripts
            .hits_with_context(
                url,
                phase,
                message,
                request_headers,
                request_body,
                request_body_known,
                body_known,
            )
            .into_iter()
            .cloned()
            .map(|mut r| {
                r.argument_values = self.engine.scripts.effective_argument_values(&r);
                r
            })
            .collect();
        if hits.is_empty() {
            return ScriptBatchResult {
                message: message.clone(),
                ..Default::default()
            };
        }
        // Loon 语义：每阶段至多执行首条最终条件为 true 的脚本。
        // 只有模块显式打开 legacy-chain 时才沿用 2.8 的多脚本链式执行。
        hits = crate::script::select_phase_hits(hits);
        if let Some(rule) = hits.first() {
            if let Some(identity) = rule.meta.as_ref().map(|m| m.identity()) {
                if let Some(stats) = self.engine.stats.as_ref() {
                    let host = url::Url::parse(url)
                        .ok()
                        .and_then(|u| u.host_str().map(|h| h.to_string()))
                        .unwrap_or_else(|| url.to_string());
                    stats.hits.record_hit(&identity, &host, "rewrite");
                }
            }
        }
        // 配额满时排队等待，不再静默透传：内部排队/限流是实现细节，
        // 不能改变模块应得的结果。排队上限跟随本次命中的脚本超时，
        // 超时后明确失败（既不改写，也不假装成功）。
        let queue_timeout_ms = hits
            .iter()
            .map(|r| r.timeout_ms.max(50).min(crate::script::MAX_TIMEOUT_MS))
            .max()
            .unwrap_or(0)
            + SCRIPT_SLOT_QUEUE_GRACE_MS;
        let _permit = match tokio::time::timeout(
            std::time::Duration::from_millis(queue_timeout_ms),
            self.script_slots.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                self.script_pool.note_failed();
                return ScriptBatchResult {
                    message: message.clone(),
                    matched: hits.len(),
                    errors: vec!["脚本配额已关闭，本次改写未执行".into()],
                    ..Default::default()
                };
            }
            Err(_) => {
                self.script_pool.note_failed();
                return ScriptBatchResult {
                    message: message.clone(),
                    matched: hits.len(),
                    errors: vec![format!(
                        "脚本排队超时（{queue_timeout_ms}ms），本次改写未执行"
                    )],
                    ..Default::default()
                };
            }
        };
        let base = message.clone();
        let request_context = request.map(Arc::new);
        let body_limit = self.engine.body_limit;
        let store = self.engine.scripts.store.clone();
        let environment = self.engine.environment.clone();
        let notification_file = self.engine.notification_file.clone();
        let pool = self.script_pool.clone();
        // 缓存预判、正文预读和正式执行必须看到同一份参数：这里取一次快照，
        // 而不是在闭包里重新按规则读，避免热更新把两处值拆开。
        let effective_arguments: std::collections::HashMap<
            String,
            std::collections::HashMap<String, String>,
        > = hits
            .iter()
            .map(|r| {
                (
                    r.key.clone(),
                    self.engine.scripts.effective_argument_values(r),
                )
            })
            .collect();
        let base_body = base.body_bytes().to_vec();
        let result = tokio::task::spawn_blocking(move || {
            let mut out = ScriptBatchResult {
                message: base.clone(),
                ..Default::default()
            };
            let mut current = base;
            for (idx, rule) in hits.iter().enumerate() {
                out.matched += 1;
                // 单脚本输入上限：正文超过 max-size 就不交给 JS。
                // 早先只在输出后检查，脚本仍能读到完整的超限正文（用户表第 4 项）。
                let limit = rule.max_size.min(body_limit);
                if current.body_len() > limit {
                    out.errors.push(format!(
                        "{}: 输入正文 {}B 超过脚本上限 {}B，已跳过该脚本",
                        rule.name,
                        current.body_len(),
                        limit
                    ));
                    continue;
                }
                let opts = crate::script::ScriptOptions {
                    request_context: request_context.clone(),
                    timeout_ms: rule.timeout_ms,
                    allow_private_network: false,
                    arguments: rule.arguments.clone(),
                    argument_types: rule.argument_types.clone(),
                    argument_values: effective_arguments
                        .get(&rule.key)
                        .cloned()
                        .unwrap_or_default(),
                    argument_text: rule.argument_text.clone(),
                    store: Some(store.clone()),
                    script_name: rule.name.clone(),
                    binary_body_mode: rule.binary_body_mode,
                    environment: environment.clone(),
                    notification_file: notification_file.clone(),
                    validate: None,
                };
                out.entered += 1;
                let r = pool.run(&rule.source, phase, &current, &opts);
                if !r.queued {
                    out.executed += 1;
                }
                out.done_calls += r.done_calls;
                out.http_calls += r.http_calls;
                out.logs.extend(r.logs.iter().cloned());
                out.notifications.extend(r.notifications.iter().cloned());
                out.notification_items
                    .extend(r.notification_items.iter().cloned());
                out.timed_out |= r.timed_out;
                if let Some(e) = &r.error {
                    out.errors.push(format!("{}: {}", rule.name, e));
                }
                // 即使脚本报错/超时，只要它已经调用过 $done，就按首次完成结果继续。
                if r.done_calls == 0 && r.error.is_some() {
                    continue;
                }
                if r.message.body_len() > rule.max_size.min(body_limit) {
                    out.errors
                        .push(format!("{}: 输出正文超过上限，已丢弃该脚本结果", rule.name));
                    continue;
                }
                if r.message.body_bytes() != current.body_bytes() {
                    out.body_changed = true;
                }
                current = r.message;
                if r.aborted {
                    out.aborted = true;
                    out.message = current.clone();
                    out.matched = idx + 1;
                    return out;
                }
                if phase == ScriptPhase::Request && r.short_circuit_response {
                    out.short_circuit = true;
                    out.message = current.clone();
                    out.matched = idx + 1;
                    return out;
                }
                out.message = current.clone();
            }
            out.body_changed |= out.message.body_bytes() != base_body.as_slice();
            out
        })
        .await
        .unwrap_or_else(|e| ScriptBatchResult {
            message: message.clone(),
            errors: vec![format!("脚本任务异常: {e}")],
            ..Default::default()
        });
        if !result.errors.is_empty() || result.timed_out {
            let h = self.script_health();
            logging::warn(
                "mitm.script",
                format!(
                    "脚本诊断：命中 {}，错误 {}，累计完成 {}、失败 {}、超时 {}、跳过 {}",
                    result.matched,
                    result.errors.len(),
                    h.completed,
                    h.failed,
                    h.timed_out,
                    h.skipped
                ),
            );
        }
        result
    }

    /// 无正文可用（304 / 204 / 二进制 / 超限 / 流式未收齐）时只跑「只改头」脚本：
    /// 依赖正文的脚本被 `body_known=false` 过滤掉，正文原样由调用方转发。
    /// 返回脚本给出的合法状态码；头已原地应用。直通/二进制分支必须一并应用它，
    /// 否则会出现「头改了、状态码还是源站的」这种半套结果。
    async fn run_response_header_scripts(
        &self,
        url: &str,
        method: &str,
        status: u16,
        headers: &mut Headers,
        req: &RequestHead,
        request_body: Option<&[u8]>,
    ) -> HeaderScriptOutcome {
        let msg_in = response_script_message(url, method, status, headers, &[]);
        let request = request_script_message(url, req, request_body.unwrap_or_default());
        let body_known = request_body.is_some();
        let batch = self
            .run_scripts_with_context(
                ScriptPhase::Response,
                url,
                &msg_in,
                Some(request),
                body_known,
                false,
            )
            .await;
        if !batch.errors.is_empty() {
            logging::warn(
                "mitm",
                format!(
                    "响应头脚本 {} 条，问题: {}",
                    batch.matched,
                    batch.errors.join("; ")
                ),
            );
        }
        if batch.aborted {
            return HeaderScriptOutcome::Aborted;
        }
        if batch.matched == 0 {
            return HeaderScriptOutcome::Unchanged;
        }
        *headers = merge_script_headers(headers, &batch.message.headers);
        // 1xx 不进最终响应（h1/h2 组帧都不接受），其余合法码交给调用方应用。
        if let Some(status) = script_final_status(batch.message.status) {
            HeaderScriptOutcome::Status(status)
        } else {
            HeaderScriptOutcome::Unchanged
        }
    }
}

#[derive(Clone, Debug)]
enum Terminal {
    Reject(RejectKind),
    Redirect { status: u16, url: String },
    Mock(MockSpec),
}

struct LoonRequestPlan<'a> {
    needs_request_body: bool,
    host: String,
    target: Target,
    terminal: Option<Terminal>,
    request_mock: Option<MockSpec>,
    request_body_ops: Vec<BodyOp>,
    response_headers: Vec<HeaderOp>,
    response_rules: Vec<(&'a LoonRule, String)>,
}

impl LoonRequestPlan<'_> {
    fn has_response_body_rules(&self) -> bool {
        self.response_rules
            .iter()
            .any(|(rule, _)| matches!(rule.action, LoonAction::ResponseBody(_)))
    }

    /// 本次请求是否可能执行「需要响应正文」的 Loon 规则（正文动作，或条件读
    /// `$response.body`）。HEAD 没有正文可读，这些规则本次执行不了，不能因此
    /// 摘掉缓存校验头把源站的 304 变成 200。
    fn response_rules_need_body_for(&self, method: &str) -> bool {
        if method.eq_ignore_ascii_case("HEAD") {
            return false;
        }
        self.response_rules.iter().any(|(rule, _)| {
            matches!(rule.action, LoonAction::ResponseBody(_))
                || rule
                    .cond
                    .as_ref()
                    .map(|c| c.needs_response_body())
                    .unwrap_or(false)
        })
    }

    /// gRPC 逐帧流式只要求「没有必须等完整正文才能求值的规则」。
    /// 只改响应头的 Loon 规则可以在发头前执行完，不应把整条流拖成整包缓冲。
    fn response_rules_allow_streaming(&self) -> bool {
        self.response_rules.iter().all(|(rule, _)| {
            matches!(rule.action, LoonAction::ResponseHeader(_))
                && !rule
                    .cond
                    .as_ref()
                    .map(|c| c.needs_response_body())
                    .unwrap_or(false)
        })
    }

    fn response_ops(
        &self,
        req: &RequestHead,
        status: u16,
        headers: &Headers,
        request_body: Option<&[u8]>,
        response_body: Option<&[u8]>,
    ) -> (Vec<&HeaderOp>, Vec<BodyOp>, bool) {
        let mut header_ops = Vec::new();
        let mut body_ops = Vec::new();
        let mut needs_body = false;
        for (rule, url) in &self.response_rules {
            if let Some(cond) = &rule.cond {
                let context = loon::LoonMatch {
                    url,
                    method: &req.method,
                    status,
                    request_headers: &req.headers,
                    response_headers: headers,
                    request_body: request_body.unwrap_or_default(),
                    response_body: response_body.unwrap_or_default(),
                    arguments: &rule.arguments,
                    ..Default::default()
                };
                match cond.matches_available(
                    &context,
                    req.body == http1::BodyKind::None || request_body.is_some(),
                    response_body.is_some(),
                ) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        needs_body |= response_body.is_none() && cond.needs_response_body();
                        continue;
                    }
                }
            }
            match &rule.action {
                LoonAction::ResponseHeader(op) => header_ops.push(op),
                LoonAction::ResponseBody(op) => body_ops.push(op.clone()),
                _ => {}
            }
        }
        header_ops.extend(self.response_headers.iter());
        (header_ops, body_ops, needs_body)
    }
}

/// 拆出 host 里自带的端口（`app.bilibili.com:443` / `[::1]:8443`）。
pub(crate) fn split_host_port(host: &str) -> (&str, Option<u16>) {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            let rest = &host[end + 1..];
            let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (&host[..end + 1], port);
        }
        return (host, None);
    }
    match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse::<u16>() {
            Ok(v) => (h, Some(v)),
            Err(_) => (host, None),
        },
        _ => (host, None),
    }
}

/// HTTP `Host` / h2 `:authority` 的目标标识：默认 443 省略端口，非默认端口显式带上。
/// URL 改写可能只改端口（443→8443→443），拨号目标与线上 authority 必须同源。
pub(crate) fn host_authority(host: &str, port: u16) -> String {
    let (bare, embedded) = split_host_port(host);
    let port = embedded.unwrap_or(port);
    if port == 443 {
        bare.to_string()
    } else {
        format!("{bare}:{port}")
    }
}

/// 规则与脚本匹配用的 URL。与 Loon / Surge / QuantumultX 的约定一致：
/// pattern 一律按「host 不带默认端口」写。
///
/// 之前是 `format!("https://{}{}", host, path)` 直接拼，只要 host 里混进
/// `:443` 这种带端口的 authority，所有按生态约定写的 pattern 全部失效，
/// 模块被迫写 `(?::\d+)?`。这里统一收口：host 自带端口先剥掉，
/// 默认端口（443/80）不回填，非默认端口保留，path 缺前导斜杠时补上。
///
/// scheme 固定 https，与老拼装完全一致；端口一律不出现。
///
/// 为什么连非默认端口也丢掉：这里 `port` 是 TUN 转发的目的端口，
/// 对 MITM 而言是路由产物（测试 harness 用的甚至是随机端口），
/// 而模块 pattern 在 Loon/Surge/QX 上全部按「host 不带端口」写。
/// 一旦把 :8443 之类写进 URL，所有既有模块会立刻全失效——实测改动
/// 后 10 条 h2 集成测试全红，就是这个原因。宁可牺牲「非默认端口可分
/// 辨」这一点点语义，也不让存量模块成批崩掉。
pub fn match_url(host: &str, _port: u16, path: &str) -> String {
    let (bare, _) = split_host_port(host);
    let path = match path {
        "" => "/".to_string(),
        p if p.starts_with('/') => p.to_string(),
        p => format!("/{p}"),
    };
    format!("https://{}{}", bare, path)
}

/// URL 字符串里是否真的写了端口。`url::Url::parse` 会把 `:443` 规范化掉，
/// 不能用 `u.port().is_some()` 判断，否则「8443 改回显式 443」会被漏掉。
fn url_has_explicit_port(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6：[::1]:443
        rest.split_once("]:")
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    } else {
        host_port
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    }
}

fn parse_rewrite_url(url: &str) -> Option<(String, String, u16, bool)> {
    let u = url::Url::parse(url).ok()?;
    let host = u.host_str()?.to_string();
    let explicit_port = url_has_explicit_port(url);
    let port = u.port_or_known_default().unwrap_or(443);
    let path = if u.query().is_some() {
        format!("{}?{}", u.path(), u.query().unwrap())
    } else {
        u.path().to_string()
    };
    Some((host, path, port, explicit_port))
}

/// D5 Rewrite↔Script disable 表：
/// - 请求阶段终止响应（reject/mock）→ 禁请求脚本 + 禁响应脚本；
/// - 请求体改写/mock → 禁请求脚本；
/// - 响应体改写 → 禁响应脚本；
/// - 仅改头 → 不禁。
pub fn script_disable_flags(
    terminal: bool,
    request_mock: bool,
    request_body_rewrite: bool,
    response_body_rewrite: bool,
) -> (bool, bool) {
    let request = terminal || request_mock || request_body_rewrite;
    let response = terminal || request_mock || response_body_rewrite;
    (request, response)
}

fn loon_request_before_preview(hits: &[&LoonRule], req: &RequestHead) -> Option<RequestHead> {
    (req.body != http1::BodyKind::None
        && hits.iter().any(|rule| {
            !matches!(
                rule.action,
                LoonAction::ResponseHeader(_) | LoonAction::ResponseBody(_)
            ) && rule
                .cond
                .as_ref()
                .is_some_and(loon::LoonCond::needs_request_body)
        }))
    .then(|| req.clone())
}

/// 只对请求阶段执行 URL/头/mock 动作；响应动作收集起来等上游响应回来再应用。
fn plan_loon_request<'a>(
    candidates: &[&'a LoonRule],
    host: &str,
    target: &Target,
    req: &mut RequestHead,
    request_body: Option<&[u8]>,
) -> LoonRequestPlan<'a> {
    let mut host_now = host.to_string();
    let mut target_now = target.clone();
    let mut url_now = match_url(&host_now, target.port, &req.path);
    let mut plan = LoonRequestPlan {
        needs_request_body: false,
        host: host_now.clone(),
        target: target_now.clone(),
        terminal: None,
        request_mock: None,
        request_body_ops: Vec::new(),
        response_headers: Vec::new(),
        response_rules: Vec::new(),
    };
    // 候选是全量 Loon 规则：URL 被 url.replace 改写后，新路径要能命中
    // 改写前根本匹配不上的规则（用户表第 14 项）。响应动作不在这里收，
    // 循环结束后按「最终出站 URL」统一筛。
    for &rule in candidates {
        if matches!(
            rule.action,
            LoonAction::ResponseHeader(_) | LoonAction::ResponseBody(_)
        ) {
            continue;
        }
        // 新版 Loon 条件可引用请求头/参数；旧规则 cond=None，行为不变。
        // URL 可能被前一条 url.replace 改写，所以每条都用当前 url 重新求值。
        if !rule.url.is_match(&url_now) {
            continue;
        }
        if let Some(cond) = &rule.cond {
            let context = loon::LoonMatch {
                url: &url_now,
                method: &req.method,
                request_headers: &req.headers,
                request_body: request_body.unwrap_or_default(),
                arguments: &rule.arguments,
                ..Default::default()
            };
            match cond.matches_available(&context, request_body.is_some(), false) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    plan.needs_request_body |= cond.needs_request_body() && request_body.is_none();
                    continue;
                }
            }
        }
        match &rule.action {
            LoonAction::UrlReplace(template) => {
                let Some(caps) = rule.url.captures(&url_now) else {
                    continue;
                };
                let new_url = loon::expand_url_template(template, &caps);
                if let Some((new_host, new_path, new_port, explicit_port)) =
                    parse_rewrite_url(&new_url)
                {
                    req.path = new_path;
                    let host_changed = !new_host.eq_ignore_ascii_case(&host_now);
                    if host_changed {
                        // 跨域改写：直连用 198.18.0.1 占位，让 outbound 按新域名解析；
                        // 代理节点直接拿域名，无需本地解析。
                        target_now = Target {
                            ip: "198.18.0.1".parse().unwrap(),
                            port: new_port,
                            domain: Some(new_host.clone()),
                        };
                        host_now = new_host;
                    } else if explicit_port && target_now.port != new_port {
                        // 只有显式写了端口才改拨号目标。URL 不写端口时 port 是
                        // TUN 路由产物（测试 harness 甚至是随机端口），按默认 443
                        // 覆盖会把请求拨到错误端口。显式 :443 才允许从 8443 改回。
                        target_now.port = new_port;
                    }
                } else if new_url.starts_with('/') {
                    req.path = new_url;
                }
                url_now = match_url(&host_now, target_now.port, &req.path);
            }
            LoonAction::Redirect { status, url } => {
                plan.terminal = Some(Terminal::Redirect {
                    status: *status,
                    url: url.clone(),
                });
                break;
            }
            LoonAction::Reject(kind) => {
                plan.terminal = Some(Terminal::Reject(kind.clone()));
                break;
            }
            LoonAction::ResponseMock(spec) => {
                plan.terminal = Some(Terminal::Mock(spec.clone()));
                break;
            }
            LoonAction::RequestMock(spec) => plan.request_mock = Some(spec.clone()),
            LoonAction::RequestHeader(op) => loon::apply_header_ops(&mut req.headers, &[op]),
            LoonAction::RequestBody(op) => plan.request_body_ops.push(op.clone()),
            LoonAction::ResponseHeader(_) | LoonAction::ResponseBody(_) => unreachable!(),
        }
    }
    // 响应规则按最终出站 URL 选：请求阶段改过 URL 后，新路径上的响应头规则
    // 必须生效，否则会出现「请求打到改写后路径，响应规则还停在旧路径」。
    refresh_response_rules(&mut plan, candidates, &url_now);
    plan.host = host_now;
    plan.target = target_now;
    plan
}

/// 按最终 URL 重建响应阶段的 Loon 规则列表（顺序与全量规则一致）。
///
/// 两个阶段都要用：Loon 改址（`plan_loon_request` 内部）和请求脚本改址
/// （脚本在计划之后执行）。脚本改址时请求阶段动作绝不能再跑一遍，
/// 只刷新这份响应候选，否则会出现「脚本改了路径、响应规则还用旧路径」。
fn refresh_response_rules<'a>(
    plan: &mut LoonRequestPlan<'a>,
    candidates: &[&'a LoonRule],
    url: &str,
) {
    plan.response_rules.clear();
    for &rule in candidates {
        if matches!(
            rule.action,
            LoonAction::ResponseHeader(_) | LoonAction::ResponseBody(_)
        ) && rule.url.is_match(url)
        {
            plan.response_rules.push((rule, url.to_string()));
        }
    }
}

/// 按最终 URL 重新筛选 Surge `[Body Rewrite]` 规则。
///
/// Loon 改址或请求脚本改址后，旧路径的替换规则不能落到新路径返回的正文上；
/// 响应正文阶段与缓存预判必须共用这一份结果，避免「预判按旧规则摘校验头、
/// 正文按新规则改写」的口径分裂。
fn surge_body_rules<'a>(engine: &'a rewrite::MitmEngine, url: &str) -> Vec<&'a RewriteRule> {
    engine
        .rules_for(url)
        .into_iter()
        .filter(|rule| rule.action == RewriteAction::Body)
        .collect()
}

fn request_script_message(url: &str, req: &RequestHead, body: &[u8]) -> ScriptMessage {
    ScriptMessage {
        url: url.to_string(),
        method: req.method.clone(),
        status: 0,
        headers: req.headers.clone(),
        body: String::from_utf8_lossy(body).into_owned(),
        body_bytes: Some(body.to_vec()),
    }
}

fn response_script_message(
    url: &str,
    method: &str,
    status: u16,
    headers: &Headers,
    body: &[u8],
) -> ScriptMessage {
    ScriptMessage {
        url: url.to_string(),
        method: method.to_string(),
        status,
        headers: headers.clone(),
        body: String::from_utf8_lossy(body).into_owned(),
        body_bytes: Some(body.to_vec()),
    }
}

/// 脚本侧的头是无序键值视图：同名多值头（典型是 Set-Cookie）会被折叠成一条。
/// 合并规则：脚本对某个名字给出的值序列与原始完全一致时保留原始全部条目；
/// 只有脚本真的替换或删除时，才按脚本的结果写回。
fn merge_script_headers(original: &Headers, scripted: &Headers) -> Headers {
    fn values_of(headers: &Headers, name: &str) -> Vec<String> {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    }
    let mut out: Headers = Vec::with_capacity(scripted.len().max(original.len()));
    let mut emitted: Vec<String> = Vec::new();
    for (name, _) in scripted {
        let lower = name.to_ascii_lowercase();
        if emitted.contains(&lower) {
            continue;
        }
        emitted.push(lower);
        let orig = values_of(original, name);
        let script = values_of(scripted, name);
        if !orig.is_empty() && orig == script {
            for (k, v) in original
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                out.push((k.clone(), v.clone()));
            }
        } else {
            for (k, v) in scripted
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                out.push((k.clone(), v.clone()));
            }
        }
    }
    out
}

/// 把脚本结果写回请求。只允许同 host 的 URL 变化；跨域脚本改写不支持，
/// 避免脚本悄悄把流量导向另一个域名而外壳看不到。
fn apply_request_script(
    req: &mut RequestHead,
    msg: &ScriptMessage,
    host: &str,
    base_url: &str,
    body_available: bool,
) -> Result<bool, String> {
    if !body_available && !msg.body_bytes().is_empty() {
        return Err("修改流式请求体的脚本需启用 requires-body".into());
    }
    let mut changed = false;
    if !msg.method.trim().is_empty() && msg.method != req.method {
        let m = msg.method.trim();
        if !m
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("脚本返回非法 method: {m}"));
        }
        req.method = m.to_string();
        changed = true;
    }
    if !msg.url.is_empty() && msg.url != base_url {
        let u = url::Url::parse(&msg.url).map_err(|e| format!("脚本返回 URL 非法: {e}"))?;
        if u.scheme() != "https" && u.scheme() != "http" {
            return Err("脚本只能返回 http/https URL".into());
        }
        let new_host = u.host_str().unwrap_or("");
        if !new_host.eq_ignore_ascii_case(host) {
            return Err(format!("脚本跨域改写不支持: {host} -> {new_host}"));
        }
        let path = if u.query().is_some() {
            format!("{}?{}", u.path(), u.query().unwrap())
        } else {
            u.path().to_string()
        };
        if path != req.path {
            req.path = path;
            changed = true;
        }
    }
    let mut headers = Vec::new();
    for (k, v) in &msg.headers {
        let name = k.trim();
        if name.is_empty() || name.starts_with(':') || name.contains('\r') || name.contains('\n') {
            continue;
        }
        if v.contains('\r') || v.contains('\n') {
            continue;
        }
        headers.push((name.to_string(), v.clone()));
    }
    if !body_available {
        // 脚本只改 URL／请求头时，原始流的长度和编码必须一起保留。
        for key in ["content-length", "transfer-encoding", "content-encoding"] {
            let before = req
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key));
            let after = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key));
            if !before.clone().eq(after) {
                http1::remove_header(&mut headers, key);
                headers.extend(before.cloned());
            }
        }
    }
    let merged = merge_script_headers(&req.headers, &headers);
    if merged != req.headers {
        req.headers = merged;
        changed = true;
    }
    let desired = msg.body_bytes();
    let is_no_body = desired.is_empty() && req.body == http1::BodyKind::None;
    if body_available && !is_no_body {
        http1::remove_header(&mut req.headers, "content-encoding");
        http1::remove_header(&mut req.headers, "transfer-encoding");
        http1::set_header(
            &mut req.headers,
            "Content-Length",
            &desired.len().to_string(),
        );
        req.body = if desired.is_empty() {
            http1::BodyKind::Length(0)
        } else {
            http1::BodyKind::Length(desired.len() as u64)
        };
        changed = true;
    }
    Ok(changed)
}

async fn send_script_response<S>(
    cio: &mut Buffered<S>,
    msg: &ScriptMessage,
    keep_alive: bool,
    is_head: bool,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 本地响应同样只能给最终状态；脚本返回 103 等 1xx 时按 200 处理，
    // 不能把中间响应当成最终响应发给客户端。
    let status = script_final_status(if msg.status == 0 { 200 } else { msg.status }).unwrap_or(200);
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let mut headers: Headers = msg
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
                && !k.eq_ignore_ascii_case("connection")
        })
        .cloned()
        .collect();
    // HEAD 只发头；204/304 按 RFC 不得带正文与长度头。旧实现无条件写入
    // Content-Length 并发送 body，HEAD/204 都会把 hello 发出去。
    let bodyless = is_head || h1_bodyless(status);
    if h1_bodyless(status) {
        strip_body_digest_headers(&mut headers);
    }
    if !bodyless {
        headers.push(("Content-Length".into(), msg.body_len().to_string()));
    } else if status != 204 && status != 304 {
        // HEAD 允许声明 GET 会返回的长度，但不发正文，边界仍由头确定。
        headers.push(("Content-Length".into(), msg.body_len().to_string()));
    }
    headers.push((
        "Connection".into(),
        if keep_alive {
            "keep-alive".into()
        } else {
            "close".into()
        },
    ));
    let body: &[u8] = if bodyless { &[] } else { msg.body_bytes() };
    cio.stream
        .write_all(&http1::serialize_response(status, reason, &headers, body))
        .await
}

fn read_mock_file(spec: &loon::MockSpec, base_dir: &str) -> Result<Vec<u8>, String> {
    let Some(path) = spec.data_path.as_deref() else {
        return Ok(spec.body.clone());
    };
    let p = std::path::Path::new(path);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{path}: 拒绝越界路径"));
    }
    let target = if base_dir.trim().is_empty() {
        p.to_path_buf()
    } else {
        if p.is_absolute() {
            return Err(format!("{path}: 拒绝绝对路径"));
        }
        let canon_base =
            std::fs::canonicalize(base_dir).map_err(|e| format!("mock 基础目录不可用: {e}"))?;
        let full = canon_base.join(p);
        let canon_full =
            std::fs::canonicalize(&full).map_err(|e| format!("{}: {e}", full.display()))?;
        if !canon_full.starts_with(&canon_base) {
            return Err(format!("{path}: 路径越界，已拒绝读取"));
        }
        canon_full
    };
    let meta = std::fs::metadata(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(format!("{}: 文件超过 4 MiB", target.display()));
    }
    std::fs::read(&target).map_err(|e| format!("{}: {e}", target.display()))
}

const EMPTY_MP4: &[u8] = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08mdat";

fn terminal_response(
    term: &Terminal,
    plan: &LoonRequestPlan<'_>,
    req: &RequestHead,
    keep_alive: bool,
    mock_base_dir: &str,
) -> (u16, String, Headers, Vec<u8>) {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut headers: Headers = vec![
        ("Connection".into(), conn.into()),
        ("Cache-Control".into(), "no-store".into()),
    ];
    let (status, reason, body): (u16, &str, Vec<u8>) = match term {
        Terminal::Reject(kind) => match kind {
            RejectKind::Drop => (204, "No Content", Vec::new()),
            RejectKind::Status200 => (200, "OK", Vec::new()),
            RejectKind::TinyGif => (200, "OK", TINY_GIF.to_vec()),
            RejectKind::JsonObject => (200, "OK", b"{}".to_vec()),
            RejectKind::JsonArray => (200, "OK", b"[]".to_vec()),
            RejectKind::Mp4 => (200, "OK", EMPTY_MP4.to_vec()),
        },
        Terminal::Redirect { status, url } => {
            headers.push(("Location".into(), url.clone()));
            (
                *status,
                if *status == 307 {
                    "Temporary Redirect"
                } else {
                    "Found"
                },
                Vec::new(),
            )
        }
        Terminal::Mock(spec) => {
            headers.push(("Content-Type".into(), spec.content_type.clone()));
            for (name, value) in &spec.headers {
                http1::set_header(&mut headers, name, value);
            }
            match read_mock_file(spec, mock_base_dir) {
                Ok(body) => (spec.status, "OK", body),
                Err(e) => {
                    logging::warn("mitm", format!("Map Local 文件读取失败: {e}"));
                    (
                        404,
                        "Not Found",
                        format!("Map Local 文件不可读: {e}").into_bytes(),
                    )
                }
            }
        }
    };
    if matches!(term, Terminal::Reject(RejectKind::TinyGif)) {
        headers.push(("Content-Type".into(), "image/gif".into()));
    }
    if matches!(
        term,
        Terminal::Reject(RejectKind::JsonObject | RejectKind::JsonArray)
    ) {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    if matches!(term, Terminal::Reject(RejectKind::Mp4)) {
        headers.push(("Content-Type".into(), "video/mp4".into()));
    }
    let (header_ops, _, _) = plan.response_ops(req, status, &headers, None, Some(&body));
    loon::apply_header_ops(&mut headers, &header_ops);
    if status != 204 {
        // 用户规则可能删掉 Content-Length；本地响应必须有确定长度，最后补回。
        http1::set_header(&mut headers, "Content-Length", &body.len().to_string());
    }
    (status, reason.to_string(), headers, body)
}

fn reject_response(action: &RewriteAction, keep_alive: bool) -> Vec<u8> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut headers: Headers = vec![
        ("Connection".into(), conn.into()),
        ("Cache-Control".into(), "no-store".into()),
    ];
    let (status, reason, body): (u16, &str, &[u8]) = match action {
        RewriteAction::Reject => (204, "No Content", &[]),
        RewriteAction::Reject200 => (200, "OK", &[]),
        RewriteAction::RejectTinyGif => (200, "OK", TINY_GIF),
        _ => (204, "No Content", &[]),
    };
    if matches!(action, RewriteAction::RejectTinyGif) {
        headers.push(("Content-Type".into(), "image/gif".into()));
    }
    if status != 204 {
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    http1::serialize_response(status, reason, &headers, body)
}

fn request_body_is_encoded(headers: &Headers) -> bool {
    http1::get_header(headers, "content-encoding")
        .map(str::trim)
        .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("identity"))
}

async fn send_continue<S>(cio: &mut Buffered<S>, req: &mut RequestHead) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if http1::get_header(&req.headers, "expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        cio.stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        cio.stream.flush().await?;
        http1::remove_header(&mut req.headers, "expect");
    }
    Ok(())
}

/// 预读结果：解码后的正文 + 已经读进来、又原样回填到连接缓冲的原始组帧字节数。
///
/// `wire_len` 不能丢：脚本把上传正文整段换掉时，上游要写的是脚本正文，
/// 回填进 `cio.buf` 的那段原始组帧必须按这个长度抵掉，否则定长上传的残留
/// 会被下一条请求当成请求行（POST 之后同连接的 GET 方法被污染），分块上传
/// 的残留还会让下一条请求读不到响应。
struct PreviewedBody {
    body: Option<Vec<u8>>,
    wire_len: usize,
}

/// 用有界正文检查 Loon 条件，再把原始组帧放回读取缓冲。
/// 超限时正常透传已读分块和余下数据，保持请求尾部字段。
async fn preview_h1_request_body<S>(
    cio: &mut Buffered<S>,
    req: &mut RequestHead,
    limit: usize,
) -> io::Result<PreviewedBody>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if request_body_is_encoded(&req.headers)
        || matches!(req.body, http1::BodyKind::Length(n) if n > limit as u64)
    {
        return Ok(PreviewedBody {
            body: None,
            wire_len: 0,
        });
    }
    send_continue(cio, req).await?;
    let (body, mut wire) = match req.body {
        http1::BodyKind::None => {
            return Ok(PreviewedBody {
                body: Some(Vec::new()),
                wire_len: 0,
            })
        }
        http1::BodyKind::Length(n) => {
            let wire = tokio::time::timeout(Duration::from_secs(15), cio.read_n(n as usize))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "读取请求体超时"))??;
            (Some(wire.clone()), wire)
        }
        http1::BodyKind::Chunked => {
            let (wire, remainder) =
                tokio::time::timeout(Duration::from_secs(15), cio.read_chunked_raw_limit(limit))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "读取 chunked 请求体超时")
                    })??;
            let body = if remainder.is_none() {
                http1::decode_chunked(&wire)
            } else {
                None
            };
            (body, wire)
        }
    };
    let wire_len = wire.len();
    wire.append(&mut cio.buf);
    cio.buf = wire;
    Ok(PreviewedBody { body, wire_len })
}

/// 请求体规则命中时先缓冲请求体；返回 Some(缓冲后的正文) 表示上游必须写这份字节，
/// 不能再从客户端流式读取。返回 Err 表示超过上限，调用方应回 413 并断开。
async fn prepare_request_body<S>(
    cio: &mut Buffered<S>,
    req: &mut RequestHead,
    plan: &LoonRequestPlan<'_>,
    limit: usize,
    force: bool,
    mock_base_dir: &str,
) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if plan.request_mock.is_none() && plan.request_body_ops.is_empty() && !force {
        return Ok(None);
    }
    if req.body == http1::BodyKind::None && plan.request_mock.is_none() {
        return Ok(None);
    }
    send_continue(cio, req).await?;
    let encoded = request_body_is_encoded(&req.headers);
    let has_mock = plan.request_mock.is_some();
    // 压缩正文只有「整段替换」可用：它不读原文，消费掉原上传即可；
    // 按原文查找替换必须先解压，编码请求直接跳过。
    // 固定长度与 chunked 用同一条判断，不能一边跳过、一边把压缩字节当明文改写。
    if encoded && !has_mock {
        logging::info("mitm", "请求体带压缩编码，跳过 Loon 请求体改写".to_string());
        return Ok(None);
    }
    // 替换文件必须在消费原始上传之前确认可读：文件缺失时直接放行原始
    // 上传（保留压缩字节、Content-Encoding 与 chunked 尾字段），不能先把
    // 原文读空再拿着空 Vec 去兜底。
    let loaded_mock = match &plan.request_mock {
        Some(mock) => match read_mock_file(mock, mock_base_dir) {
            Ok(loaded) => Some(loaded),
            Err(e) => {
                logging::warn(
                    "mitm",
                    format!("请求体 mock 文件读取失败，按原始上传转发: {e}"),
                );
                return Ok(None);
            }
        },
        None => None,
    };
    let original_kind = req.body;
    let mut raw_chunked: Option<Vec<u8>> = None;
    let original = match original_kind {
        http1::BodyKind::None => Vec::new(),
        http1::BodyKind::Length(n) if n > limit as u64 => {
            logging::info(
                "mitm",
                format!("请求体 {} 字节超过上限，跳过 Loon 请求体改写", n),
            );
            return Ok(None);
        }
        http1::BodyKind::Length(n) => {
            let wire = tokio::time::timeout(Duration::from_secs(15), cio.read_n(n as usize))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "读取请求体超时"))??;
            // 整段替换不需要原文：压缩字节丢弃，别把压缩流当明文喂给规则。
            if encoded {
                Vec::new()
            } else {
                wire
            }
        }
        http1::BodyKind::Chunked => {
            // chunked 不能用「读到超限就报错」：先把原始字节读进缓冲再判断，
            // 超限时原样回填、按原始上传继续转发，规则只跳过改写。
            let (wire, remainder) =
                tokio::time::timeout(Duration::from_secs(15), cio.read_chunked_raw_limit(limit))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "读取 chunked 请求体超时")
                    })??;
            let body = if remainder.is_none() {
                http1::decode_chunked(&wire)
            } else {
                None
            };
            match body {
                // 改写成功：正文已整体消费，绝不能再把原始组帧回填缓冲。
                // 回填会被下一条请求当成请求行解析，表现为「上一条的正文串进下一条」。
                // 原始组帧（含尾部字段）先留着：字节没变时要原样转发。
                Some(b) => {
                    raw_chunked = Some(wire);
                    if encoded {
                        Vec::new()
                    } else {
                        b
                    }
                }
                None => {
                    // 只跳过改写：原始组帧原样回填，交给流式转发继续上传。
                    let mut wire = wire;
                    wire.append(&mut cio.buf);
                    cio.buf = wire;
                    logging::info(
                        "mitm",
                        format!(
                            "请求体超过改写上限 {} 字节（chunked），按原始上传转发",
                            limit
                        ),
                    );
                    return Ok(None);
                }
            }
        }
        _ => http1::read_body_limited(cio, original_kind, limit).await?,
    };
    let (body, changed) = if let Some(mock) = &plan.request_mock {
        match loaded_mock {
            Some(loaded) => {
                http1::set_header(&mut req.headers, "Content-Type", &mock.content_type);
                (loaded, true)
            }
            None => (original.clone(), false),
        }
    } else {
        let refs: Vec<&BodyOp> = plan.request_body_ops.iter().collect();
        match loon::apply_body_ops(&original, &refs, limit) {
            Some((new, changed)) => (new, changed),
            None => (original.clone(), false),
        }
    };
    if !changed {
        // 字节完全没变：chunked 原始组帧（含 0-chunk 后的尾部字段）原样回填，
        // 交给流式转发；重新组帧会丢掉 trailer。
        if let Some(mut wire) = raw_chunked {
            wire.append(&mut cio.buf);
            cio.buf = wire;
            logging::info(
                "mitm",
                "请求正文未变，按原始分块转发保留尾部字段".to_string(),
            );
            return Ok(None);
        }
    }
    http1::remove_header(&mut req.headers, "transfer-encoding");
    if changed {
        http1::remove_header(&mut req.headers, "content-encoding");
        // 上传字节已变：旧摘要失效，源站按摘要校验会判定不一致。
        http1::remove_header(&mut req.headers, "content-digest");
        http1::remove_header(&mut req.headers, "digest");
        http1::remove_header(&mut req.headers, "content-md5");
    }
    http1::set_header(&mut req.headers, "Content-Length", &body.len().to_string());
    req.body = http1::BodyKind::Length(body.len() as u64);
    Ok(Some(body))
}

/// 本地 TLS 握手错误是否只是客户端提前断开（cronet 等连接池预热后弃用）。
/// 这类断开绝不能触发 mark_bypass：一次弃连会让整个域名在 fail_open_ttl 内
/// 完全不解密，正是「B 站首页改写有时失效」的成因。证书/告警类失败优先判定，
/// 保留真正的证书绑定兜底放行语义。
fn is_client_tls_abort(err: &io::Error) -> bool {
    // 第一层：IO 层错误类型，不看文案。连接池弃连走的是这些 kind。
    match err.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => return true,
        _ => {}
    }
    let m = err.to_string().to_ascii_lowercase();

    // 第二层：alert 按具体描述分流，不能一刀切。
    // rustls 文案是 PascalCase，这里统一转小写后比较，避免大小写差异漏判。
    if m.contains("alert") {
        const CLIENT_CANCELED: [&str; 3] = ["usercanceled", "norenegotiation", "closenotify"];
        if CLIENT_CANCELED.iter().any(|k| m.contains(k)) {
            return true;
        }
        // 只有「对端判定我们的证书不可信」才值得停止解密整个域名。
        const CERT_UNTRUSTED: [&str; 6] = [
            "unknownca",
            "badcertificate",
            "certificateunknown",
            "unsupportedcertificate",
            "certificateexpired",
            "certificaterevoked",
        ];
        if CERT_UNTRUSTED.iter().any(|k| m.contains(k)) {
            return false;
        }
        // 其余 alert（HandshakeFailure / ProtocolVersion / NoApplicationProtocol /
        // 未识别描述）：属于单条连接的参数或版本不兼容，客户端会换参数重试并成功。
        // 若据此拉黑整个域名，该域名会在 fail_open_ttl（默认 300s）内完全不解密，
        // 表现为「冷启动一阵不生效、过一阵又好了」——这是实测到的现象。
        // 因此按单连接回收处理，不做域名级放行。
        return true;
    }

    // 第三层：证书类错误，保留放行兜底。
    const CERT: [&str; 4] = ["certificate", "unknown ca", "unknownissuer", "decrypt"];
    if CERT.iter().any(|k| m.contains(k)) {
        return false;
    }

    // 第四层：IO 文案兜底（部分平台 kind 归一化成 Other）。
    const ABORT: [&str; 10] = [
        "close_notify",
        "unexpected eof",
        "unexpected-eof",
        "connection reset",
        "broken pipe",
        "connection aborted",
        "connection closed",
        "not connected",
        "early eof",
        "stream closed",
    ];
    ABORT.iter().any(|k| m.contains(k))
}

/// 连续握手失败才封域名。
///
/// 单次失败只跳过当前连接；同一域名在 120 秒窗口内连续达到 3 次失败，才进入
/// fail-open 放行。实测 api.bilibili.com 在 73 个连接里只有 5 次
/// `CertificateUnknown`，分散出现，并不连续——若一次就封 300 秒，其后所有连接
/// 都不解密，表现就是「改写一阵失效、过一阵又好了」。
///
/// 「连续」必须靠成功握手清零来保证：一旦该域名有一次握手成功，说明它本来就能
/// 解密，之前那几次失败只能是偶发参数不兼容，累计计数立刻作废，否则零散的失败
/// 会在窗口内攒到阈值，反而比单次封禁更容易误封。
/// 一次客户端握手失败后该怎么处理。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureVerdict {
    /// 只跳过当前连接：证据还不够，或这条通道本来就能解密、只是偶发失败。
    SkipOnly { channel_fails: u32, host_fails: u32 },
    /// 同域名的其他通道刚解密成功，唯独这条不行：只放行这条通道。
    MarkChannel { channel_fails: u32 },
    /// 整个域名在近期内一次都没成功过，且已连续失败到阈值：整域放行（老行为）。
    MarkDomain { host_fails: u32 },
}

/// 失败计数：通道级与域名级分开记。
/// - 通道键带目的 IP：只统计「这条通道」的连续失败。
/// - 域名键记「近期有没有成功过」：有成功说明域名本身能解密，失败只在某些通道上。
#[derive(Default)]
struct StreakTable {
    channel: HashMap<(u32, String, Option<std::net::IpAddr>), ChannelStreak>,
    host: HashMap<(u32, String), HostStreak>,
}

struct ChannelStreak {
    fails: u32,
    last: Instant,
}

struct HostStreak {
    fails: u32,
    last_fail: Instant,
    last_ok: Option<Instant>,
}

/// 连续失败的统计窗口。
const STREAK_WINDOW: Duration = Duration::from_secs(120);
/// 「这个域名能解密」的记忆窗口：比失败窗口长，证书绑定是稳定属性，
/// 五分钟前同域名还能解密，就不该因为换了个地址就整域放弃。
const HOST_OK_WINDOW: Duration = Duration::from_secs(300);
/// 域名近期有成功时，同一通道失败两次就认定被 pin（主栈在别处正常，证据很强）。
const CHANNEL_STRIKES_WITH_OK: u32 = 2;
/// 没有任何成功证据时，同一通道连败三次才放行它。
const CHANNEL_STRIKES_COLD: u32 = 3;
/// 域名近期一次都没成功过：连败三次按整域放行（保持 4.9.11 及以前的行为）。
const HOST_STRIKES: u32 = 3;

fn uid_key(uid: Option<u32>) -> u32 {
    uid.unwrap_or(u32::MAX)
}

fn streak_table() -> std::sync::MutexGuard<'static, StreakTable> {
    static STREAK: OnceLock<Mutex<StreakTable>> = OnceLock::new();
    let m = STREAK.get_or_init(|| Mutex::new(StreakTable::default()));
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// 记一次握手失败并给出处置建议。
fn note_handshake_failure(
    uid: Option<u32>,
    host: &str,
    dst: Option<std::net::IpAddr>,
) -> FailureVerdict {
    let key_uid = uid_key(uid);
    let host_l = host.to_ascii_lowercase();
    let now = Instant::now();
    let mut g = streak_table();
    g.channel
        .retain(|_, c| now.saturating_duration_since(c.last) < STREAK_WINDOW);
    g.host.retain(|_, h| {
        now.saturating_duration_since(h.last_fail) < STREAK_WINDOW
            || h
                .last_ok
                .is_some_and(|t| now.saturating_duration_since(t) < HOST_OK_WINDOW)
    });

    let hs = g
        .host
        .entry((key_uid, host_l.clone()))
        .or_insert(HostStreak {
            fails: 0,
            last_fail: now,
            last_ok: None,
        });
    hs.fails = hs.fails.saturating_add(1);
    hs.last_fail = now;
    let ok_recent = hs
        .last_ok
        .is_some_and(|t| now.saturating_duration_since(t) < HOST_OK_WINDOW);
    let host_fails = hs.fails;

    let cs = g
        .channel
        .entry((key_uid, host_l, dst))
        .or_insert(ChannelStreak { fails: 0, last: now });
    cs.fails = cs.fails.saturating_add(1);
    cs.last = now;
    let channel_fails = cs.fails;
    drop(g);

    // 注意：通道自己成功过也不能当成「永远不封」的豁免。京东这类 App 会把主栈
    // 和独立的 pinned 栈连到同一个 (域名, IP)，同一把键上成功与 CertificateUnknown
    // 交替出现；有了豁免就永远数不到阈值，表现就是「每条连接失败一次、页面一直转圈」。
    // 成功已经把计数清零，所以偶发失败仍然攒不满；能攒满的只可能是连续被拒。
    if ok_recent && channel_fails >= CHANNEL_STRIKES_WITH_OK {
        return FailureVerdict::MarkChannel { channel_fails };
    }
    if !ok_recent && channel_fails >= CHANNEL_STRIKES_COLD {
        // 归属未知时只做通道级：没有 UID 就没有「整域」的授权。
        if uid.is_some() && host_fails >= HOST_STRIKES {
            return FailureVerdict::MarkDomain { host_fails };
        }
        return FailureVerdict::MarkChannel { channel_fails };
    }
    FailureVerdict::SkipOnly {
        channel_fails,
        host_fails,
    }
}

/// 握手成功：记「这个域名能解密」，并清掉这条通道的失败计数。
fn note_handshake_success(uid: Option<u32>, host: &str, dst: Option<std::net::IpAddr>) {
    let key_uid = uid_key(uid);
    let host_l = host.to_ascii_lowercase();
    let now = Instant::now();
    let mut g = streak_table();
    // 成功路径也要清过期条目：只有失败路径清理时，长时间只成功不失败的运行
    // 会让两表的过期键一直留到下一次失败才被回收（单条仅几十字节，但没必要）。
    g.channel
        .retain(|_, c| now.saturating_duration_since(c.last) < STREAK_WINDOW);
    g.host.retain(|_, h| {
        now.saturating_duration_since(h.last_fail) < STREAK_WINDOW
            || h
                .last_ok
                .is_some_and(|t| now.saturating_duration_since(t) < HOST_OK_WINDOW)
    });
    let hs = g.host.entry((key_uid, host_l.clone())).or_insert(HostStreak {
        fails: 0,
        last_fail: now,
        last_ok: None,
    });
    hs.last_ok = Some(now);
    hs.fails = 0;
    // 通道条目留着并把计数清零：成功一次就说明「这条通道此刻能解密」，
    // 之后的失败要重新连续攒，单次偶发失败不会触发放行。
    let cs = g
        .channel
        .entry((key_uid, host_l, dst))
        .or_insert(ChannelStreak { fails: 0, last: now });
    cs.fails = 0;
    cs.last = now;
}

fn log_conn_summary(conn_id: u64, host: &str, trace: &ConnTrace, t0: Instant) {
    let reqs = trace.reqs.load(Ordering::Relaxed);
    if reqs == 0 {
        return;
    }
    let no_rule = trace.no_rule.load(Ordering::Relaxed);
    logging::info(
        "mitm",
        format!(
            "#{} {} MITM 结束：请求 {}，无规则 {}，连接存活 {}s",
            conn_id,
            host,
            reqs,
            no_rule,
            t0.elapsed().as_secs()
        ),
    );
}

/// 单条 MITM 连接的生命周期。client 是来自 TUN 协议栈的字节流（含原始 ClientHello）。
pub async fn handle<S>(
    client: S,
    host: String,
    target: Target,
    route: impl Into<MitmRoute> + Send,
    ctx: Arc<Ctx>,
    state: Arc<MitmState>,
    client_uid: Option<u32>,
    conn_id: u64,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let route = route.into();
    let Some(ca) = state.ca.clone() else { return };
    let server_cfg = match ca.server_config_async(&host).await {
        Ok(c) => c,
        Err(e) => {
            logging::warn("mitm", format!("#{} {} 签证失败: {}", conn_id, host, e));
            return;
        }
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(client)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            // 客户端在本地 TLS 握手中途直接断开：cronet 等连接池会大量预热后弃用，
            // 这类断开与证书绑定无关。绝不能据此拉黑整个域名——否则一次弃连就让
            // 该域名在 fail_open_ttl（默认 300s）内完全不解密，表现为「改写有时失效」。
            if is_client_tls_abort(&e) {
                ctx.stats.mitm_tls_aborted.fetch_add(1, Ordering::Relaxed);
                host_stats::record(&host, host_stats::Metric::Canceled);
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} 客户端 TLS 握手中途断开（连接池弃连），按回收处理",
                        conn_id, host
                    ),
                );
                return;
            }
            ctx.stats.mitm_failed.fetch_add(1, Ordering::Relaxed);
            // 握手失败与 h2 单流失败分开记：前者可能触发域名放行，后者与解密无关。
            host_stats::record(&host, host_stats::Metric::SigFailed);
            // 单条握手失败不直接封域名：实测 api.bilibili.com 在 73 个连接里只失败 5 次
            // （CertificateUnknown），一次失败就放行 300s，会让其后 41 个连接全部不解密，
            // 表现为「改写一阵失效、过一阵又好了」。只有短时间连续失败才认定该域名
            // 确实无法解密。
            match note_handshake_failure(client_uid, &host, Some(target.ip)) {
                FailureVerdict::SkipOnly {
                    channel_fails,
                    host_fails,
                } => {
                    logging::info(
                        "mitm",
                        format!(
                            "#{} {} 本地 TLS 握手失败（单条跳过，不封通道；uid={:?} dst={} 通道{}次/域名{}次）: {}",
                            conn_id, host, client_uid, target.ip, channel_fails, host_fails, e
                        ),
                    );
                    return;
                }
                FailureVerdict::MarkChannel { channel_fails } => {
                    // 只放行这条通道：同一个 App 的主栈、同一域名的其他地址继续解密。
                    state.engine.mark_bypass_ip(client_uid, &host, target.ip);
                    logging::warn(
                        "mitm",
                        format!(
                            "#{} {}@{} 本地 TLS 握手失败（可能证书绑定），只放行这条通道（同一通道第 {} 次）: {}",
                            conn_id, host, target.ip, channel_fails, e
                        ),
                    );
                    return;
                }
                FailureVerdict::MarkDomain { host_fails } => {
                    // 近期一次都没成功过：整个域名确实无法解密，退回老的整域放行。
                    state.engine.mark_bypass(client_uid, &host);
                    logging::warn(
                        "mitm",
                        format!(
                            "#{} {} 本地 TLS 握手失败（该域名近期从未解密成功，连续 {} 次），整域临时放行: {}",
                            conn_id, host, host_fails, e
                        ),
                    );
                    return;
                }
            }
        }
        Err(_) => {
            // 完成 TCP 但迟迟不做 TLS：同样多为预热/备用连接。真正的证书绑定会
            // 明确回 alert，不会静默挂死，所以超时也不拉黑域名。
            ctx.stats.mitm_tls_aborted.fetch_add(1, Ordering::Relaxed);
            host_stats::record(&host, host_stats::Metric::Canceled);
            logging::info(
                "mitm",
                format!("#{} {} TLS 握手未开始，空闲连接回收", conn_id, host),
            );
            return;
        }
    };
    ctx.stats.mitm_conns.fetch_add(1, Ordering::Relaxed);
    host_stats::record(&host, host_stats::Metric::Conn);
    // 握手成功说明该 (UID, 域名) 本来就能解密，之前零散的失败计数立即作废。
    note_handshake_success(client_uid, &host, Some(target.ip));
    let t0 = Instant::now();
    let trace = Arc::new(ConnTrace::default());
    // ALPN 协商到 h2 时走 HTTP/2 分流；HTTP/1.1 继续走原有解析/改写路径。
    if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
        let h2_res = h2::serve(
            tls,
            host.clone(),
            target,
            route,
            ctx.clone(),
            state,
            conn_id,
            trace.clone(),
        )
        .await;
        if let Err(e) = h2_res {
            ctx.stats.mitm_h2_failed.fetch_add(1, Ordering::Relaxed);
            logging::warn(
                "mitm",
                format!("#{} {} h2 连接处理失败: {}", conn_id, host, e),
            );
        }
        log_conn_summary(conn_id, &host, &trace, t0);
        return;
    }
    let mut cio = Buffered::new(tls);
    let reload = ctx.wait_for_mitm_reload(&state);
    tokio::pin!(reload);
    loop {
        let request = tokio::select! {
            biased;
            _ = &mut reload => {
                logging::info("mitm", format!("#{} {} HTTP/1.1 旧规则连接回收", conn_id, host));
                break;
            }
            result = tokio::time::timeout(Duration::from_secs(60), http1::read_request_head(&mut cio)) => result,
        };
        let req = match request {
            Ok(Ok(Some(r))) => r,
            Ok(Ok(None)) => break,
            Ok(Err(e)) if cio.buf.is_empty() && is_client_tls_abort(&e) => {
                logging::info(
                    "mitm",
                    format!("#{} {} HTTP/1.1 客户端关闭空闲连接", conn_id, host),
                );
                break;
            }
            Ok(Err(e)) => {
                logging::warn("mitm", format!("#{} {} 请求解析失败: {}", conn_id, host, e));
                break;
            }
            Err(_) => break, // 空闲超时
        };
        let url = match_url(&host, target.port, &req.path);
        let hits = state.engine.rules_for(&url);
        if let Some(r) = hits.iter().find(|r| {
            matches!(
                r.action,
                RewriteAction::Reject | RewriteAction::Reject200 | RewriteAction::RejectTinyGif
            )
        }) {
            // 有请求体时直接关闭：不在拒绝路径上读入大上传，也避免把残留正文
            // 当成下一个请求继续解析。
            let keep_alive = req.keep_alive && req.body == http1::BodyKind::None;
            let resp = reject_response(&r.action, keep_alive);
            if cio.stream.write_all(&resp).await.is_err() {
                break;
            }
            let _ = cio.stream.flush().await;
            ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} -> REJECT",
                    conn_id,
                    host,
                    http1::redact_path(&req.path)
                ),
            );
            if !keep_alive {
                break;
            }
            continue;
        }
        let mut req = req;
        // 原始客户端方法单独留存：脚本可能把 HEAD 改成 GET（上游会回正文），
        // 但回给客户端时仍必须按原始方法组帧——HEAD 只发响应头。
        let client_method = req.method.clone();
        for r in hits.iter().filter(|r| r.action == RewriteAction::Header) {
            http1::set_header(&mut req.headers, &r.header_field, &r.replacement);
        }
        let loon_hits = state.engine.loon_rules_for(&url);
        let loon_all = state.engine.all_loon_rules();
        // 候选按「全量 Loon 规则」判断：改址后新路径上的规则才可能用得上请求正文，
        // 只看旧 URL 的命中会让改址访问拿不到正文条件（直接访问目标路径却正常）。
        let mut original = loon_request_before_preview(&loon_all, &req);
        let request_body = (req.body == http1::BodyKind::None).then_some(&[][..]);
        let mut plan = plan_loon_request(&loon_all, &host, &target, &mut req, request_body);
        if let Some(original) = original.as_mut().filter(|_| plan.needs_request_body) {
            let preview = preview_h1_request_body(
                &mut cio,
                original,
                state.engine.body_limit.min(BODY_PASSTHROUGH_LIMIT),
            );
            let preview = match tokio::time::timeout(Duration::from_secs(30), preview).await {
                Ok(Ok(preview)) => preview,
                _ => {
                    logging::warn("mitm", format!("#{} Loon 请求正文读取失败", conn_id));
                    break;
                }
            };
            req = original.clone();
            plan = plan_loon_request(&loon_all, &host, &target, &mut req, preview.body.as_deref());
        }
        // Surge [Header Rewrite] 默认语义是响应头；请求侧 set_header 已执行，
        // 这里再把同一条规则追加到响应侧，保持现有模块靠它改请求头的兼容行为。
        for r in hits.iter().filter(|r| r.action == RewriteAction::Header) {
            plan.response_headers.push(HeaderOp::Replace {
                name: r.header_field.clone(),
                value: r.replacement.clone(),
            });
        }
        // Loon 改址后按最终 URL 重新筛选 Surge 正文规则：旧路径的替换规则
        // 不能落到新路径返回的正文上；这份结果同时供缓存预判使用。
        let final_url = match_url(&plan.host, plan.target.port, &req.path);
        let body_rules = surge_body_rules(&state.engine, &final_url);
        let script_url = match_url(&plan.host, plan.target.port, &req.path);
        // 第 4 参不能用「存在正文规则」：surge/RewriteRule 进了 hits 只说明 URL 命中，
        // 正文条件可能明确为假。预先禁用会把纯头脚本一起挡掉（H1 二进制响应尤其明显）。
        // 真正的互斥放到正文阶段按本次是否真的改了正文决定。
        let (script_disabled_req, script_disabled_resp) = script_disable_flags(
            plan.terminal.is_some(),
            plan.request_mock.is_some(),
            !plan.request_body_ops.is_empty(),
            false,
        );
        let request_scripts = !script_disabled_req
            && state
                .engine
                .scripts
                .has_phase(&script_url, ScriptPhase::Request);
        let script_needs_body = request_scripts
            && state
                .engine
                .scripts
                .request_needs_body(&script_url, &req.method, &req.headers);
        trace.reqs.fetch_add(1, Ordering::Relaxed);
        ctx.stats.mitm_reqs.fetch_add(1, Ordering::Relaxed);
        host_stats::record(&host, host_stats::Metric::Request);
        // 与 h2 路径一致：响应阶段规则/脚本也算命中，避免把响应体改写误报为无规则。
        let response_scripts = !script_disabled_resp
            && state
                .engine
                .scripts
                .has_phase(&script_url, ScriptPhase::Response);
        let matched = !hits.is_empty()
            || !loon_hits.is_empty()
            || request_scripts
            || response_scripts
            || !plan.response_headers.is_empty()
            || !plan.response_rules.is_empty()
            || plan.request_mock.is_some()
            || plan.terminal.is_some();
        if !matched {
            trace.no_rule.fetch_add(1, Ordering::Relaxed);
            ctx.stats.mitm_no_rule.fetch_add(1, Ordering::Relaxed);
            host_stats::record(&host, host_stats::Metric::NoRule);
            let path_for_log = http1::redact_path(&req.path);
            if trace.note_path(&path_for_log) {
                let has_candidate = state
                    .engine
                    .scripts
                    .has_phase(&script_url, ScriptPhase::Request)
                    || state
                        .engine
                        .scripts
                        .has_phase(&script_url, ScriptPhase::Response);
                logging::info(
                    "mitm",
                    format!(
                        "#{} {} {}: {}",
                        conn_id,
                        host,
                        if has_candidate {
                            "有候选脚本但条件未满足，未改写"
                        } else {
                            "无候选规则，未改写"
                        },
                        path_for_log
                    ),
                );
            }
        }
        if let Some(term) = &plan.terminal {
            // Loon `reject` 是直接断开连接，不是返回 204；不能给客户端伪造响应。
            if matches!(term, Terminal::Reject(RejectKind::Drop)) {
                ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
                logging::info(
                    "mitm",
                    format!(
                        "#{} MITM {} {} -> Loon reject（断开）",
                        conn_id,
                        host,
                        http1::redact_path(&req.path)
                    ),
                );
                break;
            }
            // 请求可能还在上传：终端响应后不复用连接，避免残留正文污染下一请求。
            let keep_alive = req.keep_alive && req.body == http1::BodyKind::None;
            let (status, reason, mut headers, mut body) =
                terminal_response(term, &plan, &req, keep_alive, &state.engine.mock_base_dir);
            // 与脚本本地响应同一口径：HEAD 不发正文，204/205/304 连长度头一起清掉。
            if matches!(status, 204 | 205 | 304) {
                body.clear();
                http1::remove_header(&mut headers, "Content-Length");
            } else if req.method.eq_ignore_ascii_case("HEAD") {
                body.clear();
            }
            if cio
                .stream
                .write_all(&http1::serialize_response(status, &reason, &headers, &body))
                .await
                .is_err()
            {
                break;
            }
            let _ = cio.stream.flush().await;
            ctx.stats.mitm_rejected.fetch_add(1, Ordering::Relaxed);
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} -> Loon 本地响应 {}",
                    conn_id,
                    host,
                    http1::redact_path(&req.path),
                    status
                ),
            );
            if !keep_alive {
                break;
            }
            continue;
        }
        // 响应阶段的条件若要读请求正文，必须在转发这趟就把正文留下：
        // 否则响应条件只能看空串，Loon 与 Script 条件都会走兜底。
        let response_needs_request_body = plan.response_rules.iter().any(|(rule, _)| {
            rule.cond
                .as_ref()
                .map(|c| c.needs_request_body())
                .unwrap_or(false)
        }) || state
            .engine
            .scripts
            .needs_request_body_for_response(&script_url, &req.method, &req.headers);
        // 只有真正的改写（mock / Loon 正文改写）才必须拿到完整正文。
        // 请求脚本或响应条件「想读」正文时只做有界预览：长度已知且不超限才整体读，
        // chunked/超限一律不读、按原始上传流式转发——绝不因为读不完就回 413。
        let must_rewrite = plan.request_mock.is_some() || !plan.request_body_ops.is_empty();
        let mut preview_body: Option<Vec<u8>> = None;
        // 预读回填进连接缓冲的原始组帧长度：脚本改正文时要按它抵掉残留。
        let mut preview_wire_len = 0usize;
        let mut buffered_body = if !must_rewrite {
            // chunked 同样做有界采集：预览函数内部按上限读原始组帧，
            // 收齐才复用、超限则回填后按原样流式转发。
            let peekable = req.body == http1::BodyKind::None
                || req.body == http1::BodyKind::Chunked
                || matches!(req.body, http1::BodyKind::Length(n) if n as usize <= state.engine.body_limit);
            if peekable && (script_needs_body || response_needs_request_body) {
                if let Ok(preview) =
                    preview_h1_request_body(&mut cio, &mut req, state.engine.body_limit).await
                {
                    preview_body = preview.body;
                    preview_wire_len = preview.wire_len;
                }
            }
            None
        } else {
            match prepare_request_body(
                &mut cio,
                &mut req,
                &plan,
                state.engine.body_limit,
                true,
                &state.engine.mock_base_dir,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    logging::warn("mitm", format!("#{} 请求体改写失败: {}", conn_id, e));
                    let headers: Headers = vec![
                        ("Connection".into(), "close".into()),
                        ("Content-Type".into(), "text/plain; charset=utf-8".into()),
                        ("Content-Length".into(), "22".into()),
                    ];
                    let _ = cio
                        .stream
                        .write_all(&http1::serialize_response(
                            413,
                            "Payload Too Large",
                            &headers,
                            b"request body too large",
                        ))
                        .await;
                    let _ = cio.stream.flush().await;
                    break;
                }
            }
        };
        if request_scripts {
            let body_available = req.body == http1::BodyKind::None
                || buffered_body.is_some()
                || preview_body.is_some();
            let body_now = buffered_body
                .as_deref()
                .or(preview_body.as_deref())
                .unwrap_or(&[]);
            let msg_in = request_script_message(&script_url, &req, body_now);
            let batch = state
                .run_scripts_with_context(
                    ScriptPhase::Request,
                    &script_url,
                    &msg_in,
                    None,
                    body_available,
                    body_available,
                )
                .await;
            if !batch.errors.is_empty() {
                logging::warn(
                    "mitm",
                    format!(
                        "#{} 请求脚本 {} 条，问题: {}",
                        conn_id,
                        batch.matched,
                        batch.errors.join("; ")
                    ),
                );
            }
            if batch.aborted {
                logging::info(
                    "mitm",
                    format!(
                        "#{} MITM {} {} -> 脚本 $done() 放弃请求并断开",
                        conn_id,
                        host,
                        http1::redact_path(&req.path)
                    ),
                );
                break;
            }
            if batch.short_circuit {
                let keep_alive = req.keep_alive
                    && (req.body == http1::BodyKind::None || buffered_body.is_some());
                if send_script_response(
                    &mut cio,
                    &batch.message,
                    keep_alive,
                    client_method.eq_ignore_ascii_case("HEAD"),
                )
                .await
                .is_ok()
                {
                    let _ = cio.stream.flush().await;
                }
                ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
                host_stats::record(&host, host_stats::Metric::Rewritten);
                logging::info(
                    "mitm",
                    format!(
                        "#{} MITM {} {} -> 脚本本地响应 {}",
                        conn_id,
                        host,
                        http1::redact_path(&req.path),
                        batch.message.status
                    ),
                );
                if !keep_alive {
                    break;
                }
                continue;
            }
            let script_original_body = req.body;
            let script_original_framing: Vec<(String, String)> = req
                .headers
                .iter()
                .filter(|(name, _)| {
                    name.eq_ignore_ascii_case("content-length")
                        || name.eq_ignore_ascii_case("transfer-encoding")
                        || name.eq_ignore_ascii_case("content-encoding")
                })
                .cloned()
                .collect();
            let mut req_try = req.clone();
            match apply_request_script(
                &mut req_try,
                &batch.message,
                &plan.host,
                &script_url,
                body_available,
            ) {
                Ok(changed) => {
                    req = req_try;
                    if changed {
                        if body_available {
                            let body_replaced = batch.message.body_bytes() != body_now;
                            let next_body = batch.message.body_bytes().to_vec();
                            if !body_replaced {
                                // 脚本只读正文、返回的字节与原上传一致：保留客户端
                                // 的原始组帧（chunked 尾字段/编码），不能因为脚本
                                //  touches 正文就改写成定长。
                                req.body = script_original_body;
                                for key in
                                    ["content-length", "transfer-encoding", "content-encoding"]
                                {
                                    http1::remove_header(&mut req.headers, key);
                                }
                                for (name, value) in &script_original_framing {
                                    req.headers.push((name.clone(), value.clone()));
                                }
                            }
                            if body_replaced {
                                // 上传字节已变：旧摘要失效，清掉再转发。
                                for name in ["content-digest", "digest", "content-md5"] {
                                    http1::remove_header(&mut req.headers, name);
                                }
                            }
                            // 只有正文真的变了才替换上传组帧。脚本只改头/URL、
                            // 正文原样返回时，必须继续按客户端的原始分块与尾字段
                            // 上传，不能改写成定长把 trailer 丢掉。
                            if body_replaced {
                                // 从这里开始上游写的是脚本给的那份正文（组帧已改成定长）。
                                // 预读时回填进连接缓冲的原始组帧必须先抵掉，否则：
                                // 定长上传的残留被当成下一条请求行 → 下一条 GET 的方法被污染；
                                // 分块上传的残留（含 0-chunk/trailer）让下一条请求收不到响应。
                                if preview_wire_len > 0 {
                                    let drop = preview_wire_len.min(cio.buf.len());
                                    cio.buf.drain(..drop);
                                    preview_wire_len = 0;
                                }
                                buffered_body = Some(next_body);
                            }
                        }
                        ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
                        host_stats::record(&host, host_stats::Metric::Rewritten);
                        logging::info(
                            "mitm",
                            format!(
                                "#{} MITM {} {} -> 请求脚本已修改",
                                conn_id,
                                host,
                                http1::redact_path(&req.path)
                            ),
                        );
                    }
                }
                Err(e) => {
                    logging::warn("mitm", format!("#{} 请求脚本结果丢弃: {}", conn_id, e));
                }
            }
        }
        // 脚本可能改了 URL：响应阶段必须按最终 URL 重新取规则（请求阶段动作只执行一次）。
        // 旧路径的 Loon 响应头规则与 Surge 正文替换规则都不能落到新路径的响应上。
        let script_final_url = match_url(&plan.host, plan.target.port, &req.path);
        let body_rules = if script_final_url != final_url {
            refresh_response_rules(&mut plan, &loon_all, &script_final_url);
            surge_body_rules(&state.engine, &script_final_url)
        } else {
            body_rules
        };
        // 改址后目标 URL 的响应规则可能要读 $request.body：之前按旧 URL
        // 判定不需要正文，这趟没有预读，必须在写上游前补一次有界预览。
        let final_needs_body = plan.response_rules.iter().any(|(rule, _)| {
            rule.cond
                .as_ref()
                .map(|c| c.needs_request_body())
                .unwrap_or(false)
        }) || state.engine.scripts.needs_request_body_for_response(
            &script_final_url,
            &req.method,
            &req.headers,
        );
        if final_needs_body
            && preview_body.is_none()
            && buffered_body.is_none()
            && req.body != http1::BodyKind::None
        {
            if let Ok(preview) =
                preview_h1_request_body(&mut cio, &mut req, state.engine.body_limit).await
            {
                preview_body = preview.body;
                preview_wire_len = preview.wire_len;
            }
        }
        let keep = match forward(
            &mut cio,
            &plan.host,
            &plan.target,
            &route,
            &ctx,
            &state,
            &mut req,
            &body_rules,
            buffered_body.as_deref(),
            preview_body.as_deref(),
            &plan,
            conn_id,
            client_method.as_str(),
        )
        .await
        {
            Ok(k) => k,
            Err(e) => {
                logging::warn(
                    "mitm",
                    format!(
                        "#{} MITM {} {} 转发失败: {}",
                        conn_id,
                        host,
                        http1::redact_path(&req.path),
                        e
                    ),
                );
                let headers: Headers = vec![
                    ("Connection".into(), "close".into()),
                    ("Content-Length".into(), "0".into()),
                ];
                let _ = cio
                    .stream
                    .write_all(&http1::serialize_response(
                        502,
                        "Bad Gateway",
                        &headers,
                        &[],
                    ))
                    .await;
                let _ = cio.stream.flush().await;
                break;
            }
        };
        if !keep || !req.keep_alive {
            break;
        }
    }
    let _ = cio.stream.shutdown().await;
    log_conn_summary(conn_id, &host, &trace, t0);
}

/// 读上游最终响应头；1xx 先收集起来，等上传/响应 select 结束后再写给客户端。
/// 不在这里写客户端，避免和并发上传同时借 `cio`。
async fn read_final_head(
    up: &mut Buffered<tokio::io::ReadHalf<outbound::BoxStream>>,
) -> io::Result<(http1::ResponseHead, Vec<http1::ResponseHead>)> {
    let mut interims = Vec::new();
    loop {
        let head = tokio::time::timeout(Duration::from_secs(30), http1::read_response_head(up))
            .await
            .map_err(|_| outbound::io_err("上游响应头超时"))??;
        if (100..200).contains(&head.status) && head.status != 101 {
            interims.push(head);
            continue;
        }
        return Ok((head, interims));
    }
}

/// 转发单个请求并按需改写响应。返回客户端连接是否可继续复用。
async fn forward<S>(
    cio: &mut Buffered<S>,
    host: &str,
    target: &Target,
    route: &MitmRoute,
    ctx: &Arc<Ctx>,
    state: &Arc<MitmState>,
    req: &mut RequestHead,
    body_rules: &[&RewriteRule],
    // 规则改写后的正文：上游必须写这份字节，且组帧按 req.body（已更新为 Length）。
    buffered_body: Option<&[u8]>,
    // 只读预览的正文：仅供响应条件/脚本判定，绝不能当作转发字节
    // （chunked 原始组帧仍在连接缓冲里，用解码正文替换会与 TE 头冲突）。
    body_preview: Option<&[u8]>,
    plan: &LoonRequestPlan<'_>,
    conn_id: u64,
    // 客户端原始方法：脚本可能把它改成 GET，但 HEAD 客户端只能收到响应头。
    client_method: &str,
) -> io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 客户端原始方法决定「回给客户端的组帧」，上游最终方法决定「怎么读源站响应」。
    // 脚本把 HEAD 改成 GET 后，上游会按 GET 返回正文：必须读完/排空正文再复用连接，
    // 但发给客户端的仍然只能是响应头。
    let client_head = client_method.eq_ignore_ascii_case("HEAD");
    let route = ctx.mitm_route_snapshot(route);
    let dns = ctx.dns();
    let websocket = http1::is_upgrade_request(&req.headers);
    let pool_key = pool::h1_key(
        host,
        target,
        &route.action,
        state.engine.upstream_insecure,
        route.generation,
    );
    let pooled = state.pool.take_h1(&pool_key);
    // 池里取的连接可能是「源站已关闭、我们这边还没察觉」的 socket：首包写完才
    // 发现对端已关，表现为偶发 502（重连即恢复）。这里记录来源，供失败后换新连接重试。
    let mut from_pool = pooled.is_some();
    let mut lease = match pooled {
        Some(conn) => pool::H1Lease::new(state.pool.clone(), pool_key.clone(), conn),
        None => {
            let candidate_filter =
                crate::netstack::candidate_filter_for(ctx, Some(host), target.port, None, true);
            let routed = outbound::connect_routed_with_filter(
                &route.action,
                &route.nodes,
                route.selected.as_deref(),
                target.clone(),
                Some(&dns),
                Some(candidate_filter),
                Vec::new(),
            )
            .await?;
            let tls =
                outbound::tls_wrap(routed.stream, host, state.engine.upstream_insecure).await?;
            pool::H1Lease::new(
                state.pool.clone(),
                pool_key.clone(),
                pool::H1Conn::new_with_route(
                    Buffered::new(Box::new(tls) as outbound::BoxStream),
                    routed.node,
                    routed.fallback_note,
                ),
            )
        }
    };
    // 新拨号或池中复用都要把实际出口回写到这条连接；否则回退后仍显示首选。
    if let Some(actual) = lease.route_node() {
        let (label, _, _, _) = ctx.describe_route(&route.action, crate::ConnKind::Tcp, Some(host));
        ctx.conns
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .update_route(conn_id, label, actual, lease.route_note());
    }
    let ws_plan = if websocket {
        state.engine.ws_rules.plan(host, target.port, &req.path)
    } else {
        ws::WsPlan::default()
    };
    if ws_plan.active {
        let probe = match_url(host, target.port, &req.path);
        if let Some(rule) = state
            .engine
            .ws_rules
            .rules
            .iter()
            .find(|r| r.url.is_match(probe.as_bytes()))
        {
            if let Some(identity) = state.engine.identity_for("ws", &rule.raw) {
                if let Some(stats) = state.engine.stats.as_ref() {
                    stats.hits.record_hit(
                        &identity,
                        host,
                        if ws_plan.block { "block" } else { "rewrite" },
                    );
                }
            }
        }
    }
    let expect_continue = http1::get_header(&req.headers, "expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false);

    // 组装上游请求：普通请求每请求独立连接（connection: close）；WebSocket
    // 保留 Upgrade 语义，101 后切换成双向透传。
    let mut headers = req.headers.clone();
    for h in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "content-length",
        "expect",
    ] {
        http1::remove_header(&mut headers, h);
    }
    http1::set_header(&mut headers, "Host", &host_authority(host, target.port));
    let upstream_pool = state.pool.enabled() && !websocket;
    http1::set_header(
        &mut headers,
        "Connection",
        if websocket {
            "Upgrade"
        } else if upstream_pool {
            "keep-alive"
        } else {
            "close"
        },
    );
    if ws_plan.active {
        // 帧改写只实现未压缩文本；剥掉扩展，拒绝 permessage-deflate 等协商。
        http1::remove_header(&mut headers, "sec-websocket-extensions");
        logging::info(
            "mitm",
            format!(
                "#{} WebSocket 帧改写启用，已剥离 Sec-WebSocket-Extensions（压缩/扩展降级）",
                conn_id
            ),
        );
    }
    // 与 h2 同口径：只按 URL 静态判断「脚本可能要正文」会把规则明确不命中
    // （例如只在 $status==200 时才改）的 GET 也剥掉缓存校验，304 变 200 全量重传。
    // 先按已知请求条件排除确定不命中的规则，未知仍按需要正文处理。
    let known_body = buffered_body.or(body_preview);
    let method_takes_body = !req.method.eq_ignore_ascii_case("HEAD");
    let mut has_body_rewrite = method_takes_body
        && (!body_rules.is_empty()
            || plan.response_rules_need_body_for(&req.method)
            || state.engine.scripts.response_body_possible(
                &match_url(host, target.port, &req.path),
                &req.method,
                &req.headers,
                known_body.unwrap_or(&[]),
                known_body.is_some() || req.body == http1::BodyKind::None,
            ));
    // 与 h2 同口径：客户端只接受 br/zstd 且 `identity;q=0` 时没有可重压的交集，
    // 不能替它改成 identity（源站会按 identity 回明文，客户端直接拒收）。
    // 此时保留原始协商并跳过本次正文改写，让源站按它自己的协商回包。
    let mut body_encoding_skip = false;
    if has_body_rewrite && !websocket {
        // 同名字段按 RFC 视作一个列表：只取第一行会让
        // `br, gzip` 与 `identity;q=0` 分成两行时协商结果反过来。
        let current = http1::merged_accept_encoding(
            headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
                .map(|(_, value)| value.as_str()),
        )
        .unwrap_or_default();
        match http1::rewrite_accept_encoding(&current) {
            Some(negotiated) => {
                http1::set_header(&mut headers, "Accept-Encoding", &negotiated);
            }
            None => {
                body_encoding_skip = true;
                has_body_rewrite = false;
            }
        }
    }
    if has_body_rewrite && !websocket {
        // 正文要改写时绕开源站缓存校验：带 If-None-Match/If-Modified-Since 时
        // 源站回 304，正文规则就拿不到数据，客户端只会继续用旧正文。
        // 只对以「读」为目的的方法这么做：PUT/PATCH/DELETE 上的 If-None-Match
        // 是防覆盖前置条件（RFC 9110 §13.1.2），摘掉会把 412 变成 200 覆盖写。
        if http1::strip_cache_validators(&req.method, has_body_rewrite) {
            http1::remove_header(&mut headers, "If-None-Match");
            http1::remove_header(&mut headers, "If-Modified-Since");
        }
    }
    // 请求体流式转发：只保留原始组帧，不再把 8MB 以上上传读进内存。
    match req.body {
        http1::BodyKind::None => {}
        http1::BodyKind::Length(n) => {
            http1::set_header(&mut headers, "Content-Length", &n.to_string());
        }
        http1::BodyKind::Chunked => {
            http1::set_header(&mut headers, "Transfer-Encoding", "chunked");
        }
    }
    let up_req = RequestHead {
        method: req.method.clone(),
        path: req.path.clone(),
        headers,
        keep_alive: upstream_pool,
        body: req.body,
    };
    // 只对「无正文的安全读请求」允许复用失败后重试：没读过客户端正文，也没有向
    // 客户端发出任何应答字节，换一条新连接重放一次不会产生重复副作用。
    let retry_safe = req.body == http1::BodyKind::None
        && !expect_continue
        && matches!(
            req.method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "TRACE"
        );
    let head_bytes = http1::serialize_request_head(&up_req);
    let mut attempt = 0u8;
    let mut head = loop {
        let up = lease.up();
        // 上传与读响应必须并发：源站可以在收完正文前就回 413/401 并停止读。
        // 旧实现先写完整个上传再读响应，客户端会卡在上传阶段。
        let stream = std::mem::replace(
            &mut up.stream,
            Box::new(tokio::io::empty()) as outbound::BoxStream,
        );
        let buf = std::mem::take(&mut up.buf);
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut up_read = Buffered {
            stream: read_half,
            buf,
        };
        let exchange = async {
            write_half.write_all(&head_bytes).await?;
            if expect_continue {
                // 客户端在等 100；先本地应答，避免它一直不发送大请求体。
                cio.stream
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                cio.stream.flush().await?;
            }
            let has_body = buffered_body.is_some() || req.body != http1::BodyKind::None;
            let upload = async {
                if let Some(body) = buffered_body {
                    write_half.write_all(body).await?;
                } else {
                    tokio::time::timeout(
                        Duration::from_secs(300),
                        http1::forward_request_body(cio, &mut write_half, req.body),
                    )
                    .await
                    .map_err(|_| outbound::io_err("上游请求体转发超时"))??;
                }
                write_half.flush().await?;
                Ok::<(), io::Error>(())
            };
            let mut read = Box::pin(read_final_head(&mut up_read));
            let (head, interims, upload_aborted) = if !has_body {
                let (head, interims) = read.as_mut().await?;
                (head, interims, false)
            } else {
                // select 放在独立块里：读分支获胜时 upload future 必须在这里
                // 析构，之后才能再次借用 cio.stream 写 1xx/响应。
                tokio::select! {
                    biased;
                    upload_res = upload => {
                        upload_res?;
                        let (head, interims) = read.as_mut().await?;
                        (head, interims, false)
                    }
                    read_res = &mut read => {
                        // 源站提前响应：停止上传，客户端请求体没有读完。
                        let (head, interims) = read_res?;
                        (head, interims, true)
                    }
                }
            };
            Ok::<_, io::Error>((head, interims, upload_aborted))
        }
        .await;
        // 无论交换成功/失败，都把拆开的读写半与残留缓冲还原，后续正文搬运
        // 和连接池复用仍走原来的 H1Conn。
        let Buffered {
            stream: read_half,
            buf,
        } = up_read;
        up.buf = buf;
        up.stream = read_half.unsplit(write_half);

        match exchange {
            Ok((head, interims, upload_aborted)) => {
                for interim in interims {
                    cio.stream
                        .write_all(&http1::serialize_response(
                            interim.status,
                            &interim.reason,
                            &interim.headers,
                            &[],
                        ))
                        .await?;
                    cio.stream.flush().await?;
                }
                if upload_aborted {
                    // 客户端正文没读完，当前客户端连接不能复用；上游请求体也没发完，
                    // 这条上游连接同样不能回池。
                    req.keep_alive = false;
                    lease.mark_closed();
                    logging::info(
                        "mitm",
                        format!(
                            "#{} {} 源站提前响应，已中止请求体上传（客户端连接关闭）",
                            conn_id, host
                        ),
                    );
                }
                break head;
            }
            Err(e) => {
                // 这条连接已确认不可复用，Drop 时不得回池。
                lease.mark_closed();
                if attempt >= 1 || !from_pool || !retry_safe {
                    return Err(e);
                }
                attempt += 1;
                logging::info(
                    "mitm",
                    format!(
                        "#{} 池化连接已被源站关闭（{}），换新连接重试一次",
                        conn_id, e
                    ),
                );
                drop(lease);
                let candidate_filter =
                    crate::netstack::candidate_filter_for(ctx, Some(host), target.port, None, true);
                let routed = outbound::connect_routed_with_filter(
                    &route.action,
                    &route.nodes,
                    route.selected.as_deref(),
                    target.clone(),
                    Some(&dns),
                    Some(candidate_filter),
                    Vec::new(),
                )
                .await?;
                let tls =
                    outbound::tls_wrap(routed.stream, host, state.engine.upstream_insecure).await?;
                lease = pool::H1Lease::new(
                    state.pool.clone(),
                    pool_key.clone(),
                    pool::H1Conn::new_with_route(
                        Buffered::new(Box::new(tls) as outbound::BoxStream),
                        routed.node,
                        routed.fallback_note,
                    ),
                );
                if let Some(actual) = lease.route_node() {
                    let (label, _, _, _) =
                        ctx.describe_route(&route.action, crate::ConnKind::Tcp, Some(host));
                    ctx.conns
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .update_route(conn_id, label, actual, lease.route_note());
                }
                from_pool = false;
                continue;
            }
        }
    };
    let up = lease.up();

    // WebSocket/HTTP Upgrade：101 后不再按 HTTP 解析，客户端与上游双向搬运。
    if head.status == 101 && http1::is_upgrade_response(&head.headers) {
        let mut h = head.headers.clone();
        http1::set_header(&mut h, "Connection", "Upgrade");
        cio.stream
            .write_all(&http1::serialize_response(
                head.status,
                &head.reason,
                &h,
                &[],
            ))
            .await?;
        // read_request_head/read_response_head 可能已把早期帧读进残留缓冲，
        // 先按方向补写，再进入纯字节双向复制。
        let client_early = std::mem::take(&mut cio.buf);
        let upstream_early = std::mem::take(&mut up.buf);
        // 请求与响应都必须确认 `Upgrade: websocket`：只凭 101 就套 WS 帧规则
        // 会把 h2c 等其它升级协议的字节当成 WS 帧解析。
        let ws_confirmed = http1::is_websocket_upgrade(&req.headers)
            && http1::is_websocket_upgrade_response(&head.headers);
        if ws_plan.block && ws_confirmed {
            // 拦截不消耗改写名额：名额满时命中 ws-block 的连接仍要收到 1008。
            logging::info(
                "mitm",
                format!(
                    "#{} MITM {} {} -> WebSocket 拦截",
                    conn_id,
                    host,
                    http1::redact_path(&req.path)
                ),
            );
            ws::relay(
                &mut cio.stream,
                &mut up.stream,
                &client_early,
                &upstream_early,
                ws_plan.clone(),
                || ctx.wait_for_next_mitm_reload(),
                || {
                    ctx.mitm()
                        .engine
                        .ws_rules
                        .plan(host, target.port, &req.path)
                },
            )
            .await?;
            return Ok(false);
        }
        if ws_plan.active && ws_confirmed {
            // WebSocket 长连接有独立并发闸，不占 h2 短正文改写的 2 条预算。
            let permit = state.ws_slots.clone().try_acquire_owned().ok();
            if let Some(_permit) = permit {
                logging::info(
                    "mitm",
                    format!(
                        "#{} MITM {} {} -> WebSocket 帧改写",
                        conn_id,
                        host,
                        http1::redact_path(&req.path)
                    ),
                );
                ws::relay(
                    &mut cio.stream,
                    &mut up.stream,
                    &client_early,
                    &upstream_early,
                    ws_plan.clone(),
                    || ctx.wait_for_next_mitm_reload(),
                    || {
                        ctx.mitm()
                            .engine
                            .ws_rules
                            .plan(host, target.port, &req.path)
                    },
                )
                .await?;
                return Ok(false);
            }
            logging::warn(
                "mitm",
                format!("#{} WebSocket 帧改写并发已满，本次降级为纯透传", conn_id),
            );
        }
        // 纯透传也要跟热重载：规则对该 URL 从「透传」变成「改写/拦截」时，
        // 旧隧道不能继续按原文搬运，必须断开让客户端重连后重新协商。
        let ws_host = host.to_string();
        let ws_path = req.path.clone();
        let ws_port = target.port;
        logging::info(
            "mitm",
            format!(
                "#{} MITM {} {} -> WebSocket 隧道",
                conn_id,
                host,
                http1::redact_path(&req.path)
            ),
        );
        // 走到这里时生效形态就是「纯透传」：没命中改写规则，或改写名额已满降级。
        // 用空的当前形态比较，热重载后一旦该 URL 变成改写/拦截就断开重连。
        ws::relay_passthrough(
            &mut cio.stream,
            &mut up.stream,
            &client_early,
            &upstream_early,
            ws::WsPlan::default(),
            || ctx.wait_for_next_mitm_reload(),
            || ctx.mitm().engine.ws_rules.plan(&ws_host, ws_port, &ws_path),
            ws_confirmed,
        )
        .await?;
        return Ok(false);
    }

    // 脚本可能把客户端的 GET 改成 HEAD：源站按 HEAD 只回长度和空正文，
    // 但下游仍是 GET，必须按「实际发出的空正文」重建组帧，否则客户端会
    // 一直等一个不会来的 Content-Length 正文。
    let upstream_head = req.method.eq_ignore_ascii_case("HEAD");
    if upstream_head && !client_head {
        for name in [
            "content-length",
            "transfer-encoding",
            "content-encoding",
            "content-range",
        ] {
            http1::remove_header(&mut head.headers, name);
        }
        http1::set_header(&mut head.headers, "Content-Length", "0");
        logging::info(
            "mitm",
            format!(
                "#{} MITM {} {} 上游 HEAD/下游有正文，按空正文重建响应",
                conn_id,
                host,
                http1::redact_path(&req.path)
            ),
        );
    }
    if let Err(e) = http1::validate_response_headers(&head.headers) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("上游响应分帧头冲突: {e}"),
        ));
    }
    let framing = http1::response_framing(&head, &req.method);
    let upstream_keep = state.pool.enabled()
        && framing != Framing::Eof
        && http1::response_keep_alive(head.version, &head.headers);
    // 客户端明确拒绝 identity（`identity;q=0` 或 `*;q=0`）时，源站仍回
    // 明文 200 不能原样下发；重压只发生在正文改写路径，这里按最终响应
    // 再核一次原始偏好，违规直接 406。
    let client_accept = http1::merged_accept_encoding(
        req.headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, value)| value.as_str()),
    );
    let client_rejects_identity = client_accept
        .as_deref()
        .map(|value| !http1::identity_acceptable(value))
        .unwrap_or(false);
    let response_plain = http1::get_header(&head.headers, "content-encoding")
        .map(|value| value.trim().is_empty() || value.eq_ignore_ascii_case("identity"))
        .unwrap_or(true);
    if has_body_rewrite
        && client_rejects_identity
        && response_plain
        && !client_head
        && !h1_bodyless(head.status)
        && framing != Framing::None
    {
        logging::info(
            "mitm",
            format!(
                "#{} MITM {} {} 客户端拒绝 identity，源站回明文 -> 406",
                conn_id,
                host,
                http1::redact_path(&req.path)
            ),
        );
        let headers: Headers = vec![
            ("Connection".into(), "close".into()),
            ("Content-Length".into(), "0".into()),
        ];
        cio.stream
            .write_all(&http1::serialize_response(
                406,
                "Not Acceptable",
                &headers,
                &[],
            ))
            .await?;
        cio.stream.flush().await?;
        return Ok(false);
    }
    let (header_ops, mut response_body_ops, deferred_rules) =
        plan.response_ops(req, head.status, &head.headers, known_body, None);
    // 事件流判定必须用源站原始响应头。头规则可能把 text/event-stream
    // 改成 text/plain/JSON；改写后的头只用于下发，若拿它判断流式，
    // 正文会被整包缓冲，首条事件直到连接结束才吐出。
    let origin_ctype = http1::get_header(&head.headers, "content-type").unwrap_or("");
    let mut resp_headers = head.headers.clone();
    loon::apply_header_ops(&mut resp_headers, &header_ops);
    let limit = state.engine.body_limit;
    let ctype = http1::get_header(&resp_headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let text_like = ctype.is_empty()
        || ["json", "text", "html", "xml", "javascript"]
            .iter()
            .any(|t| ctype.contains(t));
    let script_url = match_url(host, target.port, &req.path);
    // 本次编码没有交集时（body_encoding_skip）正文一律不碰：不解压、不缓冲、
    // 不跑读正文的脚本，原样按源站编码透传。
    let response_body_rewrite =
        !body_encoding_skip && (!body_rules.is_empty() || !response_body_ops.is_empty());
    // 注意：response_body_rewrite 只用于「要不要缓冲正文」；
    // 它不代表本次真的改写了正文，因此不能再用来关掉响应脚本。
    // 响应阶段被端正 (mock) 关掉时，无正文路径也不再补跑头脚本。
    // 正文规则/正文动作不能预先禁用脚本：规则进了 hits 只说明 URL 命中，
    // 正文条件可能明确为假，真正的互斥放到正文阶段按 body_changed 决定。
    let (_, script_disabled_resp) = script_disable_flags(
        plan.terminal.is_some(),
        plan.request_mock.is_some(),
        !plan.request_body_ops.is_empty(),
        false,
    );
    // 头脚本不读正文，压缩协商回退（body_encoding_skip）只该关掉正文解码/
    // 改写/读正文脚本，不能把头脚本一起跳过。
    let scripts_for_url = state
        .engine
        .scripts
        .has_phase(&script_url, ScriptPhase::Response);
    // 状态码/方法/请求头已能排除的脚本不触发正文缓冲；否则「只匹配 404」
    // 的脚本会让 200 响应的头也等到正文收完才发。
    let response_scripts_possible = state.engine.scripts.response_scripts_possible_head(
        &script_url,
        &req.method,
        &req.headers,
        known_body.unwrap_or(&[]),
        known_body.is_some() || req.body == http1::BodyKind::None,
        head.status,
        &head.headers,
    );
    let response_scripts = !body_encoding_skip && scripts_for_url && response_scripts_possible;
    // 只有「确实可能读/改响应正文」的脚本才值得等正文；纯头脚本必须在响应头
    // 阶段执行，否则普通 JSON/chunked 会被无谓地缓冲到结束。
    let response_scripts_need_body = response_scripts
        && state.engine.scripts.response_body_possible_head(
            &script_url,
            &req.method,
            &req.headers,
            known_body.unwrap_or(&[]),
            known_body.is_some() || req.body == http1::BodyKind::None,
            head.status,
            &head.headers,
        );
    let binary_response_scripts = response_scripts
        && state
            .engine
            .scripts
            .has_binary_phase(&script_url, ScriptPhase::Response);
    let has_body_work = !body_encoding_skip
        && (response_body_rewrite || response_scripts_need_body || deferred_rules);
    let content_length = match framing {
        Framing::Length(n) => Some(n as usize),
        _ => None,
    };
    // 事件流必须逐块转发：把 SSE 正文缓冲到连接结束，等于让客户端到最后才
    // 收到第一条消息（只加响应头的脚本也会命中这条路径）。
    let event_stream = is_streaming_content_type(origin_ctype);
    // 206 的正文与 Content-Range 绑定：改字节数会让分段/续传拼错，
    // 只保留原始字节，头脚本仍可跑。
    let partial_content = head.status == 206;
    // 响应头已经改写，正文不必进缓冲：非文本大响应/超过 2 MiB 的正文直接透传。
    // 先 flush 已写出的头，再 pipe 剩余字节，保证 chunked 前缀不丢。
    let early_bypass = if (event_stream || partial_content) && framing != Framing::None {
        Some(if event_stream {
            BodyBypass::EventStream
        } else {
            BodyBypass::PartialContent
        })
    } else if has_body_work && framing != Framing::None {
        body_bypass_reason(text_like, binary_response_scripts, content_length, limit)
    } else {
        None
    };
    if let Some(reason) = early_bypass {
        ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
        logging::info(
            "mitm",
            format!(
                "#{} {} {} 正文提前直通（{}，{} 字节）",
                conn_id,
                host,
                http1::redact_path(&req.path),
                match reason {
                    BodyBypass::NonText => "非文本",
                    BodyBypass::TooLarge => "超过 2MiB",
                    BodyBypass::EventStream => "事件流",
                    BodyBypass::PartialContent => "206 分段",
                },
                content_length
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "chunked".into())
            ),
        );
        // 正文不进脚本，但「只改头」的响应脚本仍要跑：它不依赖正文，
        // 跳过会让二进制/超限响应整条规则失效。依赖正文的脚本由 body_known=false 过滤。
        if scripts_for_url && !script_disabled_resp {
            let outcome = state
                .run_response_header_scripts(
                    &script_url,
                    &req.method,
                    head.status,
                    &mut resp_headers,
                    req,
                    known_body,
                )
                .await;
            if outcome.aborted() {
                return Ok(false);
            }
            if let Some(status) = outcome.status() {
                head.status = status;
            }
        }
        if h1_bodyless(head.status) {
            // 脚本把状态改成了 204/205/304：头已改，正文一律不发。
            // 源站剩余字节不读、上游连接不复用（不 mark_reusable），
            // 避免旧正文串进同一上游连接的下一条响应。
            let mut h = resp_headers.clone();
            strip_body_digest_headers(&mut h);
            http1::set_header(
                &mut h,
                "Connection",
                if req.keep_alive {
                    "keep-alive"
                } else {
                    "close"
                },
            );
            cio.stream
                .write_all(&http1::serialize_response(
                    head.status,
                    &head.reason,
                    &h,
                    &[],
                ))
                .await?;
            cio.stream.flush().await?;
            return Ok(req.keep_alive);
        }
        let mut h = resp_headers.clone();
        match framing {
            Framing::Length(n) => http1::set_header(&mut h, "Content-Length", &n.to_string()),
            Framing::Chunked => http1::set_header(&mut h, "Transfer-Encoding", "chunked"),
            _ => {}
        }
        let keep = framing != Framing::Eof;
        http1::set_header(
            &mut h,
            "Connection",
            if keep && req.keep_alive {
                "keep-alive"
            } else {
                "close"
            },
        );
        cio.stream
            .write_all(&http1::serialize_response(
                head.status,
                &head.reason,
                &h,
                &[],
            ))
            .await?;
        cio.stream.flush().await?;
        if client_head {
            // 原始 HEAD：只回头，上游正文排空后再复用连接。
            match framing {
                Framing::Length(n) => up.pipe_n(&mut tokio::io::sink(), n).await?,
                Framing::Chunked => up.pipe_chunked(&mut tokio::io::sink()).await?,
                Framing::Eof => up.pipe_rest(&mut tokio::io::sink()).await?,
                Framing::None => {}
            }
        } else {
            match framing {
                Framing::Length(n) => up.pipe_n(&mut cio.stream, n).await?,
                Framing::Chunked => up.pipe_chunked(&mut cio.stream).await?,
                Framing::Eof => up.pipe_rest(&mut cio.stream).await?,
                Framing::None => {}
            }
        }
        if upstream_keep {
            lease.mark_reusable();
        }
        return Ok(keep);
    }
    let can_rewrite =
        has_body_work && framing != Framing::None && (text_like || binary_response_scripts);

    if can_rewrite {
        // 先按原始组帧收字节（不解码），超限可无缝转透传。
        let mut chunk_remainder = None;
        let (raw_body, exceeded) = match framing {
            Framing::Length(n) if n <= limit as u64 => {
                let b = tokio::time::timeout(Duration::from_secs(120), up.read_n(n as usize))
                    .await
                    .map_err(|_| outbound::io_err("上游响应体超时"))??;
                (b, false)
            }
            Framing::Chunked => {
                let (b, remainder) = tokio::time::timeout(
                    Duration::from_secs(120),
                    up.read_chunked_raw_limit(limit),
                )
                .await
                .map_err(|_| outbound::io_err("上游响应体超时"))??;
                chunk_remainder = remainder;
                (b, chunk_remainder.is_some())
            }
            _ => tokio::time::timeout(Duration::from_secs(120), up.read_to_end_limit(limit))
                .await
                .map_err(|_| outbound::io_err("上游响应体超时"))??,
        };
        if exceeded {
            // 超过改写上限：正文不进脚本，但「只改头」的响应脚本仍要跑。
            if scripts_for_url && !script_disabled_resp {
                let outcome = state
                    .run_response_header_scripts(
                        &script_url,
                        &req.method,
                        head.status,
                        &mut resp_headers,
                        req,
                        known_body,
                    )
                    .await;
                if outcome.aborted() {
                    return Ok(false);
                }
                if let Some(status) = outcome.status() {
                    head.status = status;
                }
            }
            if h1_bodyless(head.status) {
                // 状态被改成 204/205/304：raw_body 与剩余分块全部丢弃。
                let mut h = resp_headers.clone();
                strip_body_digest_headers(&mut h);
                http1::set_header(&mut h, "Connection", "close");
                cio.stream
                    .write_all(&http1::serialize_response(
                        head.status,
                        &head.reason,
                        &h,
                        &[],
                    ))
                    .await?;
                cio.stream.flush().await?;
                return Ok(false);
            }
            // 原样透传剩余字节，保持原始组帧
            let mut h = resp_headers.clone();
            http1::set_header(&mut h, "Connection", "close");
            if chunk_remainder.is_some() {
                http1::remove_header(&mut h, "Content-Length");
                http1::set_header(&mut h, "Transfer-Encoding", "chunked");
            }
            ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
            cio.stream
                .write_all(&http1::serialize_response(
                    head.status,
                    &head.reason,
                    &h,
                    &[],
                ))
                .await?;
            if client_head {
                // 原始 HEAD：头已写，正文丢弃；这条分支本就 close，不复用上游。
                cio.stream.flush().await?;
                return Ok(false);
            }
            cio.stream.write_all(&raw_body).await?;
            cio.stream.flush().await?;
            match chunk_remainder {
                Some(http1::ChunkedRemainder::Chunks) => up.pipe_chunked(&mut cio.stream).await?,
                Some(http1::ChunkedRemainder::Trailers) => {
                    up.pipe_chunked_trailers(&mut cio.stream).await?
                }
                None => up.pipe_rest(&mut cio.stream).await?,
            }
            return Ok(false);
        }
        // chunked 的尾字段不是正文的一部分，decode_chunked 会把它丢掉。
        // 正文改写后若要保留有效尾字段，必须从原始组帧里单独取出来。
        let mut chunked_trailers = if framing == Framing::Chunked {
            http1::chunked_trailers(&raw_body)
        } else {
            Vec::new()
        };
        let decoded = if framing == Framing::Chunked {
            match http1::decode_chunked(&raw_body) {
                Some(d) => d,
                None => {
                    // chunked 不完整：正文不进脚本，只改头的脚本照常执行后再透传。
                    if scripts_for_url && !script_disabled_resp {
                        let outcome = state
                            .run_response_header_scripts(
                                &script_url,
                                &req.method,
                                head.status,
                                &mut resp_headers,
                                req,
                                known_body,
                            )
                            .await;
                        if outcome.aborted() {
                            return Ok(false);
                        }
                        if let Some(status) = outcome.status() {
                            head.status = status;
                        }
                    }
                    ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
                    let mut h = resp_headers.clone();
                    http1::set_header(&mut h, "Connection", "close");
                    if h1_bodyless(head.status) {
                        // 头脚本把状态改成 204/304 时，即使 chunked 解码失败
                        // 也只能发空正文，旧原始分块和摘要头一律丢弃。
                        strip_body_digest_headers(&mut h);
                        cio.stream
                            .write_all(&http1::serialize_response(
                                head.status,
                                &head.reason,
                                &h,
                                &[],
                            ))
                            .await?;
                    } else {
                        cio.stream
                            .write_all(&http1::serialize_response(
                                head.status,
                                &head.reason,
                                &h,
                                &raw_body,
                            ))
                            .await?;
                    }
                    cio.stream.flush().await?;
                    return Ok(false);
                }
            }
        } else {
            raw_body.clone()
        };
        let enc = http1::get_header(&head.headers, "content-encoding").unwrap_or("");
        match http1::decode_content_limited(&decoded, enc, limit) {
            Some(plain) => {
                let original_len = plain.len();
                if deferred_rules {
                    let (ops, body_ops, _) = plan.response_ops(
                        req,
                        head.status,
                        &head.headers,
                        known_body,
                        Some(&plain),
                    );
                    resp_headers = head.headers.clone();
                    loon::apply_header_ops(&mut resp_headers, &ops);
                    response_body_ops = body_ops;
                }
                let Some((new_body, body_changed)) =
                    rewrite_response_body(plain, body_rules, &response_body_ops, limit)
                else {
                    // 改写后超过上限：不能把放大后的正文发给客户端，回退原始响应。
                    ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
                    // 正文回退不影响「只改头」的响应脚本：它不读正文，跳过会让整条
                    // 规则在大响应上失效（此前脚本加的响应头会整个消失）。
                    if scripts_for_url && !script_disabled_resp {
                        let outcome = state
                            .run_response_header_scripts(
                                &script_url,
                                &req.method,
                                head.status,
                                &mut resp_headers,
                                req,
                                known_body,
                            )
                            .await;
                        if outcome.aborted() {
                            return Ok(false);
                        }
                        if let Some(status) = outcome.status() {
                            head.status = status;
                        }
                    }
                    let mut h = resp_headers.clone();
                    let keep = framing != Framing::Eof;
                    http1::set_header(
                        &mut h,
                        "Connection",
                        if keep && req.keep_alive {
                            "keep-alive"
                        } else {
                            "close"
                        },
                    );
                    if h1_bodyless(head.status) {
                        // 脚本把状态改成 204/205/304：按 RFC 不发正文，连接不复用。
                        strip_body_digest_headers(&mut h);
                        http1::set_header(&mut h, "Connection", "close");
                        cio.stream
                            .write_all(&http1::serialize_response(
                                head.status,
                                &head.reason,
                                &h,
                                &[],
                            ))
                            .await?;
                        cio.stream.flush().await?;
                        return Ok(false);
                    }
                    cio.stream
                        .write_all(&http1::serialize_response(
                            head.status,
                            &head.reason,
                            &h,
                            &raw_body,
                        ))
                        .await?;
                    cio.stream.flush().await?;
                    return Ok(keep);
                };
                let mut status_out = head.status;
                let mut headers_out = resp_headers.clone();
                let mut body_out = new_body;
                let mut body_changed = body_changed;
                let mut script_changed = false;
                // 只有本次真的改写了正文才跳过脚本；未命中的正文规则不应连累纯头脚本。
                if !body_changed && response_scripts {
                    let msg_in = response_script_message(
                        &script_url,
                        &req.method,
                        status_out,
                        &headers_out,
                        &body_out,
                    );
                    let request =
                        request_script_message(&script_url, req, known_body.unwrap_or_default());
                    let request_body_known =
                        known_body.is_some() || req.body == http1::BodyKind::None;
                    let batch = state
                        .run_scripts_with_context(
                            ScriptPhase::Response,
                            &script_url,
                            &msg_in,
                            Some(request),
                            request_body_known,
                            true,
                        )
                        .await;
                    if !batch.errors.is_empty() {
                        logging::warn(
                            "mitm",
                            format!(
                                "#{} 响应脚本 {} 条，问题: {}",
                                conn_id,
                                batch.matched,
                                batch.errors.join("; ")
                            ),
                        );
                    }
                    // $done() 中止必须在写出任何响应头之前处理：正文缓冲路径
                    // 之前只检查了 matched，脚本的 aborted 被静默忽略，客户端
                    // 会收到一份本应被放弃的完整响应。
                    if batch.aborted {
                        logging::info(
                            "mitm",
                            format!(
                                "#{} MITM {} {} 响应脚本 $done() 中止，关闭客户端连接",
                                conn_id,
                                host,
                                http1::redact_path(&req.path)
                            ),
                        );
                        return Ok(false);
                    }
                    if batch.matched > 0 {
                        if batch.message.body_len() > limit {
                            logging::warn(
                                "mitm",
                                format!(
                                    "#{} 响应脚本输出 {} 字节超过上限，丢弃脚本结果",
                                    conn_id,
                                    batch.message.body_len()
                                ),
                            );
                        } else {
                            let body_bytes = batch.message.body_bytes().to_vec();
                            // 脚本改正文同样算正文变化：ETag 必须跟着失效，
                            // 否则客户端拿旧校验值换回旧正文。
                            if body_bytes != body_out {
                                body_changed = true;
                            }
                            // 脚本头是键值视图，同名多值会被折叠：只写脚本真正改过的字段，
                            // 没动的 Set-Cookie 等必须保留源站全部条目。
                            let merged = merge_script_headers(&headers_out, &batch.message.headers);
                            script_changed = body_bytes != body_out
                                || batch.message.status != status_out
                                || merged != headers_out;
                            body_out = body_bytes;
                            if let Some(status) = script_final_status(batch.message.status) {
                                status_out = status;
                            }
                            headers_out = merged;
                        }
                    }
                }
                let changed = body_changed || script_changed;
                // 只改响应头/状态、正文一个字节都没动：保留源站原始编码、
                // 原始组帧与尾部字段。重压会同时让 Content-Digest 和
                // chunked trailer 失真，这里直接原样回填。
                if changed && !body_changed && !h1_bodyless(status_out) {
                    let mut h = headers_out.clone();
                    let keep = framing != Framing::Eof;
                    http1::set_header(
                        &mut h,
                        "Connection",
                        if keep && req.keep_alive {
                            "keep-alive"
                        } else {
                            "close"
                        },
                    );
                    let reason = if status_out == head.status {
                        head.reason.clone()
                    } else {
                        "OK".to_string()
                    };
                    let body: &[u8] = if client_head {
                        http1::remove_header(&mut h, "Transfer-Encoding");
                        http1::set_header(&mut h, "Content-Length", &body_out.len().to_string());
                        &[]
                    } else {
                        // 脚本可能整组替换响应头、把长度字段弄丢。客户端仍按
                        // 原连接等待时，必须按实际组帧恢复边界：定长写回
                        // Content-Length，chunked 写回 Transfer-Encoding，
                        // EOF 组帧则发完关闭连接。
                        match framing {
                            Framing::Length(n) => {
                                http1::remove_header(&mut h, "Transfer-Encoding");
                                http1::set_header(&mut h, "Content-Length", &n.to_string());
                            }
                            Framing::Chunked => {
                                http1::remove_header(&mut h, "Content-Length");
                                http1::set_header(&mut h, "Transfer-Encoding", "chunked");
                            }
                            Framing::Eof => {
                                http1::remove_header(&mut h, "Content-Length");
                                http1::remove_header(&mut h, "Transfer-Encoding");
                            }
                            Framing::None => {
                                http1::remove_header(&mut h, "Transfer-Encoding");
                                http1::set_header(
                                    &mut h,
                                    "Content-Length",
                                    &body_out.len().to_string(),
                                );
                            }
                        }
                        &raw_body
                    };
                    cio.stream
                        .write_all(&http1::serialize_response(status_out, &reason, &h, body))
                        .await?;
                    cio.stream.flush().await?;
                    ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
                    host_stats::record(&host, host_stats::Metric::Rewritten);
                    logging::info(
                        "mitm",
                        format!(
                            "#{} MITM {} {} -> {} 仅改头，正文与组帧保持原样 {} 字节",
                            conn_id,
                            host,
                            http1::redact_path(&req.path),
                            status_out,
                            raw_body.len()
                        ),
                    );
                    if upstream_keep {
                        lease.mark_reusable();
                    }
                    return Ok(keep);
                }
                let mut reencoded: Option<&'static str> = None;
                let mut h = headers_out;
                for k in ["transfer-encoding", "content-encoding", "content-length"] {
                    http1::remove_header(&mut h, k);
                }
                if changed {
                    // 脚本把状态改成 204/304 时按 RFC 不得带正文；长度字段也要清，
                    // 否则 h1/h2 都会把原正文发出去。两种协议共用这条判断。
                    let bodyless_status = h1_bodyless(status_out);
                    if bodyless_status {
                        body_out.clear();
                        for k in ["content-length", "transfer-encoding", "content-encoding"] {
                            http1::remove_header(&mut h, k);
                        }
                        // 正文都不发了，尾字段和 Trailer 声明也不能留着。
                        http1::remove_header(&mut h, "Trailer");
                        // 即使脚本只改了状态、没改正文，204/304 也不再发送
                        // 源站 Content-Digest/Digest，否则客户端会校验失败。
                        strip_body_digest_headers(&mut h);
                    } else if !body_out.is_empty() {
                        // 改写后必须按客户端实际接受的编码重压（gzip 或 deflate），
                        // 不能退回到它明确拒绝的明文。多行 Accept-Encoding 合并后判定。
                        let client_accept = http1::merged_accept_encoding(
                            req.headers
                                .iter()
                                .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                                .map(|(_, v)| v.as_str()),
                        );
                        match http1::choose_reencode(enc, client_accept.as_deref()) {
                            Some("identity") => {}
                            Some(target @ ("gzip" | "deflate")) => {
                                let src = body_out.clone();
                                let joined = tokio::task::spawn_blocking(move || {
                                    if target == "gzip" {
                                        http1::gzip_encode(&src)
                                    } else {
                                        http1::deflate_encode(&src)
                                    }
                                })
                                .await;
                                match joined {
                                    Ok(Ok(z)) => {
                                        body_out = z;
                                        http1::set_header(
                                            &mut h,
                                            "Content-Encoding",
                                            if target == "gzip" { "gzip" } else { "deflate" },
                                        );
                                        reencoded = Some(target);
                                    }
                                    _ => {
                                        // 重压失败：保留源站原始压缩字节，不能把
                                        // identity 发给明确拒绝明文的客户端。
                                        body_out = raw_body.clone();
                                        if !enc.is_empty() {
                                            http1::set_header(&mut h, "Content-Encoding", enc);
                                        }
                                        reencoded = Some("original");
                                    }
                                }
                            }
                            _ => {
                                // 客户端既不接受源站编码、也不接受可重压的编码，
                                // 且拒绝 identity：保留源站原始压缩响应。
                                body_out = raw_body.clone();
                                if !enc.is_empty() {
                                    http1::set_header(&mut h, "Content-Encoding", enc);
                                }
                                reencoded = Some("original");
                            }
                        }
                        if matches!(reencoded, Some("original")) {
                            // 回退到源站原始压缩字节：沿用原始分块，尾部字段
                            // 仍在 raw_body 里，不能被改写成长度响应。
                            match framing {
                                Framing::Length(n) => {
                                    http1::set_header(&mut h, "Content-Length", &n.to_string())
                                }
                                Framing::Chunked => {
                                    http1::set_header(&mut h, "Transfer-Encoding", "chunked")
                                }
                                _ => http1::set_header(
                                    &mut h,
                                    "Content-Length",
                                    &body_out.len().to_string(),
                                ),
                            }
                        } else {
                            // 正文真的被替换了。源站分块里的有效尾字段要跟着
                            // 重新组帧下发；只有因正文变化而失效的摘要类字段
                            // 需要移除。没有任何有效尾字段时才允许转定长，
                            // 且必须同步删除 Trailer 声明。
                            let wire_body_changed =
                                body_changed && !matches!(reencoded, Some("original"));
                            chunked_trailers.retain(|(name, _)| !is_digest_trailer_name(name));
                            if wire_body_changed
                                && !client_head
                                && framing == Framing::Chunked
                                && !chunked_trailers.is_empty()
                            {
                                body_out = http1::encode_chunked(&body_out, &chunked_trailers);
                                http1::remove_header(&mut h, "Content-Length");
                                http1::set_header(&mut h, "Transfer-Encoding", "chunked");
                                sync_trailer_header(&mut h, &chunked_trailers);
                            } else {
                                http1::set_header(
                                    &mut h,
                                    "Content-Length",
                                    &body_out.len().to_string(),
                                );
                                if framing == Framing::Chunked {
                                    http1::remove_header(&mut h, "Trailer");
                                }
                            }
                        }
                    } else {
                        http1::set_header(&mut h, "Content-Length", "0");
                        if framing == Framing::Chunked {
                            http1::remove_header(&mut h, "Trailer");
                        }
                    }
                    // 正文实际变了，原来的 ETag/Last-Modified 不再代表这份内容，
                    // 留着会让客户端拿旧校验值换回旧正文。
                    if body_changed && !matches!(reencoded, Some("original")) {
                        http1::remove_header(&mut h, "ETag");
                        http1::remove_header(&mut h, "Last-Modified");
                        // Content-Digest / Digest 描述的是源站原始字节，
                        // 改写后保留会让下游校验者拒收。
                        http1::remove_header(&mut h, "Content-Digest");
                        http1::remove_header(&mut h, "Digest");
                        http1::remove_header(&mut h, "Content-MD5");
                    }
                } else {
                    // Keep the original encoding and wire framing on a no-op.
                    body_out = raw_body;
                    if !enc.is_empty() {
                        http1::set_header(&mut h, "Content-Encoding", enc);
                    }
                    match framing {
                        Framing::Length(n) => {
                            http1::set_header(&mut h, "Content-Length", &n.to_string())
                        }
                        Framing::Chunked => {
                            http1::set_header(&mut h, "Transfer-Encoding", "chunked")
                        }
                        _ => {}
                    }
                }
                let keep = framing != Framing::Eof;
                http1::set_header(
                    &mut h,
                    "Connection",
                    if keep && req.keep_alive {
                        "keep-alive"
                    } else {
                        "close"
                    },
                );
                let reason = if status_out == head.status {
                    head.reason.clone()
                } else {
                    "OK".to_string()
                };
                if client_head {
                    // 原始 HEAD：正文已完整收下（可复用连接），但客户端只收头。
                    // 长度声明按「GET 会拿到的这份正文」给出，分块头必须去掉。
                    http1::remove_header(&mut h, "Transfer-Encoding");
                    http1::set_header(&mut h, "Content-Length", &body_out.len().to_string());
                    cio.stream
                        .write_all(&http1::serialize_response(status_out, &reason, &h, &[]))
                        .await?;
                    cio.stream.flush().await?;
                    if upstream_keep {
                        lease.mark_reusable();
                    }
                    return Ok(keep);
                }
                cio.stream
                    .write_all(&http1::serialize_response(
                        status_out, &reason, &h, &body_out,
                    ))
                    .await?;
                cio.stream.flush().await?;
                if changed {
                    ctx.stats.mitm_rewritten.fetch_add(1, Ordering::Relaxed);
                    host_stats::record(&host, host_stats::Metric::Rewritten);
                    logging::info(
                        "mitm",
                        format!(
                            "#{} MITM {} {} -> {} 改写 {} {}→{} 字节",
                            conn_id,
                            host,
                            http1::redact_path(&req.path),
                            status_out,
                            match reencoded {
                                Some("gzip") => "h1/gzip",
                                Some("deflate") => "h1/deflate",
                                Some("original") => "h1/保留原压缩",
                                _ => "h1",
                            },
                            original_len,
                            body_out.len()
                        ),
                    );
                }
                if upstream_keep {
                    lease.mark_reusable();
                }
                return Ok(keep);
            }
            None => {
                // br 等无法解码，或解压后超过上限：原样透传（完整收到的原始字节）。
                // accept-encoding 已剥 br/zstd，这里多数是解压后超限；补归因日志。
                ctx.stats.mitm_body_bypassed.fetch_add(1, Ordering::Relaxed);
                logging::info(
                    "mitm",
                    format!(
                        "{} {} http1 正文直通（无法解码或解压后超限 encoding={} 字节={}）",
                        host,
                        http1::redact_path(&req.path),
                        if enc.is_empty() { "identity" } else { enc },
                        decoded.len()
                    ),
                );
                if scripts_for_url && !script_disabled_resp {
                    let outcome = state
                        .run_response_header_scripts(
                            &script_url,
                            &req.method,
                            head.status,
                            &mut resp_headers,
                            req,
                            known_body,
                        )
                        .await;
                    if outcome.aborted() {
                        return Ok(false);
                    }
                    if let Some(status) = outcome.status() {
                        head.status = status;
                    }
                }
                let mut h = resp_headers.clone();
                let keep = framing != Framing::Eof;
                http1::set_header(
                    &mut h,
                    "Connection",
                    if keep && req.keep_alive {
                        "keep-alive"
                    } else {
                        "close"
                    },
                );
                cio.stream
                    .write_all(&http1::serialize_response(
                        head.status,
                        &head.reason,
                        &h,
                        if client_head { &[] } else { &raw_body },
                    ))
                    .await?;
                cio.stream.flush().await?;
                if upstream_keep {
                    lease.mark_reusable();
                }
                return Ok(keep);
            }
        }
    }

    // 透传路径：不碰正文，按原始组帧搬运。
    // 无正文响应（304/204）同样要跑「只改头」脚本，否则刷新时响应头脚本整条失效。
    if scripts_for_url && !script_disabled_resp {
        let outcome = state
            .run_response_header_scripts(
                &script_url,
                &req.method,
                head.status,
                &mut resp_headers,
                req,
                known_body,
            )
            .await;
        if outcome.aborted() {
            return Ok(false);
        }
        if let Some(status) = outcome.status() {
            head.status = status;
        }
    }
    if h1_bodyless(head.status) {
        // 只改头脚本把状态改成 204/205/304：正文一律不发，上游连接不复用。
        let mut h = resp_headers.clone();
        http1::set_header(
            &mut h,
            "Connection",
            if req.keep_alive {
                "keep-alive"
            } else {
                "close"
            },
        );
        cio.stream
            .write_all(&http1::serialize_response(
                head.status,
                &head.reason,
                &h,
                &[],
            ))
            .await?;
        cio.stream.flush().await?;
        return Ok(req.keep_alive);
    }
    // 用户响应头动作可能删掉 Content-Length/Transfer-Encoding；协议组帧头必须补回，
    // 否则 keep-alive 客户端无法判断正文结束。
    let mut h = resp_headers.clone();
    match framing {
        Framing::Length(n) => http1::set_header(&mut h, "Content-Length", &n.to_string()),
        Framing::Chunked => http1::set_header(&mut h, "Transfer-Encoding", "chunked"),
        _ => {}
    }
    let keep = framing != Framing::Eof;
    http1::set_header(
        &mut h,
        "Connection",
        if keep && req.keep_alive {
            "keep-alive"
        } else {
            "close"
        },
    );
    cio.stream
        .write_all(&http1::serialize_response(
            head.status,
            &head.reason,
            &h,
            &[],
        ))
        .await?;
    if client_head {
        // 原始 HEAD：头已写，上游正文排空后才允许复用这条上游连接。
        match framing {
            Framing::Length(n) => up.pipe_n(&mut tokio::io::sink(), n).await?,
            Framing::Chunked => up.pipe_chunked(&mut tokio::io::sink()).await?,
            Framing::Eof => up.pipe_rest(&mut tokio::io::sink()).await?,
            Framing::None => {
                cio.stream.flush().await?;
            }
        }
        if upstream_keep {
            lease.mark_reusable();
        }
        return Ok(keep);
    }
    match framing {
        Framing::Length(n) => up.pipe_n(&mut cio.stream, n).await?,
        Framing::Chunked => up.pipe_chunked(&mut cio.stream).await?,
        Framing::Eof => up.pipe_rest(&mut cio.stream).await?,
        Framing::None => {
            cio.stream.flush().await?;
        }
    }
    if upstream_keep {
        lease.mark_reusable();
    }
    Ok(keep)
}

#[cfg(test)]
mod tls_abort_tests {
    use super::is_client_tls_abort;
    use std::io::{Error, ErrorKind};

    /// tokio-rustls 把 rustls::Error 包成 ErrorKind::InvalidData。
    fn tls_err(msg: &str) -> Error {
        Error::new(ErrorKind::InvalidData, msg)
    }

    /// cronet 连接池预热后弃连：绝不能据此拉黑整个域名。
    #[test]
    fn pool_abort_is_not_cert_failure() {
        for m in [
            "peer closed connection without sending TLS close_notify: https://docs.rs/rustls",
            "unexpected eof while reading",
            "Connection reset by peer (os error 104)",
            "Broken pipe (os error 32)",
            "connection aborted",
            "connection closed",
        ] {
            assert!(is_client_tls_abort(&tls_err(m)), "应判为弃连: {}", m);
        }
        // IO kind 直接命中，不依赖错误文案。
        for k in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
        ] {
            assert!(
                is_client_tls_abort(&Error::new(k, "no detail")),
                "应判为弃连 kind: {:?}",
                k
            );
        }
    }

    /// 客户端主动取消握手：必须按弃连处理，否则整个域名在 fail_open_ttl 内不解密。
    #[test]
    fn client_canceled_alert_is_abort() {
        for m in [
            "received fatal alert: UserCanceled",
            "received fatal alert: CloseNotify",
            "received fatal alert: NoRenegotiation",
        ] {
            assert!(is_client_tls_abort(&tls_err(m)), "应判为弃连: {}", m);
        }
    }

    /// 真正的证书不受信：仍保留临时放行兜底，避免反复解密失败。
    #[test]
    fn real_cert_failure_keeps_bypass() {
        for m in [
            "invalid peer certificate: UnknownIssuer",
            "peer sent fatal alert: BadCertificate",
            "received fatal alert: UnknownCA",
            "received fatal alert: CertificateUnknown",
            "received fatal alert: UnsupportedCertificate",
            "received fatal alert: CertificateExpired",
            "decrypt error",
        ] {
            assert!(!is_client_tls_abort(&tls_err(m)), "应判为真失败: {}", m);
        }
    }

    /// 单条连接的协议/版本不兼容：客户端会换参数重试并成功，不能封整个域名。
    #[test]
    fn protocol_mismatch_is_abort() {
        for m in [
            "received fatal alert: HandshakeFailure",
            "received fatal alert: ProtocolVersion",
            "received fatal alert: NoApplicationProtocol",
        ] {
            assert!(is_client_tls_abort(&tls_err(m)), "应判为弃连: {}", m);
        }
    }

    /// 未知错误保守起见按真失败处理，不放宽拉黑条件。
    #[test]
    fn unknown_error_is_not_abort() {
        assert!(!is_client_tls_abort(&tls_err("some other failure")));
    }
}

/// 域名近期一次都没成功过：连败三次按整域放行（4.9.11 及以前的老行为）。
#[test]
fn cold_host_falls_back_to_domain_bypass() {
    let host = "streak-cold.test";
    let uid = Some(10001);
    let ip = Some(std::net::IpAddr::from([203, 0, 113, 7]));
    assert!(matches!(
        note_handshake_failure(uid, host, ip),
        FailureVerdict::SkipOnly { .. }
    ));
    assert!(matches!(
        note_handshake_failure(uid, host, ip),
        FailureVerdict::SkipOnly { .. }
    ));
    assert!(
        matches!(
            note_handshake_failure(uid, host, ip),
            FailureVerdict::MarkDomain { .. }
        ),
        "第 3 次连续失败应整域放行"
    );
}

/// 同域名别处解密成功过：同一通道再失败一次就封它，但只封这条。
/// 这正是京东那种「主栈正常、服务详情单独 pin」的判据。
#[test]
fn channel_bypass_when_host_decrypts_elsewhere() {
    let host = "streak-channel.test";
    let uid = Some(10001);
    let main: std::net::IpAddr = [203, 0, 113, 10].into();
    let pinned: std::net::IpAddr = [203, 0, 113, 11].into();
    // 主栈先成功一次：证明该域名本身能解密。
    note_handshake_success(uid, host, Some(main));
    assert!(matches!(
        note_handshake_failure(uid, host, Some(pinned)),
        FailureVerdict::SkipOnly { .. }
    ));
    let v = note_handshake_failure(uid, host, Some(pinned));
    assert!(
        matches!(v, FailureVerdict::MarkChannel { channel_fails: 2 }),
        "主栈正常的域名，同一通道失败两次就该只封它: {:?}",
        v
    );
}

/// 同一把键上「成功 + 连续被拒」交替出现（京东式：主栈与 pinned 栈共用一个出口 IP）：
/// 成功清零，只有连续被拒才攒得满，攒满后仍只放行这一条通道。
#[test]
fn mixed_channel_needs_consecutive_rejections() {
    let host = "streak-mixed-channel.test";
    let uid = None;
    let ip: std::net::IpAddr = [203, 0, 113, 21].into();
    note_handshake_success(uid, host, Some(ip));
    // 成功之后被拒一次：只是跳过。
    assert!(matches!(
        note_handshake_failure(uid, host, Some(ip)),
        FailureVerdict::SkipOnly { channel_fails: 1, .. }
    ));
    // 中间又成功一次：把刚才那次清零。
    note_handshake_success(uid, host, Some(ip));
    assert!(matches!(
        note_handshake_failure(uid, host, Some(ip)),
        FailureVerdict::SkipOnly { channel_fails: 1, .. }
    ));
    // 连续第二次被拒（中间没有成功）：放行这条通道。
    assert!(matches!(
        note_handshake_failure(uid, host, Some(ip)),
        FailureVerdict::MarkChannel { channel_fails: 2 }
    ));
}

/// 成功一次就把该域名的「从未成功」状态清掉，之后按通道判定；
/// 成功过的那条通道自己则再也不封。
#[test]
fn success_resets_host_streak() {
    let host = "streak-reset.test";
    let uid = Some(10001);
    let ip: std::net::IpAddr = [203, 0, 113, 30].into();
    let other: std::net::IpAddr = [203, 0, 113, 31].into();
    assert!(matches!(
        note_handshake_failure(uid, host, Some(ip)),
        FailureVerdict::SkipOnly { .. }
    ));
    note_handshake_success(uid, host, Some(ip));
    // 成功过的通道：偶发失败只跳过。
    assert!(matches!(
        note_handshake_failure(uid, host, Some(ip)),
        FailureVerdict::SkipOnly { .. }
    ));
    // 另一条通道从 1 重新数，不继承成功前的域名级失败次数。
    assert!(matches!(
        note_handshake_failure(uid, host, Some(other)),
        FailureVerdict::SkipOnly { channel_fails: 1, .. }
    ));
    assert!(matches!(
        note_handshake_failure(uid, host, Some(other)),
        FailureVerdict::MarkChannel { channel_fails: 2 }
    ));
}

/// 同域名不同 App 的失败不能互串：A 被证书拒绝，B 仍应正常解密。
#[test]
fn bypass_streak_is_isolated_per_uid() {
    let host = "streak-isolation.test";
    let a = Some(10001);
    let b = Some(10002);
    let ip = Some(std::net::IpAddr::from([203, 0, 113, 40]));
    for _ in 0..3 {
        note_handshake_failure(a, host, ip);
    }
    assert!(
        matches!(
            note_handshake_failure(a, host, ip),
            FailureVerdict::MarkDomain { .. }
        ),
        "A 连续失败应只影响 A"
    );
    assert!(
        matches!(
            note_handshake_failure(b, host, ip),
            FailureVerdict::SkipOnly { .. }
        ),
        "B 不应继承 A 的失败"
    );
}

/// 归属查不到（UID=None）也要记账：否则表现就是「每条连接失败一次、永远不放行」。
/// 但未知归属只允许通道级，不做整域放行。
#[test]
fn unknown_uid_still_gets_channel_bypass() {
    let host = "streak-unknown-uid.test";
    let ip = Some(std::net::IpAddr::from([203, 0, 113, 50]));
    assert!(matches!(
        note_handshake_failure(None, host, ip),
        FailureVerdict::SkipOnly { .. }
    ));
    assert!(matches!(
        note_handshake_failure(None, host, ip),
        FailureVerdict::SkipOnly { .. }
    ));
    assert!(
        matches!(
            note_handshake_failure(None, host, ip),
            FailureVerdict::MarkChannel { channel_fails: 3 }
        ),
        "未知归属也要能在第 3 次只放行这条通道"
    );
}

#[cfg(test)]
mod body_bypass_tests {
    use super::{
        body_bypass_reason, match_url, script_disable_flags, split_host_port, BodyBypass,
        BODY_PASSTHROUGH_LIMIT,
    };

    #[test]
    fn small_text_is_buffered() {
        assert_eq!(
            body_bypass_reason(true, false, Some(64 * 1024), 8 * 1024 * 1024),
            None
        );
        assert_eq!(body_bypass_reason(true, false, None, 8 * 1024 * 1024), None);
    }

    #[test]
    fn video_is_passed_through() {
        assert_eq!(
            body_bypass_reason(false, false, Some(1024), 8 * 1024 * 1024),
            Some(BodyBypass::NonText)
        );
        assert_eq!(
            body_bypass_reason(false, false, None, 8 * 1024 * 1024),
            Some(BodyBypass::NonText)
        );
    }

    #[test]
    fn binary_script_may_consume_small_binary() {
        assert_eq!(
            body_bypass_reason(false, true, Some(1024), 8 * 1024 * 1024),
            None
        );
    }

    #[test]
    fn over_two_mib_is_passed_through_even_for_text() {
        assert_eq!(
            body_bypass_reason(
                true,
                false,
                Some(BODY_PASSTHROUGH_LIMIT + 1),
                8 * 1024 * 1024
            ),
            Some(BodyBypass::TooLarge)
        );
        assert_eq!(
            body_bypass_reason(true, false, Some(BODY_PASSTHROUGH_LIMIT), 8 * 1024 * 1024),
            None
        );
    }

    #[test]
    fn configured_smaller_limit_wins() {
        assert_eq!(
            body_bypass_reason(true, false, Some(512 * 1024 + 1), 512 * 1024),
            Some(BodyBypass::TooLarge)
        );
    }
    #[test]
    fn script_disable_table_matches_contract() {
        assert_eq!(
            script_disable_flags(true, false, false, false),
            (true, true)
        );
        assert_eq!(
            script_disable_flags(false, true, false, false),
            (true, true)
        );
        assert_eq!(
            script_disable_flags(false, false, true, false),
            (true, false)
        );
        assert_eq!(
            script_disable_flags(false, false, false, true),
            (false, true)
        );
        assert_eq!(
            script_disable_flags(false, false, false, false),
            (false, false)
        );
    }
}

#[cfg(test)]
mod match_url_tests {
    use super::{match_url, split_host_port};

    /// 生态约定：默认端口不出现。4235 / 8080 这类非默认端口必须保留，
    /// 否则按 `:8080` 写的模块规则会被悄悄废掉。
    #[test]
    fn default_port_is_omitted() {
        assert_eq!(
            match_url("app.bilibili.com", 443, "/Module/List?x=1"),
            "https://app.bilibili.com/Module/List?x=1"
        );
        assert_eq!(
            match_url("app.bilibili.com:443", 443, "/Module/List?x=1"),
            "https://app.bilibili.com/Module/List?x=1"
        );
        // 80 口历史上一直是 https://host/...，这次只剥端口、不改 scheme 语义，
        // 避免把「修端口」混进一次 scheme 变更。
        assert_eq!(match_url("example.com", 80, "/a"), "https://example.com/a");
        assert_eq!(
            match_url("example.com:80", 80, "/a"),
            "https://example.com/a"
        );
    }

    /// 非默认端口也不进 URL：Target.port 是路由产物，写进 URL 会让
    /// 所有按「host 不带端口」写的存量模块失效。
    #[test]
    fn any_port_is_stripped() {
        assert_eq!(
            match_url("example.com", 8443, "/a"),
            "https://example.com/a"
        );
        assert_eq!(
            match_url("example.com:8080", 443, "/a"),
            "https://example.com/a"
        );
    }

    /// query 必须原样保留在匹配 URL 里（日志才脱敏）。
    /// 这一条正是「$ 结尾 pattern 失效」的现场：URL 带 ?，`$` 永远不成立。
    #[test]
    fn query_survives_for_matching() {
        let u = match_url("app.bilibili.com", 443, "/Module/List?page=2&tab=x");
        assert_eq!(u, "https://app.bilibili.com/Module/List?page=2&tab=x");
        assert!(u.ends_with("tab=x"));
    }

    #[test]
    fn path_without_leading_slash_is_fixed() {
        assert_eq!(match_url("h.local", 443, ""), "https://h.local/");
        assert_eq!(match_url("h.local", 443, "a/b"), "https://h.local/a/b");
    }

    #[test]
    fn ipv6_literal_keeps_brackets() {
        assert_eq!(match_url("[fd00::1]", 443, "/a"), "https://[fd00::1]/a");
        assert_eq!(
            match_url("[fd00::1]:8443", 443, "/a"),
            "https://[fd00::1]/a"
        );
    }

    #[test]
    fn split_host_port_variants() {
        assert_eq!(split_host_port("a.com:443"), ("a.com", Some(443)));
        assert_eq!(split_host_port("a.com"), ("a.com", None));
        assert_eq!(split_host_port("[::1]:8443"), ("[::1]", Some(8443)));
        assert_eq!(split_host_port("[::1]"), ("[::1]", None));
        // 冒号后面不是端口（例如非法值）时整体当 host，不能吃掉。
        assert_eq!(split_host_port("a.com:abc"), ("a.com:abc", None));
    }
}

#[cfg(test)]
mod header_merge_tests {
    use super::merge_script_headers;

    fn h(pairs: &[(&str, &str)]) -> super::Headers {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// 脚本只加自定义头时，源站两条 Set-Cookie 必须都保留。
    #[test]
    fn keeps_multi_value_set_cookie_when_script_only_adds_header() {
        let original = h(&[
            ("Set-Cookie", "a=1; Path=/"),
            ("Set-Cookie", "b=2; Path=/"),
            ("Content-Type", "text/html"),
        ]);
        let scripted = h(&[
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", "b=2; Path=/"),
            ("content-type", "text/html"),
            ("X-Test", "1"),
        ]);
        let out = merge_script_headers(&original, &scripted);
        let cookies: Vec<_> = out
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
        assert!(out.iter().any(|(k, v)| k == "X-Test" && v == "1"));
    }

    /// 脚本显式替换同名头时按脚本写回，不能被原始多值盖住。
    #[test]
    fn replaces_header_when_script_changes_value() {
        let original = h(&[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]);
        let scripted = h(&[("Set-Cookie", "a=1")]);
        let out = merge_script_headers(&original, &scripted);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1, "a=1");
    }

    /// 脚本删掉的头不能从原始里补回来。
    #[test]
    fn drops_header_absent_from_script_view() {
        let original = h(&[("Content-Type", "text/html"), ("X-Powered-By", "php")]);
        let scripted = h(&[("Content-Type", "text/html")]);
        let out = merge_script_headers(&original, &scripted);
        assert!(!out.iter().any(|(k, _)| k == "X-Powered-By"));
    }
}

#[cfg(test)]
mod local_response_tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    fn msg(status: u16, body: &[u8]) -> ScriptMessage {
        let mut m = ScriptMessage {
            status,
            ..Default::default()
        };
        m.set_body_bytes(body.to_vec());
        m
    }

    async fn send_and_read(msg: &ScriptMessage, keep_alive: bool, is_head: bool) -> Vec<u8> {
        let (client, mut peer) = duplex(8192);
        let mut cio = http1::Buffered::new(client);
        send_script_response(&mut cio, msg, keep_alive, is_head)
            .await
            .expect("本地响应应写入成功");
        drop(cio);
        let mut out = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            peer.read_to_end(&mut out),
        )
        .await;
        out
    }

    #[tokio::test]
    async fn head_local_response_has_no_body() {
        let out = send_and_read(&msg(200, b"hello"), true, true).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(!text.contains("\r\n\r\nhello"), "HEAD 不应发送正文: {text}");
    }

    #[tokio::test]
    async fn no_content_local_response_drops_body_and_length() {
        let out = send_and_read(&msg(204, b"hello"), true, false).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 204 No Content"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("content-length"),
            "{text}"
        );
        assert!(!text.contains("hello"), "204 不应带正文: {text}");
    }

    #[tokio::test]
    async fn local_response_keeps_body_boundary_for_next_request() {
        let out = send_and_read(&msg(200, b"hello"), true, false).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Content-Length: 5"), "{text}");
        assert!(text.ends_with("hello"), "正文必须完整且只出现一次: {text}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Target;
    use crate::mitm::http1::{BodyKind, RequestHead};
    use regex::Regex;

    fn compact_rule(url: &str, action: LoonAction, raw: &str) -> LoonRule {
        LoonRule {
            phase: match action {
                LoonAction::ResponseHeader(_) | LoonAction::ResponseBody(_) => LoonPhase::Response,
                _ => LoonPhase::Request,
            },
            url: Regex::new(url).unwrap(),
            cond: None,
            action,
            raw: raw.to_string(),
            meta_key: None,
            arguments: Default::default(),
        }
    }

    #[test]
    fn rewrite_budget_released_per_frame() {
        // 长流回归：预算必须「用完即释放」，否则两条 gRPC 长流会把额度持到结束，
        // 普通请求等满 100ms 还拿不到就原样放行（改写失效）。
        let budget = RewriteBudget::new(30);
        for _ in 0..200 {
            let permit = budget
                .try_acquire(30)
                .expect("上一帧释放后必须还能申请整帧");
            assert!(budget.try_acquire(1).is_none(), "满额时第二次申请必须失败");
            drop(permit);
        }
        assert!(
            budget.try_acquire(31).is_none(),
            "超过总量的申请必须直接失败"
        );
    }

    #[test]
    fn response_rules_match_final_rewritten_url() {
        let rules = vec![
            compact_rule(
                r"^https://api\.x\.com/old$",
                LoonAction::UrlReplace("/new".into()),
                "rewrite-old",
            ),
            compact_rule(
                r"^https://api\.x\.com/new$",
                LoonAction::ResponseHeader(loon::HeaderOp::Replace {
                    name: "X-New".into(),
                    value: "1".into(),
                }),
                "resp-new",
            ),
        ];
        let all: Vec<&LoonRule> = rules.iter().collect();
        let mut req = RequestHead {
            method: "GET".into(),
            path: "/old".into(),
            headers: Vec::new(),
            keep_alive: true,
            body: BodyKind::None,
        };
        let target = Target {
            ip: "127.0.0.1".parse().unwrap(),
            port: 443,
            domain: Some("api.x.com".into()),
        };
        let plan = plan_loon_request(&all, "api.x.com", &target, &mut req, Some(&[]));
        assert_eq!(req.path, "/new", "URL 应被改写");
        assert_eq!(
            plan.response_rules.len(),
            1,
            "改写后路径上的响应头规则必须被选中"
        );
        assert_eq!(plan.response_rules[0].0.raw, "resp-new");
        assert_eq!(plan.response_rules[0].1, "https://api.x.com/new");
    }

    #[test]
    fn url_rewrite_port_tracks_final_target_and_authority() {
        let target = Target {
            ip: "127.0.0.1".parse().unwrap(),
            port: 443,
            domain: Some("api.x.com".into()),
        };
        let rules = vec![compact_rule(
            r"^https://api\.x\.com/old$",
            LoonAction::UrlReplace("https://api.x.com:8443/mid".into()),
            "to-8443",
        )];
        let all: Vec<&LoonRule> = rules.iter().collect();
        let mut req = RequestHead {
            method: "GET".into(),
            path: "/old".into(),
            headers: Vec::new(),
            keep_alive: true,
            body: BodyKind::None,
        };
        let plan = plan_loon_request(&all, "api.x.com", &target, &mut req, Some(&[]));
        assert_eq!(plan.target.port, 8443);
        assert_eq!(
            host_authority(&plan.host, plan.target.port),
            "api.x.com:8443"
        );

        // 再从 8443 改回 443：不能因为 host 没变就保留旧端口。
        let rules = vec![
            compact_rule(
                r"^https://api\.x\.com/old$",
                LoonAction::UrlReplace("https://api.x.com:8443/mid".into()),
                "to-8443",
            ),
            compact_rule(
                r"^https://api\.x\.com/mid$",
                LoonAction::UrlReplace("https://api.x.com:443/final".into()),
                "back-443",
            ),
        ];
        let all: Vec<&LoonRule> = rules.iter().collect();
        let mut req = RequestHead {
            method: "GET".into(),
            path: "/old".into(),
            headers: Vec::new(),
            keep_alive: true,
            body: BodyKind::None,
        };
        let plan = plan_loon_request(&all, "api.x.com", &target, &mut req, Some(&[]));
        assert_eq!(req.path, "/final");
        assert_eq!(plan.target.port, 443, "改回默认端口必须同步拨号目标");
        assert_eq!(host_authority(&plan.host, plan.target.port), "api.x.com");
    }

    #[test]
    fn reuse_syncs_script_arguments_from_submitted_config() {
        use std::collections::HashMap;
        let cfg = MitmConfig {
            enabled: false,
            scripts: vec![crate::script::ScriptRuleConf {
                id: "mod|response|/x|".into(),
                name: "x".into(),
                phase: "response".into(),
                pattern: "/x".into(),
                source: "$done({});".into(),
                arguments: HashMap::from([("mode".to_string(), "default".to_string())]),
                argument_values: HashMap::from([("mode".to_string(), "A".to_string())]),
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = MitmState::build(&cfg);
        let key = "mod|response|/x|";
        state
            .engine
            .scripts
            .set_argument_values(key, HashMap::from([("mode".to_string(), "B".to_string())]));
        let rule = state
            .engine
            .scripts
            .rules
            .iter()
            .find(|r| r.key == key)
            .unwrap();
        assert_eq!(
            state
                .engine
                .scripts
                .effective_argument_values(rule)
                .get("mode")
                .map(String::as_str),
            Some("B")
        );
        // 完整配置复用 MITM 实例时，必须把本次提交的 A 同步回来，不能让热改的 B 留下。
        state.sync_script_arguments(&cfg);
        assert_eq!(
            state
                .engine
                .scripts
                .effective_argument_values(rule)
                .get("mode")
                .map(String::as_str),
            Some("A")
        );
    }
}

#[cfg(test)]
mod script_status_tests {
    use super::{script_final_status, strip_body_digest_headers};

    #[test]
    fn informational_status_is_not_a_final_response() {
        assert_eq!(script_final_status(103), None);
        assert_eq!(script_final_status(100), None);
        assert_eq!(script_final_status(199), None);
        assert_eq!(script_final_status(200), Some(200));
        assert_eq!(script_final_status(204), Some(204));
        assert_eq!(script_final_status(599), Some(599));
        assert_eq!(script_final_status(600), None);
    }

    #[test]
    fn bodyless_response_drops_old_digest_headers() {
        let mut h = vec![
            ("Content-Digest".to_string(), "sha-256=:AAAA:".to_string()),
            ("digest".to_string(), "sha-256=:BBBB:".to_string()),
            ("Content-MD5".to_string(), "CCCC".to_string()),
            ("X-Keep".to_string(), "1".to_string()),
        ];
        strip_body_digest_headers(&mut h);
        assert_eq!(h, vec![("X-Keep".to_string(), "1".to_string())]);
    }
}
