//! MITM 去广告规则：Surge 模块兼容的 hostname 匹配 + URL Rewrite。
//!
//! 支持动作：
//! - reject / reject-200 / reject-tinygif（reject-img 同义）：按 URL 拒绝广告请求
//! - body：对响应体做正则替换（删 JSON 广告字段等），可多条叠加
//! - header：改写发往服务器的请求头
//!
//! hostname 语义与 Surge 一致：`*.example.com` 匹配 example.com 及其全部子域，
//! 裸域名只精确匹配。握手失败的域名进入临时放行名单（fail-open），不断网。

use crate::mitm::loon::{LoonCond, LoonRule};
use crate::script::{ScriptEngine, ScriptRuleConf};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn default_pool_idle() -> u64 {
    30
}

fn default_body_limit() -> usize {
    2 * 1024 * 1024
}
fn default_fail_open_ttl() -> u64 {
    // 壳层（ConfigStore.buildMitm）必须下发同一数值，否则每次重建配置都会覆盖回旧值。
    60
}
fn default_true() -> bool {
    true
}

/// 单条 URL Rewrite 规则（配置/模块合并后的中间表示）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MitmRuleConf {
    /// 匹配完整 URL（https://host/path?query）的正则。
    pub pattern: String,
    /// reject | reject-200 | reject-tinygif | body | header
    pub action: String,
    /// body 动作：响应体正则（空 = 整体替换）。
    #[serde(default)]
    pub body_pattern: String,
    /// body/header 动作的替换内容（支持 $1 捕获组）。
    #[serde(default)]
    pub replacement: String,
    /// header 动作：要改写的请求头字段名。
    #[serde(default)]
    pub header_field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// 模块原始行；D0 用它反查 rule_meta。手写配置缺省时按 pattern 查。
    #[serde(default)]
    pub raw: String,
}

/// MITM 配置块（config.rs 的 `mitm` 字段），默认关闭。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MitmConfig {
    #[serde(default)]
    pub enabled: bool,
    /// CA 证书+私钥落盘路径（PEM，两段拼接）；空 = 不启用。
    #[serde(default)]
    pub ca_file: String,
    /// MITM 域名列表：精确域名或 *.suffix。
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// 用户显式跳过的域名（永不 MITM）。
    /// 1.33 壳层使用 `skip_hostnames` 键，这里做别名兼容。
    #[serde(default, alias = "skip_hostnames")]
    pub skip: Vec<String>,
    /// 规则驱动 MITM（默认开）：只对「确有改写/脚本/WS 规则可能命中」的域名解密。
    /// 模块 [MITM] 里登记了但一条规则都命中不了的域名（如 gRPC 长连接）走透明转发，
    /// 省掉无意义的 TLS 终止与签发开销。规则里无法定位域名时一律保守保留，
    /// 保证不会因为收敛而丢功能。
    #[serde(default = "default_true", alias = "hostnames_rule_driven")]
    pub hostnames_rule_driven: bool,
    #[serde(default)]
    pub rules: Vec<MitmRuleConf>,
    /// 1.33 壳层（M1）下发的原始 [URL Rewrite] 行，由内核解析成 rules。
    #[serde(default)]
    pub url_rewrites: Vec<String>,
    /// 1.33 壳层（M1）下发的原始 [Header Rewrite] 行，由内核解析成 rules。
    #[serde(default)]
    pub header_rewrites: Vec<String>,
    /// Loon `[Rewrite]` 原始行（旧版与新版语法混排），由 loon 解析器编译。
    #[serde(default)]
    pub loon_rewrites: Vec<String>,
    /// 与 `loon_rewrites` 等长的稳定键（模块 ID + 模块内规则身份）。
    /// 两个模块可以有完全相同的 `[Rewrite]` 行但不同 `[Argument]`；
    /// 只有按这份键取值才能各用各的参数，而不是被行级去重吃掉一份。
    #[serde(default, alias = "loonRewriteKeys")]
    pub loon_rewrite_keys: Vec<String>,
    /// 每条 Loon `[Rewrite]` 行所属模块的 `[Argument]`（key = 稳定键，老配置回退原始行）。
    /// 条件里的 `$argument` 必须按模块取值，否则 `[Script]` 命中而 `[Rewrite]` 不命中。
    #[serde(default, alias = "loonArguments")]
    pub loon_arguments:
        std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// Surge `[Body Rewrite]` 原始行：http-request/http-response <url> <regex> <replacement>。
    #[serde(default, alias = "bodyRewrites")]
    pub body_rewrites: Vec<String>,
    /// `[WebSocket Rewrite]` 原始行（南门自有语法 ws-block / ws-text-replace）。
    #[serde(default, alias = "websocketRewrites")]
    pub websocket_rewrites: Vec<String>,
    /// 请求/响应脚本；正文由外壳下载后写入，内核用 QuickJS 执行。
    #[serde(default)]
    pub scripts: Vec<ScriptRuleConf>,
    /// D0 各段规则身份：section = url/header/loon/body/ws/script；key = 原始行或脚本键。
    #[serde(default)]
    pub rule_meta: Vec<crate::hits::RuleMeta>,
    /// `$persistentStore` 落盘路径；空 = 仅在进程内保存。
    #[serde(default)]
    pub script_store_file: String,
    /// Map Local `data-path` / `file` 的基准目录；相对路径相对此目录解析。
    #[serde(default)]
    pub mock_base_dir: String,
    /// `$notification` 系统通知队列（JSONL）；空 = 只保留诊断。
    #[serde(default)]
    pub notification_file: String,
    /// `$environment` 注入字段（app/appVersion/system/device/language/timezone 等）。
    #[serde(default)]
    pub environment: std::collections::HashMap<String, String>,
    /// 响应体改写上限（字节），超过则原样透传，防内存失控。
    #[serde(default = "default_body_limit")]
    pub body_limit: usize,
    /// 握手失败域名的临时放行时长（秒）。
    #[serde(default = "default_fail_open_ttl")]
    pub fail_open_ttl: u64,
    /// 冷启后仍生效的「已确认证书绑定通道」，形如 `host|1.2.3.4`、`host|::1`。
    ///
    /// 证书绑定是 App 的稳定属性，但放行窗口只活在本次运行的内存里：每次冷启、
    /// 或隔几小时后第一次打开某个 App，都要先把同一个通道握手失败两次才收敛，
    /// 用户侧看到的就是「请检查网络」然后自己又好了。壳层把上一轮观察到的通道
    /// 回传，这里在启动时就当它已在放行期，第一条连接直接透明转发。
    #[serde(default)]
    pub pinned_channels: Vec<String>,
    /// 调试用：跳过对真实服务器的证书校验。正常使用必须为 false。
    #[serde(default)]
    pub upstream_insecure: bool,
    /// 灰度：MITM 上游连接池。默认关闭；开启后 h1 独占复用、h2 按对端 SETTINGS 共享。
    #[serde(default)]
    pub pool_enabled: bool,
    /// 池化连接空闲上限（秒）。
    #[serde(default = "default_pool_idle")]
    pub pool_idle_secs: u64,
    /// 按 App MITM：`all`（全部应用）/ `allow`（仅 app_uids 内）/ `deny`（app_uids 内跳过）。
    #[serde(default)]
    pub app_mode: String,
    /// app_mode 使用的 UID 列表；壳层把用户选的包名解析成 UID 后下发。
    #[serde(default)]
    pub app_uids: Vec<u32>,
    #[serde(default)]
    pub app_scope_incomplete: bool,
    /// 金融连接保护：支付/银行/账号安全连接在 MITM 判定之前排除。
    #[serde(default)]
    pub finance: crate::finance::FinanceConf,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ca_file: String::new(),
            hostnames: Vec::new(),
            skip: Vec::new(),
            hostnames_rule_driven: true,
            rules: Vec::new(),
            url_rewrites: Vec::new(),
            header_rewrites: Vec::new(),
            loon_rewrites: Vec::new(),
            loon_rewrite_keys: Vec::new(),
            loon_arguments: std::collections::HashMap::new(),
            body_rewrites: Vec::new(),
            websocket_rewrites: Vec::new(),
            scripts: Vec::new(),
            rule_meta: Vec::new(),
            script_store_file: String::new(),
            mock_base_dir: String::new(),
            notification_file: String::new(),
            environment: std::collections::HashMap::new(),
            body_limit: default_body_limit(),
            fail_open_ttl: default_fail_open_ttl(),
            pinned_channels: Vec::new(),
            upstream_insecure: false,
            pool_enabled: false,
            pool_idle_secs: default_pool_idle(),
            app_mode: String::new(),
            app_uids: Vec::new(),
            app_scope_incomplete: false,
            finance: crate::finance::FinanceConf::default(),
        }
    }
}

/// MITM 的 App 生效范围。UID 未知时按最保守的一侧处理：
/// - `Allow`：不解密，避免把银行/支付这类证书固定应用误伤；
/// - `Deny`：同样放行未知归属，防止排除的应用被误解密。
#[derive(Debug, Clone, Default, PartialEq)]
pub enum AppScope {
    #[default]
    All,
    Allow(HashSet<u32>),
    Deny(HashSet<u32>),
}

impl AppScope {
    pub fn parse(mode: &str, uids: &[u32]) -> Self {
        let set: HashSet<u32> = uids.iter().copied().collect();
        match mode.trim().to_ascii_lowercase().as_str() {
            "allow" | "only" => AppScope::Allow(set),
            // deny 即使列表为空也不能退回 All：空列表通常意味着包名全部解析失败，
            // 此时未知归属必须保持放行（Deny::allows(None) == false）。
            "deny" | "skip" | "bypass" => AppScope::Deny(set),
            _ => AppScope::All,
        }
    }

    pub fn allows(&self, uid: Option<u32>) -> bool {
        match self {
            AppScope::All => true,
            AppScope::Allow(set) => uid.is_some_and(|u| set.contains(&u)),
            AppScope::Deny(set) => uid.is_some_and(|u| !set.contains(&u)),
        }
    }

    pub fn is_all(&self) -> bool {
        matches!(self, AppScope::All)
    }

    pub fn mode_name(&self) -> &'static str {
        match self {
            AppScope::All => "all",
            AppScope::Allow(_) => "allow",
            AppScope::Deny(_) => "deny",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RewriteAction {
    Reject,
    Reject200,
    RejectTinyGif,
    Body,
    Header,
}

impl RewriteAction {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "reject" | "reject-drop" => Some(Self::Reject),
            "reject-200" => Some(Self::Reject200),
            "reject-tinygif" | "reject-img" => Some(Self::RejectTinyGif),
            "body" => Some(Self::Body),
            "header" => Some(Self::Header),
            _ => None,
        }
    }
}

pub struct RewriteRule {
    pub url: Regex,
    pub action: RewriteAction,
    pub body: Option<regex::bytes::Regex>,
    pub replacement: String,
    pub header_field: String,
    /// D0：编译期从 rule_meta 解析出的稳定身份。
    pub identity: Option<crate::hits::RuleIdentity>,
}

/// hostname 匹配器：精确集合 + 后缀列表。
pub struct HostMatcher {
    exact: HashSet<String>,
    suffix: Vec<String>,
    /// 中段通配（m*.maps.example.com / img*.shop.example.com）：按 glob 整串锚定，
    /// `*` 匹配任意串、`?` 匹配单字符，避免后缀伪装误命中。
    globs: Vec<regex::Regex>,
}

impl HostMatcher {
    pub fn new(patterns: &[String]) -> Self {
        let mut exact = HashSet::new();
        let mut suffix = Vec::new();
        let mut globs = Vec::new();
        for p in patterns {
            let p = p.trim().trim_end_matches('.').to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if let Some(s) = p.strip_prefix("*.") {
                if !s.is_empty() {
                    suffix.push(s.to_string());
                }
            } else if p.contains('*') || p.contains('?') {
                let mut re = String::from("^");
                for c in p.chars() {
                    match c {
                        '*' => re.push_str(".*"),
                        '?' => re.push('.'),
                        _ => re.push_str(&regex::escape(&c.to_string())),
                    }
                }
                re.push('$');
                if let Ok(r) = regex::Regex::new(&re) {
                    globs.push(r);
                }
            } else {
                exact.insert(p);
            }
        }
        Self {
            exact,
            suffix,
            globs,
        }
    }

    pub fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if self.exact.contains(&h) {
            return true;
        }
        for s in &self.suffix {
            // 热路径不分配：h == s，或去掉 s 后的前缀以 '.' 结尾。
            if h == *s
                || h.strip_suffix(s.as_str())
                    .map(|prefix| prefix.ends_with('.'))
                    .unwrap_or(false)
            {
                return true;
            }
        }
        if self.globs.iter().any(|g| g.is_match(&h)) {
            return true;
        }
        false
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty() && self.globs.is_empty()
    }

    /// 生效模式条数（诊断/日志用）。
    pub fn count(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.globs.len()
    }
}

// ---------------- 规则驱动 MITM：从改写规则反推「需要解密的域名」 ----------------

/// 被规则驱动收敛剔除的 MITM 域名快照（诊断用）。
/// 只做只读展示，不参与判定；配置重载时整体替换。
static SCOPE_DROPPED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn set_scope_dropped(list: &[String]) {
    let mut g = match SCOPE_DROPPED.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    g.clear();
    g.extend(list.iter().cloned());
}

/// 剔除域名快照，格式 `host1、host2`；空 = 没有收敛。
pub fn scope_dropped_snapshot() -> String {
    let g = match SCOPE_DROPPED.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    g.join("、")
}

pub fn scope_dropped_count() -> u64 {
    let g = match SCOPE_DROPPED.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    g.len() as u64
}

/// 从一条 URL 正则里推出域名模式（`*.suffix` / 精确 / 前缀通配）。
///
/// 只做保守截取：scheme 之后到第一个路径分隔符之间的部分，分组、字符类、
/// 量词一律折叠成 `*`。返回 `None` 表示这条规则没写明域名（`^https?://`、
/// `.*` 之类），调用方必须按「全域」处理——绝不能因此把域名从 MITM 名单里剔掉。
fn host_pattern_from_url_regex(pat: &str) -> Option<String> {
    let p = pat.trim();
    let p = p.strip_prefix('^')?;
    // 只从覆盖整条 URL 的前缀推导主机。顶层选择分支可能有完全不同的主机。
    let mut escaped = false;
    let mut classes = 0usize;
    let mut groups = 0usize;
    for ch in p.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => classes += 1,
            ']' if classes != 0 => classes -= 1,
            '(' if classes == 0 => groups += 1,
            ')' if classes == 0 => groups = groups.saturating_sub(1),
            '|' if classes == 0 && groups == 0 => return None,
            _ => {}
        }
    }
    // scheme 分隔符可能是 `://`、`:\/\/` 或 `:\\/\\/`（不同模块转义层级不同）。
    let mut start = None;
    for (i, b) in p.bytes().enumerate() {
        if b != b':' {
            continue;
        }
        let rest = &p[i + 1..];
        if rest.starts_with("//") {
            start = Some(i + 3);
            break;
        }
        if rest.starts_with("\\/\\/") {
            start = Some(i + 5);
            break;
        }
        if rest.starts_with("\\\\/\\\\/") {
            start = Some(i + 7);
            break;
        }
    }
    let start = start?;
    let scheme = p[..start].split(':').next()?;
    if !matches!(scheme, "http" | "https" | "https?") {
        return None;
    }
    let seg = &p[start..];
    // 主机段到第一个未转义的 `/` 为止。`?` 在主机段里只会是量词
    // （`(www\.)?x.com`），查询串在路径之后、已被 `/` 截断，所以不当分隔符。
    let mut end = seg.len();
    let mut terminated = false;
    let mut escaped = false;
    for (idx, ch) in seg.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => {
                // `\/` 也是路径分隔符，不能当成主机段里的转义字符。
                if seg[idx..].starts_with("\\/") {
                    end = idx;
                    terminated = true;
                    break;
                }
                escaped = true;
            }
            '/' | '#' => {
                end = idx;
                terminated = true;
                break;
            }
            _ => {}
        }
    }
    // 主机段后面没有 `/`、`#` 或 `$` 边界时，正则仍会匹配
    // `api.example.com.evil` 这类更长主机；这时推导出的精确域名比真实
    // 匹配范围窄，不能据此剔除用户配置的候选域名。
    let mut host = &seg[..end];
    if !terminated {
        let Some(stripped) = host.strip_suffix('$') else {
            return None;
        };
        host = stripped;
    }
    host_segment_to_pattern(host)
}

/// 把正则的「主机段」折算成域名模式；遇到解析不了的构造返回 None。
fn host_segment_to_pattern(seg: &str) -> Option<String> {
    // 量词作用在前一个单元上：把那个单元整体换成通配。
    fn widen(out: &mut String) {
        if out.ends_with('*') {
            return;
        }
        out.pop();
        out.push('*');
    }
    let mut out = String::new();
    let mut chars = seg.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                n @ ('.' | '-' | '_') => out.push(n),
                '/' => break,
                // \d \w \s 是明确字符类，放宽成通配；其它转义无法解释，
                // 继续推导会得到比真实匹配更窄的域名，直接放弃收敛。
                'd' | 'D' | 'w' | 'W' | 's' | 'S' => out.push('*'),
                _ => return None,
            },
            // 裸 `.` 在正则里匹配任意字符，不能当字面点收窄域名。
            '.' => return None,
            '-' | '_' => out.push(c),
            '[' => {
                // 字符类整体当通配，跳到闭合的 ]
                let mut closed = false;
                for n in chars.by_ref() {
                    if n == ']' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return None;
                }
                out.push('*');
            }
            '(' => {
                // 分组（含 (?:) 前缀、或 (a|b) 选择）：无法枚举，当通配
                let mut depth = 1usize;
                for n in chars.by_ref() {
                    match n {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                out.push('*');
            }
            '{' => {
                // {n,m} 量词：丢掉数字，作用在前一个单元
                for n in chars.by_ref() {
                    if n == '}' {
                        break;
                    }
                }
                widen(&mut out);
            }
            '*' | '+' | '?' => widen(&mut out),
            c if c.is_ascii_alphanumeric() => out.push(c),
            // $ | ^ 等无法定位的构造
            _ => return None,
        }
    }
    // 折叠连续通配、去掉首尾的孤立点
    let mut cleaned = String::with_capacity(out.len());
    for ch in out.chars() {
        if ch == '*' && cleaned.ends_with('*') {
            continue;
        }
        cleaned.push(ch);
    }
    let t = cleaned.trim_matches('.');
    if t.is_empty() || t.trim_matches('*').is_empty() {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

fn condition_host_patterns(cond: &LoonCond) -> Option<Vec<String>> {
    match cond {
        LoonCond::Url(re) => host_pattern_from_url_regex(re.as_str()).map(|host| vec![host]),
        LoonCond::And(children) => children.iter().find_map(condition_host_patterns),
        LoonCond::Or(children) => {
            let mut hosts = Vec::new();
            for child in children {
                hosts.extend(condition_host_patterns(child)?);
            }
            Some(hosts)
        }
        _ => None,
    }
}

/// 规则驱动的域名作用域。
struct RuleHostScope {
    /// 能定位到域名的规则 → 域名模式。
    patterns: Vec<String>,
    /// 有规则无法定位域名（`.*`）→ 这些规则要求全域解密。
    global: bool,
    /// 参与推导的规则总条数。
    rules: usize,
}

fn rule_host_scope(
    rules: &[RewriteRule],
    loon: &[LoonRule],
    ws: &crate::mitm::ws::WsRules,
    scripts: &ScriptEngine,
) -> RuleHostScope {
    let mut patterns: Vec<String> = Vec::new();
    let mut global = false;
    let mut total = 0usize;

    let mut push = |url: &str, cond: Option<&LoonCond>| {
        total += 1;
        let hosts = match cond {
            Some(cond) => condition_host_patterns(cond),
            None => host_pattern_from_url_regex(url).map(|host| vec![host]),
        };
        match hosts {
            Some(hosts) => patterns.extend(hosts),
            None => global = true,
        }
    };

    for r in rules {
        push(r.url.as_str(), None);
    }
    for r in loon {
        push(r.url.as_str(), r.cond.as_ref());
    }
    for r in &ws.rules {
        push(r.url.as_str(), None);
    }
    for r in &scripts.rules {
        // 定时/事件脚本不参与 HTTP 命中，与域名无关
        if r.phase == crate::script::ScriptPhase::Cron {
            continue;
        }
        push(r.url.as_str(), r.cond.as_ref());
    }

    patterns.sort();
    patterns.dedup();
    RuleHostScope {
        patterns,
        global,
        rules: total,
    }
}

/// 配置里的 MITM 域名模式，是否可能与某条规则相交。
/// 判断不出来就返回 true（保留），宁可多解密也不让规则失效。
fn hostname_may_match(rule_hosts: &HostMatcher, patterns: &[String], pat: &str) -> bool {
    let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if rule_hosts.matches(suffix) {
            return true;
        }
        // 规则域名落在该后缀之下（api.x.com 对 *.x.com）
        return patterns.iter().any(|r| {
            let r = r.trim_start_matches("*.").to_ascii_lowercase();
            if r.contains('*') || r.contains('?') {
                // 中段通配无法精确求交，保守保留
                return true;
            }
            r == *suffix
                || (r.len() > suffix.len()
                    && r.ends_with(suffix)
                    && r.as_bytes()[r.len() - suffix.len() - 1] == b'.')
        });
    }
    if p.contains('*') || p.contains('?') {
        return true;
    }
    rule_hosts.matches(&p)
}

pub struct MitmEngine {
    pub enabled: bool,
    /// D1：MITM 命中计数/ring；None 时只执行不计数（测试/预览）。
    pub stats: Option<std::sync::Arc<crate::stats::Stats>>,
    /// section|key → 身份，供 URL/Header/Body/WS/Script 命中反查。
    pub rule_meta: HashMap<String, crate::hits::RuleMeta>,
    pub hosts: HostMatcher,
    /// 规则驱动收敛后仍保留的全部规则域名模式（诊断用）。
    pub rule_host_patterns: Vec<String>,
    /// 因「没有任何规则可能命中」被剔除的 MITM 域名。
    pub scope_dropped: Vec<String>,
    /// 存在无法定位域名的规则（`.*` 之类），本次未做收敛。
    pub scope_global: bool,
    /// 推导作用域时参与的规则条数（URL/Header/Loon/Body/WS/Script）。
    pub scope_rules: usize,
    pub skip: HostMatcher,
    pub rules: Vec<RewriteRule>,
    /// Loon [Rewrite] 规则（与 Surge [URL Rewrite] 分开，避免语法互相推导）。
    pub loon_rules: Vec<LoonRule>,
    pub loon_unsupported: Vec<String>,
    /// h1 WebSocket Upgrade 的帧改写规则；空时调用方保持 copy_bidirectional。
    pub ws_rules: crate::mitm::ws::WsRules,
    /// 脚本规则（QuickJS）。脚本执行失败只回退该脚本，不影响隧道。
    pub scripts: ScriptEngine,
    pub mock_base_dir: String,
    pub notification_file: String,
    pub environment: std::collections::HashMap<String, String>,
    pub body_limit: usize,
    pub upstream_insecure: bool,
    /// 该配置对哪些应用生效；all 时与旧行为完全一致。
    pub app_scope: AppScope,
    /// 金融保护判定，优先级高于 hosts 命中与 app_scope。
    pub finance: crate::finance::FinanceProtect,
    /// 编译失败被跳过的规则数（模块预览/日志用）。
    pub skipped_rules: usize,
    fail_open_ttl: Duration,
    /// 临时放行必须按 (UID, 域名, 目的 IP) 隔离：同一个域名可能同时被多个 App
    /// 使用，一个 App 的证书绑定失败不能把另一个本来能解密的 App 一起停掉；
    /// 同一个 App 也可能只有某一条通道自带 pin（独立 TLS 栈 / 指定 IP 的专用域名），
    /// 域名级放行会把它旁边正常的主栈一起停掉——表现就是「模块看着开着，
    /// 只有部分接口被丢弃」。第三段为 None 表示域名级（该域名所有 IP）。
    /// 归属未知时不允许写这里——未知 UID 只处理当前连接，不能扩大放行范围。
    bypass: Mutex<HashMap<BypassKey, Instant>>,
    /// 放行历史：`bypass` 窗口一过就整条删掉，导出瞬间若窗口已结束就只剩空串。
    /// 这里单独留一小时的历史环（UID + 域名 + 目的 IP + 次数 + 最近时间），
    /// 与「当前窗口」互补；次数也用来给重复命中的通道加长窗口。
    bypass_history: Mutex<HashMap<BypassKey, BypassRecord>>,
    /// 冷启继承下来的已确认 pin 通道（来自 `pinned_channels`）+ 本次运行里确认过的
    /// 通道。与 `bypass` 的区别是：这里不按次数翻倍，而是固定一段较长的有效期，
    /// 每次这次运行里又观察到失败就顺延；到期后自动回到「先试探、再收敛」。
    pinned: Mutex<HashMap<BypassKey, Instant>>,
}

/// 诊断文案里的通道后缀：`@1.2.3.4` 表示只放行这条地址，`*` 表示整个域名。
fn channel_suffix(dst: &str) -> String {
    if dst == "*" {
        "(*)".to_string()
    } else {
        format!("@{}", dst)
    }
}

/// 放行键：UID + 小写域名 + 目的 IP；None 表示该域名所有地址。
type BypassKey = (u32, String, Option<std::net::IpAddr>);

/// 归属未知时的占位 UID。放行键里已带域名与目的 IP，作用范围仍然只有一条通道；
/// 若因为「查不到 UID」就完全不记账，表现为「每条连接都失败一次、永远不放行」。
const UNKNOWN_UID: u32 = u32::MAX;

/// 放行窗口上限：同一条通道反复命中说明它确实无法解密，不必每分钟重试三次。
const BYPASS_TTL_CAP: Duration = Duration::from_secs(1800);

/// 继承来的 pin 通道有效期：到期重新试探一次即可再续，代价是一条连接失败一次。
const PINNED_TTL: Duration = Duration::from_secs(12 * 3600);

/// 归属未知时的占位 UID 与域名级通道共用同一套键。
fn channel_keys(uid: Option<u32>, host: &str, dst: Option<std::net::IpAddr>) -> Vec<BypassKey> {
    let uid = uid.unwrap_or(UNKNOWN_UID);
    let mut keys = vec![(uid, host.to_string(), dst), (uid, host.to_string(), None)];
    if uid != UNKNOWN_UID {
        keys.push((UNKNOWN_UID, host.to_string(), dst));
    }
    keys
}

/// `host|ip` → 放行键。解析不出来就整条丢弃：宁可不预置，也不能放错通道。
fn seed_pinned(items: &[String]) -> HashMap<BypassKey, Instant> {
    let until = Instant::now() + PINNED_TTL;
    let mut out = HashMap::new();
    for item in items {
        let Some((host, ip)) = item.rsplit_once('|') else {
            continue;
        };
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        let Ok(ip) = ip.trim().parse::<std::net::IpAddr>() else {
            continue;
        };
        out.insert((UNKNOWN_UID, host, Some(ip)), until);
    }
    out
}

/// 放行历史条目；`first` 只用于判断是否还在保留期内，对外只报次数与最近时间。
#[derive(Clone, Copy)]
struct BypassRecord {
    first: Instant,
    last: Instant,
    count: u32,
}

/// 历史环保留时长：够复现「刚才为什么不解密」，又不会无限长。
const BYPASS_HISTORY_TTL: Duration = Duration::from_secs(3600);

impl MitmEngine {
    pub fn from_config(cfg: &MitmConfig) -> Self {
        let rule_meta = cfg
            .rule_meta
            .iter()
            .filter(|m| !m.key.trim().is_empty())
            .map(|m| (format!("{}|{}", m.section, m.key), m.clone()))
            .collect::<HashMap<_, _>>();
        let mut rules = Vec::new();
        let mut skipped = 0usize;
        // 兼容 1.33 壳层的原始规则行：拼成模块文本后复用同一套 Surge 解析器。
        let mut source_rules = cfg.rules.clone();
        let mut extra_loon: Vec<String> = Vec::new();
        if !cfg.url_rewrites.is_empty() || !cfg.header_rewrites.is_empty() {
            let mut module = String::new();
            if !cfg.url_rewrites.is_empty() {
                module.push_str("[URL Rewrite]\n");
                for line in &cfg.url_rewrites {
                    module.push_str(line);
                    module.push('\n');
                }
            }
            if !cfg.header_rewrites.is_empty() {
                module.push_str("[Header Rewrite]\n");
                for line in &cfg.header_rewrites {
                    module.push_str(line);
                    module.push('\n');
                }
            }
            let surge = parse_surge_module(&module);
            source_rules.extend(surge.rules);
            // 302/307/3 段 header/mock 翻译成了 Loon 行，跟 cfg.loon_rewrites 合并解析。
            extra_loon = surge.loon;
        }
        for r in &source_rules {
            let Some(action) = RewriteAction::parse(&r.action) else {
                skipped += 1;
                continue;
            };
            let Ok(url) = Regex::new(&r.pattern) else {
                skipped += 1;
                continue;
            };
            let body = if action == RewriteAction::Body {
                let pat = if r.body_pattern.trim().is_empty() {
                    "(?s)^.*$"
                } else {
                    &r.body_pattern
                };
                match regex::bytes::Regex::new(pat) {
                    Ok(b) => Some(b),
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            if action == RewriteAction::Header && r.header_field.trim().is_empty() {
                skipped += 1;
                continue;
            }
            let section = if action == RewriteAction::Header {
                "header"
            } else {
                "url"
            };
            let identity = rule_meta
                .get(&format!(
                    "{}|{}",
                    section,
                    if r.raw.is_empty() {
                        r.pattern.trim()
                    } else {
                        r.raw.trim()
                    }
                ))
                .or_else(|| rule_meta.get(&format!("{}|{}", section, r.pattern.trim())))
                .map(|m| m.identity());
            rules.push(RewriteRule {
                url,
                action,
                body,
                replacement: r.replacement.clone(),
                header_field: r.header_field.trim().to_string(),
                identity,
            });
        }
        // 逐条带键解析：同一条 [Rewrite] 行可由不同模块各声明一次，
        // 各自绑定自己的模块参数；不能再按行去重或按行取参数。
        let mut loon_entries: Vec<(
            String,
            Option<String>,
            Option<std::collections::HashMap<String, String>>,
        )> = Vec::with_capacity(cfg.loon_rewrites.len() + extra_loon.len());
        for (i, line) in cfg.loon_rewrites.iter().enumerate() {
            let key = cfg
                .loon_rewrite_keys
                .get(i)
                .map(|k| k.trim())
                .filter(|k| !k.is_empty());
            let args = key
                .and_then(|k| cfg.loon_arguments.get(k))
                .or_else(|| cfg.loon_arguments.get(line.trim()))
                .cloned();
            loon_entries.push((line.clone(), key.map(|k| k.to_string()), args));
        }
        for line in extra_loon {
            let args = cfg.loon_arguments.get(line.trim()).cloned();
            loon_entries.push((line, None, args));
        }
        let mut loon = crate::mitm::loon::parse_loon_rewrites_with_entries(&loon_entries);
        let body_loon = crate::mitm::loon::parse_body_rewrites(&cfg.body_rewrites);
        loon.rules.extend(body_loon.rules);
        loon.unsupported.extend(body_loon.unsupported);
        let ws_rules = crate::mitm::ws::WsRules::parse(&cfg.websocket_rewrites);
        let scripts = ScriptEngine::from_config(&cfg.scripts, &cfg.script_store_file);
        // 规则驱动 MITM：只有「确有规则可能命中」的域名才值得解密。
        // 无法定位域名的规则（`.*` 之类）按全域处理，绝不因此丢功能。
        let scope = rule_host_scope(&rules, &loon.rules, &ws_rules, &scripts);
        let mut scope_dropped: Vec<String> = Vec::new();
        let narrow = cfg.enabled
            && cfg.hostnames_rule_driven
            && !scope.global
            && !scope.patterns.is_empty()
            && !cfg.hostnames.is_empty();
        let hosts = if narrow {
            let rule_hosts = HostMatcher::new(&scope.patterns);
            let mut kept: Vec<String> = Vec::new();
            for h in &cfg.hostnames {
                if hostname_may_match(&rule_hosts, &scope.patterns, h) {
                    kept.push(h.clone());
                } else {
                    scope_dropped.push(h.clone());
                }
            }
            HostMatcher::new(&kept)
        } else {
            HostMatcher::new(&cfg.hostnames)
        };
        scope_dropped.sort();
        set_scope_dropped(&scope_dropped);
        Self {
            enabled: cfg.enabled,
            stats: None,
            rule_meta,
            hosts,
            rule_host_patterns: scope.patterns.clone(),
            scope_dropped,
            scope_global: scope.global,
            scope_rules: scope.rules,
            skip: HostMatcher::new(&cfg.skip),
            rules,
            loon_rules: loon.rules,
            loon_unsupported: loon.unsupported,
            ws_rules,
            scripts,
            mock_base_dir: cfg.mock_base_dir.clone(),
            notification_file: cfg.notification_file.clone(),
            environment: cfg.environment.clone(),
            body_limit: cfg.body_limit.max(4096),
            upstream_insecure: cfg.upstream_insecure,
            skipped_rules: skipped,
            fail_open_ttl: Duration::from_secs(cfg.fail_open_ttl.max(1)),
            app_scope: if cfg.app_scope_incomplete {
                AppScope::Allow(HashSet::new())
            } else {
                AppScope::parse(&cfg.app_mode, &cfg.app_uids)
            },
            finance: crate::finance::FinanceProtect::from_config(&cfg.finance),
            bypass: Mutex::new(HashMap::new()),
            bypass_history: Mutex::new(HashMap::new()),
            pinned: Mutex::new(seed_pinned(&cfg.pinned_channels)),
        }
    }

    /// 是否存在任何连接会因 UID 改变「是否解密」。
    /// 全量接管且无金融 UID 时 UID 不参与判定，普通连接无需等待归属。
    pub fn uid_could_change_mitm(&self) -> bool {
        self.enabled
            && !self.hosts.is_empty()
            && (!self.app_scope.is_all() || self.finance.uid_could_change_any())
    }

    /// 域名已知时精确判断：只有 UID 会改变该域名的 App 范围/金融排除才需要等待。
    pub fn uid_could_change_mitm_for(&self, host: &str) -> bool {
        if !self.enabled
            || self.hosts.is_empty()
            || self.skip.matches(host)
            || !self.hosts.matches(host)
        {
            return false;
        }
        !self.app_scope.is_all() || self.finance.uid_could_change_for(host)
    }

    /// 是否应该对该域名做 MITM（启用 + 命中列表 + 未跳过 + 未在放行期）。
    /// 归属未知（如 UDP/QUIC 拿不到 socket 表）时按 [AppScope] 的保守分支处理。
    pub fn should_mitm(&self, host: &str) -> bool {
        self.should_mitm_uid(host, None)
    }

    /// 带 App 归属的判定：先过 App 范围与金融保护，再过域名规则。
    pub fn should_mitm_uid(&self, host: &str, uid: Option<u32>) -> bool {
        self.should_mitm_uid_ip(host, uid, None)
    }

    /// 再带上目的 IP：只跳过「这个 App 连这个地址」这条通道，
    /// 同域名其他 App、同 App 同域名的其他地址照常解密。
    pub fn should_mitm_uid_ip(
        &self,
        host: &str,
        uid: Option<u32>,
        dst: Option<std::net::IpAddr>,
    ) -> bool {
        self.app_scope.allows(uid)
            && self.finance_bypass(uid, Some(host)).is_none()
            && self.should_mitm_host_uid(host, uid, dst)
    }

    /// 金融保护排除原因；返回 Some 时调用方不得进入 MITM。
    /// 单独暴露是为了让连接日志能写清「这条为什么没劫持」。
    pub fn finance_bypass(&self, uid: Option<u32>, host: Option<&str>) -> Option<&'static str> {
        self.finance.bypass_reason(uid, host)
    }

    /// App 范围是否放行该 UID（不做域名判定，供壳层统计“因按 App 跳过”）。
    pub fn app_allows(&self, uid: Option<u32>) -> bool {
        self.app_scope.allows(uid)
    }

    fn should_mitm_host_uid(
        &self,
        host: &str,
        uid: Option<u32>,
        dst: Option<std::net::IpAddr>,
    ) -> bool {
        if !self.enabled || self.hosts.is_empty() || self.skip.matches(host) {
            return false;
        }
        if !self.hosts.matches(host) {
            return false;
        }
        let host = host.to_ascii_lowercase();
        let mut g = match self.bypass.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = Instant::now();
        // 先看这条通道，再看域名级：域名级是「整个域名都不行」时才会写入的。
        // 归属未知的连接用占位 UID 记账，所以这里也要查占位键，避免同一条通道
        // 换个「已知归属」的连接又重来一遍失败。
        let keys = channel_keys(uid, &host, dst);
        for key in &keys {
            if let Some(until) = g.get(key).copied() {
                if now < until {
                    return false;
                }
                g.remove(key);
            }
        }
        drop(g);
        // 冷启继承 / 本次运行已确认的 pin 通道：第一条连接就不解密，
        // 否则每次冷启都要先让客户端撞两次墙，表现是「第一次打开提示请检查网络」。
        let mut pinned = match self.pinned.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for key in &keys {
            if let Some(until) = pinned.get(key).copied() {
                if now < until {
                    return false;
                }
                pinned.remove(key);
            }
        }
        true
    }

    /// TLS 握手失败（cert pinning / 只支持 h2 等）：按 (UID, 域名) 临时放行，
    /// 同一 App 重试即恢复透明转发；同域名的其他 App 不受影响。
    /// 没有目的 IP 时才会走这个域名级入口；能拿到 IP 的调用方用 [mark_bypass_ip]。
    pub fn mark_bypass(&self, uid: Option<u32>, host: &str) {
        self.mark_bypass_key(uid, host, None);
    }

    /// 按 (UID, 域名, 目的 IP) 放行：只放弃被 pin 的那条通道，其余照常解密。
    pub fn mark_bypass_ip(&self, uid: Option<u32>, host: &str, dst: std::net::IpAddr) {
        self.mark_bypass_key(uid, host, Some(dst));
    }

    fn mark_bypass_key(&self, uid: Option<u32>, host: &str, dst: Option<std::net::IpAddr>) {
        // 未知归属仍可做通道级放行（键里已经有域名 + 目的 IP）；
        // 但绝不落域名级：那会把同域名的其他 App 一起拉进 fail-open。
        let uid = match uid {
            Some(u) => u,
            None if dst.is_some() => UNKNOWN_UID,
            None => return,
        };
        let host = host.to_ascii_lowercase();
        let key: BypassKey = (uid, host, dst);
        let now = Instant::now();
        // 同一通道反复命中：窗口按次数翻倍（封顶 30 分钟）。证书绑定是稳定属性，
        // 每次窗口过期都重来三遍握手失败，表现就是「每隔一阵卡一下」。
        let repeats = {
            let h = match self.bypass_history.lock() {
                Ok(h) => h,
                Err(p) => p.into_inner(),
            };
            h.get(&key).map(|r| r.count).unwrap_or(0)
        };
        let ttl = self.fail_open_ttl.saturating_mul(1u32 << repeats.min(8)).min(BYPASS_TTL_CAP);
        {
            let mut g = match self.bypass.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.retain(|_, until| *until > now);
            g.insert(key.clone(), now + ttl);
        }
        // 确认过的通道记进 pinned，供壳层在下次启动时回传：只记通道级（带目的 IP），
        // 域名级放行依赖具体连接形状，不适合跨启动继承。
        if dst.is_some() {
            let mut p = match self.pinned.lock() {
                Ok(p) => p,
                Err(err) => err.into_inner(),
            };
            p.retain(|_, until| *until > now);
            p.insert(key.clone(), now + PINNED_TTL);
        }
        // 历史环必须在窗口结束后仍然可用：bypass 表过期即删，这里只按 1h 保留期淘汰。
        let mut h = match self.bypass_history.lock() {
            Ok(h) => h,
            Err(p) => p.into_inner(),
        };
        h.retain(|_, r| now.duration_since(r.last) < BYPASS_HISTORY_TTL);
        match h.get_mut(&key) {
            Some(r) => {
                r.last = now;
                r.count = r.count.saturating_add(1);
            }
            None => {
                h.insert(
                    key,
                    BypassRecord {
                        first: now,
                        last: now,
                        count: 1,
                    },
                );
            }
        }
    }

    /// 最近 1h 内被临时放行过的 (UID, 域名)（含次数与最近时间）。
    /// 与 `bypass_snapshot` 互补：窗口已结束的条目在这里仍可见。
    pub fn bypass_history_snapshot(&self) -> String {
        let mut h = match self.bypass_history.lock() {
            Ok(h) => h,
            Err(p) => p.into_inner(),
        };
        let now = Instant::now();
        h.retain(|_, r| now.duration_since(r.last) < BYPASS_HISTORY_TTL);
        let mut items: Vec<(u32, String, String, u32, u64)> = h
            .iter()
            .map(|((uid, host, dst), r)| {
                (
                    *uid,
                    host.clone(),
                    dst.map(|ip| ip.to_string()).unwrap_or_else(|| "*".into()),
                    r.count,
                    now.duration_since(r.last).as_secs(),
                )
            })
            .collect();
        items.sort();
        items
            .iter()
            .map(|(uid, host, dst, count, ago)| {
                let who = if *uid == UNKNOWN_UID {
                    "?".to_string()
                } else {
                    uid.to_string()
                };
                format!(
                    "{}{}(uid={},{}次，最近{}s前)",
                    host,
                    channel_suffix(dst),
                    who,
                    count,
                    ago
                )
            })
            .collect::<Vec<_>>()
            .join("、")
    }

    /// 该 (UID, 域名) 当前是否处于临时放行（fail-open）窗口；返回剩余秒数。
    /// 单独暴露是为了让连接日志与诊断能直接说清「这条为什么没解密」。
    pub fn bypass_remaining(&self, host: &str, uid: Option<u32>) -> Option<u64> {
        self.bypass_remaining_ip(host, uid, None)
    }

    /// 带上目的 IP：返回该通道（或域名级）放行窗口的剩余秒数，取较长的那个。
    pub fn bypass_remaining_ip(
        &self,
        host: &str,
        uid: Option<u32>,
        dst: Option<std::net::IpAddr>,
    ) -> Option<u64> {
        let uid = uid.unwrap_or(UNKNOWN_UID);
        let host = host.to_ascii_lowercase();
        let g = match self.bypass.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = Instant::now();
        let mut best: Option<u64> = None;
        let mut keys = vec![(uid, host.clone(), dst), (uid, host.clone(), None)];
        if uid != UNKNOWN_UID {
            keys.push((UNKNOWN_UID, host, dst));
        }
        for key in keys {
            if let Some(until) = g.get(&key).copied() {
                if until > now {
                    let left = (until - now).as_secs().max(1);
                    best = Some(best.map_or(left, |b: u64| b.max(left)));
                }
            }
        }
        best
    }

    /// 最近 1h 内因哪条通道被放行过的条目数（诊断用）。
    pub fn bypass_history_len(&self) -> usize {
        let h = match self.bypass_history.lock() {
            Ok(h) => h,
            Err(p) => p.into_inner(),
        };
        h.len()
    }

    /// 当前处于临时放行窗口的 (UID, 域名) 快照。
    /// 该表要交给壳层落盘（跨启动继承），所以只输出「通道级」条目：`host|ip`。
    /// 域名级放行与具体连接形状有关，交给下一次运行自己重新收敛。
    pub fn pinned_snapshot(&self) -> Vec<String> {
        let mut p = match self.pinned.lock() {
            Ok(p) => p,
            Err(err) => err.into_inner(),
        };
        let now = Instant::now();
        p.retain(|_, until| *until > now);
        let mut items: Vec<(String, String)> = p
            .iter()
            .filter_map(|((_, host, dst), _)| {
                dst.map(|ip| (host.clone(), ip.to_string()))
            })
            .collect();
        items.sort();
        items.dedup();
        items
            .into_iter()
            .map(|(host, ip)| format!("{}|{}", host, ip))
            .collect()
    }

    pub fn bypass_snapshot(&self) -> String {
        let mut g = match self.bypass.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = Instant::now();
        g.retain(|_, until| *until > now);
        let mut items: Vec<(u32, String, String, u64)> = g
            .iter()
            .map(|((uid, h, dst), until)| {
                (
                    *uid,
                    h.clone(),
                    dst.map(|ip| ip.to_string()).unwrap_or_else(|| "*".into()),
                    (*until - now).as_secs().max(1),
                )
            })
            .collect();
        items.sort();
        items
            .iter()
            .map(|(uid, h, dst, s)| {
                let who = if *uid == UNKNOWN_UID {
                    "?".to_string()
                } else {
                    uid.to_string()
                };
                format!("{}{}(uid={},剩{}s)", h, channel_suffix(dst), who, s)
            })
            .collect::<Vec<_>>()
            .join("、")
    }

    /// 命中该 URL 的全部规则（reject 优先判断，body 可叠加）。
    pub fn rules_for(&self, url: &str) -> Vec<&RewriteRule> {
        let hits: Vec<&RewriteRule> = self.rules.iter().filter(|r| r.url.is_match(url)).collect();
        self.record_first(
            url,
            "url",
            hits.iter().filter_map(|r| r.identity.clone()),
            "rewrite",
        );
        hits
    }

    /// 全量 Loon 规则，按声明顺序。请求阶段 URL 改写后要重新按「当前 URL」
    /// 判定后续规则，因此需要完整候选表而不是预筛过的命中列表。
    pub fn all_loon_rules(&self) -> Vec<&LoonRule> {
        self.loon_rules.iter().collect()
    }

    /// 命中该 URL 的 Loon 规则；按声明顺序执行，不把 Surge 规则混进来。
    pub fn loon_rules_for(&self, url: &str) -> Vec<&LoonRule> {
        let hits: Vec<&LoonRule> = self
            .loon_rules
            .iter()
            .filter(|r| r.url.is_match(url))
            .collect();
        let identities = hits.iter().filter_map(|r| {
            // 壳层按「模块 ID|原始行」下发归因键；手写配置没有键时才退回原始行。
            let key = r.meta_key.as_deref().unwrap_or(r.raw.trim());
            self.rule_meta
                .get(&format!("loon|{key}"))
                .map(|m| m.identity())
        });
        self.record_first(url, "loon", identities, "rewrite");
        hits
    }

    pub fn identity_for(&self, section: &str, key: &str) -> Option<crate::hits::RuleIdentity> {
        self.rule_meta
            .get(&format!("{section}|{key}"))
            .map(|m| m.identity())
    }

    fn record_first<'a>(
        &self,
        url: &str,
        section: &str,
        identities: impl Iterator<Item = crate::hits::RuleIdentity>,
        action: &str,
    ) {
        let Some(stats) = &self.stats else { return };
        let Some(first) = identities.min_by_key(|m| m.order) else {
            return;
        };
        let host = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| url.to_string());
        stats.hits.record_hit(&first, &host, action);
        let _ = section;
    }
}

/// 按上限执行一次正则替换；返回 None 表示结果会超过 limit。
fn replace_limited(
    re: &regex::bytes::Regex,
    input: &[u8],
    replacement: &[u8],
    limit: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut last = 0usize;
    for caps in re.captures_iter(input) {
        let Some(m) = caps.get(0) else { continue };
        let gap = &input[last..m.start()];
        if out.len().saturating_add(gap.len()) > limit {
            return None;
        }
        out.extend_from_slice(gap);
        let mut repl = Vec::new();
        caps.expand(replacement, &mut repl);
        if out.len().saturating_add(repl.len()) > limit {
            return None;
        }
        out.extend_from_slice(&repl);
        last = m.end();
    }
    let tail = &input[last..];
    if out.len().saturating_add(tail.len()) > limit {
        return None;
    }
    out.extend_from_slice(tail);
    Some(out)
}

/// 按顺序应用全部 body 改写规则；输出超过 limit 时返回 None，调用方应原样透传。
pub fn apply_body_rules_limited(
    body: &[u8],
    rules: &[&RewriteRule],
    limit: usize,
) -> Option<(Vec<u8>, bool)> {
    let mut cur = body.to_vec();
    let mut changed = false;
    for r in rules {
        if r.action != RewriteAction::Body {
            continue;
        }
        if let Some(re) = &r.body {
            let out = replace_limited(re, &cur, r.replacement.as_bytes(), limit)?;
            if out.as_slice() != cur.as_slice() {
                changed = true;
            }
            cur = out;
        }
    }
    Some((cur, changed))
}

/// 按顺序应用全部 body 改写规则。
pub fn apply_body_rules(body: &[u8], rules: &[&RewriteRule]) -> (Vec<u8>, bool) {
    let mut cur = body.to_vec();
    let mut changed = false;
    for r in rules {
        if r.action != RewriteAction::Body {
            continue;
        }
        if let Some(re) = &r.body {
            let out = re.replace_all(&cur, r.replacement.as_bytes());
            if out.as_ref() != cur.as_slice() {
                changed = true;
            }
            cur = out.into_owned();
        }
    }
    (cur, changed)
}

// ---------------- Surge 模块文本解析 ----------------

pub struct SurgeMitm {
    pub hostnames: Vec<String>,
    pub rules: Vec<MitmRuleConf>,
    /// Surge [URL Rewrite] 里 302/307/3 段 header/mock 的等价 Loon 行。
    /// 这些动作在 Surge 语义里没有对应的 RewriteAction，但 Loon 执行器已实现，
    /// 翻译后交给同一个执行器，避免两套实现漂移。
    pub loon: Vec<String>,
    pub ignored: usize,
}

/// 引号感知的分词：Surge 规则里带空格的正则/替换串用双引号包裹。
fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut in_q = false;
    let mut esc = false;
    for c in line.chars() {
        if esc {
            // 引号内只把 \" 和 \\ 当转义；正则里的 \[ \] 必须留给 regex 引擎。
            if c != '"' && c != '\\' {
                cur.push('\\');
            }
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if in_q => {
                esc = true;
                has = true;
            }
            '"' => {
                in_q = !in_q;
                has = true;
            }
            c if c.is_whitespace() && !in_q => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

fn valid_host_pattern(p: &str) -> bool {
    let body = p.strip_prefix("*.").unwrap_or(p);
    !body.is_empty()
        && body.len() <= 253
        && body.contains('.')
        && !body.contains(['/', ':', ' '])
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// 把 Surge [URL Rewrite] 里 Loon 已支持、Surge 侧没有 RewriteAction 的动作翻译成 Loon 行。
///
/// - `^url - reject-dict|reject-array` → 原样交给 Loon（JSON 对象 / 数组拒绝响应）
/// - `^url https://new 302|307` → 原样交给 Loon（redirect）
/// - `^url https://new header`（3 段）→ Loon `url new header`（URL 替换）
/// - `^url mock|mock-request-body|mock-response-body <body>` → Loon mock 参数形式
/// 已经是 Loon 参数形式（第三段带 `=`）时原样透传，避免二次包装。
fn surge_rewrite_to_loon(t: &[String], last: &str, raw: &str) -> Option<String> {
    let no_arguments = t.len() == 2 || (t.len() == 3 && t[1] == "-");
    if no_arguments && matches!(last, "reject-dict" | "reject-array") {
        return Some(raw.trim().to_string());
    }
    if t.len() < 3 {
        return None;
    }
    // Surge 的动作在 t[1]（mock 的 body 在 t[2..]），302/307/header 则在 t[2]。
    let action = t[1].to_ascii_lowercase();
    // 302/307、3 段 header：动作在末位（`url new-url 302`）。
    if t.len() == 3 {
        let tail = t[2].to_ascii_lowercase();
        if tail == "302" || tail == "307" {
            return Some(format!("{} {} {}", t[0], t[1], tail));
        }
        if tail == "header" {
            return Some(format!("{} {} header", t[0], t[1]));
        }
    }
    // mock 族：动作在 t[1]，body 在 t[2..]。
    if !matches!(
        action.as_str(),
        "mock" | "mock-request-body" | "mock-response-body"
    ) {
        return None;
    }
    let dir = if action == "mock-request-body" {
        "mock-request-body"
    } else {
        "mock-response-body"
    };
    // 已经是 Loon 的 `data-type=json data="..."` 写法，直接透传整行。
    if t[2].contains('=') {
        return Some(raw.trim().to_string());
    }
    // body 必须从原始行截取：tokenize 会把 JSON 里的引号当字符串边界剥掉，
    // `mock {"code":0}` 重建成 `{code:0}` 后返回给 App 就不是合法 JSON。
    let lower = raw.to_ascii_lowercase();
    let body = match lower.rfind(action.as_str()) {
        Some(pos) => raw[pos + action.len()..].trim().to_string(),
        None => t[2..].join(" "),
    };
    let trimmed = body.trim_start();
    let data_type = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        "json"
    } else {
        "text"
    };
    let escaped = body.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!(
        "{} {} data-type={} data=\"{}\"",
        t[0], dir, data_type, escaped
    ))
}

/// 解析 .sgmodule 中的 [MITM] / [URL Rewrite] / [Header Rewrite] 段。
/// 其余段由调用方（DNS 规则解析）处理；这里只统计本能力范围内的不支持行。
pub fn parse_surge_module(text: &str) -> SurgeMitm {
    let mut hostnames: Vec<String> = Vec::new();
    let mut rules: Vec<MitmRuleConf> = Vec::new();
    let mut loon: Vec<String> = Vec::new();
    let mut ignored = 0usize;
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with(';')
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "mitm" => {
                let value = match line.split_once('=') {
                    Some((k, v)) if k.trim().eq_ignore_ascii_case("hostname") => v,
                    // 宽容：裸域名行也按 hostname 处理
                    _ => line,
                };
                for part in value.split(',') {
                    let p = part.trim().trim_end_matches('.').to_ascii_lowercase();
                    if p.is_empty() {
                        continue;
                    }
                    if valid_host_pattern(&p) {
                        hostnames.push(p);
                    } else {
                        ignored += 1;
                    }
                }
            }
            "url rewrite" => {
                let t = tokenize(line);
                if t.len() < 2 {
                    ignored += 1;
                    continue;
                }
                let last = t[t.len() - 1].to_ascii_lowercase();
                // 先走 Surge→Loon 翻译：302/307、3 段 header、mock 在 Surge 里
                // 没有对应的 RewriteAction，硬塞进 reject/body/header 会静默丢规则。
                if let Some(line2) = surge_rewrite_to_loon(&t, &last, line) {
                    loon.push(line2);
                    continue;
                }
                if let Some(action) = RewriteAction::parse(&last) {
                    match action {
                        RewriteAction::Reject
                        | RewriteAction::Reject200
                        | RewriteAction::RejectTinyGif => {
                            rules.push(MitmRuleConf {
                                pattern: t[0].clone(),
                                action: last.clone(),
                                body_pattern: String::new(),
                                replacement: String::new(),
                                header_field: String::new(),
                                source: None,
                                raw: line.to_string(),
                            });
                        }
                        RewriteAction::Body => {
                            // Surge 标准 4 段：url body-regex replacement body
                            // 宽容 3 段：url replacement body（整体替换）
                            let (bp, rep) = match t.len() {
                                4 => (t[1].clone(), t[2].clone()),
                                3 => (String::new(), t[1].clone()),
                                _ => {
                                    ignored += 1;
                                    continue;
                                }
                            };
                            rules.push(MitmRuleConf {
                                pattern: t[0].clone(),
                                action: "body".into(),
                                body_pattern: bp,
                                replacement: rep,
                                header_field: String::new(),
                                source: None,
                                raw: line.to_string(),
                            });
                        }
                        RewriteAction::Header => {
                            // url field value header
                            if t.len() == 4 {
                                rules.push(MitmRuleConf {
                                    pattern: t[0].clone(),
                                    action: "header".into(),
                                    body_pattern: String::new(),
                                    replacement: t[2].clone(),
                                    header_field: t[1].clone(),
                                    source: None,
                                    raw: line.to_string(),
                                });
                            } else {
                                ignored += 1;
                            }
                        }
                    }
                } else {
                    // 302/307/transparent/mock 等：去广告用不到，计入不支持
                    ignored += 1;
                }
            }
            "header rewrite" => {
                let t = tokenize(line);
                // url header-replace|header-add field value
                if t.len() == 4
                    && matches!(
                        t[1].to_ascii_lowercase().as_str(),
                        "header-replace" | "header-add"
                    )
                {
                    rules.push(MitmRuleConf {
                        pattern: t[0].clone(),
                        action: "header".into(),
                        body_pattern: String::new(),
                        replacement: t[3].clone(),
                        header_field: t[2].clone(),
                        source: None,
                        raw: line.to_string(),
                    });
                } else {
                    ignored += 1;
                }
            }
            _ => {}
        }
    }
    hostnames.sort();
    hostnames.dedup();
    SurgeMitm {
        hostnames,
        rules,
        loon,
        ignored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(pattern: &str, action: &str) -> MitmRuleConf {
        MitmRuleConf {
            pattern: pattern.into(),
            action: action.into(),
            body_pattern: String::new(),
            replacement: String::new(),
            header_field: String::new(),
            source: None,
            raw: String::new(),
        }
    }

    #[test]
    fn host_pattern_extraction_handles_module_shapes() {
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://api\.bilibili\.com/v2/feed"),
            Some("api.bilibili.com".into())
        );
        // 转义层级不同的 scheme 分隔符都要认
        assert_eq!(
            host_pattern_from_url_regex(r"^https?:\/\/x\.example\.com\/a"),
            Some("x.example.com".into())
        );
        // 可选子域：`(?:[a-z0-9-]+\.)?example.com` —— 点包含在分组里，
        // 折算成前缀通配 `*example.com`，仍能覆盖 api.example.com
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://(?:[a-z0-9-]+\.)?example\.com/x"),
            Some("*example.com".into())
        );
        // 分组/选择 → 前缀通配，仍然定位到主域
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://(?:www\.)?example\.com/"),
            Some("*example.com".into())
        );
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://(app|api)\.bilibili\.com/x"),
            Some("*.bilibili.com".into())
        );
        // 字符类 → 通配
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://[a-z0-9-]+\.example\.net/"),
            Some("*.example.net".into())
        );
        // 没写域名的规则必须返回 None（调用方按全域保守处理）
        assert_eq!(host_pattern_from_url_regex(".*"), None);
        assert_eq!(host_pattern_from_url_regex("^https?://"), None);
        // 裸 `.` 匹配任意字符，不能收窄成字面域名
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://api.example.com/x"),
            None
        );
        // 主机段没有 `/`、`#`、`$` 边界时仍可匹配更长主机，不能收窄
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://api\.example\.com"),
            None
        );
        assert_eq!(
            host_pattern_from_url_regex(r"^https?://api\.example\.com$"),
            Some("api.example.com".into())
        );
    }

    #[test]
    fn rule_driven_scope_drops_hosts_without_any_rule() {
        // 复刻现场：模块把 grpc 长连接也登记进 [MITM]，但它一条改写规则都没有。
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec![
                "app.bilibili.com".into(),
                "grpc.biliapi.net".into(),
                "api.bilibili.com".into(),
            ],
            url_rewrites: vec![r"^https?://app\.bilibili\.com/x/v2/feed reject".into()],
            ..Default::default()
        });
        assert!(engine.should_mitm("app.bilibili.com"));
        assert!(!engine.should_mitm("grpc.biliapi.net"));
        assert!(!engine.should_mitm("api.bilibili.com"));
        assert_eq!(
            engine.scope_dropped,
            vec![
                "api.bilibili.com".to_string(),
                "grpc.biliapi.net".to_string()
            ]
        );
        assert!(!engine.scope_global);
        assert_eq!(engine.scope_rules, 1);
    }

    #[test]
    fn rule_driven_scope_keeps_suffix_when_rule_lies_under_it() {
        // MITM 侧是 *.bilibili.com，规则只点名 app.bilibili.com：不能剔。
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["*.bilibili.com".into()],
            url_rewrites: vec![r"^https?://app\.bilibili\.com/x reject".into()],
            ..Default::default()
        });
        assert!(engine.should_mitm("app.bilibili.com"));
        assert!(engine.should_mitm("api.bilibili.com"));
        assert!(engine.scope_dropped.is_empty());
    }

    #[test]
    fn rule_driven_scope_defers_to_global_rules() {
        // 存在 `.*` 这类无法定位域名的规则时必须整体放弃收敛，否则会打断它。
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["grpc.biliapi.net".into()],
            url_rewrites: vec![
                r"^https?://app\.bilibili\.com/x reject".into(),
                ".* - reject-dict".into(),
            ],
            ..Default::default()
        });
        assert!(engine.scope_global);
        assert!(engine.scope_dropped.is_empty());
        assert!(engine.should_mitm("grpc.biliapi.net"));
    }

    #[test]
    fn rule_driven_scope_can_be_turned_off() {
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames_rule_driven: false,
            hostnames: vec!["grpc.biliapi.net".into()],
            url_rewrites: vec![r"^https?://app\.bilibili\.com/x reject".into()],
            ..Default::default()
        });
        assert!(engine.scope_dropped.is_empty());
        assert!(engine.should_mitm("grpc.biliapi.net"));
    }

    #[test]
    fn rule_driven_scope_without_rules_changes_nothing() {
        // 没有任何改写规则时保持原范围：此时收敛没有意义，也不该悄悄关掉 MITM。
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.example.com".into()],
            ..Default::default()
        });
        assert!(engine.scope_dropped.is_empty());
        assert!(engine.should_mitm("api.example.com"));
    }

    #[test]
    fn script_with_glob_pattern_uses_condition_hint() {
        // Loon Script v2：预筛是 `.*`，域名只写在条件里，仍能推出作用域。
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.site.cn".into(), "other.site.cn".into()],
            scripts: vec![crate::script::ScriptRuleConf {
                name: "demo".into(),
                phase: "request".into(),
                pattern: ".*".into(),
                condition: "${url} ~= /^https?:\\/\\/api\\.site\\.cn\\//".into(),
                source: "1;".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(!engine.scope_global);
        assert!(engine.should_mitm("api.site.cn"));
        assert!(!engine.should_mitm("other.site.cn"));
    }

    #[test]
    fn script_method_and_mixed_or_conditions_keep_configured_hosts() {
        for condition in [
            r#"${request.method} == "POST""#,
            r#"${url} ~= /^https:\/\/first\.site\.cn\// || ${request.method} == "POST""#,
        ] {
            let engine = MitmEngine::from_config(&MitmConfig {
                enabled: true,
                hostnames: vec!["first.site.cn".into(), "second.site.cn".into()],
                scripts: vec![crate::script::ScriptRuleConf {
                    phase: "response".into(),
                    condition: condition.into(),
                    source: "$done({});".into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
            assert_eq!(engine.scripts.rules.len(), 1, "{condition}");
            assert!(engine.scope_global, "{condition}");
            assert!(engine.should_mitm("first.site.cn"));
            assert!(engine.should_mitm("second.site.cn"));
        }
    }

    #[test]
    fn top_level_regex_alternatives_keep_both_configured_hosts() {
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["first.site.cn".into(), "second.site.cn".into()],
            scripts: vec![crate::script::ScriptRuleConf {
                phase: "response".into(),
                pattern: r"^https://first\.site\.cn/one$|^https://second\.site\.cn/two$".into(),
                source: "$done({});".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(engine.should_mitm("first.site.cn"));
        assert!(engine.should_mitm("second.site.cn"));
    }

    #[test]
    fn surge_json_rejects_compile_and_match() {
        use crate::mitm::loon::{LoonAction, RejectKind};

        let dict =
            r"^https?:\/\/api\.example\.com\/x\/vip\/ads\/materials(?:[\/?]|$) - reject-dict";
        let array = r"^https://api\.example\.com/ads/list reject-array";
        let text = format!("[URL Rewrite]\n{dict}\n{array}");
        let parsed = parse_surge_module(&text);
        assert_eq!(parsed.ignored, 0);
        assert_eq!(parsed.loon, vec![dict, array]);

        let engine = MitmEngine::from_config(&MitmConfig {
            url_rewrites: vec![dict.to_string(), array.to_string()],
            ..Default::default()
        });
        assert!(engine.loon_unsupported.is_empty());
        assert_eq!(engine.loon_rules.len(), 2);
        assert!(engine.loon_rules[0]
            .url
            .is_match("https://api.example.com/x/vip/ads/materials?test=1"));
        assert!(!engine.loon_rules[0]
            .url
            .is_match("https://api.example.com/x/vip/ads/materials_extra"));
        assert!(matches!(
            engine.loon_rules[0].action,
            LoonAction::Reject(RejectKind::JsonObject)
        ));
        assert!(engine.loon_rules[1]
            .url
            .is_match("https://api.example.com/ads/list"));
        assert!(matches!(
            engine.loon_rules[1].action,
            LoonAction::Reject(RejectKind::JsonArray)
        ));
    }

    #[test]
    fn surge_307_and_reject_array_translate() {
        let p = parse_surge_module(
            "[URL Rewrite]\n\
             ^https://api.a.com/m https://api.b.com/m 307\n\
             ^https://api.a.com/list reject-array\n\
             ^https://api.a.com/obj - reject-dict",
        );
        let set = crate::mitm::loon::parse_loon_rewrites(&p.loon);
        assert_eq!(set.rules.len(), 3, "unsupported={:?}", set.unsupported);
        assert!(matches!(
            set.rules[0].action,
            crate::mitm::loon::LoonAction::Redirect { status: 307, .. }
        ));
        assert!(matches!(
            set.rules[1].action,
            crate::mitm::loon::LoonAction::Reject(crate::mitm::RejectKind::JsonArray)
        ));
        assert!(matches!(
            set.rules[2].action,
            crate::mitm::loon::LoonAction::Reject(crate::mitm::RejectKind::JsonObject)
        ));
    }

    #[test]
    fn surge_302_header_mock_translate_to_loon() {
        let p = parse_surge_module(
            "[URL Rewrite]\n\
             ^https://api.a.com/v1 https://api.b.com/v1 302\n\
             ^https://api.a.com/old https://api.a.com/new header\n\
             ^https://api.a.com/ad mock {\"code\":0}\n\
             ^https://api.a.com/r mock-request-body data-type=json data=\"{}\"",
        );
        assert_eq!(p.loon.len(), 4, "{:?}", p.loon);
        let set = crate::mitm::loon::parse_loon_rewrites(&p.loon);
        assert_eq!(set.rules.len(), 4, "unsupported={:?}", set.unsupported);
        assert!(matches!(
            set.rules[0].action,
            crate::mitm::loon::LoonAction::Redirect { status: 302, .. }
        ));
        assert!(matches!(
            set.rules[1].action,
            crate::mitm::loon::LoonAction::UrlReplace(_)
        ));
        match &set.rules[2].action {
            crate::mitm::loon::LoonAction::ResponseMock(m) => {
                assert_eq!(m.body, b"{\"code\":0}".to_vec());
            }
            other => panic!("期望响应 mock，实际 {:?}", other),
        }
        assert!(matches!(
            set.rules[3].action,
            crate::mitm::loon::LoonAction::RequestMock(_)
        ));
    }

    #[test]
    fn host_matcher_wildcard_and_exact() {
        let m = HostMatcher::new(&["*.example.com".into(), "api.foo.cn".into()]);
        assert!(m.matches("example.com"));
        assert!(m.matches("a.example.com"));
        assert!(m.matches("A.B.Example.Com"));
        assert!(!m.matches("notexample.com"));
        assert!(!m.matches("example.com.evil.cn"));
        assert!(m.matches("api.foo.cn"));
        assert!(!m.matches("x.api.foo.cn")); // 裸域名只精确匹配
    }

    #[test]
    fn engine_reject_and_bypass() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["*.ads.com".into()],
            rules: vec![conf(r"^https://.*\.ads\.com/ad", "reject")],
            fail_open_ttl: 300,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        assert!(e.should_mitm("x.ads.com"));
        let hits = e.rules_for("https://x.ads.com/ad?id=1");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].action, RewriteAction::Reject);
        assert!(e.rules_for("https://x.ads.com/content").is_empty());
        // 握手失败 → 按 (UID, 域名) 临时放行
        let uid = Some(10001);
        e.mark_bypass(uid, "x.ads.com");
        assert!(!e.should_mitm_uid("x.ads.com", uid));
        assert!(e.should_mitm_uid("x.ads.com", Some(10002)));
        assert!(e.should_mitm_uid("x.ads.com", None));
        assert!(e.should_mitm_uid("y.ads.com", uid));
    }

    fn app_conf(mode: &str, uids: &[u32]) -> MitmConfig {
        MitmConfig {
            enabled: true,
            hostnames: vec!["*.ads.com".into()],
            app_mode: mode.into(),
            app_uids: uids.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn app_scope_allow_only_selected_uid() {
        let e = MitmEngine::from_config(&app_conf("allow", &[10086]));
        assert!(e.should_mitm_uid("x.ads.com", Some(10086)));
        assert!(!e.should_mitm_uid("x.ads.com", Some(10010)));
        // 归属未知时不解密：宁可漏抓，不可误解银行/支付。
        assert!(!e.should_mitm_uid("x.ads.com", None));
    }

    #[test]
    fn app_scope_deny_skips_selected_uid() {
        let e = MitmEngine::from_config(&app_conf("deny", &[10086]));
        // 银行/支付在这份名单里：无论域名是否命中都不解密。
        assert!(!e.should_mitm_uid("x.ads.com", Some(10086)));
        assert!(e.should_mitm_uid("x.ads.com", Some(10010)));
        // 未知归属直通，确保被排除的应用不会被误解密。
        assert!(!e.should_mitm_uid("x.ads.com", None));
    }

    #[test]
    fn app_scope_empty_allow_never_becomes_global() {
        let all = MitmEngine::from_config(&app_conf("all", &[1, 2]));
        assert!(all.should_mitm_uid("x.ads.com", None));
        assert!(all.should_mitm_uid("x.ads.com", Some(999)));
        let empty = MitmEngine::from_config(&app_conf("allow", &[]));
        assert!(!empty.should_mitm_uid("x.ads.com", None));
        assert!(!empty.should_mitm_uid("x.ads.com", Some(7)));
        assert_eq!(empty.app_scope.mode_name(), "allow");

        // deny 的空列表不能回退成 All：那通常表示包名全部解析失败，
        // 未知归属必须保守放行，已知归属才继续按名单判断。
        let empty_deny = MitmEngine::from_config(&app_conf("deny", &[]));
        assert!(!empty_deny.should_mitm_uid("x.ads.com", None));
        assert!(empty_deny.should_mitm_uid("x.ads.com", Some(7)));
        assert_eq!(empty_deny.app_scope.mode_name(), "deny");

        let mut incomplete = app_conf("deny", &[10086]);
        incomplete.app_scope_incomplete = true;
        let e = MitmEngine::from_config(&incomplete);
        assert!(!e.should_mitm_uid("x.ads.com", Some(10010)));
    }

    #[test]
    fn app_scope_keeps_domain_skip_priority() {
        let mut cfg = app_conf("deny", &[10086]);
        cfg.skip = vec!["pin.ads.com".into()];
        let e = MitmEngine::from_config(&cfg);
        assert!(!e.should_mitm_uid("pin.ads.com", Some(10010)));
        assert!(e.should_mitm_uid("x.ads.com", Some(10010)));
    }

    #[test]
    fn engine_disabled_or_skip() {
        let cfg = MitmConfig {
            enabled: false,
            hostnames: vec!["*.ads.com".into()],
            ..Default::default()
        };
        assert!(!MitmEngine::from_config(&cfg).should_mitm("x.ads.com"));
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["*.ads.com".into()],
            skip: vec!["pin.ads.com".into()],
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        assert!(!e.should_mitm("pin.ads.com"));
        assert!(e.should_mitm("x.ads.com"));
    }

    #[test]
    fn body_rewrite_json_ads() {
        let mut r = conf(r"^https://api\.x\.com/feed", "body");
        r.body_pattern = r#""ad_items":\[[^\]]*\],"#.into();
        r.replacement = String::new();
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["api.x.com".into()],
            rules: vec![r],
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let hits = e.rules_for("https://api.x.com/feed?page=1");
        let body = br#"{"items":[1,2],"ad_items":[{"id":9}],"tail":1}"#;
        let (out, changed) = apply_body_rules(body, &hits);
        assert!(changed);
        assert_eq!(out, br#"{"items":[1,2],"tail":1}"#);
    }

    #[test]
    fn body_rewrite_limit_returns_none() {
        let mut r = conf("^https://api.x.com/feed", "body");
        r.replacement = "A".repeat(64);
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["api.x.com".into()],
            rules: vec![r],
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let hits = e.rules_for("https://api.x.com/feed");
        assert!(apply_body_rules_limited(b"small", &hits, 16).is_none());
    }

    #[test]
    fn invalid_regex_skipped_not_fatal() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["x.com".into()],
            rules: vec![
                conf("(unclosed", "reject"),
                conf("^https://x.com/ok", "reject"),
            ],
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        assert_eq!(e.skipped_rules, 1);
        assert_eq!(e.rules.len(), 1);
    }

    #[test]
    fn surge_module_parse() {
        let text = r#"#!name=测试模块
[MITM]
hostname = *.example.com, api.foo.cn

[URL Rewrite]
^https://api\.foo\.cn/ad reject
^https://api\.foo\.cn/splash reject-tinygif
^https://api\.foo\.cn/feed "(?s)\"ads\":\[.*?\]," "" body
^https://api\.foo\.cn/req User-Agent "MyApp/1.0" header
^https://api\.foo\.cn/x https://elsewhere 302

[Header Rewrite]
^https://api\.foo\.cn/h header-replace X-Token abc

[Rule]
DOMAIN-SUFFIX,ads.example.com,REJECT
"#;
        let p = parse_surge_module(text);
        assert_eq!(
            p.hostnames,
            vec!["*.example.com".to_string(), "api.foo.cn".to_string()]
        );
        assert_eq!(p.rules.len(), 5);
        // 302 现在翻译成 Loon redirect，不再计入不支持
        assert_eq!(p.ignored, 0);
        assert_eq!(p.loon.len(), 1);
        assert!(p.loon[0].ends_with(" 302"));
        assert_eq!(p.rules[0].action, "reject");
        assert_eq!(p.rules[2].action, "body");
        assert_eq!(p.rules[2].replacement, "");
        assert_eq!(p.rules[3].header_field, "User-Agent");
        assert_eq!(p.rules[4].header_field, "X-Token");
        assert_eq!(p.rules[4].replacement, "abc");
        // 解析结果能直接编译成引擎
        let cfg = MitmConfig {
            enabled: true,
            hostnames: p.hostnames,
            rules: p.rules,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        assert_eq!(e.skipped_rules, 0);
        assert_eq!(e.rules.len(), 5);
    }

    #[test]
    fn tokenize_quoted_spaces() {
        let t = tokenize(r#"^https://x/a "has space" "rep \"q\"" body"#);
        assert_eq!(t.len(), 4);
        assert_eq!(t[1], "has space");
        assert_eq!(t[2], "rep \"q\"");
    }

    #[test]
    fn uid_wait_is_only_needed_when_uid_changes_mitm() {
        let all: MitmConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "hostnames": ["*.example.com"],
            "app_mode": "all"
        }))
        .unwrap();
        let all = MitmEngine::from_config(&all);
        assert!(!all.uid_could_change_mitm());
        assert!(!all.uid_could_change_mitm_for("cdn.example.com"));

        let allow: MitmConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "hostnames": ["*.example.com"],
            "app_mode": "allow",
            "app_uids": [123]
        }))
        .unwrap();
        let allow = MitmEngine::from_config(&allow);
        assert!(allow.uid_could_change_mitm());
        assert!(allow.uid_could_change_mitm_for("cdn.example.com"));
        assert!(!allow.uid_could_change_mitm_for("cdn.other.test"));

        let finance: MitmConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "hostnames": ["*.example.com", "pay.weixin.qq.com"],
            "app_mode": "all",
            "finance": {
                "enabled": true,
                "mixed_uids": [456],
                "keyword_skip": true
            }
        }))
        .unwrap();
        let finance = MitmEngine::from_config(&finance);
        assert!(finance.uid_could_change_mitm());
        assert!(finance.uid_could_change_mitm_for("pay.example.com"));
        assert!(!finance.uid_could_change_mitm_for("cdn.example.com"));
        // 金融硬排除域名无论 UID 是什么都不解密，不需要等归属。
        assert!(!finance.uid_could_change_mitm_for("pay.weixin.qq.com"));
    }

    #[test]
    fn accepts_shell_m1_raw_lines_and_skip_alias() {
        // 1.33 壳层（M1）下发的 JSON：mitm 分区只有 enabled/hostnames/skip_hostnames/
        // url_rewrites/header_rewrites，没有结构化 rules；内核必须自行解析。
        let json = r#"{
            "enabled": true,
            "hostnames": ["*.ads.com"],
            "skip_hostnames": ["bank.example.com"],
            "url_rewrites": ["^https://x\\.ads\\.com/ad reject"],
            "header_rewrites": ["^https://x\\.ads\\.com/api header-replace User-Agent Namu"]
        }"#;
        let cfg: MitmConfig = serde_json::from_str(json).expect("M1 配置应能反序列化");
        assert_eq!(cfg.skip, vec!["bank.example.com".to_string()]);
        let engine = MitmEngine::from_config(&cfg);
        assert_eq!(engine.rules_for("https://x.ads.com/ad").len(), 1);
        assert_eq!(engine.rules_for("https://x.ads.com/api").len(), 1);
        assert!(engine.should_mitm("x.ads.com"));
        assert!(!engine.should_mitm("bank.example.com"));
    }
}

#[cfg(test)]
mod bypass_snapshot_tests {
    use super::*;

    /// 默认窗口必须是 60s：壳层 ConfigStore 也写 60，两处不同就会出现「改了没效果」。
    #[test]
    fn default_fail_open_ttl_is_60() {
        assert_eq!(MitmConfig::default().fail_open_ttl, 60);
    }

    /// 放行窗口必须可查询、可快照，否则诊断看不到「谁被停了解密」。
    #[test]
    fn bypass_remaining_and_snapshot() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["app.bilibili.com".into()],
            fail_open_ttl: 300,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let uid = Some(10001);
        assert!(e.bypass_remaining("app.bilibili.com", uid).is_none());
        assert_eq!(e.bypass_snapshot(), "");
        e.mark_bypass(uid, "app.bilibili.com");
        let left = e
            .bypass_remaining("APP.BILIBILI.COM", uid)
            .expect("应在放行窗口");
        assert!(left >= 299 && left <= 300, "剩余 {}", left);
        assert!(e
            .bypass_snapshot()
            .contains("app.bilibili.com(*)(uid=10001,剩"));
        // 放行窗口内该域名不得进入 MITM；其他 UID 不受影响。
        assert!(!e.should_mitm_uid("app.bilibili.com", uid));
        assert!(e.should_mitm_uid("app.bilibili.com", Some(10002)));
        assert_eq!(
            e.bypass_history_snapshot(),
            "app.bilibili.com(*)(uid=10001,1次，最近0s前)"
        );
    }

    /// 通道级放行只跳过自己那条地址：同域名的主栈与其他地址继续解密。
    /// 对应「京东主栈正常、服务详情单独 pin」这类只坏一条接口的场景。
    #[test]
    fn channel_bypass_only_skips_its_own_ip() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["api.jd.com".into()],
            fail_open_ttl: 300,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let uid = Some(10123);
        let api: std::net::IpAddr = [203, 0, 113, 10].into();
        let pinned: std::net::IpAddr = [203, 0, 113, 11].into();
        assert!(e.should_mitm_uid_ip("api.jd.com", uid, Some(api)));
        assert!(e.should_mitm_uid_ip("api.jd.com", uid, Some(pinned)));

        e.mark_bypass_ip(uid, "api.jd.com", pinned);
        assert!(
            !e.should_mitm_uid_ip("api.jd.com", uid, Some(pinned)),
            "被 pin 的通道必须放行"
        );
        assert!(
            e.should_mitm_uid_ip("api.jd.com", uid, Some(api)),
            "同域名的主栈地址不能被一起停掉"
        );
        // 其他 App 用同一域名也不受影响。
        assert!(e.should_mitm_uid_ip("api.jd.com", Some(10002), Some(pinned)));

        let snap = e.bypass_snapshot();
        assert!(snap.contains("api.jd.com@203.0.113.11(uid=10123"), "snap={}", snap);
        assert!(
            e.bypass_remaining_ip("api.jd.com", uid, Some(pinned)).is_some(),
            "通道级窗口必须可查"
        );
        assert!(e.bypass_remaining_ip("api.jd.com", uid, Some(api)).is_none());
    }

    /// 域名级放行（拿不到目的 IP 时的兜底）仍然对整个域名生效。
    #[test]
    fn domain_level_bypass_still_covers_all_ips() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["cdn.example.com".into()],
            fail_open_ttl: 300,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let uid = Some(10001);
        e.mark_bypass(uid, "cdn.example.com");
        for ip in [[203, 0, 113, 1], [203, 0, 113, 2]] {
            assert!(!e.should_mitm_uid_ip("cdn.example.com", uid, Some(ip.into())));
        }
    }

    /// 同一通道反复命中时窗口翻倍：证书绑定是稳定属性，不该每分钟重试三遍。
    #[test]
    fn repeated_bypass_widens_the_window() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["pin.example.com".into()],
            fail_open_ttl: 60,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let uid = Some(10001);
        let ip: std::net::IpAddr = [203, 0, 113, 9].into();
        e.mark_bypass_ip(uid, "pin.example.com", ip);
        let first = e.bypass_remaining_ip("pin.example.com", uid, Some(ip)).unwrap();
        assert!(first <= 60, "首轮不应超过基础窗口: {}", first);
        e.mark_bypass_ip(uid, "pin.example.com", ip);
        let second = e.bypass_remaining_ip("pin.example.com", uid, Some(ip)).unwrap();
        assert!(second > first, "重复命中要加长窗口: {} -> {}", first, second);
        assert!(second <= BYPASS_TTL_CAP.as_secs(), "窗口不能无限涨");
    }

    /// 窗口结束后 bypass 表会整条删掉，历史环仍要能报出「谁被停过解密、几次」。
    #[test]
    fn bypass_history_outlives_window() {
        let cfg = MitmConfig {
            enabled: true,
            hostnames: vec!["app.bilibili.com".into()],
            // 1s 窗口：让 `bypass` 表在测试内就过期，用于验证历史环不随之清空。
            fail_open_ttl: 1,
            ..Default::default()
        };
        let e = MitmEngine::from_config(&cfg);
        let uid = Some(10001);
        e.mark_bypass(uid, "app.bilibili.com");
        e.mark_bypass(uid, "APP.BILIBILI.COM");
        let history = e.bypass_history_snapshot();
        assert!(
            history.contains("app.bilibili.com(*)(uid=10001,2次"),
            "history={}",
            history
        );
        // 等窗口过期：当前窗口消失，历史仍在（同一域名只留一行）。
        // 第二次命中把窗口翻倍到 2s，这里等过最长的那个窗口。
        std::thread::sleep(std::time::Duration::from_millis(2300));
        assert_eq!(e.bypass_snapshot(), "");
        let after = e.bypass_history_snapshot();
        assert!(
            after.contains("app.bilibili.com(*)(uid=10001,2次"),
            "after={}",
            after
        );
        assert_eq!(after.matches("app.bilibili.com").count(), 1);
    }

    #[test]
    fn unbounded_or_bare_dot_rules_keep_configured_candidates() {
        // 主机段没有边界、或用了裸 `.` 的正则，真实匹配范围可能比推导出的域名宽；
        // 这时必须放弃收敛，保留用户配置的候选域名，不能把它们剔出 MITM。
        for pattern in [r"^https?://api.example.com", r"^https?://api\.example\.com"] {
            let engine = MitmEngine::from_config(&MitmConfig {
                enabled: true,
                hostnames: vec!["api.example.com".into(), "other.example.com".into()],
                url_rewrites: vec![format!("{} reject", pattern)],
                ..Default::default()
            });
            assert!(engine.scope_global, "pattern={}", pattern);
            assert!(engine.should_mitm("api.example.com"), "pattern={}", pattern);
            assert!(
                engine.should_mitm("other.example.com"),
                "pattern={}",
                pattern
            );
            assert!(engine.scope_dropped.is_empty(), "pattern={}", pattern);
        }
    }

    /// 冷启继承：上一轮确认过的 pin 通道，第一条连接就不该再尝试解密。
    #[test]
    fn seeded_pinned_channel_skips_mitm_from_first_connection() {
        let ip: std::net::IpAddr = "240e:83:204:b::21".parse().unwrap();
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.m.jd.com".into()],
            pinned_channels: vec![format!("api.m.jd.com|{}", ip)],
            ..Default::default()
        });
        assert!(!engine.should_mitm_host_uid("api.m.jd.com", None, Some(ip)));
        // 同域名换一条地址：没有继承记录，仍然要试探。
        let other: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        assert!(engine.should_mitm_host_uid("api.m.jd.com", None, Some(other)));
        // 有明确归属 UID 的连接同样命中继承表。
        assert!(!engine.should_mitm_host_uid("api.m.jd.com", Some(10234), Some(ip)));
    }

    /// 本次运行里确认过的通道要能被导出，否则下次冷启又回到「先失败两次」。
    #[test]
    fn confirmed_channel_is_exported_for_next_start() {
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.m.jd.com".into()],
            ..Default::default()
        });
        assert!(engine.pinned_snapshot().is_empty());
        engine.mark_bypass_ip(None, "api.m.jd.com", ip);
        assert_eq!(
            engine.pinned_snapshot(),
            vec![format!("api.m.jd.com|{}", ip)],
            "确认过的通道必须可导出"
        );
        // 导出后重新构造（模拟冷启）必须直接放行这条通道。
        let restarted = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.m.jd.com".into()],
            pinned_channels: engine.pinned_snapshot(),
            ..Default::default()
        });
        assert!(!restarted.should_mitm_host_uid("api.m.jd.com", None, Some(ip)));
    }

    /// 域名级放行不导出：它依赖具体连接形状，跨启动继承会把整域错误地停掉。
    #[test]
    fn domain_level_bypass_is_not_exported() {
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.site.cn".into()],
            ..Default::default()
        });
        engine.mark_bypass(Some(10111), "api.site.cn");
        assert!(engine.pinned_snapshot().is_empty());
    }

    #[test]
    fn loon_rule_binds_module_meta_key_for_attribution() {
        let key = "mod1|https://api.site.cn/x reject".to_string();
        let engine = MitmEngine::from_config(&MitmConfig {
            enabled: true,
            hostnames: vec!["api.site.cn".into()],
            loon_rewrites: vec!["https://api.site.cn/x reject".into()],
            loon_rewrite_keys: vec![key.clone()],
            rule_meta: vec![crate::hits::RuleMeta {
                section: "loon".into(),
                key: key.clone(),
                rule_id: "r1".into(),
                source_type: "loon".into(),
                source_id: "mod1".into(),
                source_name: "模块1".into(),
                order: 0,
            }],
            ..Default::default()
        });
        assert_eq!(engine.loon_rules.len(), 1);
        assert_eq!(engine.loon_rules[0].meta_key.as_deref(), Some(key.as_str()));
        assert!(engine.identity_for("loon", &key).is_some());
        assert!(engine.loon_rules_for("https://api.site.cn/x").len().eq(&1));
    }
}
