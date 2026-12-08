use crate::config::Config;
use crate::hits::RuleMeta;
use crate::logging;
use ipnet::IpNet;
use lru::LruCache;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};

thread_local! {
    /// SCRIPT 规则专用 QuickJS 运行时：每线程一份，避免跨线程 Send 问题。
    static RULE_JS_RT: std::cell::RefCell<Option<rquickjs::Runtime>> =
        std::cell::RefCell::new(None);
}

fn kind_is_dynamic(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Script(_) => true,
        RuleKind::Logic(_, terms) => terms.iter().any(|term| kind_is_dynamic(&term.kind)),
        _ => false,
    }
}

fn kind_has_uid(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Uid(_) => true,
        RuleKind::Logic(_, terms) => terms.iter().any(|t| kind_has_uid(&t.kind)),
        _ => false,
    }
}

fn kind_has_port(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Port(_) | RuleKind::SourcePort(_) => true,
        RuleKind::Logic(_, terms) => terms.iter().any(|t| kind_has_port(&t.kind)),
        _ => false,
    }
}

/// GEOIP 可能藏在 AND/OR/NOT 子项里；只看顶层会漏加载库，组合规则永远不命中。
fn kind_has_geoip(kind: &RuleKind, asn: bool) -> bool {
    match kind {
        RuleKind::GeoIp(code) => code.starts_with("AS") == asn,
        RuleKind::Logic(_, terms) => terms.iter().any(|t| kind_has_geoip(&t.kind, asn)),
        _ => false,
    }
}

/// DNS 侧只接受纯域名条件；端口、UID、IP、脚本都必须整条放弃，
/// 不能只保留域名子项参与 AND/OR，否则会把「域名 + 端口」误当成整域拦截。
fn dns_logic_supported(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Domain
        | RuleKind::DomainSuffix
        | RuleKind::DomainKeyword
        | RuleKind::DomainRegex(_)
        | RuleKind::DomainWildcard(_) => true,
        RuleKind::Logic(op, terms) => {
            (*op != LogicOp::Not || terms.len() == 1)
                && terms.iter().all(|t| dns_logic_supported(&t.kind))
        }
        _ => false,
    }
}

fn dns_kind_matches(kind: &RuleKind, domain: &str) -> bool {
    match kind {
        RuleKind::Logic(op, terms) => match op {
            LogicOp::And => terms.iter().all(|t| dns_term_matches(t, domain)),
            LogicOp::Or => terms.iter().any(|t| dns_term_matches(t, domain)),
            LogicOp::Not => terms
                .first()
                .map(|t| !dns_term_matches(t, domain))
                .unwrap_or(false),
        },
        _ => false,
    }
}

fn dns_term_matches(term: &LogicTerm, domain: &str) -> bool {
    match &term.kind {
        RuleKind::Domain => domain == term.value,
        RuleKind::DomainSuffix => {
            !term.value.is_empty()
                && (domain == term.value
                    || (domain.len() > term.value.len()
                        && domain.ends_with(&term.value)
                        && domain.as_bytes()[domain.len() - term.value.len() - 1] == b'.'))
        }
        RuleKind::DomainKeyword => !term.value.is_empty() && domain.contains(&term.value),
        RuleKind::DomainRegex(re) | RuleKind::DomainWildcard(re) => re.is_match(domain),
        RuleKind::Logic(op, terms) => match op {
            LogicOp::And => terms.iter().all(|t| dns_term_matches(t, domain)),
            LogicOp::Or => terms.iter().any(|t| dns_term_matches(t, domain)),
            LogicOp::Not => terms
                .first()
                .map(|t| !dns_term_matches(t, domain))
                .unwrap_or(false),
        },
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Important,
    Allow,
    Block,
    None,
}

#[derive(Debug, Clone)]
pub struct FilterMatch {
    pub decision: FilterDecision,
    pub meta: crate::hits::RuleIdentity,
    /// 命中来自「分流规则顺序表」（用户显式写的 DOMAIN/DOMAIN-SUFFIX REJECT），
    /// 而不是广告订阅/模块规则。分流 REJECT 是明确的拦截指令，不受广告开关影响。
    pub route: bool,
}

impl FilterMatch {
    pub fn is_block(&self) -> bool {
        matches!(
            self.decision,
            FilterDecision::Important | FilterDecision::Block
        )
    }
}

/// DNS 侧可判定的分流匹配类型。
#[derive(Clone)]
enum DnsMatcher {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(std::sync::Arc<Regex>),
    /// 只含域名条件的 AND/OR/NOT 逻辑树；含 IP/PORT/UID 等 DNS 无法判断的
    /// 条件时整条跳过，绝不只取域名子项造成误杀。
    Logic(std::sync::Arc<RuleKind>),
}

/// DNS 匹配器是否命中（不可判定规则只存域名必要条件）。
fn dns_matcher_matches(matcher: &DnsMatcher, domain: &str) -> bool {
    match matcher {
        DnsMatcher::Exact(d) => domain == d,
        DnsMatcher::Suffix(d) => {
            !d.is_empty()
                && (domain == d
                    || (domain.len() > d.len()
                        && domain.ends_with(d.as_str())
                        && domain.as_bytes()[domain.len() - d.len() - 1] == b'.'))
        }
        DnsMatcher::Keyword(k) => !k.is_empty() && domain.contains(k.as_str()),
        DnsMatcher::Regex(re) => re.is_match(domain),
        DnsMatcher::Logic(tree) => dns_kind_matches(tree, domain),
    }
}

/// 从 DNS 无法完整判定的规则里提取「命中它必须先满足」的域名条件。
/// 只对 AND 提取：AND 的任一域名子项都是必要条件；OR/NOT 可能被
/// 非域名条件满足，不能用来限制匹配范围。
fn required_domain_matcher(kind: &RuleKind) -> Option<DnsMatcher> {
    match kind {
        RuleKind::Logic(LogicOp::And, terms) => terms.iter().find_map(|t| {
            if dns_logic_supported(&t.kind) {
                required_domain_matcher(&t.kind).or_else(|| match &t.kind {
                    RuleKind::Domain => Some(DnsMatcher::Exact(normalize_domain(&t.value))),
                    RuleKind::DomainSuffix => Some(DnsMatcher::Suffix(normalize_domain(
                        t.value.trim_start_matches('.'),
                    ))),
                    RuleKind::DomainKeyword => {
                        let kw = t.value.trim().to_ascii_lowercase();
                        (!kw.is_empty()).then_some(DnsMatcher::Keyword(kw))
                    }
                    RuleKind::DomainRegex(re) | RuleKind::DomainWildcard(re) => {
                        Some(DnsMatcher::Regex(std::sync::Arc::new(re.clone())))
                    }
                    RuleKind::Logic(..) => required_domain_matcher(&t.kind),
                    _ => None,
                })
            } else {
                required_domain_matcher(&t.kind)
            }
        }),
        _ => None,
    }
}

/// 一条按顺序求值的分流规则（DNS 侧）。
#[derive(Clone)]
struct DnsOrderRule {
    matcher: DnsMatcher,
    /// 配置中的求值序号；DNS 无法判定的前置规则用它判断“是否可能先命中”。
    seq: usize,
    block: bool,
    /// 只有 DIRECT 才豁免广告/CNAME 过滤；PROXY/策略组只结束分流匹配。
    direct: bool,
    meta: crate::hits::RuleIdentity,
}

/// 域名集合：精确匹配 + 后缀匹配（`||example.com^`、`.example.com`）
#[derive(Default, Clone)]
pub struct DomainSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl DomainSet {
    pub fn insert_exact(&mut self, d: &str) {
        let d = normalize_domain(d);
        if !d.is_empty() {
            self.exact.insert(d);
        }
    }
    pub fn insert_suffix(&mut self, d: &str) {
        let d = normalize_domain(d);
        if !d.is_empty() {
            self.suffix.insert(d);
        }
    }
    pub fn contains(&self, domain: &str) -> bool {
        self.lookup(domain).is_some()
    }

    /// 返回实际命中的域名键与匹配类型（true=精确，false=后缀），供归因表反查身份。
    /// 精确与后缀必须区分：同名 `DOMAIN` + `DOMAIN-SUFFIX` 否则会互相覆盖来源。
    pub fn lookup(&self, domain: &str) -> Option<(&String, bool)> {
        // 精确集合只匹配完整域名；只有后缀集合才向父域回溯。
        // 原来把 exact 也放进回溯循环，会让 example.com 误伤 a.example.com。
        if let Some(d) = self.exact.get(domain) {
            return Some((d, true));
        }
        let mut s = domain;
        loop {
            if let Some(d) = self.suffix.get(s) {
                return Some((d, false));
            }
            match s.find('.') {
                Some(i) => s = &s[i + 1..],
                None => return None,
            }
        }
    }
    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn normalize_domain(d: &str) -> String {
    let d = d.trim().trim_matches('.').to_ascii_lowercase();
    if d.ends_with('.') {
        d.trim_end_matches('.').to_string()
    } else {
        d
    }
}

/// 广告过滤引擎：AdBlock 语法 + hosts 格式 + 纯域名 + sing-box source rule-set
#[derive(Default)]
pub struct FilterEngine {
    allow: DomainSet,
    block: DomainSet,
    /// AdGuard $important 同款：优先级高于例外白名单
    important: DomainSet,
    keywords: Vec<String>,
    /// 关键词规则用 Aho-Corasick 一次扫描（规则上万条时不再逐条 contains）。
    /// 构造失败时存 None，回退逐条 contains——绝不能用空模式兜底（会匹配一切域名）。
    keywords_ac: once_cell::sync::OnceCell<Option<aho_corasick::AhoCorasick>>,
    regexes: Vec<Regex>,
    /// 放行侧的关键词/正则：Loon 的 DIRECT 行不只有精确域名，关键词、正则、
    /// 通配符同样必须能解除广告拦截；否则同一份白名单换种写法就失效。
    allow_keywords: Vec<String>,
    allow_regexes: Vec<Regex>,
    /// D0：按实际命中键反查规则身份。
    /// 编译产物用 RuleIdentity：4 个源级常量 Arc<str> 每源 intern 共享，order/rule_id 逐条保留，
    /// key 不存（仅编译期查找用）。匹配面 DomainSet/HashMap key 不动。
    block_meta: HashMap<String, crate::hits::RuleIdentity>,
    important_meta: HashMap<String, crate::hits::RuleIdentity>,
    allow_meta: HashMap<String, crate::hits::RuleIdentity>,
    keyword_meta: Vec<crate::hits::RuleIdentity>,
    regex_meta: Vec<crate::hits::RuleIdentity>,
    allow_keyword_meta: Vec<crate::hits::RuleIdentity>,
    allow_regex_meta: Vec<crate::hits::RuleIdentity>,
    /// 分流规则（DNS 可判定的 DOMAIN / DOMAIN-SUFFIX / KEYWORD / REGEX / WILDCARD）
    /// 按配置顺序求值。顺序优先于集合优先级：精确 DIRECT 在前时不能被后面的
    /// 后缀 REJECT 盖掉；关键词在前的 REJECT 也不能被后面的后缀 DIRECT 盖掉。
    route_rules: Vec<DnsOrderRule>,
    /// DNS 无法判定的前置分流规则（端口/UID/IP/进程/脚本等）。
    /// matcher 为域名必要条件；None 表示可能匹配任意域名。
    route_unknown: Vec<(usize, Option<DnsMatcher>)>,
    /// 分流规则的配置序号：可判定与不可判定规则共用，保持相对先后。
    route_seq: usize,
    /// 顺序表索引：查询时取「最小序号」的命中，保证顺序语义又不线性扫十万条。
    route_exact: std::collections::HashMap<String, usize>,
    route_suffix: std::collections::HashMap<String, usize>,
    route_keywords: Vec<(usize, String)>,
    route_keywords_ac: once_cell::sync::OnceCell<Option<aho_corasick::AhoCorasick>>,
    route_regexes: Vec<(usize, std::sync::Arc<Regex>)>,
    /// 原始规则行 → 身份；模块聚合文件里的行靠它找回模块名。
    line_meta: HashMap<String, crate::hits::RuleIdentity>,
    current_meta: Option<crate::hits::RuleIdentity>,
    pub lines: usize,
    /// 每个规则文件实际生效条数（载入前后 rule_count 差），供壳层 UI 绑内核真实条数。
    pub loaded_by_file: HashMap<String, usize>,
    pub skipped: usize,
    pub skipped_cosmetic: usize,
    pub skipped_conditional: usize,
    pub skipped_path: usize,
    pub skipped_other: usize,
}

fn meta_key(host: &str, exact: bool) -> String {
    format!(
        "{}|{}",
        if exact { "e" } else { "s" },
        normalize_domain(host)
    )
}

impl FilterEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_line_meta(&mut self, meta: Vec<RuleMeta>) {
        self.line_meta.clear();
        // 源级常量（source_type/source_id/source_name）每源 intern 一份 Arc<str>；
        // rule_id/order 逐条保留（规则集 rule_id=key），key 本身不存。
        let mut intern: HashMap<String, Arc<str>> = HashMap::new();
        for m in meta {
            if m.section == "dns" && !m.key.trim().is_empty() {
                let mut get = |s: &str| -> Arc<str> {
                    intern
                        .entry(s.to_string())
                        .or_insert_with(|| Arc::from(s))
                        .clone()
                };
                let id = crate::hits::RuleIdentity {
                    rule_id: Arc::from(m.rule_id.as_str()),
                    source_type: get(&m.source_type),
                    source_id: get(&m.source_id),
                    source_name: get(&m.source_name),
                    order: m.order,
                };
                self.line_meta.insert(m.key.trim().to_string(), id);
            }
        }
    }

    fn meta_for(&self, raw: &str) -> crate::hits::RuleIdentity {
        // 单条规则自带来源优先：模块聚合文件里每条规则有各自模块的 rule_id/source_id，
        // 文件级 label（「模块拦截」「本地广告域名」）只作兜底，否则排查误拦时看不出
        // 到底是哪个模块拦的。
        self.line_meta
            .get(raw.trim())
            .cloned()
            .or_else(|| self.current_meta.clone())
            .unwrap_or_else(|| {
                crate::hits::RuleIdentity::config_fallback("dns", raw.trim(), self.lines as i64)
            })
    }

    fn block_exact(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.block.insert_exact(host);
        self.block_meta.insert(meta_key(host, true), meta);
    }

    fn block_suffix(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.block.insert_suffix(host);
        self.block_meta.insert(meta_key(host, false), meta);
    }

    fn important_exact(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.important.insert_exact(host);
        self.important_meta.insert(meta_key(host, true), meta);
    }

    fn important_suffix(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.important.insert_suffix(host);
        self.important_meta.insert(meta_key(host, false), meta);
    }

    fn allow_exact(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.allow.insert_exact(host);
        self.allow_meta.insert(meta_key(host, true), meta);
    }

    fn allow_suffix(&mut self, host: &str, meta: crate::hits::RuleIdentity) {
        self.allow.insert_suffix(host);
        self.allow_meta.insert(meta_key(host, false), meta);
    }

    fn allow_keyword(&mut self, kw: String, meta: crate::hits::RuleIdentity) {
        self.allow_keywords.push(kw);
        self.allow_keyword_meta.push(meta);
    }

    fn allow_regex(&mut self, re: Regex, meta: crate::hits::RuleIdentity) {
        self.allow_regexes.push(re);
        self.allow_regex_meta.push(meta);
    }

    pub fn load_file(&mut self, path: &str) {
        self.load_file_labeled(path, None, false)
    }

    /// `label` 是规则文件的归属名（规则源名/「本地广告域名」/「模块拦截」）。
    /// 只用于命中归因：写进该文件所有规则的 meta，DNS 日志据此显示真实来源。
    pub fn load_file_labeled(&mut self, path: &str, label: Option<&str>, force_block: bool) {
        let t = std::time::Instant::now();
        match std::fs::read_to_string(path) {
            Ok(text) => {
                // UTF-8 BOM 会让 `trim_start().starts_with('{')` 判不出来（U+FEFF 不算
                // 空白），整份 sing-box JSON 会按纯文本逐行读，结果一条规则都载不进来。
                let text = text
                    .strip_prefix('\u{feff}')
                    .map(|t| t.to_string())
                    .unwrap_or(text);
                let before = self.rule_count();
                let name = label
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| short_path(path));
                let src: Arc<str> = Arc::from(name.as_str());
                self.current_meta = Some(crate::hits::RuleIdentity {
                    rule_id: Arc::from(crate::hits::short_rule_id("dns", "file", path).as_str()),
                    source_type: Arc::from("dns"),
                    source_id: src.clone(),
                    source_name: src,
                    order: before as i64,
                });
                if text.trim_start().starts_with('{') {
                    self.load_singbox_source(&text);
                } else if force_block {
                    for line in text.lines() {
                        self.add_line_with(line, true);
                    }
                } else {
                    self.load_text(&text);
                }
                self.current_meta = None;
                self.loaded_by_file
                    .insert(path.to_string(), self.rule_count().saturating_sub(before));
                logging::info(
                    "filter",
                    format!(
                        "载入规则 {}：{} 行，耗时 {} ms",
                        short_path(path),
                        text.lines().count(),
                        t.elapsed().as_millis()
                    ),
                );
            }
            Err(e) => logging::warn(
                "filter",
                format!("读取规则失败 {}: {}", short_path(path), e),
            ),
        }
    }

    /// sing-box source rule-set（与 v2/订阅同一格式）：domain / domain_suffix /
    /// domain_keyword / domain_regex 进拦截集；ip_cidr 等 DNS 层表达不了的跳过。
    pub fn load_singbox_source(&mut self, text: &str) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
            logging::warn("filter", "sing-box source 规则 JSON 解析失败");
            return;
        };
        let Some(rules) = v.get("rules").and_then(|r| r.as_array()) else {
            logging::warn("filter", "sing-box source 规则缺少 rules 数组");
            return;
        };
        let mut added = 0usize;
        let mut skipped_rules = 0usize;
        // sing-box 规则的条件是 AND 关系：只要含端口、取反、ip_cidr 等本引擎在 DNS 层
        // 判断不了的条件，整条规则都必须跳过，绝不能只留域名条件继续拦截（会误杀）。
        let supported_keys = ["domain", "domain_suffix", "domain_keyword", "domain_regex"];
        for rule in rules {
            let Some(obj) = rule.as_object() else {
                continue;
            };
            if obj.keys().any(|k| !supported_keys.contains(&k.as_str())) {
                skipped_rules += 1;
                self.skipped += 1;
                self.skipped_other += 1;
                continue;
            }
            for key in ["domain", "domain_suffix"] {
                if let Some(arr) = obj.get(key).and_then(|a| a.as_array()) {
                    for d in arr.iter().filter_map(|d| d.as_str()) {
                        // 与纯文本路径同口径：规范化 + valid_host 通过才算一条。
                        // `domain:["."]` 这类空值以前计入 added 却不产生有效规则，
                        // 会让同步把 0 条当成有效源替换掉旧缓存。
                        let host = if key == "domain" {
                            normalize_domain(d)
                        } else {
                            normalize_domain(d.trim_start_matches('.'))
                        };
                        if !valid_host(&host) {
                            self.skipped += 1;
                            self.skipped_other += 1;
                            continue;
                        }
                        let meta = self.meta_for(&format!("singbox:{}:{}", key, host));
                        if key == "domain" {
                            self.block_exact(&host, meta);
                        } else {
                            self.block_suffix(&host, meta);
                        }
                        added += 1;
                    }
                }
            }
            if let Some(arr) = obj.get("domain_keyword").and_then(|a| a.as_array()) {
                for k in arr.iter().filter_map(|d| d.as_str()) {
                    let k = k.trim().to_ascii_lowercase();
                    if !k.is_empty() {
                        self.keywords.push(k.clone());
                        let meta = self.meta_for(&format!("singbox:domain_keyword:{}", k));
                        self.keyword_meta.push(meta);
                        added += 1;
                    }
                }
            }
            if let Some(arr) = obj.get("domain_regex").and_then(|a| a.as_array()) {
                for r in arr.iter().filter_map(|d| d.as_str()) {
                    if r.trim().is_empty() {
                        // 空正则匹配所有未放行域名，按无效规则跳过。
                        self.skipped += 1;
                        self.skipped_other += 1;
                        continue;
                    }
                    match Regex::new(r) {
                        Ok(re) => {
                            self.regexes.push(re);
                            let meta = self.meta_for(&format!("singbox:domain_regex:{}", r));
                            self.regex_meta.push(meta);
                            added += 1;
                        }
                        Err(_) => {
                            self.skipped += 1;
                            self.skipped_other += 1;
                        }
                    }
                }
            }
        }
        self.lines += added;
        if skipped_rules > 0 {
            logging::warn(
                "filter",
                format!(
                    "sing-box source 跳过 {} 条含不支持条件的规则（端口/取反/进程等）",
                    skipped_rules
                ),
            );
        }
        logging::info("filter", format!("sing-box source 规则生效 {} 条", added));
    }

    pub fn load_text(&mut self, text: &str) {
        for line in text.lines() {
            self.add_line(line);
        }
    }

    pub fn add_line(&mut self, raw: &str) {
        self.add_line_with(raw, false);
    }

    /// `force_block`：整表 REJECT 的 DNS 投影。表内 DIRECT/PROXY/组名和 `@@`
    /// 例外一律不再具备白名单语义，所有域名行按拦截处理；IP/PORT 等规则仍
    /// 跳过（由保留的分流引用按整表 REJECT 执行），避免 DNS 层误判地址条件。
    fn add_line_with(&mut self, raw: &str, force_block: bool) {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with("# ") {
            return;
        }
        // Clash payload：`payload:` 单独一行、`- 'DOMAIN-SUFFIX,x'` 列表项。
        // DNS 文本入口过去不认这两种写法，混合表只要还有别的有效行就会
        // 显示导入成功，YAML 条目却整段消失。
        if line.eq_ignore_ascii_case("payload:") {
            return;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim();
        }
        if let Some(entries) = crate::ruleset::inline_list_entries(line) {
            if entries.is_empty() {
                self.skipped += 1;
                self.skipped_other += 1;
            }
            for entry in entries {
                // 共用解析器保证 entry 不再带外层括号；这里再兜底一次，
                // 绝不允许把原行重新交给自身。
                if entry.trim() == line.trim() {
                    self.skipped += 1;
                    self.skipped_other += 1;
                    continue;
                }
                self.add_line_with(&entry, force_block);
            }
            return;
        }
        let unquoted = crate::ruleset::unquote(line);
        line = unquoted.as_str();
        if line.is_empty() {
            return;
        }
        // 裸通配/Clash 简写：`*.example.org`、`+.example.org`、`.example.org`
        // 都是后缀语义；带前导点的域名过去在 normalize 后变成精确域名，
        // 只拦父域、漏掉全部子域，还照常计入加载数。
        let bare_suffix = line.starts_with("*.")
            || line.starts_with("+.")
            || (line.starts_with('.') && !line.contains(','));
        let meta = self.meta_for(raw);
        // 元素隐藏/脚本注入等规则不是 DNS 层能表达的，直接跳过，绝不能被截成主域名。
        if line.contains("##")
            || line.contains("#@#")
            || line.contains("#$#")
            || line.contains("#%#")
            || line.contains("#?#")
        {
            self.skipped += 1;
            self.skipped_cosmetic += 1;
            return;
        }
        // Loon/Surge 规则行格式（`DOMAIN-SUFFIX,xxx[,策略]` 等）：DNS 过滤源文件
        // 也可能是这种格式（如广告 MITM 补充表）。这里复用分流引擎同一套 split_line：
        // 策略优先取末段、正则量词里的逗号不被切开、no-resolve/pre-matching 等尾随单独剥。
        // 域名类且策略为拦截 → 进拦截集；策略为 DIRECT/PROXY/组名 → 按白名单放行
        // （Loon 的白名单就是 DIRECT 行，不是 @@），绝不把白名单整行当域名误杀。
        if let Some(comma) = line.find(',') {
            let kind_head = line[..comma].trim();
            if !kind_head.is_empty()
                && kind_head.as_bytes()[0].is_ascii_uppercase()
                && kind_head
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
            {
                if let Some(p) = crate::ruleset::split_line(line, false) {
                    let act = p.action.trim().to_ascii_lowercase();
                    let is_block = force_block
                        || act.is_empty()
                        || act.starts_with("reject")
                        || act == "block"
                        || act == "deny";
                    let m = meta.clone();
                    match p.kind.as_str() {
                        "DOMAIN" => {
                            // `.example.org` / `*.example.org` 作为 DOMAIN 值时
                            // 仍按后缀处理，不能让前导点被 normalize 洗掉。
                            let raw_value = p.value.trim();
                            let suffix_value = raw_value
                                .strip_prefix("*.")
                                .or_else(|| raw_value.strip_prefix("+."))
                                .unwrap_or(raw_value)
                                .trim_start_matches('.');
                            let d = normalize_domain(suffix_value);
                            if valid_host(&d) {
                                let suffix = raw_value.starts_with('.')
                                    || raw_value.starts_with("*.")
                                    || raw_value.starts_with("+.");
                                if is_block {
                                    if suffix {
                                        self.block_suffix(&d, m)
                                    } else {
                                        self.block_exact(&d, m)
                                    }
                                } else if suffix {
                                    self.allow_suffix(&d, m)
                                } else {
                                    self.allow_exact(&d, m)
                                }
                                self.lines += 1;
                            } else {
                                self.skip_invalid(&d);
                            }
                        }
                        "DOMAIN-SUFFIX" => {
                            let d = normalize_domain(
                                p.value
                                    .trim()
                                    .trim_start_matches("*.")
                                    .trim_start_matches("+.")
                                    .trim_start_matches('.'),
                            );
                            if valid_host(&d) {
                                if is_block {
                                    self.block_suffix(&d, m)
                                } else {
                                    self.allow_suffix(&d, m)
                                }
                                self.lines += 1;
                            } else {
                                self.skip_invalid(&d);
                            }
                        }
                        "DOMAIN-KEYWORD" => {
                            let kw = p.value.to_ascii_lowercase();
                            if kw.is_empty() {
                                self.skipped += 1;
                                self.skipped_other += 1;
                            } else if is_block {
                                self.keywords.push(kw);
                                self.keyword_meta.push(m);
                                self.keywords_ac = once_cell::sync::OnceCell::new();
                                self.lines += 1;
                            } else {
                                // Loon 白名单也可能是 DOMAIN-KEYWORD,DIRECT；
                                // 与精确域名白名单同优先级，不能计为跳过。
                                self.allow_keyword(kw, m);
                                self.lines += 1;
                            }
                        }
                        "DOMAIN-REGEX" | "DOMAIN-WILDCARD" => {
                            let compiled = if p.kind == "DOMAIN-REGEX" {
                                if p.value.trim().is_empty() {
                                    // 空正则匹配一切，等同误拦。
                                    Err(regex::Error::Syntax("empty regex".to_string()))
                                } else {
                                    Regex::new(&p.value)
                                }
                            } else {
                                wildcard_regex(&p.value)
                            };
                            match compiled {
                                Ok(re) => {
                                    if is_block {
                                        self.regexes.push(re);
                                        self.regex_meta.push(m);
                                    } else {
                                        self.allow_regex(re, m);
                                    }
                                    self.lines += 1;
                                }
                                Err(_) => {
                                    self.skipped += 1;
                                    self.skipped_other += 1;
                                }
                            }
                        }
                        _ => {
                            // IP-CIDR / URL-REGEX / USER-AGENT / PORT / GEOIP：DNS 层表达不了，跳过。
                            // 整表 REJECT 时这些行由分流引用执行，不能在 DNS 层误判。
                            self.skipped += 1;
                            self.skipped_other += 1;
                        }
                    }
                }
                return;
            }
        }
        // Loon 规则行必须先于 $ 修饰符判定：正则里的 `$` 是行尾锚，
        // 不是 adblock 修饰符；`DOMAIN-REGEX,^ad{1,3}s\.foo$,REJECT` 被 $ 截断会整条丢失。
        // 带 $ 条件（$third-party、$document、$important 等）的规则无法在 DNS 层判断。
        // 例外规则按放宽处理，允许整域；拦截规则跳过，避免误杀。
        if !line.starts_with('/') {
            if let Some(i) = line.find('$') {
                let mods = &line[i + 1..];
                let mut important = false;
                let mut other_condition = false;
                let mut dns_inert = true;
                for m in mods.split(',') {
                    let m = m.trim();
                    if m.is_empty() {
                        continue;
                    }
                    match m {
                        "important" => important = true,
                        // $document / $all 对 DNS 查询没有额外可判断维度，
                        // 例外可以按无条件放行；$third-party、$domain 等
                        // 依赖请求上下文，必须在 DNS 层跳过而不是整域放行。
                        "document" | "all" => {}
                        _ => {
                            other_condition = true;
                            dns_inert = false;
                        }
                    }
                }
                if line.starts_with("@@") {
                    if force_block || !dns_inert {
                        // 有条件的例外 DNS 层无法判断，不能去掉条件后扩成整域放行；
                        // 整表 REJECT 下任何例外都不再具有白名单语义。
                        self.skipped += 1;
                        self.skipped_conditional += 1;
                    } else {
                        self.add_allow(&line[..i], &meta);
                    }
                } else if other_condition {
                    // $important 只提升优先级，不能把「还有 third-party/document 等
                    // DNS 无法判断的条件」的规则变成无条件整域拦截。
                    self.skipped += 1;
                    self.skipped_conditional += 1;
                } else if important {
                    self.add_important(&line[..i], &meta);
                } else {
                    self.skipped += 1;
                    self.skipped_conditional += 1;
                }
                return;
            }
        }
        // 去掉注释（# 之前的规则部分）
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            return;
        }
        if let Some(rest) = line.strip_prefix("@@") {
            if force_block {
                self.skipped += 1;
                self.skipped_conditional += 1;
            } else {
                self.add_allow(rest, &meta);
            }
            return;
        }
        // hosts 格式：`0.0.0.0 a.example b.example` 一行可能带多个域名，
        // 过去只取第二个字段，后面的域名静默漏拦。
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2
            && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::1")
        {
            let mut added = 0usize;
            for field in fields.iter().skip(1) {
                if field.starts_with('#') || field.starts_with('!') {
                    break;
                }
                let host = strip_adblock(field);
                if valid_host(&host) {
                    self.block_exact(&host, meta.clone());
                    added += 1;
                }
            }
            if added > 0 {
                self.lines += added;
            } else {
                self.skip_invalid(fields.get(1).copied().unwrap_or(""));
            }
            return;
        }
        // URL/域名正则不是 DNS 层能可靠表达的规则，跳过，避免把路径匹配误当成域名拦截。
        if line.starts_with('/') && line.ends_with('/') && line.len() > 2 {
            self.skipped += 1;
            self.skipped_path += 1;
            return;
        }
        if let Some(rest) = line.strip_prefix("||") {
            let host = rest.trim_end_matches('^').trim_end_matches('|').trim();
            if valid_host(host) {
                self.block_suffix(host, meta);
                self.lines += 1;
            } else {
                self.skip_invalid(host);
            }
            return;
        }
        if line.starts_with('|') {
            let host = line.trim_matches('|').trim_end_matches('^').trim();
            if valid_host(host) {
                self.block_exact(host, meta);
                self.lines += 1;
            } else {
                self.skip_invalid(host);
            }
            return;
        }
        // 裸通配（`*.example.org`/`+.example.org`）按后缀拦截；只在标签位置的
        // `*` 可以接受，路径/查询里的 `*` 仍跳过，避免把 URL 通配误当域名。
        let wildcard_domain = line.starts_with("*.")
            || line.starts_with("+.")
            || (line.contains('*') && !line.contains('/') && !line.contains('?'));
        if line.contains('/') || line.contains('?') {
            if line.contains('*') {
                self.skipped += 1;
                self.skipped_path += 1;
                return;
            }
        }
        let host = strip_adblock(
            line.trim_start_matches("*.")
                .trim_start_matches("+.")
                .trim_start_matches('.'),
        );
        if valid_host(&host) {
            if wildcard_domain || bare_suffix {
                self.block_suffix(&host, meta);
            } else {
                self.block_exact(&host, meta);
            }
            self.lines += 1;
        } else if line.contains('*') {
            self.skipped += 1;
            self.skipped_path += 1;
        } else if host.contains('.') {
            self.skip_invalid(&host);
        } else {
            // 纯关键词规则（如 ad-banner）在 DNS 层容易误杀，跳过。
            self.skipped += 1;
            self.skipped_other += 1;
        }
    }

    fn skip_invalid(&mut self, host: &str) {
        self.skipped += 1;
        if host.contains('/') || host.contains('?') || host.contains('*') || host.contains('^') {
            self.skipped_path += 1;
        } else {
            self.skipped_other += 1;
        }
    }

    /// $important 拦截：即使被 @@ 例外也仍然拦截（AdGuard Home 优先级语义）。
    fn add_important(&mut self, rest: &str, meta: &crate::hits::RuleIdentity) {
        let rest = rest.trim();
        let host = if let Some(r) = rest.strip_prefix("||") {
            r.trim_end_matches('^').trim_end_matches('|')
        } else {
            rest.trim_matches('|')
        };
        let host = host.trim();
        if valid_host(host) {
            if rest.starts_with("||") {
                self.important_suffix(host, meta.clone());
            } else {
                self.important_exact(host, meta.clone());
            }
            // 与 add_domain 同口径：成功插入即计入条数。
            // 只含 `@@` 白名单或 `$important` 的源若计 0 条，会被 JNI/同步误拒。
            self.lines += 1;
        } else {
            self.skipped += 1;
            self.skipped_other += 1;
        }
    }

    pub fn is_allowed(&self, domain: &str) -> bool {
        let domain = normalize_domain(domain);
        self.allow.contains(&domain)
            || self
                .allow_keywords
                .iter()
                .any(|kw| !kw.is_empty() && domain.contains(kw.as_str()))
            || self.allow_regexes.iter().any(|re| re.is_match(&domain))
    }

    /// 首轮查询已经明确放行的域名：`@@`/关键词/正则白名单，或本地规则 DIRECT。
    /// CNAME 目标与 `[Host]` 别名路径必须复用同一个结论，否则主查询放行后
    /// 别名链仍会被广告表拦回 NXDOMAIN。
    pub fn is_explicit_allow(&self, domain: &str) -> bool {
        let domain = normalize_domain(domain);
        if self.is_allowed(&domain) {
            return true;
        }
        self.first_route_hit(&domain)
            .map(|(_, r)| {
                // 前面还有端口/UID/IP 等 DNS 无法判断的规则时，首轮查询没有
                // 确认放行；别名复查不能拿后面的本地 DIRECT 直接豁免整条链。
                !self.route_uncertain_before(r.seq, &domain)
                    && !r.block
                    && r.direct
                    && r.meta.source_id.as_ref() == "__local_rules__"
            })
            .unwrap_or(false)
    }

    /// 把分流规则里的 REJECT 域名规则并入 DNS 过滤。
    ///
    /// 为什么必须并入：DNS-only 模式下连接层对所有非 DNS 连接直接直连，
    /// route 层永远不会有 REJECT 的机会——用户在配置里写的 `DOMAIN,...,REJECT`
    /// 会「导入成功但实际不拦截」。只有放进 DNS 过滤，拦截才真正生效。
    ///
    /// 优先级用 `important`：手写的 REJECT 是明确指令，应该压过订阅广告源里
    /// 的 `@@` 例外，否则会出现「规则明明写了却拦不住」的困惑。
    /// 分流规则入有序表：仅凭域名即可判断的 DOMAIN / DOMAIN-SUFFIX。
    /// 求值时按配置顺序取首个命中，DIRECT 与 REJECT 的先后因此得以保留。
    pub fn add_route_order(
        &mut self,
        kind: &str,
        value: &str,
        block: bool,
        direct: bool,
        meta: Option<&RuleMeta>,
    ) -> bool {
        let k = kind.trim().to_ascii_uppercase();
        let v = value.trim();
        let matcher = match k.as_str() {
            "DOMAIN" => {
                let d = normalize_domain(v);
                if !valid_host(&d) {
                    return false;
                }
                DnsMatcher::Exact(d)
            }
            "DOMAIN-SUFFIX" => {
                // 与查询名共用 normalize_domain：末尾根域点 `example.test.` 必须
                // 和 `example.test` 等价，否则入索引时带点、查询时已去点，两层都漏匹配。
                let d = normalize_domain(v.trim_start_matches('.'));
                if !valid_host(&d) {
                    return false;
                }
                DnsMatcher::Suffix(d)
            }
            "DOMAIN-KEYWORD" => {
                let kw = v.to_ascii_lowercase();
                if kw.is_empty() {
                    return false;
                }
                DnsMatcher::Keyword(kw)
            }
            "DOMAIN-REGEX" if v.is_empty() => {
                logging::warn(
                    "filter",
                    "分流 REJECT 空正则已跳过（会匹配一切）".to_string(),
                );
                return false;
            }
            "DOMAIN-REGEX" => match Regex::new(v) {
                Ok(re) => DnsMatcher::Regex(std::sync::Arc::new(re)),
                Err(e) => {
                    logging::warn("filter", format!("分流 REJECT 正则无效已跳过 {}: {}", v, e));
                    return false;
                }
            },
            "DOMAIN-WILDCARD" => match wildcard_regex(v) {
                Ok(re) => DnsMatcher::Regex(std::sync::Arc::new(re)),
                Err(_) => return false,
            },
            "AND" | "OR" | "NOT" => {
                let op = match k.as_str() {
                    "AND" => LogicOp::And,
                    "OR" => LogicOp::Or,
                    _ => LogicOp::Not,
                };
                let terms = match parse_logic_terms(v, 0) {
                    Ok(t) if !t.is_empty() && (op != LogicOp::Not || t.len() == 1) => t,
                    _ => {
                        logging::warn(
                            "filter",
                            format!("DNS 逻辑规则 {} {} 表达式非法，已跳过", kind, v),
                        );
                        return false;
                    }
                };
                let tree = RuleKind::Logic(op, terms);
                if !dns_logic_supported(&tree) {
                    logging::warn(
                        "filter",
                        format!(
                            "DNS 仅能判定纯域名逻辑树，{} {} 含 IP/PORT/UID 等条件，仅连接层生效",
                            kind, v
                        ),
                    );
                    return false;
                }
                DnsMatcher::Logic(std::sync::Arc::new(tree))
            }
            _ => return false,
        };
        let meta_id = match meta {
            Some(m) => m.identity(),
            None => crate::hits::RuleIdentity::config_fallback("route", kind, self.lines as i64),
        };
        let idx = self.route_rules.len();
        let seq = self.route_seq;
        self.route_seq += 1;
        match &matcher {
            DnsMatcher::Exact(d) => {
                self.route_exact.entry(d.clone()).or_insert(idx);
            }
            DnsMatcher::Suffix(d) => {
                self.route_suffix.entry(d.clone()).or_insert(idx);
            }
            DnsMatcher::Keyword(kw) => {
                self.route_keywords.push((idx, kw.clone()));
                self.route_keywords_ac = once_cell::sync::OnceCell::new();
            }
            DnsMatcher::Regex(re) => {
                self.route_regexes.push((idx, re.clone()));
            }
            DnsMatcher::Logic(_) => {
                // 逻辑树条数通常很少，求值时按顺序表线性扫描即可，无需再建索引。
            }
        }
        self.route_rules.push(DnsOrderRule {
            matcher,
            seq,
            block,
            direct,
            meta: meta_id,
        });
        self.lines += 1;
        true
    }

    /// 登记一条 DNS 无法判定的分流规则，占住配置顺序。
    /// 端口/UID/IP/进程/脚本规则本身没有域名条件时 matcher=None（可能命中任意域名）。
    fn add_route_unknown(&mut self, kind: &str, value: &str) {
        let k = kind.trim().to_ascii_uppercase();
        let matcher = if k == "AND" || k == "OR" || k == "NOT" {
            parse_logic_terms(value, 0).ok().and_then(|terms| {
                let tree = match k.as_str() {
                    "AND" => RuleKind::Logic(LogicOp::And, terms),
                    "OR" => RuleKind::Logic(LogicOp::Or, terms),
                    _ => RuleKind::Logic(LogicOp::Not, terms),
                };
                required_domain_matcher(&tree)
            })
        } else {
            None
        };
        let seq = self.route_seq;
        self.route_seq += 1;
        self.route_unknown.push((seq, matcher));
    }

    /// 在某个可判定规则之前，是否存在可能命中当前域名的不可判定规则。
    fn route_uncertain_before(&self, seq: usize, domain: &str) -> bool {
        self.route_unknown.iter().any(|(s, m)| {
            *s < seq
                && m.as_ref()
                    .map(|m| dns_matcher_matches(m, domain))
                    .unwrap_or(true)
        })
    }

    /// 返回顺序最靠前的分流命中（序号，规则）。
    fn first_route_hit(&self, domain: &str) -> Option<(usize, &DnsOrderRule)> {
        let mut best: Option<usize> = self.route_exact.get(domain).copied();
        // 后缀：从完整域名逐级去掉最左标签；同一后缀只存首个序号。
        let mut tail = domain;
        loop {
            if let Some(&idx) = self.route_suffix.get(tail) {
                if best.map(|b| idx < b).unwrap_or(true) {
                    best = Some(idx);
                }
            }
            let Some(pos) = tail.find('.') else {
                break;
            };
            tail = &tail[pos + 1..];
            if tail.is_empty() {
                break;
            }
        }
        if !self.route_keywords.is_empty() {
            let ac = self.route_keywords_ac.get_or_init(|| {
                aho_corasick::AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(aho_corasick::MatchKind::Standard)
                    .build(self.route_keywords.iter().map(|(_, k)| k.as_str()))
                    .ok()
            });
            match ac {
                Some(ac) => {
                    // 关键词可能互相重叠（ads ⊂ ad），标准 find_iter 会漏掉同一位置
                    // 的短/长命中，导致序号更早的规则被跳过；这里必须遍历重叠命中。
                    for m in ac.find_overlapping_iter(domain.as_bytes()) {
                        let idx = self.route_keywords[m.pattern().as_usize()].0;
                        if best.map(|b| idx < b).unwrap_or(true) {
                            best = Some(idx);
                        }
                    }
                }
                None => {
                    for (idx, kw) in &self.route_keywords {
                        if domain.contains(kw.as_str()) && best.map(|b| *idx < b).unwrap_or(true) {
                            best = Some(*idx);
                        }
                    }
                }
            }
        }
        for (idx, re) in &self.route_regexes {
            if re.is_match(domain) && best.map(|b| *idx < b).unwrap_or(true) {
                best = Some(*idx);
            }
        }
        // 纯域名逻辑树：条数少，按顺序表扫描并取最小序号。
        for (idx, rule) in self.route_rules.iter().enumerate() {
            if let DnsMatcher::Logic(tree) = &rule.matcher {
                if dns_kind_matches(tree, domain) && best.map(|b| idx < b).unwrap_or(true) {
                    best = Some(idx);
                }
            }
        }
        best.map(|i| (i, &self.route_rules[i]))
    }

    /// 分流 REJECT：与 DIRECT 共用同一张顺序表，只有 block 标志不同。
    pub fn add_route_block(&mut self, kind: &str, value: &str, meta: Option<&RuleMeta>) -> bool {
        self.add_route_order(kind, value, true, false, meta)
    }

    fn add_allow(&mut self, rest: &str, meta: &crate::hits::RuleIdentity) {
        let rest = rest.trim().trim_start_matches("@@");
        let host = if let Some(r) = rest.strip_prefix("||") {
            r.trim_end_matches('^').trim_end_matches('|')
        } else if rest.starts_with('|') {
            rest.trim_matches('|')
        } else {
            rest
        };
        let host = host.trim();
        if valid_host(host) {
            if rest.starts_with("||") {
                self.allow_suffix(host, meta.clone());
            } else {
                self.allow_exact(host, meta.clone());
            }
            // 与 add_domain 同口径：成功插入即计入条数。
            // 只含 `@@` 白名单或 `$important` 的源若计 0 条，会被 JNI/同步误拒。
            self.lines += 1;
        } else {
            self.skip_invalid(host);
        }
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        self.match_detail(domain).is_block()
    }

    /// D0：返回实际生效的规则（important > allow > block > keyword/regex）。
    /// allow 与无命中都计入「不计数」，由调用方区分展示。
    pub fn match_detail(&self, domain: &str) -> FilterMatch {
        self.match_detail_inner(domain, true)
    }

    /// 连接层二次过滤只查独立广告规则：嗅探域名不是连接引擎确认的
    /// 域名目标，不能拿它重跑整张分流顺序表，否则普通 REJECT 会被
    /// 额外触发，已经选好的出口也会被改写。分流规则仍由连接引擎按
    /// 真实上下文（含 extended-matching 条件）判定。
    pub fn match_ads_detail(&self, domain: &str) -> FilterMatch {
        self.match_detail_inner(domain, false)
    }

    fn match_detail_inner(&self, domain: &str, include_route: bool) -> FilterMatch {
        let domain = normalize_domain(domain);
        let none = FilterMatch {
            decision: FilterDecision::None,
            meta: crate::hits::RuleIdentity::config_fallback("dns", "", -1),
            route: false,
        };
        if domain.is_empty() {
            return none;
        }
        // 分流规则按配置顺序取最靠前的命中：REJECT 直接拦截；
        // DIRECT 只结束「分流规则匹配」，不结束广告匹配——否则配置里一条
        // 后缀 DIRECT 会把同订阅内的普通规则与 $important 广告全部放行。
        let mut route_direct: Option<FilterMatch> = None;
        let mut route_uncertain = false;
        if include_route {
            if let Some((_, r)) = self.first_route_hit(&domain) {
                let hit = FilterMatch {
                    decision: if r.block {
                        FilterDecision::Important
                    } else {
                        FilterDecision::Allow
                    },
                    meta: r.meta.clone(),
                    route: true,
                };
                // 前面有端口/UID/IP 等 DNS 判不了的分流规则：它可能先命中并改变
                // 结果，DNS 不能拿后面的域名规则直接下结论，交给连接层按真实
                // 端口/UID 复判；广告过滤仍在本函数后面独立叠加。
                if self.route_uncertain_before(r.seq, &domain) {
                    route_uncertain = true;
                } else if r.block {
                    return hit;
                } else if r.direct && hit.meta.source_id.as_ref() == "__local_rules__" {
                    // 本地手写精确 DIRECT 是用户明确的白名单指令，连接层
                    // connection_filter_overlay 已据此跳过 DNS 过滤；DNS 层必须复用同一豁免，
                    // 否则「测试规则显示 DIRECT、实际仍 NXDOMAIN」。普通分流 DIRECT 仍只结束
                    // 分流匹配，后面的广告/important 规则继续参与。
                    return hit;
                } else {
                    route_direct = Some(hit);
                }
            }
        }
        if let Some((key, exact)) = self.important.lookup(&domain) {
            let meta = self
                .important_meta
                .get(&meta_key(key, exact))
                .cloned()
                .unwrap_or_else(|| crate::hits::RuleIdentity::config_fallback("dns", key, -1));
            return FilterMatch {
                decision: FilterDecision::Important,
                meta,
                route: false,
            };
        }
        if let Some((key, exact)) = self.allow.lookup(&domain) {
            let meta = self
                .allow_meta
                .get(&meta_key(key, exact))
                .cloned()
                .unwrap_or_else(|| crate::hits::RuleIdentity::config_fallback("dns", key, -1));
            return FilterMatch {
                decision: FilterDecision::Allow,
                meta,
                route: false,
            };
        }
        // 关键词/正则/通配 DIRECT 与精确域名白名单同一优先级：Loon 的白名单
        // 不保证写成精确域名，换成 DOMAIN-KEYWORD/REGEX 仍应解除拦截。
        if let Some(i) = self
            .allow_keywords
            .iter()
            .position(|kw| !kw.is_empty() && domain.contains(kw.as_str()))
        {
            let meta = self.allow_keyword_meta.get(i).cloned().unwrap_or_else(|| {
                crate::hits::RuleIdentity::config_fallback("dns", &self.allow_keywords[i], i as i64)
            });
            return FilterMatch {
                decision: FilterDecision::Allow,
                meta,
                route: false,
            };
        }
        if let Some(i) = self
            .allow_regexes
            .iter()
            .position(|re| re.is_match(&domain))
        {
            let meta = self.allow_regex_meta.get(i).cloned().unwrap_or_else(|| {
                crate::hits::RuleIdentity::config_fallback(
                    "dns",
                    self.allow_regexes[i].as_str(),
                    i as i64,
                )
            });
            return FilterMatch {
                decision: FilterDecision::Allow,
                meta,
                route: false,
            };
        }
        if let Some((key, exact)) = self.block.lookup(&domain) {
            let meta = self
                .block_meta
                .get(&meta_key(key, exact))
                .cloned()
                .unwrap_or_else(|| crate::hits::RuleIdentity::config_fallback("dns", key, -1));
            return FilterMatch {
                decision: FilterDecision::Block,
                meta,
                route: false,
            };
        }
        if !self.keywords.is_empty() {
            let ac = self.keywords_ac.get_or_init(|| {
                match aho_corasick::AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&self.keywords)
                {
                    Ok(ac) => Some(ac),
                    Err(e) => {
                        logging::warn(
                            "filter",
                            format!("关键词自动机构造失败，回退逐条匹配: {}", e),
                        );
                        None
                    }
                }
            });
            let idx = match ac {
                Some(ac) => ac.find(domain.as_bytes()).map(|_| {
                    self.keywords
                        .iter()
                        .position(|k| domain.contains(k.as_str()))
                        .unwrap_or(0)
                }),
                None => self
                    .keywords
                    .iter()
                    .position(|k| domain.contains(k.as_str())),
            };
            if let Some(i) = idx {
                let meta = self.keyword_meta.get(i).cloned().unwrap_or_else(|| {
                    crate::hits::RuleIdentity::config_fallback("dns", &self.keywords[i], i as i64)
                });
                return FilterMatch {
                    decision: FilterDecision::Block,
                    meta,
                    route: false,
                };
            }
        }
        if let Some(i) = self.regexes.iter().position(|r| r.is_match(&domain)) {
            let meta = self.regex_meta.get(i).cloned().unwrap_or_else(|| {
                crate::hits::RuleIdentity::config_fallback(
                    "dns",
                    self.regexes[i].as_str(),
                    i as i64,
                )
            });
            return FilterMatch {
                decision: FilterDecision::Block,
                meta,
                route: false,
            };
        }
        // 广告源没有命中：分流结论只有在没有不可判定前置规则时才可交付。
        if route_uncertain {
            return none;
        }
        if let Some(hit) = route_direct {
            return hit;
        }
        none
    }

    pub fn rule_count(&self) -> usize {
        // 来源计数必须覆盖所有真正参与拦截的集合：$important、关键词、正则
        // 都不进 block/allow。旧口径下「只含 $important / DOMAIN-KEYWORD」
        // 的文件会被计成 0 条，壳层再把这个 0 回写到界面。
        self.block.len()
            + self.allow.len()
            + self.important.len()
            + self.keywords.len()
            + self.regexes.len()
            + self.allow_keywords.len()
            + self.allow_regexes.len()
    }
}

fn valid_host(s: &str) -> bool {
    let s = s.trim().trim_matches('.');
    if s.is_empty() || !s.contains('.') || s.len() > 253 {
        return false;
    }
    if s.contains('/') || s.contains('?') || s.contains('*') || s.contains(':') || s.contains(' ') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn strip_adblock(s: &str) -> String {
    let s = s.trim().trim_end_matches('^').trim_end_matches('|');
    let s = s.trim_start_matches('|');
    normalize_domain(s)
}

fn short_path(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_string()
}

// ---------------- 规则分流 ----------------

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Direct,
    Proxy,
    Block,
    Node(String),
    /// 规则直接引用策略组；由内核策略解析器展开成最终节点。
    Group(String),
    /// 规则引用的节点/组已不存在。运行时明确报错，不回落到当前选中节点。
    Missing(String),
}

impl Action {
    /// 无配置上下文时的语法解析；带组/节点清单的规则应使用 [classify_action]。
    pub fn parse(s: &str) -> Action {
        let t = s.trim();
        let lower = t.to_ascii_lowercase();
        match lower.as_str() {
            "direct" | "dir" => Action::Direct,
            "proxy" | "proxies" => Action::Proxy,
            "block" | "reject" | "deny" => Action::Block,
            _ if lower.starts_with("reject") => Action::Block,
            _ => {
                if let Some(name) = t.strip_prefix("node:") {
                    Action::Node(name.trim().to_string())
                } else {
                    Action::Node(t.to_string())
                }
            }
        }
    }
}

/// 规则动作分类：策略组名优先于节点名；`node:` 强制按节点解析。
/// 找不到任何对象的动作变成 Missing，运行时会报“引用已失效”，不再静默回落。
pub fn classify_action(
    raw: &str,
    group_names: &HashSet<String>,
    node_names: &HashSet<String>,
) -> Action {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    match lower.as_str() {
        "direct" | "dir" => return Action::Direct,
        "proxy" | "proxies" => return Action::Proxy,
        "block" | "reject" | "deny" => return Action::Block,
        _ if lower.starts_with("reject") => return Action::Block,
        // 空串 / 字面 "null" 是上游解析残留（org.json optString 对 JSON null
        // 返回字符串 "null"），不是真实策略名。按直连兜底，绝不落成 Missing→Block
        // 把正常流量误拦成重试风暴。
        "" | "null" => return Action::Direct,
        _ => {}
    }
    if let Some(name) = t.strip_prefix("node:") {
        let name = name.trim();
        return if node_names.contains(name) {
            Action::Node(name.to_string())
        } else {
            Action::Missing(name.to_string())
        };
    }
    if group_names.contains(t) {
        Action::Group(t.to_string())
    } else if node_names.contains(t) {
        Action::Node(t.to_string())
    } else {
        Action::Missing(t.to_string())
    }
}

#[derive(Debug, Clone)]
enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex(Regex),
    DomainWildcard(Regex),
    GeoIp(String),
    IpCidr(IpNet),
    Port(std::ops::RangeInclusive<u16>),
    SourcePort(std::ops::RangeInclusive<u16>),
    /// PROTOCOL：按连接类型匹配（TCP/UDP）。
    Protocol(ConnKind),
    /// UID：按 Android 应用 UID 匹配。包名/进程名规则由壳层先解析成 UID 再下发，
    /// 内核不持有包名表——包名到 UID 的映射随应用安装/卸载变化，属于壳层职责。
    Uid(u32),
    /// AND/OR/NOT 逻辑组合：子项递归求值，NOT 恰好一个子项。
    Logic(LogicOp, Vec<LogicTerm>),
    /// SCRIPT：按脚本名引用 mitm.scripts 中的脚本，脚本内 match(ctx) 返回布尔。
    Script(String),
    Final,
}

impl RuleKind {
    fn is_ip_only(&self) -> bool {
        match self {
            Self::IpCidr(_) | Self::GeoIp(_) => true,
            Self::Logic(_, terms) => terms.iter().all(|term| term.kind.is_ip_only()),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum LogicOp {
    And,
    Or,
    Not,
}

/// 组合条件的三态求值：`no-resolve` 跳过的 IP 条件不是「未命中」，
/// 而是「不可判定」；NOT 不能把它翻成命中，整条规则只有确定命中才执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicVerdict {
    Hit,
    Miss,
    Undecidable,
}

#[derive(Debug, Clone)]
struct LogicTerm {
    kind: RuleKind,
    value: String,
}

/// 一条连接进入规则匹配时需要知道的全部信息。
/// `uid` 为 None 表示「归属未知」（没有 root、或表里还没这个 socket），
/// 此时 UID 规则一律不命中，绝不退化成匹配 UID 0。
pub struct MatchInput<'a> {
    pub domain: Option<&'a str>,
    pub ip: IpAddr,
    pub port: u16,
    pub source_port: Option<u16>,
    pub kind: ConnKind,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone)]
struct RouteRule {
    kind: RuleKind,
    value: String,
    action: Action,
    /// 用户最初写的是 DIRECT，而不是 filter_only 下由 PROXY 降级来的直连。
    /// 只有前者具备广告/CNAME 白名单豁免语义。
    explicit_direct: bool,
    extended_match: bool,
    pre_match: bool,
    source: Option<String>,
    meta: Option<crate::hits::RuleMeta>,
    /// Clash `no-resolve`：目标已有域名时，IP/GEOIP 规则不参与匹配。
    no_resolve: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnKind {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DecisionKey {
    domain: Option<String>,
    base_domain: Option<String>,
    ip: IpAddr,
    port: u16,
    source_port: Option<u16>,
    kind: ConnKind,
    uid: Option<u32>,
    sniffed_domain: bool,
}

/// 第四位表示本次命中的是用户明确 DIRECT（不是 proxy_to_direct 的降级结果）。
pub(crate) type DecisionResult = (Action, String, Option<crate::hits::RuleIdentity>, bool);

pub(crate) fn connection_filter_overlay(
    decision: DecisionResult,
    domain: Option<&str>,
    filter: &FilterEngine,
) -> DecisionResult {
    connection_filter_overlay_inner(decision, domain, filter, false)
}

pub(crate) fn connection_filter_overlay_sniffed(
    decision: DecisionResult,
    domain: Option<&str>,
    filter: &FilterEngine,
) -> DecisionResult {
    connection_filter_overlay_inner(decision, domain, filter, true)
}

fn connection_filter_overlay_inner(
    decision: DecisionResult,
    domain: Option<&str>,
    filter: &FilterEngine,
    sniffed_domain: bool,
) -> DecisionResult {
    let (action, detail, identity, explicit_direct) = decision;
    // 用户明确添加的本地直连规则可覆盖连接层拦截。通用分流规则
    // （国内 IP、订阅规则集等）只选出口，不具备过滤白名单语义。
    // filter_only 下 PROXY 会被降级成 DIRECT，这不是用户的白名单指令。
    let local_allow = matches!(action, Action::Direct)
        && explicit_direct
        && identity
            .as_ref()
            .is_some_and(|meta| meta.source_id.as_ref() == "__local_rules__");
    if matches!(action, Action::Block) || local_allow {
        return (action, detail, identity, explicit_direct);
    }
    let Some(host) = domain else {
        return (action, detail, identity, explicit_direct);
    };
    let filtered = if sniffed_domain {
        filter.match_ads_detail(host)
    } else {
        filter.match_detail(host)
    };
    if !filtered.is_block() {
        return (action, detail, identity, explicit_direct);
    }
    (
        Action::Block,
        format!(
            "模块/DNS 过滤在连接层拦截：{} → REJECT\n来源：{}",
            host, filtered.meta.source_name,
        ),
        Some(filtered.meta.identity()),
        false,
    )
}

/// 按运行模式决定是否执行连接层域名拦截。
/// `dns_only` 的语义是「全量接管，仅过滤 DNS」：连接本身应保持直连，
/// 只允许 DNS 应答层做过滤；连接层再按识别出的域名改 Block 属于越权。
pub(crate) fn connection_filter_overlay_for_mode(
    mode: &str,
    decision: DecisionResult,
    domain: Option<&str>,
    filter: &FilterEngine,
    sniffed_domain: bool,
) -> DecisionResult {
    if mode.trim().eq_ignore_ascii_case("dns_only") {
        return decision;
    }
    if sniffed_domain {
        connection_filter_overlay_sniffed(decision, domain, filter)
    } else {
        connection_filter_overlay(decision, domain, filter)
    }
}

pub struct RuleEngine {
    rules: Vec<RouteRule>,
    /// DOMAIN/DOMAIN-SUFFIX 只扫描当前域名及其父级，其余类型保留有序回退。
    domain_exact: HashMap<String, Vec<usize>>,
    domain_suffix: HashMap<String, Vec<usize>>,
    generic_order: Vec<usize>,
    generic_domain_order: Vec<usize>,
    /// 仅 rule 模式把纯地址规则延后；filter_only 等模式保持原配置顺序。
    domain_order_enabled: bool,
    /// IPv4 CIDR 按网络起点排序，prefix_max_end 用于跳过不可能包含目标的前缀区间。
    ip4_rules: Vec<(u32, u32, usize)>,
    ip4_prefix_max_end: Vec<u32>,
    ip6_rules: Vec<(u128, u128, usize)>,
    ip6_prefix_max_end: Vec<u128>,
    /// 仅缓存策略与归因；规则替换会创建新引擎，节点选择变化不会触碰这里。
    decision_cache: Mutex<LruCache<DecisionKey, DecisionResult>>,
    cacheable: bool,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    final_action: Action,
    cn_direct: bool,
    /// 局域网/保留网段直连基线（配置开关，默认开）。
    lan_direct: bool,
    cn_domains: DomainSet,
    skip_proxy: DomainSet,
    cn_ips: Vec<(u32, u32)>,
    /// 离线国家/ASN 段表；缺失时 GEOIP 仅 CN 走 cn_ips 兜底。
    geoip: Option<crate::geoip::GeoDb>,
    asn: Option<crate::geoip::GeoDb>,
    pub rule_count: usize,
    /// 每个来源实际加载的分流条数（sourceId 优先，回退来源名），供壳层 UI 绑真实条数。
    pub loaded_by_source: HashMap<String, usize>,
    /// 配置里是否存在 UID 规则。用于「没 root 时提醒规则不生效」的统计与界面提示。
    has_uid: bool,
    /// 配置里是否存在端口规则；测试规则输入不带端口时要在结果里明确提示。
    has_port: bool,
    /// SCRIPT 规则引用的脚本正文（name → source），来自 mitm.scripts。
    rule_scripts: HashMap<String, String>,
}

impl RuleEngine {
    pub fn from_config(cfg: &Config) -> Self {
        let expanded = expand_rule_sets(cfg, false).unwrap_or_default();
        Self::from_expanded(cfg, &expanded)
    }

    /// 用已经展开好的规则构建分流引擎。启动时 `prepare_rules` 只展开一次，
    /// DNS 过滤与分流各建自己的索引，避免同一份十万条规则集被解析两遍。
    pub(crate) fn from_expanded(cfg: &Config, expanded: &[crate::config::RuleConf]) -> Self {
        let group_names: HashSet<String> = cfg
            .proxy_groups
            .iter()
            .map(|g| g.name.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
        let node_names: HashSet<String> = cfg
            .nodes
            .iter()
            .map(|n| n.name.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
        // 纯过滤模式：全量 TUN、不使用任何节点。代理类动作全部降级为直连，
        // 否则 final=proxy 或引用了不存在节点的规则会命中「无节点兜底拦截」直接断网。
        let filter_only = cfg.mode.eq_ignore_ascii_case("filter_only");
        let mut rules = Vec::new();
        for rc in expanded {
            // 回滚快照里包名无法重新解析时会写 enabled=false；Rust 端必须
            // 和壳层使用同一启用状态，否则旧 UID 规则仍会命中。
            if !rc.enabled {
                continue;
            }
            compile_rule(rc, &group_names, &node_names, filter_only, &mut rules);
        }
        // FINAL 与规则动作语义不同：规则动作为空/null 是解析残留，按直连兜底
        // （见 classify_action，避免误拦风暴）；但 FINAL 为空/null 表示「未显式
        // 指定最终策略」，代理配置下应默认走当前选中节点（Proxy），而非直连。
        // 否则未命中任何规则的境外域名（如 google）会落 DIRECT 直连被墙超时。
        let final_raw = cfg.final_policy.trim();
        let final_raw = if final_raw.is_empty() || final_raw.eq_ignore_ascii_case("null") {
            "proxy"
        } else {
            final_raw
        };
        let final_action = classify_action(final_raw, &group_names, &node_names);
        let final_action = if filter_only {
            proxy_to_direct(final_action)
        } else {
            final_action
        };
        if !rules.iter().any(|r| matches!(r.kind, RuleKind::Final)) {
            rules.push(RouteRule {
                kind: RuleKind::Final,
                value: String::new(),
                action: final_action.clone(),
                explicit_direct: false,
                extended_match: false,
                pre_match: false,
                source: None,
                meta: None,
                no_resolve: false,
            });
        }

        let mut cn_domains = DomainSet::default();
        if cfg.cn_direct {
            if let Some(path) = &cfg.cn_domains_file {
                if let Ok(text) = std::fs::read_to_string(path) {
                    for line in text.lines() {
                        let l = line.trim();
                        if l.is_empty() || l.starts_with('#') || l.starts_with('!') {
                            continue;
                        }
                        let l = l.trim_start_matches('.');
                        if let Some(r) = l.strip_prefix("||") {
                            cn_domains.insert_suffix(r.trim_end_matches('^'));
                        } else if l.contains('.') {
                            cn_domains.insert_suffix(l);
                        }
                    }
                }
            }
        }

        let mut skip_proxy = DomainSet::default();
        for domain in &cfg.skip_proxy {
            skip_proxy.insert_suffix(domain);
        }

        // GEOIP 规则即使关闭 cn_direct 也需要 CN IP 库；两者用途不同。
        let cn_ips = cfg
            .cn_ip_file
            .as_ref()
            .map(|p| load_cn_ips(p))
            .unwrap_or_default();
        // 只有配置里真的出现 GEOIP 规则才加载段表：两个库合计约 1.5 万条记录，
        // 无相关规则时白占内存没有意义。
        let need_country = rules.iter().any(|r| kind_has_geoip(&r.kind, false));
        let need_asn = rules.iter().any(|r| kind_has_geoip(&r.kind, true));
        let load_geo = |path: &Option<String>, country: bool, need: bool| {
            if !need {
                return None;
            }
            path.as_ref()
                .and_then(|p| match crate::geoip::GeoDb::load(p, country) {
                    Ok(db) => Some(db),
                    Err(e) => {
                        logging::warn("rule", format!("GEOIP 库不可用，相关规则将不命中：{e}"));
                        None
                    }
                })
        };
        let geoip = load_geo(&cfg.geoip_db_file, true, need_country);
        let asn = load_geo(&cfg.asn_db_file, false, need_asn);

        let rule_count = rules.len() + cn_domains.len();
        let has_uid = rules.iter().any(|r| kind_has_uid(&r.kind));
        let has_port = rules.iter().any(|r| kind_has_port(&r.kind));
        let rule_scripts = cfg
            .mitm
            .scripts
            .iter()
            .filter(|sc| !sc.name.trim().is_empty() && script_conf_enabled(sc))
            .map(|sc| (sc.name.trim().to_string(), sc.source.clone()))
            .collect();
        let mut rule_order: Vec<_> = (0..rules.len())
            .filter(|&i| !matches!(rules[i].kind, RuleKind::Final))
            .collect();
        // Stable sorting preserves the order of local, module and subscription
        // rules within the same matching phase and keeps original hit indices.
        rule_order.sort_by_key(|&i| !rules[i].pre_match);
        let domain_order = cfg.mode.eq_ignore_ascii_case("rule").then(|| {
            let mut order = rule_order.clone();
            // Defer address-only rules. Keep port, UID, and mixed logic rules in
            // configuration order relative to domain rules.
            order.sort_by_key(|&i| !rules[i].pre_match && rules[i].kind.is_ip_only());
            order
        });
        let cacheable = rules.iter().all(|r| !kind_is_dynamic(&r.kind));
        let mut domain_exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut domain_suffix: HashMap<String, Vec<usize>> = HashMap::new();
        let mut generic_order = Vec::new();
        let mut ip4_rules = Vec::new();
        let mut ip6_rules = Vec::new();
        for (idx, rule) in rules.iter().enumerate() {
            match &rule.kind {
                RuleKind::Domain => domain_exact
                    .entry(rule.value.clone())
                    .or_default()
                    .push(idx),
                RuleKind::DomainSuffix => {
                    domain_suffix
                        .entry(rule.value.clone())
                        .or_default()
                        .push(idx);
                }
                RuleKind::IpCidr(IpNet::V4(net)) => {
                    ip4_rules.push((u32::from(net.network()), u32::from(net.broadcast()), idx));
                }
                RuleKind::IpCidr(IpNet::V6(net)) => {
                    ip6_rules.push((u128::from(net.network()), u128::from(net.broadcast()), idx));
                }
                _ => generic_order.push(idx),
            }
        }
        ip4_rules.sort_by_key(|(start, _, _)| *start);
        ip6_rules.sort_by_key(|(start, _, _)| *start);
        let mut ip4_prefix_max_end = Vec::with_capacity(ip4_rules.len());
        let mut max_end = 0u32;
        for (_, end, _) in &ip4_rules {
            max_end = max_end.max(*end);
            ip4_prefix_max_end.push(max_end);
        }
        let mut ip6_prefix_max_end = Vec::with_capacity(ip6_rules.len());
        let mut max_end = 0u128;
        for (_, end, _) in &ip6_rules {
            max_end = max_end.max(*end);
            ip6_prefix_max_end.push(max_end);
        }
        generic_order = rule_order
            .iter()
            .copied()
            .filter(|idx| {
                !matches!(
                    rules[*idx].kind,
                    RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::IpCidr(_)
                )
            })
            .collect();
        let generic_domain_order = domain_order
            .as_ref()
            .unwrap_or(&rule_order)
            .iter()
            .copied()
            .filter(|idx| {
                !matches!(
                    rules[*idx].kind,
                    RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::IpCidr(_)
                )
            })
            .collect::<Vec<_>>();
        let mut loaded_by_source: HashMap<String, usize> = HashMap::new();
        for r in &rules {
            let key = r
                .meta
                .as_ref()
                .map(|m| m.source_id.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| r.source.clone())
                .unwrap_or_else(|| "local".to_string());
            *loaded_by_source.entry(key).or_insert(0) += 1;
        }
        Self {
            rules,
            decision_cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            cacheable,
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            domain_exact,
            domain_suffix,
            generic_order,
            generic_domain_order,
            domain_order_enabled: domain_order.is_some(),
            ip4_rules,
            ip4_prefix_max_end,
            ip6_rules,
            ip6_prefix_max_end,

            final_action,
            cn_direct: cfg.cn_direct,
            lan_direct: cfg.lan_direct,
            cn_domains,
            skip_proxy,
            cn_ips,
            geoip,
            asn,
            rule_count,
            loaded_by_source,
            has_uid,
            has_port,
            rule_scripts,
        }
    }

    fn logic_matches(
        &self,
        op: LogicOp,
        terms: &[LogicTerm],
        input: &MatchInput<'_>,
        dom: &Option<String>,
        domain_target: Option<&str>,
        no_resolve: bool,
    ) -> LogicVerdict {
        match op {
            LogicOp::And => {
                let mut undecided = false;
                for t in terms {
                    match self.kind_verdict(
                        &t.kind,
                        &t.value,
                        input,
                        dom,
                        domain_target,
                        no_resolve,
                    ) {
                        LogicVerdict::Miss => return LogicVerdict::Miss,
                        LogicVerdict::Undecidable => undecided = true,
                        LogicVerdict::Hit => {}
                    }
                }
                if undecided {
                    LogicVerdict::Undecidable
                } else {
                    LogicVerdict::Hit
                }
            }
            LogicOp::Or => {
                let mut undecided = false;
                for t in terms {
                    match self.kind_verdict(
                        &t.kind,
                        &t.value,
                        input,
                        dom,
                        domain_target,
                        no_resolve,
                    ) {
                        LogicVerdict::Hit => return LogicVerdict::Hit,
                        LogicVerdict::Undecidable => undecided = true,
                        LogicVerdict::Miss => {}
                    }
                }
                if undecided {
                    LogicVerdict::Undecidable
                } else {
                    LogicVerdict::Miss
                }
            }
            LogicOp::Not => terms
                .first()
                .map(|t| {
                    match self.kind_verdict(
                        &t.kind,
                        &t.value,
                        input,
                        dom,
                        domain_target,
                        no_resolve,
                    ) {
                        LogicVerdict::Hit => LogicVerdict::Miss,
                        LogicVerdict::Miss => LogicVerdict::Hit,
                        // NOT 不能把「no-resolve 跳过」翻成命中：保持不可判定，
                        // 整条规则不执行动作。
                        LogicVerdict::Undecidable => LogicVerdict::Undecidable,
                    }
                })
                .unwrap_or(LogicVerdict::Miss),
        }
    }

    /// 叶子条件求值；IP/GEOIP 在「有域名目标 + no-resolve」时不是未命中，
    /// 而是不可判定，交给组合条件按三态传播。
    fn kind_verdict(
        &self,
        kind: &RuleKind,
        value: &str,
        input: &MatchInput<'_>,
        dom: &Option<String>,
        domain_target: Option<&str>,
        no_resolve: bool,
    ) -> LogicVerdict {
        if Self::unknown_target_ip(input)
            && matches!(kind, RuleKind::GeoIp(_) | RuleKind::IpCidr(_))
        {
            return LogicVerdict::Undecidable;
        }
        if no_resolve && domain_target.is_some() {
            match kind {
                RuleKind::GeoIp(_) | RuleKind::IpCidr(_) => {
                    return LogicVerdict::Undecidable;
                }
                _ => {}
            }
        }
        // UID 未知（无 root / 表里还没这条）时，UID 条件既不是命中也不是未命中。
        // 必须走三态「不可判定」：否则 NOT(UID x) 会被翻成命中，
        // 让「拒绝其他 App」的写成整网拒绝、连目标 App 也被误放行/误拦。
        if matches!(kind, RuleKind::Uid(_)) && input.uid.is_none() {
            return LogicVerdict::Undecidable;
        }
        // GEOIP / SCRIPT 的「无数据、库不可用、脚本缺失、报错、超时」都是
        // 不可判定，而不是未命中；否则 NOT(...) 会把「不知道」翻成命中并拦截。
        match kind {
            RuleKind::GeoIp(code) => {
                return match self.geo_verdict(code, &input.ip) {
                    Some(true) => LogicVerdict::Hit,
                    Some(false) => LogicVerdict::Miss,
                    None => LogicVerdict::Undecidable,
                };
            }
            RuleKind::Script(name) => {
                return match self.script_verdict(name, input, dom) {
                    Some(true) => LogicVerdict::Hit,
                    Some(false) => LogicVerdict::Miss,
                    None => LogicVerdict::Undecidable,
                };
            }
            _ => {}
        }
        match kind {
            RuleKind::Logic(op, terms) => {
                self.logic_matches(*op, terms, input, dom, domain_target, no_resolve)
            }
            _ => {
                if self.kind_matches_leaf(kind, value, input, dom) {
                    LogicVerdict::Hit
                } else {
                    LogicVerdict::Miss
                }
            }
        }
    }

    /// 测试入口把域名目标写成 0.0.0.0 占位；这不是真实地址，IP/GEOIP
    /// 条件必须保持「待判定」，不能参与 CIDR/GEOIP 命中。
    fn unknown_target_ip(input: &MatchInput<'_>) -> bool {
        input.domain.is_some() && input.ip.is_unspecified()
    }

    fn kind_matches_leaf(
        &self,
        kind: &RuleKind,
        value: &str,
        input: &MatchInput<'_>,
        dom: &Option<String>,
    ) -> bool {
        match kind {
            RuleKind::Domain => dom.as_ref().map(|d| d == value).unwrap_or(false),
            RuleKind::DomainSuffix => dom
                .as_ref()
                .map(|d| {
                    !value.is_empty()
                        && (d == value
                            || (d.len() > value.len()
                                && d.ends_with(value)
                                && d.as_bytes()[d.len() - value.len() - 1] == b'.'))
                })
                .unwrap_or(false),
            RuleKind::DomainKeyword => dom
                .as_ref()
                .map(|d| !value.is_empty() && d.contains(value))
                .unwrap_or(false),
            RuleKind::DomainRegex(re) | RuleKind::DomainWildcard(re) => {
                dom.as_ref().map(|d| re.is_match(d)).unwrap_or(false)
            }
            RuleKind::GeoIp(code) => self.geo_verdict(code, &input.ip).unwrap_or(false),
            RuleKind::IpCidr(net) => net.contains(&input.ip),
            RuleKind::Port(ports) => ports.contains(&input.port),
            RuleKind::SourcePort(ports) => {
                input.source_port.is_some_and(|port| ports.contains(&port))
            }
            RuleKind::Protocol(k) => input.kind == *k,
            RuleKind::Uid(u) => input.uid.map(|v| v == *u).unwrap_or(false),
            RuleKind::Logic(..) => false,
            RuleKind::Script(name) => self.script_verdict(name, input, dom).unwrap_or(false),
            RuleKind::Final => false,
        }
    }

    /// SCRIPT 规则求值：线程本地缓存 QuickJS 运行时，100ms 中断 + 8MB 内存上限。
    /// 脚本契约：定义 `function match(ctx)` 返回布尔；ctx 含 domain/ip/port/protocol/uid。
    fn script_matches(&self, name: &str, input: &MatchInput<'_>, dom: &Option<String>) -> bool {
        self.script_verdict(name, input, dom).unwrap_or(false)
    }

    /// SCRIPT 三态：None=脚本缺失/运行时不可用/语法或执行报错/超时，
    /// Some(false) 才是脚本明确返回 false，允许 NOT 反转。
    fn script_verdict(
        &self,
        name: &str,
        input: &MatchInput<'_>,
        dom: &Option<String>,
    ) -> Option<bool> {
        let source = self.rule_scripts.get(name)?;
        let ctx_json = serde_json::json!({
            "domain": dom.as_deref(),
            "ip": input.ip.to_string(),
            "port": input.port,
            "protocol": match input.kind {
                ConnKind::Tcp => "TCP",
                ConnKind::Udp => "UDP",
            },
            "uid": input.uid,
        })
        .to_string();
        // 只接受同步 match() 的布尔返回值：
        // - 缺函数返回 no_match 哨兵，不能被 NOT(SCRIPT) 反转成命中；
        // - async 返回 Promise / 返回 1 等非布尔值一律不可判定；
        // - 抛错仍走 eval Err。旧实现 `!!match(ctx)` 把 Promise 和缺函数
        //   都变成确定值，NOT(SCRIPT) 会误拦整网。
        let program = format!(
            "(function(){{var ctx={};{}\n;if(typeof match!=='function')return 'no_match';var r=match(ctx);return r===true?'true':(r===false?'false':'non_bool');}})()",
            ctx_json, source
        );
        RULE_JS_RT.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = rquickjs::Runtime::new().ok();
            }
            let Some(rt) = slot.as_ref() else {
                return None;
            };
            rt.set_memory_limit(8 * 1024 * 1024);
            rt.set_max_stack_size(256 * 1024);
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
            rt.set_interrupt_handler(Some(Box::new(move || {
                std::time::Instant::now() >= deadline
            })));
            let Ok(context) = rquickjs::Context::full(rt) else {
                return None;
            };
            let result = context.with(|ctx| ctx.eval::<String, _>(program.as_str()));
            rt.set_interrupt_handler(None);
            match result.ok().as_deref() {
                Some("true") => Some(true),
                Some("false") => Some(false),
                // no_match / non_bool / 任何异常类型都不可判定。
                _ => None,
            }
        })
    }

    /// 配置是否引用了 UID 规则（决定是否需要 UID 表、以及无 root 时是否提示）。
    pub fn has_uid_rules(&self) -> bool {
        self.has_uid
    }

    pub fn has_ip_rules(&self) -> bool {
        self.rules.iter().any(|r| {
            matches!(r.kind, RuleKind::IpCidr(_) | RuleKind::GeoIp(_))
                || matches!(&r.kind, RuleKind::Logic(_, terms) if terms.iter().any(|t| matches!(t.kind, RuleKind::IpCidr(_) | RuleKind::GeoIp(_))))
        })
    }

    pub fn has_port_rules(&self) -> bool {
        self.has_port
    }

    pub fn decide(&self, domain: Option<&str>, ip: IpAddr, port: u16, kind: ConnKind) -> Action {
        self.decide_detail(domain, ip, port, kind).0
    }

    /// 与 decide 同一套逻辑，另返回命中说明（供「测试规则」展示，保证单一事实来源）。
    pub fn decide_detail(
        &self,
        domain: Option<&str>,
        ip: IpAddr,
        port: u16,
        kind: ConnKind,
    ) -> (Action, String) {
        // 没有 UID 数据源的调用方（测试规则、UDP 早期路径）按「归属未知」处理。
        self.decide_input(&MatchInput {
            domain,
            ip,
            port,
            kind,
            source_port: None,
            uid: None,
        })
    }

    /// 带 App 归属的连接判定。UID 规则只在 `input.uid` 有值时才参与匹配。
    pub fn decide_input(&self, input: &MatchInput<'_>) -> (Action, String) {
        let (a, d, _, _) = self.decide_input_attributed(input);
        (a, d)
    }

    /// D0：同一套判定，额外返回首条生效规则的稳定身份。
    /// CN 直连 / final_policy / 无规则 都返回 None（bypass 不计命中）。
    pub fn decide_input_attributed(&self, input: &MatchInput<'_>) -> DecisionResult {
        self.decide_input_attributed_with_sniff(input, false)
    }

    /// TCP / UDP 共用的模式入口。全局模式只对局域网目标评估规则，
    /// 让局域网兜底生效，同时保留用户指定的远端内网出口。
    pub(crate) fn decide_connection(
        &self,
        mode: &str,
        input: &MatchInput<'_>,
        sniffed_domain: bool,
        base_domain: Option<&str>,
    ) -> DecisionResult {
        match mode {
            "global" if !self.lan_direct || !Self::is_lan_or_reserved(&input.ip) => {
                (Action::Proxy, "全局模式：流量走节点".into(), None, false)
            }
            "dns_only" => (Action::Direct, "仅 DNS 接管：流量直连".into(), None, false),
            _ => self.decide_input_attributed_with_sources(input, sniffed_domain, base_domain),
        }
    }

    /// `sniffed_domain` 表示域名来自 TLS SNI / HTTP Host；仅扩展匹配规则消费该来源。
    pub fn decide_input_attributed_with_sniff(
        &self,
        input: &MatchInput<'_>,
        sniffed_domain: bool,
    ) -> DecisionResult {
        self.decide_input_attributed_with_sources(input, sniffed_domain, None)
    }

    /// 同时保留 DNS 反查域名与嗅探域名；普通规则消费前者，扩展规则还可消费后者。
    pub fn decide_input_attributed_with_sources(
        &self,
        input: &MatchInput<'_>,
        sniffed_domain: bool,
        base_domain: Option<&str>,
    ) -> DecisionResult {
        let dom = input.domain.map(normalize_domain);
        let base_dom = base_domain.map(normalize_domain);
        let key = DecisionKey {
            domain: dom.clone(),
            base_domain: base_dom.clone(),
            ip: input.ip,
            port: input.port,
            source_port: input.source_port,
            kind: input.kind,
            uid: input.uid,
            sniffed_domain,
        };
        if self.cacheable {
            let cached = self
                .decision_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&key)
                .cloned();
            if let Some(result) = cached {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return result;
            }
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        let result = self.decide_uncached(input, sniffed_domain, dom, base_dom);
        // 显式节点动作不进入缓存；PROXY/Group 只保存逻辑策略，出口在命中后解析。
        if self.cacheable && !matches!(result.0, Action::Node(_)) {
            self.decision_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .put(key, result.clone());
        }
        result
    }

    fn domain_candidates(&self, domain: &str, out: &mut Vec<usize>) {
        if let Some(indices) = self.domain_exact.get(domain) {
            out.extend(indices.iter().copied());
        }
        let mut suffix = domain;
        loop {
            if let Some(indices) = self.domain_suffix.get(suffix) {
                out.extend(indices.iter().copied());
            }
            let Some(dot) = suffix.find('.') else { break };
            suffix = &suffix[dot + 1..];
        }
    }

    fn order_phase(&self, idx: usize, domain_order: bool) -> u8 {
        let rule = &self.rules[idx];
        if rule.pre_match {
            0
        } else if domain_order && rule.kind.is_ip_only() {
            2
        } else {
            1
        }
    }

    fn indexed_order(
        &self,
        dom: &Option<String>,
        base_dom: &Option<String>,
        sniffed_domain: bool,
        ip: IpAddr,
        domain_order: bool,
    ) -> Vec<usize> {
        let mut matched = Vec::new();
        if let Some(domain) = dom {
            self.domain_candidates(domain, &mut matched);
        }
        if sniffed_domain {
            if let Some(domain) = base_dom {
                self.domain_candidates(domain, &mut matched);
            }
        }
        match ip {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                let mut cursor = self
                    .ip4_rules
                    .partition_point(|(start, _, _)| *start <= value);
                while cursor > 0 && self.ip4_prefix_max_end[cursor - 1] >= value {
                    cursor -= 1;
                    let (start, end, idx) = self.ip4_rules[cursor];
                    if value >= start && value <= end {
                        matched.push(idx);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let value = u128::from(v6);
                let mut cursor = self
                    .ip6_rules
                    .partition_point(|(start, _, _)| *start <= value);
                while cursor > 0 && self.ip6_prefix_max_end[cursor - 1] >= value {
                    cursor -= 1;
                    let (start, end, idx) = self.ip6_rules[cursor];
                    if value >= start && value <= end {
                        matched.push(idx);
                    }
                }
            }
        }
        matched.sort_by_key(|idx| (self.order_phase(*idx, domain_order), *idx));
        matched.dedup();
        // 两套 generic order 已在构建时按各自 phase 排序；线性合并避免每包全表扫描。
        let generic = if domain_order {
            &self.generic_domain_order
        } else {
            &self.generic_order
        };
        let mut merged = Vec::with_capacity(generic.len() + matched.len());
        let (mut left, mut right) = (0usize, 0usize);
        while left < generic.len() || right < matched.len() {
            let take_left = if left >= generic.len() {
                false
            } else if right >= matched.len() {
                true
            } else {
                let a = generic[left];
                let b = matched[right];
                (self.order_phase(a, domain_order), a) <= (self.order_phase(b, domain_order), b)
            };
            if take_left {
                merged.push(generic[left]);
                left += 1;
            } else {
                merged.push(matched[right]);
                right += 1;
            }
        }
        merged
    }

    /// 单条规则命中谓词：索引路径与线性回归路径共用，保证口径唯一。
    fn rule_matches(
        &self,
        idx: usize,
        input: &MatchInput<'_>,
        dom: &Option<String>,
        base_dom: &Option<String>,
        sniffed_domain: bool,
        domain_target: Option<&str>,
    ) -> bool {
        let r = &self.rules[idx];
        let matched = match &r.kind {
            RuleKind::Domain => dom.as_ref().map(|d| d == &r.value).unwrap_or(false),
            RuleKind::DomainSuffix => dom
                .as_ref()
                .map(|d| {
                    let suffix = r.value.as_str();
                    !suffix.is_empty()
                        && (d == suffix
                            || (d.len() > suffix.len()
                                && d.ends_with(suffix)
                                && d.as_bytes()[d.len() - suffix.len() - 1] == b'.'))
                })
                .unwrap_or(false),
            RuleKind::DomainKeyword => dom
                .as_ref()
                .map(|d| !r.value.is_empty() && d.contains(r.value.as_str()))
                .unwrap_or(false),
            RuleKind::DomainRegex(re) => dom.as_ref().map(|d| re.is_match(d)).unwrap_or(false),
            RuleKind::DomainWildcard(re) => dom.as_ref().map(|d| re.is_match(d)).unwrap_or(false),
            RuleKind::GeoIp(code) => {
                if Self::unknown_target_ip(input) {
                    false
                } else if r.no_resolve && domain_target.is_some() {
                    false
                } else {
                    self.geo_matches(code, &input.ip)
                }
            }
            RuleKind::IpCidr(net) => {
                !Self::unknown_target_ip(input)
                    && !(r.no_resolve && domain_target.is_some())
                    && net.contains(&input.ip)
            }
            RuleKind::Port(ports) => ports.contains(&input.port),
            RuleKind::SourcePort(ports) => {
                input.source_port.is_some_and(|port| ports.contains(&port))
            }
            RuleKind::Protocol(k) => input.kind == *k,
            // 归属未知时 UID 规则不命中：不能把 None 当成 0（0 是 root）去比。
            RuleKind::Uid(u) => input.uid.map(|v| v == *u).unwrap_or(false),
            RuleKind::Logic(op, terms) => {
                self.logic_matches(*op, terms, input, dom, domain_target, r.no_resolve)
                    == LogicVerdict::Hit
            }
            RuleKind::Script(name) => self.script_verdict(name, input, dom).unwrap_or(false),
            RuleKind::Final => false,
        };
        let domain_rule = matches!(
            &r.kind,
            RuleKind::Domain
                | RuleKind::DomainSuffix
                | RuleKind::DomainKeyword
                | RuleKind::DomainRegex(_)
                | RuleKind::DomainWildcard(_)
                | RuleKind::Logic(..)
                | RuleKind::Script(_)
        );
        if sniffed_domain && domain_rule {
            let base_match = match &r.kind {
                RuleKind::Domain => base_dom.as_ref().map(|d| d == &r.value).unwrap_or(false),
                RuleKind::DomainSuffix => base_dom
                    .as_ref()
                    .map(|d| {
                        let suffix = r.value.as_str();
                        !suffix.is_empty()
                            && (d == suffix
                                || (d.len() > suffix.len()
                                    && d.ends_with(suffix)
                                    && d.as_bytes()[d.len() - suffix.len() - 1] == b'.'))
                    })
                    .unwrap_or(false),
                RuleKind::DomainKeyword => base_dom
                    .as_ref()
                    .map(|d| !r.value.is_empty() && d.contains(r.value.as_str()))
                    .unwrap_or(false),
                RuleKind::DomainRegex(re) | RuleKind::DomainWildcard(re) => {
                    base_dom.as_ref().map(|d| re.is_match(d)).unwrap_or(false)
                }
                RuleKind::Logic(op, terms) => {
                    self.logic_matches(*op, terms, input, base_dom, domain_target, r.no_resolve)
                        == LogicVerdict::Hit
                }
                RuleKind::Script(name) => self.script_matches(name, input, base_dom),
                _ => false,
            };
            // 同时有 DNS 反查名和嗅探名时，普通域名规则消费前者，扩展规则
            // 还可消费后者；只有嗅探名（base 为空）时普通规则完全不能命中，
            // 否则 SNI 会把普通 REJECT 额外触发到已选好出口的连接上。
            if base_dom.is_some() {
                matched || (r.extended_match && base_match)
            } else {
                r.extended_match && (matched || base_match)
            }
        } else {
            matched
        }
    }

    /// ⑥ 常驻回归参照：按 (phase, 原始序号) 全表线性扫描的首条命中，
    /// 与索引路径共用 [rule_matches]，只比「索引归并/缓存」这一层差异。
    #[cfg(test)]
    fn linear_first_hit(
        &self,
        input: &MatchInput<'_>,
        sniffed_domain: bool,
        base_domain: Option<&str>,
    ) -> Option<(Action, usize)> {
        let dom = input.domain.map(normalize_domain);
        let base_dom = base_domain.map(normalize_domain);
        if let Some(d) = &dom {
            if self.skip_proxy.contains(d) {
                return None;
            }
        }
        if let Some(d) = &base_dom {
            if self.skip_proxy.contains(d) {
                return None;
            }
        }
        let domain_target = if sniffed_domain {
            base_dom.as_deref()
        } else {
            dom.as_deref()
        };
        let domain_order = self.domain_order_enabled && domain_target.is_some();
        let mut order: Vec<usize> = (0..self.rules.len()).collect();
        order.sort_by_key(|idx| (self.order_phase(*idx, domain_order), *idx));
        for idx in order {
            if self.rule_matches(idx, input, &dom, &base_dom, sniffed_domain, domain_target) {
                return Some((self.rules[idx].action.clone(), idx));
            }
        }
        None
    }

    fn decide_uncached(
        &self,
        input: &MatchInput<'_>,
        sniffed_domain: bool,
        dom: Option<String>,
        base_dom: Option<String>,
    ) -> DecisionResult {
        if let Some(domain) = &dom {
            if self.skip_proxy.contains(domain) {
                return (
                    Action::Direct,
                    format!("跳过代理：域名 {} 命中直连列表", domain),
                    None,
                    false,
                );
            }
        }
        if let Some(domain) = &base_dom {
            if self.skip_proxy.contains(domain) {
                return (
                    Action::Direct,
                    format!("跳过代理：域名 {} 命中直连列表", domain),
                    None,
                    false,
                );
            }
        }
        // 嗅探只补充匹配条件。仅凭 SNI/Host 不能把原来的 IP 目标变成域名目标。
        let domain_target = if sniffed_domain {
            base_dom.as_deref()
        } else {
            dom.as_deref()
        };
        let domain_order = self.domain_order_enabled && domain_target.is_some();
        let order = self.indexed_order(&dom, &base_dom, sniffed_domain, input.ip, domain_order);
        let mut no_resolve_skipped: Option<String> = None;
        for &idx in &order {
            let r = &self.rules[idx];
            if let Some(target) = domain_target.filter(|_| r.no_resolve) {
                let would_match = match &r.kind {
                    RuleKind::IpCidr(net) => net.contains(&input.ip),
                    RuleKind::GeoIp(code) => self.geo_verdict(code, &input.ip).unwrap_or(false),
                    _ => false,
                };
                if would_match && no_resolve_skipped.is_none() {
                    no_resolve_skipped = Some(format!(
                        "第 {} 条 {} {} 带 no-resolve，目标 {} 是域名，未按解析后的 IP 命中",
                        idx + 1,
                        kind_name(&r.kind),
                        r.value,
                        target
                    ));
                }
            }
            let matched =
                self.rule_matches(idx, input, &dom, &base_dom, sniffed_domain, domain_target);
            if matched {
                let detail = match &r.source {
                    Some(src) if !src.is_empty() => format!(
                        "命中第 {} 条规则 {} {} → {}\n来源：{}",
                        idx + 1,
                        kind_name(&r.kind),
                        r.value,
                        self.decision_label(&r.action),
                        src
                    ),
                    _ => format!(
                        "命中第 {} 条规则 {} {} → {}\n来源：配置",
                        idx + 1,
                        kind_name(&r.kind),
                        r.value,
                        self.decision_label(&r.action)
                    ),
                };
                let identity = r.meta.as_ref().map(|m| m.identity()).unwrap_or_else(|| {
                    crate::hits::RuleIdentity {
                        rule_id: std::sync::Arc::from(
                            crate::hits::short_rule_id(
                                "config",
                                "route",
                                &format!("{}|{}|{}", kind_name(&r.kind), r.value, idx),
                            )
                            .as_str(),
                        ),
                        source_type: std::sync::Arc::from("route"),
                        source_id: std::sync::Arc::from("config"),
                        source_name: std::sync::Arc::from(
                            r.source
                                .clone()
                                .unwrap_or_else(|| "当前配置".into())
                                .as_str(),
                        ),
                        order: idx as i64,
                    }
                });
                return (r.action.clone(), detail, Some(identity), r.explicit_direct);
            }
        }
        if self.cn_direct {
            if let Some(d) = &dom {
                if self.cn_domains.contains(d) {
                    let mut detail = format!("国内直连：域名 {} 命中 CN 域名库", d);
                    if let Some(note) = &no_resolve_skipped {
                        detail.push_str("\n注意：");
                        detail.push_str(note);
                    }
                    return (Action::Direct, detail, None, false);
                }
            }
            if let IpAddr::V4(v4) = input.ip {
                if self.cn_ip_contains(v4) {
                    return (
                        Action::Direct,
                        format!("国内直连：IP {} 命中 CN IP 库", input.ip),
                        None,
                        false,
                    );
                }
            }
        }
        // 局域网直连基线：全量模式下 0.0.0.0/0 把 10/8、172.16/12、192.168/16 一起
        // 灌进 TUN，交给节点发起必然超时（NAS、路由器管理页、打印机、mDNS/SSDP）。
        // 位置在「用户规则一条都没命中」之后：显式 IP-CIDR 规则仍可把远端内网
        // 交给节点，这条基线只兜底；global 模式同样走到这里。
        if self.lan_direct && Self::is_lan_or_reserved(&input.ip) {
            return (
                Action::Direct,
                format!("局域网直连基线：{} 属于本机链路地址", input.ip),
                None,
                false,
            );
        }
        for r in &self.rules {
            if matches!(r.kind, RuleKind::Final) {
                let label = self.decision_label(&r.action);
                let mut detail =
                    format!("未命中任何规则，走最终策略：{}\n来源：final_policy", label);
                if let Some(note) = &no_resolve_skipped {
                    detail.push_str("\n注意：");
                    detail.push_str(note);
                }
                return (r.action.clone(), detail, None, r.explicit_direct);
            }
        }
        let label = self.decision_label(&self.final_action);
        let mut detail = format!("未命中任何规则，走最终策略：{}", label);
        if let Some(note) = &no_resolve_skipped {
            detail.push_str("\n注意：");
            detail.push_str(note);
        }
        (self.final_action.clone(), detail, None, false)
    }

    /// 局域网/保留网段：这些地址只能由本地链路直达，交给节点必然不可达。
    ///
    /// 与 Clash/Surge/Loon 的 LAN bypass 同口径：RFC1918 私网、回环、链路本地、
    /// 组播，以及 IPv6 的回环/唯一本地/链路本地/组播。不含 100.64/10（运营商
    /// NAT 段）——部分蜂窝网络用它做寻址，误判直连会绕过隧道。
    fn is_lan_or_reserved(ip: &IpAddr) -> bool {
        // Fake-IP 是内核合成地址，不是局域网地址。v6 Fake-IP 落在 fc00:1::/64，
        // 命中 is_unique_local()；若先判 LAN，全局代理下会被送进直连分支。
        if crate::outbound::is_fake_ip(*ip) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast()
            }
        }
    }

    /// GEOIP 三态：None=不可判定（IPv6 无库、库缺失、未知编码），
    /// Some(false)=明确不属于，Some(true)=明确属于。
    fn geo_verdict(&self, code: &str, ip: &IpAddr) -> Option<bool> {
        match code.trim().to_ascii_uppercase().as_str() {
            "LAN" => return Some(Self::is_lan_or_reserved(ip)),
            "TELEGRAM" => return Some(is_telegram_ip(ip)),
            _ => {}
        }
        let IpAddr::V4(v4) = ip else {
            // 当前两库都只编 IPv4；IPv6 不能冒充「未命中」。
            return None;
        };
        match crate::geoip::GeoDb::for_code(code)? {
            crate::geoip::GeoCode::Asn(number) => self
                .asn
                .as_ref()?
                .lookup(*v4)
                .map(|v| matches!(v, crate::geoip::GeoValue::Asn(n) if n == number)),
            crate::geoip::GeoCode::Country(want) => {
                if let Some(db) = &self.geoip {
                    match db.lookup(*v4) {
                        Some(crate::geoip::GeoValue::Country(found)) => {
                            return Some(found.eq_ignore_ascii_case(&want));
                        }
                        Some(_) => {
                            return if want == "CN" && !self.cn_ips.is_empty() {
                                Some(self.cn_ip_contains(*v4))
                            } else if want == "CN" {
                                None
                            } else {
                                Some(false)
                            }
                        }
                        None => {}
                    }
                }
                // 只有 CN 有内置 cnip 兜底；其他国家的库缺失 = 不可判定。
                if want == "CN" && !self.cn_ips.is_empty() {
                    Some(self.cn_ip_contains(*v4))
                } else {
                    None
                }
            }
        }
    }

    fn geo_matches(&self, code: &str, ip: &IpAddr) -> bool {
        match code.trim().to_ascii_uppercase().as_str() {
            "LAN" => return Self::is_lan_or_reserved(ip),
            "TELEGRAM" => return is_telegram_ip(ip),
            _ => {}
        }
        let IpAddr::V4(v4) = ip else {
            // 当前两库都只编 IPv4；IPv6 目标不能冒充命中。
            return false;
        };
        match crate::geoip::GeoDb::for_code(code) {
            Some(crate::geoip::GeoCode::Asn(number)) => self
                .asn
                .as_ref()
                .and_then(|db| db.lookup(*v4))
                .map(|v| matches!(v, crate::geoip::GeoValue::Asn(n) if n == number))
                .unwrap_or(false),
            Some(crate::geoip::GeoCode::Country(want)) => {
                if let Some(db) = &self.geoip {
                    match db.lookup(*v4) {
                        Some(crate::geoip::GeoValue::Country(found)) => {
                            return found.eq_ignore_ascii_case(&want);
                        }
                        // 库里明确没有归属时不猜：只有 CN 回退到 Curated cnip。
                        Some(_) => return want == "CN" && self.cn_ip_contains(*v4),
                        None => {}
                    }
                }
                want == "CN" && self.cn_ip_contains(*v4)
            }
            None => false,
        }
    }

    fn cn_ip_contains(&self, ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        let mut lo = 0usize;
        let mut hi = self.cn_ips.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let (start, end) = self.cn_ips[mid];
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

    pub fn decision_cache_snapshot(&self) -> (u64, u64, usize) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
            self.decision_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len(),
        )
    }

    pub fn decision_label(&self, action: &Action) -> String {
        match action {
            Action::Direct => "DIRECT".into(),
            Action::Proxy => "PROXY".into(),
            Action::Block => "BLOCK".into(),
            Action::Node(n) => n.clone(),
            Action::Group(n) => format!("GROUP:{}", n),
            Action::Missing(n) => format!("MISSING:{}", n),
        }
    }
}

fn kind_name(kind: &RuleKind) -> &'static str {
    match kind {
        RuleKind::Domain => "DOMAIN",
        RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
        RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
        RuleKind::DomainRegex(_) => "DOMAIN-REGEX",
        RuleKind::DomainWildcard(_) => "DOMAIN-WILDCARD",
        RuleKind::GeoIp(_) => "GEOIP",
        RuleKind::IpCidr(_) => "IP-CIDR",
        RuleKind::Port(_) => "PORT",
        RuleKind::SourcePort(_) => "SRC-PORT",
        RuleKind::Protocol(_) => "PROTOCOL",
        RuleKind::Uid(_) => "UID",
        RuleKind::Logic(LogicOp::And, _) => "AND",
        RuleKind::Logic(LogicOp::Or, _) => "OR",
        RuleKind::Logic(LogicOp::Not, _) => "NOT",
        RuleKind::Script(_) => "SCRIPT",
        RuleKind::Final => "FINAL",
    }
}

fn parse_port_range(value: &str) -> Option<std::ops::RangeInclusive<u16>> {
    fn port(value: &str) -> Option<u16> {
        value.trim().parse::<u16>().ok().filter(|&port| port != 0)
    }

    let value = value.trim();
    let (start, end) = if let Some(rest) = value.strip_prefix(">=") {
        (port(rest)?, u16::MAX)
    } else if let Some(rest) = value.strip_prefix("<=") {
        (1, port(rest)?)
    } else if let Some(rest) = value.strip_prefix('>') {
        (port(rest)?.checked_add(1)?, u16::MAX)
    } else if let Some(rest) = value.strip_prefix('<') {
        (1, port(rest)?.checked_sub(1)?)
    } else if let Some((first, last)) = value.split_once('-') {
        (port(first)?, port(last)?)
    } else {
        let port = port(value)?;
        (port, port)
    };
    (start <= end).then_some(start..=end)
}

/// 单条规则编译：手写规则与规则集直读展开出来的行共用同一段逻辑，
/// 保证两条路径的类型判定、动作分类、pre-matching/extended-matching 完全一致。
fn compile_rule(
    rc: &crate::config::RuleConf,
    group_names: &HashSet<String>,
    node_names: &HashSet<String>,
    filter_only: bool,
    rules: &mut Vec<RouteRule>,
) {
    // 规则值在加载期归一化（小写/去前导点），判定热路径不再重复分配。
    let kind_upper = rc.kind.to_ascii_uppercase();
    let kind = match kind_upper.as_str() {
        "AND" | "OR" | "NOT" => {
            let op = match kind_upper.as_str() {
                "AND" => LogicOp::And,
                "OR" => LogicOp::Or,
                _ => LogicOp::Not,
            };
            match parse_logic_terms(&rc.value, 0) {
                Ok(terms) if !terms.is_empty() && (op != LogicOp::Not || terms.len() == 1) => {
                    RuleKind::Logic(op, terms)
                }
                _ => {
                    logging::warn(
                        "rule",
                        format!("拒绝逻辑规则 {} {}：表达式格式非法", rc.kind, rc.value),
                    );
                    return;
                }
            }
        }
        "SCRIPT" => {
            let name = rc.value.trim();
            if name.is_empty() || name.contains(char::is_whitespace) {
                logging::warn(
                    "rule",
                    format!("拒绝 SCRIPT 规则值 {}：脚本名非法", rc.value),
                );
                return;
            }
            RuleKind::Script(name.to_string())
        }
        _ => match parse_leaf_kind(&kind_upper, &rc.value) {
            Some(k) => k,
            None => return,
        },
    };
    let value = normalize_leaf_value(&kind, &rc.value);
    let action_name = rule_action_name(&rc.action);
    let extended_match = rc
        .action
        .split(',')
        .any(|v| v.trim().eq_ignore_ascii_case("extended-matching"));
    let pre_match = rc
        .action
        .split(',')
        .any(|v| v.trim().eq_ignore_ascii_case("pre-matching"));
    // 显式 FINAL/MATCH 规则与顶层 final_policy 同为兜底入口：空/null
    // 动作默认 proxy；明确写的 DIRECT/REJECT/策略组仍按 classify_action 生效。
    let action = if matches!(kind, RuleKind::Final) {
        let a = action_name.trim();
        let a = if a.is_empty() || a.eq_ignore_ascii_case("null") {
            "proxy"
        } else {
            a
        };
        classify_action(a, group_names, node_names)
    } else {
        classify_action(action_name, group_names, node_names)
    };
    let explicit_direct = matches!(action, Action::Direct);
    let action = if filter_only {
        proxy_to_direct(action)
    } else {
        action
    };
    let pre_match = pre_match && matches!(action, Action::Block);
    rules.push(RouteRule {
        kind,
        value,
        action,
        explicit_direct,
        extended_match,
        pre_match,
        source: rc.source.clone(),
        meta: rc.meta.clone(),
        no_resolve: rc.no_resolve,
    });
}

/// 叶子规则类型解析（不含逻辑/脚本）。未知类型告警并跳过，保持旧行为。
fn parse_leaf_kind(kind: &str, value: &str) -> Option<RuleKind> {
    Some(match kind {
        "DOMAIN" => {
            if !crate::ruleset::valid_domain_value(kind, value) {
                logging::warn("rule", format!("拒绝 DOMAIN 值 {}：域名格式非法", value));
                return None;
            }
            RuleKind::Domain
        }
        "DOMAIN-SUFFIX" => {
            if !crate::ruleset::valid_domain_value(kind, value) {
                logging::warn(
                    "rule",
                    format!("拒绝 DOMAIN-SUFFIX 值 {}：域名格式非法", value),
                );
                return None;
            }
            RuleKind::DomainSuffix
        }
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
        "DOMAIN-REGEX" => {
            // 空正则 `Regex::new("")` 会匹配所有域名；DNS 层已有空正则检查，
            // 连接层/逻辑子规则也必须共用同一拒绝逻辑。
            if value.trim().is_empty() {
                logging::warn("rule", "拒绝空 DOMAIN-REGEX");
                return None;
            }
            match Regex::new(value) {
                Ok(re) => RuleKind::DomainRegex(re),
                Err(_) => return None,
            }
        }
        "DOMAIN-WILDCARD" => {
            if !crate::ruleset::valid_domain_value(kind, value) {
                logging::warn(
                    "rule",
                    format!("拒绝 DOMAIN-WILDCARD 值 {}：域名格式非法", value),
                );
                return None;
            }
            match wildcard_regex(value) {
                Ok(re) => RuleKind::DomainWildcard(re),
                Err(_) => return None,
            }
        }
        "GEOIP" => {
            let code = value.trim().to_ascii_uppercase();
            // 支持两位国家码、AS 号，以及 Clash/Meta 常用的 LAN / TELEGRAM
            // 伪代码。LAN 按局域网/保留网段匹配，TELEGRAM 用内置官方 CIDR；
            // 其他无法识别的值仍拒绝，不能把拼写错误静默变成“永不命中”。
            if matches!(code.as_str(), "LAN" | "TELEGRAM") {
                RuleKind::GeoIp(code)
            } else {
                match crate::geoip::GeoDb::for_code(&code) {
                    Some(_) => RuleKind::GeoIp(code),
                    None => {
                        logging::warn(
                            "rule",
                            format!(
                                "跳过非法 GEOIP 值 {code}（应为两位国家码、AS+数字、LAN 或 TELEGRAM）"
                            ),
                        );
                        return None;
                    }
                }
            }
        }
        "IP-CIDR" | "IP-CIDR6" => match value.parse::<IpNet>() {
            Ok(net) => RuleKind::IpCidr(net),
            Err(_) => return None,
        },
        "PORT" | "DST-PORT" | "DEST-PORT" => RuleKind::Port(parse_port_range(value)?),
        "SRC-PORT" => RuleKind::SourcePort(parse_port_range(value)?),
        "PROTOCOL" => match value.trim().to_ascii_uppercase().as_str() {
            "TCP" => RuleKind::Protocol(ConnKind::Tcp),
            "UDP" => RuleKind::Protocol(ConnKind::Udp),
            other => {
                logging::warn(
                    "rule",
                    format!("拒绝 PROTOCOL 值 {}（仅支持 TCP/UDP）", other),
                );
                return None;
            }
        },
        "FINAL" | "MATCH" => RuleKind::Final,
        // 这些规则依赖 Android 进程/UID 数据源。UID 数值规则可直接用；
        // 包名类规则由壳层解析成 UID 后再下发，内核侧不再重复实现一套包名表。
        "UID" => match value.trim().parse::<u32>() {
            Ok(u) => RuleKind::Uid(u),
            Err(_) => {
                logging::warn("rule", format!("拒绝 UID 规则值 {}：不是合法整数", value));
                return None;
            }
        },
        "PROCESS-NAME" | "PROCESS-PATH" | "APP" | "APP-NAME" => {
            logging::warn(
                "rule",
                format!(
                    "拒绝 {} 规则 {}：包名类规则需先由壳层解析成 UID 规则",
                    kind, value
                ),
            );
            return None;
        }
        _ => {
            logging::warn(
                "rule",
                format!("拒绝未实现规则类型 {}（值 {}）", kind, value),
            );
            return None;
        }
    })
}

/// 叶子规则值归一化：与加载期旧逻辑一致，热路径不再重复分配。
fn normalize_leaf_value(kind: &RuleKind, value: &str) -> String {
    match kind {
        RuleKind::Domain => normalize_domain(value),
        RuleKind::DomainSuffix => normalize_domain(value.trim_start_matches('.')),
        RuleKind::DomainKeyword => value.trim().to_ascii_lowercase(),
        RuleKind::Protocol(_) => value.trim().to_ascii_uppercase(),
        RuleKind::Script(_) => value.trim().to_string(),
        _ => value.to_string(),
    }
}

/// 顶层逗号切分（尊重圆括号嵌套与双引号），用于逻辑表达式子项。
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quoted = false;
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            '(' if !quoted => {
                depth += 1;
                cur.push(ch);
            }
            ')' if !quoted => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if !quoted && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// 解析逻辑表达式值：`((KIND,v),(KIND,v),...)`，子项可再嵌套逻辑。
fn parse_logic_terms(value: &str, depth: usize) -> Result<Vec<LogicTerm>, ()> {
    if depth > 8 {
        return Err(());
    }
    let v = value.trim();
    if !v.starts_with('(') || !v.ends_with(')') {
        return Err(());
    }
    let inner = &v[1..v.len() - 1];
    let items = split_top_level(inner);
    if items.is_empty() {
        return Err(());
    }
    let mut terms = Vec::new();
    for item in items {
        if !item.starts_with('(') || !item.ends_with(')') {
            return Err(());
        }
        let inner2 = &item[1..item.len() - 1];
        let Some((k, rest)) = inner2.split_once(',') else {
            return Err(());
        };
        let k = k.trim().to_ascii_uppercase();
        let rest = rest.trim();
        let kind = match k.as_str() {
            "AND" | "OR" | "NOT" => {
                let sub = parse_logic_terms(rest, depth + 1)?;
                let op = match k.as_str() {
                    "AND" => LogicOp::And,
                    "OR" => LogicOp::Or,
                    _ => LogicOp::Not,
                };
                if op == LogicOp::Not && sub.len() != 1 {
                    return Err(());
                }
                if sub.is_empty() {
                    return Err(());
                }
                RuleKind::Logic(op, sub)
            }
            "SCRIPT" => {
                if rest.is_empty() || rest.contains(char::is_whitespace) {
                    return Err(());
                }
                RuleKind::Script(rest.to_string())
            }
            _ => parse_leaf_kind(&k, rest).ok_or(())?,
        };
        let value = normalize_leaf_value(&kind, rest);
        terms.push(LogicTerm { kind, value });
    }
    Ok(terms)
}

fn wildcard_regex(value: &str) -> Result<Regex, regex::Error> {
    let glob = value.trim().trim_start_matches('.').trim_end_matches('.');
    let mut pattern = String::from("^");
    for ch in glob.chars() {
        match ch {
            '*' => pattern.push_str(".*"),
            '?' => pattern.push('.'),
            other => pattern.push_str(&regex::escape(&other.to_string())),
        }
    }
    pattern.push('$');
    regex::RegexBuilder::new(&pattern)
        .case_insensitive(true)
        .build()
}

pub(crate) fn load_cn_ips(path: &str) -> Vec<(u32, u32)> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut ranges = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let net: IpNet = match l.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if let IpNet::V4(v4) = net {
            // 用 u64 计算区间：/0 时 1u32 << 32 会溢出（debug panic / release 回绕）。
            let start = u32::from(v4.network()) as u64;
            let size = 1u64 << (32 - v4.prefix_len());
            let end = (start + size - 1).min(u32::MAX as u64) as u32;
            ranges.push((start as u32, end));
        }
    }
    ranges.sort_unstable();
    // 合并重叠/相邻区间：二分查找要求区间互不重叠，用户自更的 IP 库不保证这一点。
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

/// 规则动作是否是「拦截」。只认字面值：`block` / `reject` / `reject-drop`。
/// 组名间接指向拦截的情况不在这里展开——build_filter 拿不到节点/组表，
/// 那种规则仍会在连接层生效（仅 rule/global 全量 TUN 模式）。
/// 纯过滤模式的动作降级：没有节点时，任何"走代理"的意图都落空，
/// 与其让它命中无节点兜底拦截（用户会以为 App 坏了），不如直连。
fn proxy_to_direct(a: Action) -> Action {
    match a {
        Action::Proxy | Action::Node(_) | Action::Group(_) | Action::Missing(_) => Action::Direct,
        other => other,
    }
}

fn rule_action_name(action: &str) -> &str {
    action.split(',').next().unwrap_or("").trim()
}

fn action_is_block(action: &str) -> bool {
    matches!(Action::parse(rule_action_name(action)), Action::Block)
}

fn action_has_token(action: &str, token: &str) -> bool {
    action
        .split(',')
        .any(|v| v.trim().eq_ignore_ascii_case(token))
}

/// pre-matching 只对 REJECT 有意义：拦截规则提前到普通规则之前判定。
fn action_is_pre_match_block(action: &str) -> bool {
    action_is_block(action) && action_has_token(action, "pre-matching")
}

/// 用内核真实编译路径预检一份分流规则文本，返回能实际装入的条数。
/// 壳层在覆盖订阅缓存前调用：PROTOCOL,QUIC 这类值会被这里拒绝，
/// 不会再出现「壳层算有效、内核只剩 FINAL」的假成功。
pub fn count_route_rules(text: &str, domain_set: bool) -> i32 {
    let parsed = crate::ruleset::parse_text_rules(text, domain_set);
    let groups = HashSet::new();
    let nodes = HashSet::new();
    let mut rules = Vec::new();
    for rc in &parsed {
        compile_rule(rc, &groups, &nodes, false, &mut rules);
    }
    rules.len() as i32
}

/// 启动/热重载前校验配置引用的本地 RULE-SET/DOMAIN-SET。
/// `load_file_labeled` 过去把读取失败、坏 UTF-8、坏 JSON 都降级成「0 条」，
/// 外层仍返回成功；这里在提交前显式拒绝，并保留具体来源路径。
pub fn validate_referenced_rule_sets(cfg: &Config) -> Result<(), String> {
    for rc in &cfg.rules {
        if !rc.enabled {
            continue;
        }
        let kind = rc.kind.to_ascii_uppercase();
        if (kind != "RULE-SET" && kind != "DOMAIN-SET") || !rc.value.starts_with('/') {
            continue;
        }
        let path = rc.value.as_str();
        let bytes = std::fs::read(path).map_err(|e| format!("规则集 {} 读取失败：{}", path, e))?;
        if bytes.is_empty() {
            return Err(format!("规则集 {} 为空", path));
        }
        if std::str::from_utf8(&bytes).is_err() {
            return Err(format!("规则集 {} 不是有效 UTF-8（文件可能已损坏）", path));
        }
        let report = crate::ruleset::load_shared(
            path,
            kind == "DOMAIN-SET",
            &rc.action,
            rc.source.clone(),
            rc.meta.as_ref(),
            rc.meta.as_ref().map(|m| m.order).unwrap_or(0),
            rc.no_resolve,
        );
        match report.format {
            "missing" => return Err(format!("规则集 {} 读取失败（文件缺失或无权限）", path)),
            "empty" => return Err(format!("规则集 {} 为空", path)),
            "binary" => return Err(format!("规则集 {} 是二进制格式，不能按文本规则加载", path)),
            "json-invalid" => return Err(format!("规则集 {} JSON 格式错误", path)),
            _ => {}
        }
        if report.rules.is_empty() {
            return Err(format!("规则集 {} 解析不出可用规则", path));
        }
        // 文本能解析不等于内核能装入：PROTOCOL,QUIC 等未实现类型会在
        // compile_rule 里被拒绝。必须按同一编译路径数一遍，避免「1 条变 0 条」
        // 仍返回成功。至少要有 1 条能进入 RuleEngine 的规则。
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("规则集 {} 不是有效 UTF-8（文件可能已损坏）", path))?;
        if count_route_rules(text, kind == "DOMAIN-SET") == 0 {
            return Err(format!(
                "规则集 {} 解析出的规则均无法被内核装载（如 PROTOCOL,QUIC 等未实现类型）",
                path
            ));
        }
    }
    // DNS 广告源也必须纳入预检：过去 build_filter 对坏 JSON/坏 UTF-8 只打
    // warn 并装入 0 条，nativeStart/nativeReload 仍返回成功，原来被 NXDOMAIN
    // 的域名静默恢复真实解析。这里用与 build_filter 完全相同的过滤器加载路径
    // 数一遍；只有用户明确关闭广告过滤时跳过（按配置清除，不保留旧源）。
    if cfg.block_enabled {
        for path in &cfg.ads_files {
            let bytes =
                std::fs::read(path).map_err(|e| format!("DNS 广告源 {} 读取失败：{}", path, e))?;
            if bytes.is_empty() {
                return Err(format!("DNS 广告源 {} 为空", path));
            }
            if std::str::from_utf8(&bytes).is_err() {
                return Err(format!(
                    "DNS 广告源 {} 不是有效 UTF-8（文件可能已损坏）",
                    path
                ));
            }
            let mut probe = FilterEngine::new();
            probe.load_file_labeled(path, None, false);
            if probe.rule_count() == 0 {
                return Err(format!(
                    "DNS 广告源 {} 解析不出可用规则（JSON 格式错误或内容已损坏）",
                    path
                ));
            }
        }
    }
    Ok(())
}

/// SCRIPT 分流引用与普通脚本引擎使用同一启用判定：静态 enable=false
/// 以及 enable=${arg} 关掉的脚本，都不能被路由规则绕过执行。
fn script_conf_enabled(sc: &crate::script::ScriptRuleConf) -> bool {
    if !sc.enable {
        return false;
    }
    let param = sc.enable_param.trim();
    if param.is_empty() {
        return true;
    }
    let value = sc
        .argument_values
        .get(param)
        .or_else(|| sc.arguments.get(param));
    match value.map(|v| v.trim().to_ascii_lowercase()) {
        None => true,
        Some(v) => !matches!(v.as_str(), "0" | "false" | "no" | "off"),
    }
}

fn route_kind_dns_opaque(kind: &str) -> bool {
    matches!(
        kind,
        "PORT"
            | "DST-PORT"
            | "DEST-PORT"
            | "SRC-PORT"
            | "UID"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "GEOIP"
            | "ASN"
            | "PROCESS-NAME"
            | "PROCESS-PATH"
            | "PROCESS-NAME-WILDCARD"
            | "PROTOCOL"
            | "SCRIPT"
            | "AND"
            | "OR"
            | "NOT"
            | "FINAL"
            | "RULE-SET"
            | "DOMAIN-SET"
    )
}

/// DNS 顺序表里的“占位”规则必须本身能被连接层编译；端口值非法时
/// 连接编译器已丢弃该条，DNS 不能再让它挡住后面的合法域名拦截。
fn dns_opaque_rule_valid(rc: &crate::config::RuleConf) -> bool {
    match rc.kind.trim().to_ascii_uppercase().as_str() {
        "PORT" | "DST-PORT" | "DEST-PORT" | "SRC-PORT" => {
            parse_port_range(rc.value.trim()).is_some()
        }
        _ => true,
    }
}

/// Telegram 官方公布的 CIDR（静态快照，避免把 `GEOIP,TELEGRAM` 当成非法值丢弃）。
/// 这些段只用于 GEOIP 伪代码匹配；不参与国家/ASN 库的正常查询。
fn telegram_nets() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            "5.28.192.0/18",
            "91.105.192.0/23",
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.20.0/22",
            "91.108.56.0/22",
            "95.161.64.0/20",
            "149.154.160.0/20",
            "185.76.151.0/24",
            "2001:67c:4e8::/48",
            "2001:b28:f23c::/48",
            "2001:b28:f23d::/48",
            "2001:b28:f23f::/48",
            "2a0a:f280::/32",
        ]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
    })
}

fn is_telegram_ip(ip: &IpAddr) -> bool {
    telegram_nets().iter().any(|net| net.contains(ip))
}

/// 规则集的“能否被内核实际装载”快速判定。
/// `ruleset::load_text` 只保证语法可解析，PROTOCOL,QUIC / 非法 GEOIP 等仍会在
/// `compile_rule` 被拒绝；这里按同一批构造条件预判，避免启动后整组变 0 条。
fn rule_quick_compileable(rc: &crate::config::RuleConf) -> bool {
    let kind = rc.kind.trim().to_ascii_uppercase();
    let value = rc.value.trim();
    match kind.as_str() {
        "PROTOCOL" => matches!(value.to_ascii_uppercase().as_str(), "TCP" | "UDP"),
        "GEOIP" => {
            let code = value.to_ascii_uppercase();
            matches!(code.as_str(), "LAN" | "TELEGRAM")
                || crate::geoip::GeoDb::for_code(&code).is_some()
        }
        "IP-CIDR" | "IP-CIDR6" => value.parse::<IpNet>().is_ok(),
        "PORT" | "DST-PORT" | "DEST-PORT" | "SRC-PORT" => parse_port_range(value).is_some(),
        "UID" => value.parse::<u32>().is_ok(),
        "DOMAIN-REGEX" => !value.is_empty() && Regex::new(value).is_ok(),
        "DOMAIN-WILDCARD" => {
            crate::ruleset::valid_domain_value("DOMAIN-WILDCARD", value)
                && wildcard_regex(value).is_ok()
        }
        "PROCESS-NAME" | "PROCESS-PATH" | "APP" | "APP-NAME" => false,
        _ => true,
    }
}

fn report_error(path: &str, report: &crate::ruleset::LoadReport) -> Option<String> {
    match report.format {
        "missing" => return Some(format!("规则集 {path} 读取失败（文件缺失或无权限）")),
        "empty" => return Some(format!("规则集 {path} 为空")),
        "binary" => return Some(format!("规则集 {path} 是二进制格式，不能按文本规则加载")),
        "json-invalid" => return Some(format!("规则集 {path} JSON 格式错误")),
        _ => {}
    }
    if report.rules.is_empty() {
        return Some(format!("规则集 {path} 解析不出可用规则"));
    }
    if !report.rules.iter().any(rule_quick_compileable) {
        return Some(format!(
            "规则集 {path} 解析出的规则均无法被内核装载（如 PROTOCOL,QUIC 等未实现类型）"
        ));
    }
    None
}

/// 把配置里的 RULE-SET/DOMAIN-SET 引用按配置顺序展开成规则行。
/// `strict=false` 保留旧的“坏规则集只告警”行为，供单测/兼容路径使用；
/// 启动预检用 strict=true，坏文件必须在停旧内核前报错。
pub(crate) fn expand_rule_sets(
    cfg: &Config,
    strict: bool,
) -> Result<Vec<crate::config::RuleConf>, String> {
    let mut expanded: Vec<crate::config::RuleConf> = Vec::with_capacity(cfg.rules.len());
    for rc in &cfg.rules {
        if !rc.enabled {
            continue;
        }
        let kind_upper = rc.kind.trim().to_ascii_uppercase();
        if (kind_upper == "RULE-SET" || kind_upper == "DOMAIN-SET") && rc.value.starts_with('/') {
            let t = std::time::Instant::now();
            let slot = rc.meta.as_ref().map(|m| m.order).unwrap_or(0);
            let report = crate::ruleset::load_shared(
                &rc.value,
                kind_upper == "DOMAIN-SET",
                &rc.action,
                rc.source.clone(),
                rc.meta.as_ref(),
                slot,
                rc.no_resolve,
            );
            if let Some(err) = report_error(&rc.value, &report) {
                if strict {
                    return Err(err);
                }
                crate::logging::warn("rule", err);
                continue;
            }
            let label = rc
                .meta
                .as_ref()
                .map(|m| m.source_name.clone())
                .filter(|n| !n.is_empty())
                .or_else(|| rc.source.clone())
                .unwrap_or_default();
            let shown = if label.is_empty() {
                short_path(&rc.value)
            } else {
                label
            };
            crate::logging::info(
                "rule",
                format!(
                    "分流规则集展开 {}：{} 条，跳过 {} 条（{}），耗时 {} ms",
                    shown,
                    report.rules.len(),
                    report.skipped,
                    report.format,
                    t.elapsed().as_millis()
                ),
            );
            expanded.extend(report.rules.iter().cloned());
            continue;
        }
        expanded.push(rc.clone());
    }
    Ok(expanded)
}

/// 启动/热重载共用：规则集只展开一次，DNS 过滤与分流各自建索引。
pub struct PreparedRules {
    pub filter: FilterEngine,
    pub rules: RuleEngine,
}

pub fn prepare_rules(cfg: &Config) -> Result<PreparedRules, String> {
    let t = std::time::Instant::now();
    let expanded = expand_rule_sets(cfg, true)?;
    let expand_ms = t.elapsed().as_millis();
    let t_filter = std::time::Instant::now();
    let filter = build_filter_from_expanded(cfg, &expanded, true)?;
    let filter_ms = t_filter.elapsed().as_millis();
    let t_route = std::time::Instant::now();
    let rules = RuleEngine::from_expanded(cfg, &expanded);
    let route_ms = t_route.elapsed().as_millis();
    crate::logging::info(
        "core",
        format!(
            "规则编译 分流 {} 条 / 广告 {} 条，耗时 {} ms（展开 {} / DNS {} / 分流 {}，规则集只展开一次）",
            rules.rule_count,
            filter.rule_count(),
            t.elapsed().as_millis(),
            expand_ms,
            filter_ms,
            route_ms
        ),
    );
    Ok(PreparedRules { filter, rules })
}

/// 兼容单测与旧热重载路径的包装：不校验广告源，坏规则集只告警。
pub fn build_filter(cfg: &Config) -> FilterEngine {
    let expanded = expand_rule_sets(cfg, false).unwrap_or_default();
    build_filter_from_expanded(cfg, &expanded, false).unwrap_or_else(|_| FilterEngine::new())
}

/// 用已经展开好的规则构建 DNS 过滤索引。
/// `validate_ads=true` 时广告源必须在停旧内核前校验成功；规则集展开由
/// `prepare_rules` 统一完成，这里不再读第二遍规则集。
pub(crate) fn build_filter_from_expanded(
    cfg: &Config,
    expanded: &[crate::config::RuleConf],
    validate_ads: bool,
) -> Result<FilterEngine, String> {
    let mut filter = FilterEngine::new();
    filter.set_line_meta(cfg.rule_meta.clone());
    // 分流里的 REJECT 域名规则先并入 DNS 过滤，且**不受 block_enabled 影响**：
    // 它是分流语义（用户明确要求拦截），不是广告过滤。DNS-only 模式下连接层
    // 对所有非 DNS 连接直接直连，route 层没有机会拦截，只有 DNS 层能兜住。
    let mut route_blocked = 0usize;
    // 分流规则按配置顺序求值：只对「仅凭域名即可判断」的 DOMAIN / DOMAIN-SUFFIX
    // 保留 DIRECT 与 REJECT 的先后，同一个键先出现者生效。旧实现只抽 REJECT，
    // 前面的精确 DIRECT 会被后面的后缀 REJECT 盖掉：分流返回 Direct，DNS 却 NXDOMAIN。
    let mut decided: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    // DNS 顺序表与连接层共用预匹配优先级：pre-matching 的 REJECT 必须先于
    // 普通 DOMAIN/SUFFIX DIRECT 判定，否则「预匹配拦截写在后面」会被前面的
    // 普通直连挡住。稳定排序保留同相位内的配置顺序。
    let mut ordered: Vec<&crate::config::RuleConf> = expanded.iter().collect();
    ordered.sort_by_key(|rc| !action_is_pre_match_block(&rc.action));
    let dns_only = cfg.mode.eq_ignore_ascii_case("dns_only");
    let rule_mode = cfg.mode.eq_ignore_ascii_case("rule");
    let mut dns_only_skipped: Vec<String> = Vec::new();
    // 连接层在 rule 模式把纯地址规则延后到域名规则之后；DNS 顺序表必须
    // 共用同一阶段，否则前面的 IP-CIDR 会占位挡住后面本应生效的域名拦截。
    let mut deferred_ip_unknown: Vec<(String, String)> = Vec::new();
    for rc in ordered {
        let kind_upper = rc.kind.to_ascii_uppercase();
        let is_block = action_is_block(&rc.action);
        // PROXY / 策略组 / 节点同样是分流的「首条命中」：命中后结束本轮
        // 分流规则匹配，后面的 REJECT 不能越位；独立广告过滤仍继续执行。
        let stops_route = is_block
            || matches!(
                Action::parse(rule_action_name(&rc.action)),
                Action::Direct
                    | Action::Proxy
                    | Action::Node(_)
                    | Action::Group(_)
                    | Action::Missing(_)
            );
        if !stops_route {
            continue;
        }
        // 关键词/正则/通配同样进顺序表：配置里在前面的 DOMAIN-KEYWORD,REJECT
        // 不能被后面的 DOMAIN-SUFFIX,DIRECT 盖掉（此前它们在 DNS 层被重排）。
        let is_direct = matches!(Action::parse(rule_action_name(&rc.action)), Action::Direct);
        if kind_upper != "DOMAIN" && kind_upper != "DOMAIN-SUFFIX" {
            if filter.add_route_order(&rc.kind, &rc.value, is_block, is_direct, rc.meta.as_ref()) {
                route_blocked += 1;
            } else if route_kind_dns_opaque(&kind_upper) && dns_opaque_rule_valid(rc) {
                if dns_only {
                    // 仅 DNS 模式连接层直接直连，PORT/UID/IP 等规则没有执行机会。
                    // 不能给它们占位，否则后面本可在 DNS 阶段执行的域名拦截会被
                    // “不确定”永久挡住。这里明确记下哪些规则在该模式下无效。
                    if dns_only_skipped.len() < 32 {
                        dns_only_skipped.push(format!("{} {}", rc.kind, rc.value));
                    }
                } else if rule_mode
                    && matches!(kind_upper.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP")
                    && !action_is_pre_match_block(&rc.action)
                {
                    // 纯地址规则在连接层是第二阶段；DNS 层也延后登记，
                    // 让后续域名规则先按域名语义判定。
                    deferred_ip_unknown.push((rc.kind.clone(), rc.value.clone()));
                } else {
                    // 端口/UID/IP/进程/脚本或含这些条件的逻辑树：DNS 无法判定，
                    // 但必须占住配置顺序，挡住后面仅凭域名得出的 REJECT/DIRECT 结论。
                    filter.add_route_unknown(&rc.kind, &rc.value);
                }
            }
            continue;
        }
        let key = format!(
            "{}|{}|{}",
            kind_upper,
            normalize_domain(rc.value.trim_start_matches('.')),
            action_is_pre_match_block(&rc.action)
        );
        if decided.contains_key(&key) {
            continue;
        }
        decided.insert(key, is_block);
        if filter.add_route_order(&rc.kind, &rc.value, is_block, is_direct, rc.meta.as_ref()) {
            route_blocked += 1;
        }
    }
    for (kind, value) in deferred_ip_unknown {
        filter.add_route_unknown(&kind, &value);
    }
    if route_blocked > 0 {
        logging::info(
            "filter",
            format!(
                "分流规则已并入 DNS 顺序表 {} 条（含规则集展开）",
                route_blocked
            ),
        );
    }
    if !dns_only_skipped.is_empty() {
        logging::warn(
            "filter",
            format!(
                "仅 DNS 模式下有 {} 条连接层规则无效（不参与 DNS 判定）：{}",
                dns_only_skipped.len(),
                dns_only_skipped.join("；")
            ),
        );
    }
    if !cfg.block_enabled {
        return Ok(filter);
    }
    // 整表 REJECT：同一个文件既作为 DNS 过滤源，又保留 REJECT 分流引用时，
    // DNS 投影必须忽略表内 DIRECT/PROXY/组名，否则拦截列表会被白名单行放行。
    // IP/PORT 等行仍由分流引用执行，DNS 层只跳过并计数。
    let forced: std::collections::HashSet<&str> = cfg
        .rules
        .iter()
        .filter(|rc| rc.enabled && action_is_block(&rc.action))
        .filter(|rc| {
            let k = rc.kind.to_ascii_uppercase();
            (k == "RULE-SET" || k == "DOMAIN-SET") && rc.value.starts_with('/')
        })
        .map(|rc| rc.value.as_str())
        .collect();
    for path in &cfg.ads_files {
        let label = cfg.ads_file_labels.get(path).map(|s| s.as_str());
        filter.load_file_labeled(path, label, forced.contains(path.as_str()));
        if validate_ads {
            let loaded = filter.loaded_by_file.get(path).copied().unwrap_or(0);
            if loaded == 0 {
                return Err(format!(
                    "DNS 广告源 {path} 解析不出可用规则（JSON 格式错误或内容已损坏）"
                ));
            }
        }
    }
    if filter.skipped > 0 || filter.rule_count() > 0 {
        logging::info(
            "filter",
            format!(
                "DNS 广告规则生效 {} 条，跳过 {} 条（元素隐藏 {}、条件 {}、路径/通配 {}、非 DNS {}）",
                filter.rule_count(),
                filter.skipped,
                filter.skipped_cosmetic,
                filter.skipped_conditional,
                filter.skipped_path,
                filter.skipped_other
            ),
        );
    }
    Ok(filter)
}

#[cfg(test)]
mod tests {
    #[test]
    fn corrupt_rule_set_is_rejected_before_reload() {
        let dir = std::env::temp_dir().join(format!(
            "namu-bad-ruleset-{}-{}",
            std::process::id(),
            crate::stats::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.txt");
        std::fs::write(&path, [0xff, 0xfe, 0x00, 0x41]).unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.rules.push(crate::config::RuleConf {
            kind: "RULE-SET".into(),
            value: path.to_string_lossy().to_string(),
            action: "REJECT".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        });
        let err = validate_referenced_rule_sets(&cfg).unwrap_err();
        assert!(err.contains("UTF-8"), "错误必须指出编码损坏: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rule_set_with_only_uncompilable_rules_is_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "namu-zero-compile-ruleset-{}-{}",
            std::process::id(),
            crate::stats::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("protocol-only.txt");
        // 文本解析得到 1 条，但 compile_rule 会拒绝 PROTOCOL,QUIC；
        // 预检必须按实际编译结果拒绝，不能只看报告条数。
        std::fs::write(&path, "PROTOCOL,QUIC\n").unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.rules.push(crate::config::RuleConf {
            kind: "RULE-SET".into(),
            value: path.to_string_lossy().to_string(),
            action: "REJECT".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        });
        let err = validate_referenced_rule_sets(&cfg).unwrap_err();
        assert!(
            err.contains("无法被内核装载"),
            "错误必须指出编译后为空: {err}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn geoip_lan_and_telegram_are_known_codes() {
        let mut cfg = crate::config::Config::default();
        cfg.rules.push(crate::config::RuleConf {
            kind: "GEOIP".into(),
            value: "LAN".into(),
            action: "DIRECT".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        });
        cfg.rules.push(crate::config::RuleConf {
            kind: "GEOIP".into(),
            value: "TELEGRAM".into(),
            action: "PROXY".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        });
        let engine = RuleEngine::from_config(&cfg);
        assert!(engine.geo_matches("LAN", &"192.168.1.10".parse().unwrap()));
        assert!(!engine.geo_matches("LAN", &"1.1.1.1".parse().unwrap()));
        assert!(engine.geo_matches("TELEGRAM", &"149.154.160.10".parse().unwrap()));
        assert!(!engine.geo_matches("TELEGRAM", &"1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn prepare_rules_shares_one_expansion_for_dns_and_route() {
        let dir = std::env::temp_dir().join(format!(
            "namu-prepare-{}-{}",
            std::process::id(),
            crate::stats::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let set = dir.join("route.txt");
        std::fs::write(&set, "DOMAIN-SUFFIX,route.example\n").unwrap();
        let ads = dir.join("ads.txt");
        std::fs::write(&ads, "0.0.0.0 ads.example\n").unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.block_enabled = true;
        cfg.rules.push(crate::config::RuleConf {
            kind: "RULE-SET".into(),
            value: set.to_string_lossy().to_string(),
            action: "REJECT".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        });
        cfg.ads_files.push(ads.to_string_lossy().to_string());
        let prepared = prepare_rules(&cfg).unwrap();
        assert!(prepared.rules.rule_count >= 1);
        assert!(prepared.filter.is_blocked("route.example"));
        assert!(prepared.filter.is_blocked("ads.example"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn singbox_empty_values_are_not_counted_or_loaded() {
        let mut f = FilterEngine::new();
        // domain:["."]/空串、空 domain_regex 都不能算有效规则：
        // 计 1 条会让同步拿空源覆盖旧缓存；空正则会误拦所有域名。
        f.load_singbox_source(r#"{"version":3,"rules":[{"domain":[".",""],"domain_suffix":["."],"domain_regex":[""]}]}"#);
        assert_eq!(f.lines, 0);
        assert!(!f.is_blocked("www.example.com"));
        assert!(!f.is_blocked("example.com"));

        let mut g = FilterEngine::new();
        g.load_singbox_source(r#"{"version":3,"rules":[{"domain":[".","ads.example.com"],"domain_regex":["","^ads[.]"]}]}"#);
        assert_eq!(g.lines, 2, "只有合法 domain 与合法正则各计一条");
        assert!(g.is_blocked("ads.example.com"));
    }

    #[test]
    fn allow_and_important_only_sources_are_counted() {
        let mut allow = FilterEngine::new();
        allow.load_text("@@||white.example.com^\n");
        assert_eq!(allow.lines, 1, "只含 @@ 白名单的源不能被计 0 条误拒");
        assert!(allow.is_allowed("white.example.com"));

        let mut important = FilterEngine::new();
        important.load_text("||ads.example.com^$important\n");
        assert_eq!(important.lines, 1, "只含 $important 的源不能被计 0 条误拒");
        assert!(important.is_blocked("ads.example.com"));
    }

    #[test]
    fn important_with_extra_condition_is_not_expanded_to_domain_block() {
        let mut f = FilterEngine::new();
        // $important 只提升优先级，不能把 third-party 等条件抹掉变成整域拦截。
        f.load_text("||metrics.example.test^$third-party,important\n");
        assert!(!f.is_blocked("metrics.example.test"));
        assert_eq!(f.lines, 0);

        // 单独的 $important 仍然生效。
        let mut g = FilterEngine::new();
        g.load_text("||metrics.example.test^$important\n");
        assert!(g.is_blocked("metrics.example.test"));
    }

    #[test]
    fn source_count_covers_important_keyword_and_regex() {
        let dir = std::env::temp_dir().join(format!("nm-engine-count-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("set.txt");
        std::fs::write(
            &path,
            "||ads.example.com^$important\nDOMAIN-KEYWORD,tracker\nDOMAIN-REGEX,^promo[0-9]+\\.example\\.com\n",
        )
        .unwrap();
        let mut f = FilterEngine::new();
        f.load_file_labeled(path.to_str().unwrap(), Some("test-source"), false);
        assert_eq!(
            f.loaded_by_file.get(path.to_str().unwrap()).copied(),
            Some(3),
            "来源计数必须包含 $important / 关键词 / 正则"
        );
        assert!(f.is_blocked("ads.example.com"));
        assert!(f.is_blocked("cdn.tracker.example"));
        assert!(f.is_blocked("promo7.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_loon_domain_regex_is_rejected() {
        let mut f = FilterEngine::new();
        f.load_text("DOMAIN-REGEX,,REJECT\n");
        assert_eq!(f.lines, 0);
        assert!(!f.is_blocked("www.example.com"));
        assert!(!f.add_route_block("DOMAIN-REGEX", "", None));
    }

    use super::*;

    #[test]
    fn bom_json_rule_set_still_loads() {
        // 评审 R10：U+FEFF 不算空白，`trim_start().starts_with('{')` 判不出来，
        // 整份 sing-box JSON 会被当纯文本逐行读，一条规则都载不进来。
        let dir = std::env::temp_dir().join(format!("namu-bom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("bom.json");
        std::fs::write(
            &path,
            "\u{feff}{\"rules\":[{\"domain\":[\"ads.bom.example\"]}]}",
        )
        .expect("write");
        let mut f = FilterEngine::new();
        f.load_file(path.to_str().expect("utf8 path"));
        assert!(f.is_blocked("ads.bom.example"));
    }

    #[test]
    fn loon_rule_line_dns_source_loads() {
        // 4.0.6/4.0.7：DNS 过滤源文件也可能是 Loon 规则行格式（广告 MITM 补充表）。
        // 真实 Loon 行几乎都带第三段策略，必须剥掉再取值；DIRECT/PROXY 是白名单，
        // 不能当拦截（误拦比漏拦更糟）。
        let mut f = FilterEngine::new();
        f.load_text(
            "#!name=南门DNS 广告拦截（MITM 补充）\n\
             # NAME: advertising\n\
             DOMAIN-KEYWORD,-logging.nextmedia.com,REJECT\n\
             DOMAIN-KEYWORD,adserv,REJECT\n\
             DOMAIN-SUFFIX,.tracker.net,REJECT\n\
             DOMAIN,exact.example.com\n\
             DOMAIN-SUFFIX,policy.example.com,REJECT\n\
             DOMAIN,white.example.com,DIRECT\n\
             DOMAIN-SUFFIX,overlap.net,REJECT\n\
             DOMAIN,sub.overlap.net,DIRECT\n\
             DOMAIN-REGEX,^ad{1,3}s\\.foo\\.com$,REJECT\n\
             IP-CIDR,192.0.2.0/24,no-resolve\n\
             URL-REGEX,^https://example\\.com/ads/,REJECT\n",
        );
        assert!(f.is_blocked("x-logging.nextmedia.com"));
        assert!(f.is_blocked("cdn.adserv.io"));
        assert!(f.is_blocked("a.tracker.net"));
        assert!(f.is_blocked("exact.example.com"));
        assert!(f.is_blocked("policy.example.com"));
        // 正则量词 {1,3} 里的逗号不能被当成策略分隔符切走。
        assert!(f.is_blocked("ads.foo.com"));
        assert!(f.is_blocked("addds.foo.com"));
        // 白名单（DIRECT 行）必须放行，且优先级高于同域名的拦截。
        assert!(!f.is_blocked("white.example.com"));
        assert!(!f.is_blocked("sub.overlap.net"));
        assert!(f.is_blocked("other.overlap.net"));
        // IP-CIDR/URL-REGEX 不进 DNS 拦截集，也不要把整行当域名误杀。
        assert!(!f.is_blocked("192.0.2.1"));
        assert!(!f.is_blocked("good.com"));
    }

    #[test]
    fn singbox_source_rule_set_ingestion() {
        let mut f = FilterEngine::new();
        f.load_singbox_source(
            r#"{"version":3,"rules":[{"domain":["ads.example.com"],"domain_suffix":["tracker.net"],"domain_keyword":["adserv"],"domain_regex":["^ads\\d+\\.foo\\.com$"]}]}"#,
        );
        assert!(f.is_blocked("ads.example.com"));
        assert!(f.is_blocked("x.tracker.net"));
        assert!(f.is_blocked("cdn.adserv.io"));
        assert!(f.is_blocked("ads12.foo.com"));
        assert!(!f.is_blocked("good.com"));
        // 带端口条件的规则整条跳过：不能只保留域名条件造成误拦截。
        f.load_singbox_source(
            r#"{"version":3,"rules":[{"domain":["portonly.example"],"port":[443]}]}"#,
        );
        assert!(!f.is_blocked("portonly.example"));
        assert!(f.skipped_other >= 1);
    }

    #[test]
    fn exact_domain_does_not_match_subdomains() {
        let mut f = FilterEngine::new();
        f.load_singbox_source(r#"{"version":3,"rules":[{"domain":["exact.foo.com"],"domain_suffix":["suffix.foo.com"]}]}"#);
        assert!(f.is_blocked("exact.foo.com"));
        assert!(!f.is_blocked("a.exact.foo.com"), "精确规则不能误伤子域名");
        assert!(f.is_blocked("suffix.foo.com"));
        assert!(f.is_blocked("a.suffix.foo.com"), "后缀规则应该包含子域名");
    }

    #[test]
    fn per_rule_meta_beats_file_label_for_module_lines() {
        // 评审：模块聚合文件整份只带「模块拦截」标签，覆盖掉单条规则自己的模块 ID，
        // 排查误拦时看不到具体模块。单条 meta 优先，文件标签只作兜底。
        let dir = std::env::temp_dir().join(format!("namu-meta-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("module_block.txt");
        std::fs::write(&path, "||module-a.example^\n||untracked.example^\n").expect("write");
        let mut f = FilterEngine::new();
        f.set_line_meta(vec![RuleMeta {
            section: "dns".into(),
            key: "||module-a.example^".into(),
            rule_id: "mod-a".into(),
            source_type: "dns".into(),
            source_id: "mod-a".into(),
            source_name: "B站增强".into(),
            order: 7,
        }]);
        f.load_file_labeled(path.to_str().expect("utf8 path"), Some("模块拦截"), false);
        let hit = f.match_detail("module-a.example");
        assert_eq!(hit.meta.source_name.as_ref(), "B站增强");
        assert_eq!(hit.meta.rule_id.as_ref(), "mod-a");
        let fallback = f.match_detail("untracked.example");
        assert_eq!(fallback.meta.source_name.as_ref(), "模块拦截");
    }

    #[test]
    fn adblock_syntax_still_works() {
        let mut f = FilterEngine::new();
        f.add_line("||bad.com^");
        assert!(f.is_blocked("x.bad.com"));
        assert!(!f.is_blocked("bad.com.org"));
    }

    #[test]
    fn adblock_single_pipe_exact_and_allow() {
        let mut f = FilterEngine::new();
        f.add_line("||suffix.example.com^");
        f.add_line("|exact.example.net|");
        f.add_line("@@||allowed.example.org^");
        f.add_line("@@|allowed.example.net|");
        assert!(f.is_blocked("suffix.example.com"));
        assert!(f.is_blocked("a.suffix.example.com"));
        assert!(f.is_blocked("exact.example.net"));
        assert!(
            !f.is_blocked("a.exact.example.net"),
            "单竖线精确规则不能误伤子域名"
        );
        assert!(!f.is_blocked("allowed.example.org"));
        assert!(!f.is_blocked("a.allowed.example.org"));
        assert!(!f.is_blocked("allowed.example.net"));
    }

    fn uid_cfg() -> Config {
        let mut cfg = Config::default();
        // 场景：只对 B 站（uid 10100）拦 ads.bilibili.com，微信（uid 10200）照常走。
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "UID".into(),
                value: "10100".into(),
                action: "BLOCK".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "ads.bilibili.com".into(),
                action: "BLOCK".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        cfg
    }

    #[test]
    fn uid_rule_participates_in_matching() {
        let cfg = uid_cfg();
        let engine = RuleEngine::from_config(&cfg);
        assert!(engine.has_uid_rules());
        assert_eq!(
            engine.rule_count, 3,
            "两条配置规则 + 自动补的 FINAL，UID 规则不能被丢弃"
        );
    }

    #[test]
    fn uid_rule_only_hits_the_named_app() {
        let cfg = uid_cfg();
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // B 站命中 BLOCK
        let (a, why) = engine.decide_input(&MatchInput {
            domain: Some("www.bilibili.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: Some(10100),
        });
        assert!(
            matches!(a, Action::Block),
            "uid 10100 应命中 BLOCK，实际 {:?}",
            a
        );
        assert!(why.contains("UID"), "命中说明应标明来源规则：{}", why);
        // 微信同域名不受影响
        let (a2, _) = engine.decide_input(&MatchInput {
            domain: Some("www.bilibili.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: Some(10200),
        });
        assert!(
            !matches!(a2, Action::Block),
            "uid 10200 不应被 B 站规则影响，实际 {:?}",
            a2
        );
    }

    #[test]
    fn uid_rule_does_not_match_when_uid_unknown() {
        let cfg = uid_cfg();
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // 归属未知（无 root / 表里没这条）时不能命中，更不能退化成 uid 0
        let (a, _) = engine.decide_input(&MatchInput {
            domain: Some("www.bilibili.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        assert!(
            matches!(a, Action::Proxy),
            "归属未知时应回落到最终策略(proxy)，实际 {:?}",
            a
        );
    }

    /// NOT(UID x) 在归属未知时必须保持「不可判定」：
    /// 若当成未命中再被 NOT 翻面，就会变成「除 x 之外全拦」——
    /// 无 root 手机上等于整网误杀，目标 App 也会被误判。
    #[test]
    fn not_uid_is_undecidable_when_uid_unknown() {
        let cfg = Config {
            rules: vec![crate::config::RuleConf {
                kind: "NOT".into(),
                value: "((UID,10200))".into(),
                action: "BLOCK".into(),
                source: Some("本地".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        assert!(engine.has_uid_rules(), "嵌套在 NOT 里的 UID 条件也算需求");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mk = |uid: Option<u32>| MatchInput {
            domain: Some("example.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid,
        };
        // 归属未知：三态传播后不执行动作，落到最终策略。
        let (unknown, _) = engine.decide_input(&mk(None));
        assert!(
            !matches!(unknown, Action::Block),
            "未知 UID 不能被 NOT 翻成命中，实际 {:?}",
            unknown
        );
        // 归属已知且等于 10200：NOT 不成立，放行。
        let (named, _) = engine.decide_input(&mk(Some(10200)));
        assert!(!matches!(named, Action::Block));
        // 归属已知且是别的 App：NOT 成立，命中 BLOCK。
        let (other, _) = engine.decide_input(&mk(Some(10100)));
        assert!(matches!(other, Action::Block));
    }

    #[test]
    fn rule_set_file_is_expanded_by_kernel_in_place() {
        // 3.9.3：壳层只给本地文件路径，内核自行展开；顺序与相邻规则保持。
        let dir = std::env::temp_dir().join(format!("namu-kernel-ruleset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let set = dir.join("ads.txt");
        std::fs::write(
            &set,
            "# NAME: 广告拦截\nDOMAIN-SUFFIX,tracked.example,BLOCK\nDOMAIN-REGEX,^ads{1,3}\\.example$,BLOCK\n",
        )
        .expect("write");
        let mut cfg = Config::default();
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "before.example".into(),
                action: "direct".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "RULE-SET".into(),
                value: set.to_str().expect("utf8").to_string(),
                action: "BLOCK".into(),
                source: Some("广告拦截".into()),
                meta: Some(crate::hits::RuleMeta {
                    section: "route".into(),
                    key: "RULE-SET|ads".into(),
                    rule_id: "ruleset-ads".into(),
                    source_type: "route".into(),
                    source_id: "mod_ads".into(),
                    source_name: "广告拦截".into(),
                    order: 2,
                }),
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "after.example".into(),
                action: "proxy".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        let engine = RuleEngine::from_config(&cfg);
        // 2 条手写 + 2 条展开 + FINAL
        assert_eq!(engine.rule_count, 5);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let hit = |d: &str| {
            engine
                .decide_input(&MatchInput {
                    domain: Some(d),
                    ip,
                    port: 443,
                    kind: ConnKind::Tcp,
                    source_port: None,
                    uid: None,
                })
                .0
        };
        assert!(matches!(hit("x.tracked.example"), Action::Block));
        assert!(
            matches!(hit("adss.example"), Action::Block),
            "正则量词里的逗号不能被切走（切了这条正则会编译失败被丢弃）"
        );
        assert!(matches!(hit("before.example"), Action::Direct));
        assert!(matches!(hit("after.example"), Action::Proxy));
        // per-source 计数绑到规则集 id，界面条数不用壳层再展开一次
        assert_eq!(engine.loaded_by_source.get("mod_ads").copied(), Some(2));
    }

    #[test]
    fn invalid_uid_value_is_rejected_not_silently_kept() {
        let mut cfg = Config::default();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "UID".into(),
            value: "com.bilibili.app".into(),
            action: "BLOCK".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        // 包名误写成 UID 时该条规则必须被丢弃，否则会匹配不到任何连接却让人以为生效
        assert_eq!(engine.rule_count, 1, "只剩自动补的 FINAL");
        assert!(!engine.has_uid_rules());
    }

    #[test]
    fn filter_only_mode_degrades_proxy_to_direct() {
        let mut cfg = Config::default();
        cfg.mode = "filter_only".into();
        cfg.final_policy = "proxy".into();
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "via-proxy.example".into(),
                action: "proxy".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "blocked.example".into(),
                action: "block".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // 没有节点也不打算代理：代理意图降级直连，不能命中「无节点兜底拦截」断网。
        let (a, _) = engine.decide_input(&MatchInput {
            domain: Some("cdn.via-proxy.example"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        assert!(
            matches!(a, Action::Direct),
            "代理规则应降级为直连，实际 {:?}",
            a
        );
        // FINAL 也降级
        let (f, _) = engine.decide_input(&MatchInput {
            domain: Some("unknown.example"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        assert!(
            matches!(f, Action::Direct),
            "final=proxy 应降级为直连，实际 {:?}",
            f
        );
        // 拦截规则必须原样保留
        let (b, why) = engine.decide_input(&MatchInput {
            domain: Some("x.blocked.example"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        assert!(matches!(b, Action::Block), "拦截不能被降级，实际 {:?}", b);
        assert!(why.contains("DOMAIN-SUFFIX"));
    }

    #[test]
    fn rule_mode_keeps_proxy_intent() {
        let mut cfg = Config::default();
        cfg.mode = "rule".into();
        cfg.final_policy = "proxy".into();
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let (a, _) = engine.decide_input(&MatchInput {
            domain: Some("example.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        // 对照：普通规则模式下 final=proxy 保持原样，由运行时无节点兜底处理。
        assert!(matches!(a, Action::Proxy), "实际 {:?}", a);
    }

    /// 局域网直连基线：全量模式（global）下未命中任何规则的内网地址必须直连。
    /// 交给节点时 NAS/路由器管理页/打印机必然超时，这是全量模式最常被报的「断内网」。
    #[test]
    fn lan_baseline_direct_in_global_mode() {
        let mut cfg = Config::default();
        cfg.mode = "global".into();
        cfg.final_policy = "proxy".into();
        let engine = RuleEngine::from_config(&cfg);
        let decide = |ip: &str, kind| {
            engine.decide_connection(
                &cfg.mode,
                &MatchInput {
                    domain: None,
                    ip: ip.parse().unwrap(),
                    port: 80,
                    source_port: None,
                    kind,
                    uid: None,
                },
                false,
                None,
            )
        };
        for ip in [
            "192.168.1.1",
            "10.10.10.53",
            "172.20.3.4",
            "169.254.7.7",
            "127.0.0.1",
            "224.0.0.251",
        ] {
            let (action, why, _, _) = decide(ip, ConnKind::Tcp);
            assert!(
                matches!(action, Action::Direct),
                "{} 在全局模式下应走局域网直连基线，实际 {:?}（{}）",
                ip,
                action,
                why
            );
            assert!(why.contains("局域网直连基线"), "归因应写明基线：{}", why);
        }
        for ip in ["fc00::1", "fe80::1", "::1", "ff02::fb"] {
            let (action, _, _, _) = decide(ip, ConnKind::Udp);
            assert!(
                matches!(action, Action::Direct),
                "{} 应直连，实际 {:?}",
                ip,
                action
            );
        }
        // Fake-IP 是内核合成地址，不属于局域网基线。v6 Fake-IP 落在
        // fc00:1::/64，若按 is_unique_local 判 LAN，全局代理下会被直连，
        // 导致 IPv6 目标绕过代理（TCP/UDP 选路都要一致）。
        for ip in ["fc00:1:0:1::1", "fc00:1:0:1::abcd", "198.18.0.1"] {
            let (fake, why, _, _) = decide(ip, ConnKind::Tcp);
            assert!(
                matches!(fake, Action::Proxy),
                "{} 是 Fake-IP，应走全局代理而不是局域网直连，实际 {:?}（{}）",
                ip,
                fake,
                why
            );
            let (fake_udp, _, _, _) = decide(ip, ConnKind::Udp);
            assert!(
                matches!(fake_udp, Action::Proxy),
                "{} UDP 也应走代理，实际 {:?}",
                ip,
                fake_udp
            );
        }
        // 公网地址不受基线影响。
        let (public, _, _, _) = decide("1.2.3.4", ConnKind::Tcp);
        assert!(matches!(public, Action::Proxy), "公网地址应继续走节点");
    }

    /// 显式规则优先：把远端内网交给节点是合法需求（公司内网经节点回源）。
    #[test]
    fn explicit_rule_still_routes_lan_through_node() {
        let cfg = Config {
            mode: "global".into(),
            final_policy: "proxy".into(),
            rules: vec![crate::config::RuleConf {
                kind: "IP-CIDR".into(),
                value: "10.8.0.0/16".into(),
                action: "PROXY".into(),
                source: Some("手写".into()),
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        let (inside, _) =
            engine.decide_detail(None, "10.8.1.9".parse().unwrap(), 443, ConnKind::Tcp);
        assert!(
            matches!(inside, Action::Proxy),
            "显式 IP-CIDR 应把远端内网交给节点，实际 {:?}",
            inside
        );
        let (outside, _) =
            engine.decide_detail(None, "10.9.1.9".parse().unwrap(), 443, ConnKind::Tcp);
        assert!(
            matches!(outside, Action::Direct),
            "未被显式规则覆盖的内网仍走基线，实际 {:?}",
            outside
        );
    }

    #[test]
    fn lan_baseline_can_be_disabled() {
        let cfg = Config {
            mode: "global".into(),
            final_policy: "proxy".into(),
            lan_direct: false,
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        let (action, _) =
            engine.decide_detail(None, "192.168.1.1".parse().unwrap(), 80, ConnKind::Tcp);
        assert!(matches!(action, Action::Proxy), "关闭后应回到最终策略");
    }

    #[test]
    fn empty_or_null_final_defaults_to_proxy_in_rule_mode() {
        // 回归：把空/null 一律判直连会误伤 FINAL。代理配置无显式 FINAL 时，
        // 未命中规则的境外域名（google）应默认走代理而非直连被墙。
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for raw in ["", "null", "  ", "NULL"] {
            let mut cfg = Config::default();
            cfg.mode = "rule".into();
            cfg.final_policy = raw.into();
            let engine = RuleEngine::from_config(&cfg);
            let (a, _) = engine.decide_input(&MatchInput {
                domain: Some("www.google.com.hk"),
                ip,
                port: 443,
                kind: ConnKind::Tcp,
                source_port: None,
                uid: None,
            });
            assert!(
                matches!(a, Action::Proxy),
                "final={:?} 应默认走代理，实际 {:?}",
                raw,
                a
            );
        }
        // 规则动作为空/null 仍按直连兜底（不受 FINAL 修正影响）。
        let mut cfg = Config::default();
        cfg.mode = "rule".into();
        cfg.final_policy = "proxy".into();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "DOMAIN-SUFFIX".into(),
            value: "null-action.example".into(),
            action: "null".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        let (a, _) = engine.decide_input(&MatchInput {
            domain: Some("x.null-action.example"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        });
        assert!(
            matches!(a, Action::Direct),
            "规则空动作应直连，实际 {:?}",
            a
        );
    }

    #[test]
    fn explicit_final_match_rule_empty_action_defaults_proxy() {
        // 第二条兜底入口：规则列表里的显式 FINAL/MATCH。空/null 动作默认 proxy，
        // 明确写的 DIRECT/REJECT/策略组仍生效；filter_only 下代理降级直连。
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let input = MatchInput {
            domain: Some("www.google.com.hk"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        let final_rule = |kind: &str, action: &str| crate::config::RuleConf {
            kind: kind.into(),
            value: String::new(),
            action: action.into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        };
        for kind in ["FINAL", "MATCH"] {
            for action in ["", "null"] {
                let mut cfg = Config::default();
                cfg.mode = "rule".into();
                cfg.final_policy = "direct".into(); // 顶层故意写直连，显式规则应优先
                cfg.rules = vec![final_rule(kind, action)];
                let engine = RuleEngine::from_config(&cfg);
                let (a, _) = engine.decide_input(&input);
                assert!(
                    matches!(a, Action::Proxy),
                    "{} 空动作应 proxy，实际 {:?}",
                    kind,
                    a
                );
            }
        }
        for (action, expect_direct) in [("DIRECT", true), ("REJECT", false)] {
            let mut cfg = Config::default();
            cfg.mode = "rule".into();
            cfg.rules = vec![final_rule("FINAL", action)];
            let engine = RuleEngine::from_config(&cfg);
            let (a, _) = engine.decide_input(&input);
            if expect_direct {
                assert!(
                    matches!(a, Action::Direct),
                    "FINAL DIRECT 应直连，实际 {:?}",
                    a
                );
            } else {
                assert!(
                    matches!(a, Action::Block),
                    "FINAL REJECT 应拦截，实际 {:?}",
                    a
                );
            }
        }
        let mut cfg = Config::default();
        cfg.mode = "rule".into();
        cfg.proxy_groups = vec![crate::config::ProxyGroup {
            name: "GPT".into(),
            kind: "select".into(),
            members: vec!["n".into()],
            ..Default::default()
        }];
        cfg.rules = vec![final_rule("FINAL", "GPT")];
        let engine = RuleEngine::from_config(&cfg);
        let (a, _) = engine.decide_input(&input);
        assert!(
            matches!(a, Action::Group(ref g) if g == "GPT"),
            "FINAL 指定组应生效，实际 {:?}",
            a
        );
        let mut cfg = Config::default();
        cfg.mode = "filter_only".into();
        cfg.rules = vec![final_rule("FINAL", "")];
        let engine = RuleEngine::from_config(&cfg);
        let (a, _) = engine.decide_input(&input);
        assert!(
            matches!(a, Action::Direct),
            "filter_only 应降级直连，实际 {:?}",
            a
        );
    }

    #[test]
    fn dns_only_expands_rule_set_reject() {
        let path = std::env::temp_dir().join("nm45_dns_only_set.rule");
        std::fs::write(&path, "adset.example.com\ntrack.example.net\n").unwrap();
        let cfg = crate::config::Config {
            mode: "dns_only".into(),
            block_enabled: false,
            rules: vec![crate::config::RuleConf {
                kind: "DOMAIN-SET".into(),
                value: path.to_string_lossy().into_owned(),
                action: "REJECT".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Default::default()
        };
        let f = build_filter(&cfg);
        // DNS-only 下连接层一律直连，规则集的 REJECT 必须由 DNS 层兜住。
        assert!(f.is_blocked("adset.example.com"), "规则集精确条目必须生效");
        assert!(f.is_blocked("track.example.net"), "规则集第二条也必须生效");
        assert!(!f.is_blocked("other.example.org"), "未列出的域名不能被误拦");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dns_direct_does_not_shadow_ad_rules() {
        let ads = std::env::temp_dir().join("nm45_ads_example.txt");
        std::fs::write(&ads, "||ads.example.test^\n||imp.example.test^$important\n").unwrap();
        let cfg = crate::config::Config {
            block_enabled: true,
            ads_files: vec![ads.to_string_lossy().into_owned()],
            rules: vec![crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "example.test".into(),
                action: "DIRECT".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Default::default()
        };
        let f = build_filter(&cfg);
        assert!(
            f.is_blocked("ads.example.test"),
            "后缀 DIRECT 不能放行广告订阅"
        );
        assert!(
            f.is_blocked("imp.example.test"),
            "$important 也不能被 DIRECT 盖掉"
        );
        assert!(!f.is_blocked("plain.example.test"), "无广告命中的走 DIRECT");
        let _ = std::fs::remove_file(&ads);
    }

    #[test]
    fn route_reject_is_marked_and_survives_disabled_ad_filter() {
        // 用户显式写的 DOMAIN,REJECT 属于分流语义，不能被「广告开关」关掉：
        // DNS 应答判断按 FilterMatch.route 放行这类拦截。
        let cfg = crate::config::Config {
            block_enabled: false,
            rules: vec![crate::config::RuleConf {
                kind: "DOMAIN".into(),
                value: "blocked.example.test".into(),
                action: "REJECT".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            }],
            ..Default::default()
        };
        let f = build_filter(&cfg);
        let m = f.match_detail("blocked.example.test");
        assert!(m.is_block());
        assert!(m.route, "分流 REJECT 必须带 route 标记");
        assert!(!f.match_detail("ok.example.test").is_block());
    }

    #[test]
    fn dns_keyword_before_suffix_keeps_config_order() {
        let cfg = crate::config::Config {
            block_enabled: false,
            rules: vec![
                crate::config::RuleConf {
                    kind: "DOMAIN-KEYWORD".into(),
                    value: "ads".into(),
                    action: "REJECT".into(),
                    source: None,
                    meta: None,
                    no_resolve: false,
                    enabled: true,
                },
                crate::config::RuleConf {
                    kind: "DOMAIN-SUFFIX".into(),
                    value: "example.test".into(),
                    action: "DIRECT".into(),
                    source: None,
                    meta: None,
                    no_resolve: false,
                    enabled: true,
                },
            ],
            ..Default::default()
        };
        let f = build_filter(&cfg);
        // 前面的关键词 REJECT 必须先于后面的后缀 DIRECT 生效。
        assert!(
            f.is_blocked("x.ads.example.test"),
            "关键词 REJECT 在前必须拦截"
        );
        assert!(
            !f.is_blocked("plain.example.test"),
            "后缀 DIRECT 仍放行其它域名"
        );
    }

    #[test]
    fn route_reject_rules_feed_dns_filter() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "DOMAIN".into(),
                value: "ad.example.com".into(),
                action: "block,extended-matching,pre-matching".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "tracker.example".into(),
                action: "BLOCK".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-KEYWORD".into(),
                value: "adserv".into(),
                action: "reject".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-REGEX".into(),
                value: "^ads\\d+\\.foo\\.com$".into(),
                action: "block".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-WILDCARD".into(),
                value: "*.banner.example".into(),
                action: "block".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN".into(),
                value: "allow.example.com".into(),
                action: "direct,extended-matching".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        let f = build_filter(&cfg);
        // DNS-only 下连接层不会执行 REJECT，这五类拦截必须在 DNS 层生效。
        assert!(f.is_blocked("ad.example.com"), "DOMAIN 精确");
        assert!(
            !f.is_blocked("sub.ad.example.com"),
            "精确规则不能误伤子域名"
        );
        assert!(f.is_blocked("x.tracker.example"), "DOMAIN-SUFFIX");
        assert!(f.is_blocked("cdn.adserv.io"), "DOMAIN-KEYWORD");
        assert!(f.is_blocked("ads12.foo.com"), "DOMAIN-REGEX");
        assert!(f.is_blocked("a.banner.example"), "DOMAIN-WILDCARD");
        assert!(
            !f.is_blocked("allow.example.com"),
            "DIRECT 规则不能被当成拦截"
        );
    }

    #[test]
    fn route_direct_before_suffix_reject_keeps_dns_allow() {
        let mut cfg = Config::default();
        let rc = |kind: &str, value: &str, action: &str| crate::config::RuleConf {
            kind: kind.into(),
            value: value.into(),
            action: action.into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        };
        cfg.rules = vec![
            rc("DOMAIN", "direct.example.com", "DIRECT"),
            rc("DOMAIN-SUFFIX", "example.com", "REJECT"),
        ];
        let f = build_filter(&cfg);
        assert!(
            !f.is_blocked("direct.example.com"),
            "精确 DIRECT 在前时不能被后缀 REJECT 盖掉"
        );
        assert!(f.is_blocked("other.example.com"), "同后缀其他域名仍拦截");
    }

    #[test]
    fn port_condition_before_domain_reject_defers_dns_but_keeps_ads() {
        let mut cfg = Config::default();
        let rc = |kind: &str, value: &str, action: &str| crate::config::RuleConf {
            kind: kind.into(),
            value: value.into(),
            action: action.into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        };
        cfg.rules = vec![
            // 443 端口直连在前：DNS 没有端口，不能假装它不命中。
            rc("AND", "((DOMAIN,target.test),(PORT,443))", "DIRECT"),
            rc("DOMAIN", "target.test", "REJECT"),
        ];
        let f = build_filter(&cfg);
        assert!(
            !f.is_blocked("target.test"),
            "端口前置规则可能改变结果，DNS 必须把分流结论留给连接层"
        );

        // 连接层拿到真实端口后仍按顺序判定：443 直连、80 命中后面的 REJECT。
        let engine = RuleEngine::from_config(&cfg);
        let input = |port| MatchInput {
            domain: Some("target.test"),
            ip: "203.0.113.9".parse().unwrap(),
            port,
            source_port: None,
            kind: ConnKind::Tcp,
            uid: None,
        };
        let direct = engine.decide_connection(&cfg.mode, &input(443), false, None);
        assert!(matches!(direct.0, Action::Direct));
        assert!(matches!(
            connection_filter_overlay(direct, Some("target.test"), &f).0,
            Action::Direct
        ));
        let blocked = engine.decide_connection(&cfg.mode, &input(80), false, None);
        assert!(matches!(blocked.0, Action::Block));

        // 广告过滤是独立叠加层：分流结论没定，域名仍可被广告源拦截。
        let mut with_ad = f;
        with_ad.load_text("||target.test^\n");
        assert!(with_ad.is_blocked("target.test"));
    }

    #[test]
    fn route_reject_applies_even_when_ads_block_disabled() {
        let mut cfg = Config::default();
        cfg.block_enabled = false;
        cfg.rules = vec![crate::config::RuleConf {
            kind: "DOMAIN-SUFFIX".into(),
            value: "tracker.example".into(),
            action: "block".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let f = build_filter(&cfg);
        // 分流拦截是用户明确指令，不能被广告过滤总开关一起关掉。
        assert!(f.is_blocked("x.tracker.example"));
    }

    #[test]
    fn invalid_route_reject_regex_is_skipped() {
        let mut cfg = Config::default();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "DOMAIN-REGEX".into(),
            value: "([".into(),
            action: "block".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let f = build_filter(&cfg);
        // 非法正则不能让内核 panic 或误匹配任何域名
        assert!(!f.is_blocked("anything.example"));
    }

    #[test]
    fn package_name_rules_still_rejected_with_explicit_reason() {
        let mut cfg = Config::default();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "PROCESS-NAME".into(),
            value: "com.bilibili.app".into(),
            action: "BLOCK".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        // 包名类规则由壳层展开成 UID 后下发；内核直接收到时应拒绝而不是误匹配
        assert_eq!(engine.rule_count, 1, "只剩自动补的 FINAL");
    }

    fn flagged_rule(value: &str, action: &str) -> crate::config::RuleConf {
        crate::config::RuleConf {
            kind: "DOMAIN-SUFFIX".into(),
            value: value.into(),
            action: action.into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }
    }

    fn flagged_input<'a>(domain: &'a str) -> MatchInput<'a> {
        MatchInput {
            domain: Some(domain),
            ip: "203.0.113.9".parse().unwrap(),
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        }
    }

    #[test]
    fn filter_only_degraded_proxy_does_not_become_local_whitelist() {
        let mut cfg = Config::default();
        cfg.mode = "filter_only".into();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "DOMAIN-SUFFIX".into(),
            value: "target.test".into(),
            action: "proxy".into(),
            source: Some("本地规则".into()),
            meta: Some(crate::hits::RuleMeta {
                section: "local".into(),
                key: "target".into(),
                rule_id: "local-1".into(),
                source_type: "route".into(),
                source_id: "__local_rules__".into(),
                source_name: "本地规则".into(),
                order: 0,
            }),
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        let decision =
            engine.decide_connection("filter_only", &flagged_input("target.test"), false, None);
        assert!(matches!(decision.0, Action::Direct));
        assert!(!decision.3, "降级直连不能冒充用户明确 DIRECT");
        let mut f = FilterEngine::new();
        f.load_text("||target.test^\n");
        let out = connection_filter_overlay(decision, Some("target.test"), &f);
        assert!(
            matches!(out.0, Action::Block),
            "自动降级的直连不能跳过广告过滤"
        );
    }

    #[test]
    fn filter_only_user_direct_still_whitelists_ads() {
        let mut cfg = Config::default();
        cfg.mode = "filter_only".into();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "DOMAIN-SUFFIX".into(),
            value: "safe.test".into(),
            action: "direct".into(),
            source: Some("本地规则".into()),
            meta: Some(crate::hits::RuleMeta {
                section: "local".into(),
                key: "safe".into(),
                rule_id: "local-2".into(),
                source_type: "route".into(),
                source_id: "__local_rules__".into(),
                source_name: "本地规则".into(),
                order: 0,
            }),
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        let decision =
            engine.decide_connection("filter_only", &flagged_input("safe.test"), false, None);
        assert!(decision.3);
        let mut f = FilterEngine::new();
        f.load_text("||safe.test^\n");
        let out = connection_filter_overlay(decision, Some("safe.test"), &f);
        assert!(
            matches!(out.0, Action::Direct),
            "用户明确 DIRECT 仍应获得白名单豁免"
        );
    }

    #[test]
    fn sniffed_domain_does_not_rerun_generic_route_rules() {
        let mut cfg = Config::default();
        cfg.rules = vec![flagged_rule("ads.example", "block")];
        let filter = build_filter(&cfg);
        let input = MatchInput {
            domain: None,
            ip: "203.0.113.9".parse().unwrap(),
            port: 443,
            source_port: None,
            kind: ConnKind::Tcp,
            uid: None,
        };
        let decision = RuleEngine::from_config(&cfg).decide_connection(
            "rule",
            &input,
            true,
            Some("ads.example"),
        );
        assert_ne!(decision.0, Action::Block, "普通域名规则不能凭嗅探名命中");
        let sniffed = connection_filter_overlay_sniffed(decision, Some("ads.example"), &filter);
        assert!(
            !matches!(sniffed.0, Action::Block),
            "嗅探名不能再次触发整张 DNS 顺序表里的普通 REJECT"
        );
        let mut ads = FilterEngine::new();
        ads.load_text("||ads.example^\n");
        let blocked = connection_filter_overlay_sniffed(
            (Action::Direct, "候选出口".into(), None, false),
            Some("ads.example"),
            &ads,
        );
        assert!(
            matches!(blocked.0, Action::Block),
            "独立广告规则仍应在连接层补充拦截"
        );
    }

    #[test]
    fn extended_matching_consumes_sniffed_domain_only_when_enabled() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            flagged_rule("example.com", "direct"),
            flagged_rule("example.com", "block,extended-matching"),
        ];
        let engine = RuleEngine::from_config(&cfg);
        assert!(matches!(
            engine.decide_input(&flagged_input("a.example.com")).0,
            Action::Direct
        ));
        assert!(matches!(
            engine
                .decide_input_attributed_with_sniff(&flagged_input("a.example.com"), true)
                .0,
            Action::Block
        ));
        assert!(matches!(
            engine
                .decide_input_attributed_with_sources(
                    &flagged_input("a.example.com"),
                    true,
                    Some("example.com")
                )
                .0,
            Action::Direct
        ));
    }

    #[test]
    fn pre_matching_block_precedes_normal_rule_order() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            flagged_rule("example.com", "direct"),
            flagged_rule("example.com", "block,pre-matching"),
        ];
        let engine = RuleEngine::from_config(&cfg);
        let (action, detail) = engine.decide_input(&flagged_input("a.example.com"));
        assert!(matches!(action, Action::Block));
        assert!(detail.contains("第 2 条规则"));
    }

    #[test]
    fn skip_proxy_bypasses_block_rules() {
        let mut cfg = Config::default();
        cfg.skip_proxy = vec!["example.com".into()];
        cfg.rules = vec![flagged_rule("example.com", "block")];
        let engine = RuleEngine::from_config(&cfg);
        assert!(matches!(
            engine.decide_input(&flagged_input("a.example.com")).0,
            Action::Direct
        ));
    }
    fn logic_cfg() -> Config {
        let mut cfg = Config::default();
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "AND".into(),
                value: "((DOMAIN-SUFFIX,ads.com),(PORT,443))".into(),
                action: "BLOCK".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "OR".into(),
                value: "((DOMAIN-KEYWORD,tracker),(DOMAIN-SUFFIX,analytics.io))".into(),
                action: "BLOCK".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "NOT".into(),
                value: "((DOMAIN-SUFFIX,good.com))".into(),
                action: "DIRECT".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
        ];
        cfg
    }

    #[test]
    fn logic_and_or_not_match() {
        let engine = RuleEngine::from_config(&logic_cfg());
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let hit = MatchInput {
            domain: Some("x.ads.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            matches!(engine.decide_input(&hit).0, Action::Block),
            "AND 两子项同时满足应拦截"
        );
        let miss_port = MatchInput {
            domain: Some("x.ads.com"),
            ip,
            port: 80,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            matches!(engine.decide_input(&miss_port).0, Action::Direct),
            "AND 端口不满足落到 NOT 直连"
        );
        let or_hit = MatchInput {
            domain: Some("t.analytics.io"),
            ip,
            port: 80,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            matches!(engine.decide_input(&or_hit).0, Action::Block),
            "OR 任一子项满足应拦截"
        );
        let good = MatchInput {
            domain: Some("a.good.com"),
            ip,
            port: 80,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            !matches!(engine.decide_input(&good).0, Action::Block),
            "NOT 命中 good.com 时不应拦截"
        );
        assert!(
            !matches!(engine.decide_input(&good).0, Action::Direct),
            "NOT 子项命中时整条不命中"
        );
    }

    #[test]
    fn logic_nested_expression() {
        let mut cfg = Config::default();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "AND".into(),
            value:
                "((OR,((DOMAIN-SUFFIX,a.com),(DOMAIN-SUFFIX,b.com))),(NOT,((DOMAIN,skip.a.com))))"
                    .into(),
            action: "BLOCK".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let hit = MatchInput {
            domain: Some("x.b.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(matches!(engine.decide_input(&hit).0, Action::Block));
        let skipped = MatchInput {
            domain: Some("skip.a.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            !matches!(engine.decide_input(&skipped).0, Action::Block),
            "嵌套 NOT 应排除精确域名"
        );
    }

    #[test]
    fn logic_invalid_expression_skipped() {
        let mut cfg = Config::default();
        cfg.rules = vec![crate::config::RuleConf {
            kind: "AND".into(),
            value: "((DOMAIN,a.com)".into(),
            action: "BLOCK".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        assert_eq!(
            engine.rule_count, 1,
            "非法逻辑表达式整条跳过，只留自动 FINAL"
        );
    }

    #[test]
    fn script_rule_matches_via_match_fn() {
        let mut cfg = Config::default();
        cfg.mitm.scripts = vec![serde_json::from_value(serde_json::json!({
            "name": "adjudge",
            "source": "function match(ctx){return !!ctx.domain && ctx.domain.endsWith('ads.io');}"
        }))
        .unwrap()];
        cfg.rules = vec![crate::config::RuleConf {
            kind: "SCRIPT".into(),
            value: "adjudge".into(),
            action: "BLOCK".into(),
            source: None,
            meta: None,
            no_resolve: false,
            enabled: true,
        }];
        let engine = RuleEngine::from_config(&cfg);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let hit = MatchInput {
            domain: Some("x.ads.io"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            matches!(engine.decide_input(&hit).0, Action::Block),
            "脚本 match 返回 true 应拦截"
        );
        let miss = MatchInput {
            domain: Some("good.com"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(
            !matches!(engine.decide_input(&miss).0, Action::Block),
            "脚本 match 返回 false 不拦截"
        );
        let no_script = MatchInput {
            domain: Some("x.ads.io"),
            ip,
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        let mut cfg2 = cfg.clone();
        cfg2.mitm.scripts.clear();
        let engine2 = RuleEngine::from_config(&cfg2);
        assert!(
            !matches!(engine2.decide_input(&no_script).0, Action::Block),
            "脚本缺失时 SCRIPT 规则不命中"
        );
    }

    #[test]
    fn loon_source_and_destination_port_rules_match_real_port_values() {
        let cfg = crate::config::parse_lenient(
            r#"{
            "mode":"rule","cn_direct":false,"final_policy":"proxy",
            "rules":[
                {"type":"SRC-PORT","value":">=50000","action":"block"},
                {"type":"DEST-PORT","value":"80-443","action":"direct"},
                {"type":"AND","value":"((DEST-PORT,>1023),(PROTOCOL,UDP))","action":"block"}
            ]
        }"#,
        )
        .unwrap();
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: None,
            ip: "192.0.2.2".parse().unwrap(),
            port: 443,
            source_port: Some(50000),
            kind: ConnKind::Tcp,
            uid: None,
        };
        assert!(matches!(engine.decide_input(&input).0, Action::Block));
        let below_source_range = MatchInput {
            source_port: Some(49999),
            ..input
        };
        assert!(matches!(
            engine.decide_input(&below_source_range).0,
            Action::Direct
        ));
        let udp = MatchInput {
            port: 8443,
            source_port: None,
            kind: ConnKind::Udp,
            ..input
        };
        assert!(matches!(engine.decide_input(&udp).0, Action::Block));
        let below_port_range = MatchInput {
            port: 79,
            source_port: None,
            ..input
        };
        assert!(matches!(
            engine.decide_input(&below_port_range).0,
            Action::Proxy
        ));
        assert!(parse_port_range("<=443").unwrap().contains(&443));
        for bad in ["0", "65536", "443-80", ">65535", "<1"] {
            assert!(parse_port_range(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn rule_mode_matches_original_domain_before_ip_without_rewriting_rule_indices() {
        let cfg = crate::config::parse_lenient(
            r#"{
            "mode":"rule","cn_direct":false,"final_policy":"proxy",
            "rules":[
                {"type":"IP-CIDR","value":"192.0.2.0/24","action":"block"},
                {"type":"DOMAIN","value":"example.test","action":"direct","source":"模块"},
                {"type":"DOMAIN","value":"example.test","action":"block","source":"订阅"}
            ]
        }"#,
        )
        .unwrap();
        let input = MatchInput {
            domain: Some("example.test"),
            ip: "192.0.2.2".parse().unwrap(),
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        let engine = RuleEngine::from_config(&cfg);
        let (action, detail, identity, _) = engine.decide_input_attributed(&input);
        assert!(matches!(action, Action::Direct));
        assert!(detail.contains("第 2 条"));
        assert_eq!(identity.unwrap().source_name.as_ref(), "模块");
        let absent = MatchInput {
            domain: Some("other.test"),
            ..input
        };
        assert!(matches!(engine.decide_input(&absent).0, Action::Block));
        let literal = MatchInput {
            domain: None,
            ..input
        };
        assert!(matches!(engine.decide_input(&literal).0, Action::Block));
        let filter = Config {
            mode: "filter_only".into(),
            ..cfg
        };
        let filter_engine = RuleEngine::from_config(&filter);
        let (filter_action, filter_detail) = filter_engine.decide_input(&input);
        assert!(
            matches!(filter_action, Action::Block),
            "filter_only 实际动作 {filter_action:?}：{filter_detail}"
        );
    }

    #[test]
    fn sniff_only_target_keeps_ip_rules_and_no_resolve_eligible() {
        let cfg = crate::config::parse_lenient(
            r#"{
            "mode":"rule","cn_direct":false,"final_policy":"proxy",
            "rules":[
                {"type":"IP-CIDR","value":"192.0.2.0/24","action":"block","no_resolve":true},
                {"type":"DOMAIN","value":"example.test","action":"direct,extended-matching"}
            ]
        }"#,
        )
        .unwrap();
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: Some("example.test"),
            ip: "192.0.2.2".parse().unwrap(),
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(matches!(
            engine
                .decide_input_attributed_with_sources(&input, true, None)
                .0,
            Action::Block
        ));
        assert!(matches!(
            engine
                .decide_input_attributed_with_sources(&input, true, Some("example.test"))
                .0,
            Action::Direct
        ));
    }

    #[test]
    fn domain_priority_preserves_pre_matching_blocks_and_final_fallback() {
        let cfg = crate::config::parse_lenient(
            r#"{
            "mode":"rule","cn_direct":false,"final_policy":"null",
            "rules":[
                {"type":"DOMAIN","value":"example.test","action":"direct"},
                {"type":"IP-CIDR","value":"192.0.2.0/24","action":"block,pre-matching"}
            ]
        }"#,
        )
        .unwrap();
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: Some("example.test"),
            ip: "192.0.2.2".parse().unwrap(),
            port: 443,
            kind: ConnKind::Tcp,
            source_port: None,
            uid: None,
        };
        assert!(matches!(engine.decide_input(&input).0, Action::Block));
        let fallback = MatchInput {
            domain: Some("other.test"),
            ip: "203.0.113.2".parse().unwrap(),
            ..input
        };
        assert!(matches!(engine.decide_input(&fallback).0, Action::Proxy));
    }

    #[test]
    fn no_resolve_ip_rule_skips_domain_target_but_matches_ip_target() {
        let cfg = Config {
            rules: vec![crate::config::RuleConf {
                kind: "IP-CIDR".into(),
                value: "1.2.3.0/24".into(),
                action: "BLOCK".into(),
                source: Some("订阅".into()),
                meta: None,
                no_resolve: true,
                enabled: true,
            }],
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        let via_domain = engine.decide_detail(
            Some("example.com"),
            "1.2.3.4".parse().unwrap(),
            443,
            ConnKind::Tcp,
        );
        assert!(
            !matches!(via_domain.0, Action::Block),
            "域名目标不能被 no-resolve IP 规则截胡"
        );
        assert!(
            via_domain.1.contains("no-resolve"),
            "详情应说明跳过原因：{}",
            via_domain.1
        );
        let via_ip = engine.decide_detail(None, "1.2.3.4".parse().unwrap(), 443, ConnKind::Tcp);
        assert!(
            matches!(via_ip.0, Action::Block),
            "纯 IP 目标仍应命中 no-resolve 规则"
        );
    }

    #[test]
    fn no_resolve_inside_not_is_undecidable() {
        let cfg = Config {
            rules: vec![crate::config::RuleConf {
                kind: "NOT".into(),
                value: "((IP-CIDR,1.2.3.0/24))".into(),
                action: "BLOCK".into(),
                source: Some("本地".into()),
                meta: None,
                no_resolve: true,
                enabled: true,
            }],
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        for ip in ["1.2.3.4", "5.6.7.8"] {
            let hit =
                engine.decide_detail(Some("example.com"), ip.parse().unwrap(), 443, ConnKind::Tcp);
            assert!(
                !matches!(hit.0, Action::Block),
                "NOT 不能把 no-resolve 跳过的 IP 条件翻成命中（{ip}）"
            );
        }
        let outside = engine.decide_detail(None, "5.6.7.8".parse().unwrap(), 443, ConnKind::Tcp);
        assert!(
            matches!(outside.0, Action::Block),
            "无域名目标时 NOT(IP-CIDR) 外网段仍应确定命中"
        );
        let inside = engine.decide_detail(None, "1.2.3.4".parse().unwrap(), 443, ConnKind::Tcp);
        assert!(
            !matches!(inside.0, Action::Block),
            "无域名目标时 NOT(IP-CIDR) 内网段应确定未命中"
        );
    }

    /// ⑥ 常驻 parity 回归：128 条混合规则 × 512 组输入，索引路径（含 LRU）
    /// 与线性全表参照的动作、命中归因序号必须完全一致。
    #[test]
    fn index_linear_parity_generated() {
        fn check(engine: &RuleEngine) {
            let domains = [
                "h3.example.com",
                "a.s5.example.com",
                "kw9x.io",
                "r12.abc.com",
                "x.w7.example.com",
                "plain.org",
                "ads.kw1.cn",
                "h100.example.com",
            ];
            let ips = ["10.3.4.5", "10.12.0.1", "8.8.8.8", "1.2.3.4"];
            let mut checked = 0usize;
            for d in domains {
                for ip_s in ips {
                    for port in [443u16, 1003, 8080, 22] {
                        for kind in [ConnKind::Tcp, ConnKind::Udp] {
                            for (sniffed, base) in [(false, None), (true, Some("s5.example.com"))] {
                                let ip: IpAddr = ip_s.parse().unwrap();
                                let input = MatchInput {
                                    domain: Some(d),
                                    ip,
                                    port,
                                    source_port: Some(2005),
                                    kind,
                                    uid: Some(10005),
                                };
                                let indexed = engine
                                    .decide_input_attributed_with_sources(&input, sniffed, base);
                                let linear = engine.linear_first_hit(&input, sniffed, base);
                                match linear {
                                    Some((a, idx)) => {
                                        assert_eq!(
                                            indexed.0, a,
                                            "动作不一致 d={d} ip={ip_s} port={port} sniffed={sniffed}"
                                        );
                                        let id = indexed.2.expect("线性命中必须有归因");
                                        assert_eq!(
                                            id.order, idx as i64,
                                            "归因序号不一致 d={d} ip={ip_s} port={port}"
                                        );
                                    }
                                    None => assert!(
                                        indexed.2.is_none(),
                                        "线性无命中但索引产出归因 d={d} ip={ip_s}"
                                    ),
                                }
                                checked += 1;
                            }
                        }
                    }
                }
            }
            assert!(checked >= 500, "parity 输入规模不足");
        }
        let kinds = [
            "DOMAIN",
            "DOMAIN-SUFFIX",
            "DOMAIN-KEYWORD",
            "DOMAIN-REGEX",
            "DOMAIN-WILDCARD",
            "IP-CIDR",
            "GEOIP",
            "PORT",
            "DST-PORT",
            "SRC-PORT",
            "PROTOCOL",
            "UID",
        ];
        let mut rules = Vec::new();
        for i in 0..128usize {
            let kind = kinds[i % kinds.len()];
            let value = match kind {
                "DOMAIN" => format!("h{i}.example.com"),
                "DOMAIN-SUFFIX" => format!("s{i}.example.com"),
                "DOMAIN-KEYWORD" => format!("kw{i}"),
                "DOMAIN-REGEX" => format!("^r{i}\\.[a-z]+\\.com$"),
                "DOMAIN-WILDCARD" => format!("*.w{i}.example.com"),
                "IP-CIDR" => format!("10.{}.0.0/16", i),
                "GEOIP" => "CN".to_string(),
                "PORT" | "DST-PORT" => format!("{}", 1000 + i),
                "SRC-PORT" => format!("{}", 2000 + i),
                "PROTOCOL" => if i % 2 == 0 { "TCP" } else { "UDP" }.to_string(),
                "UID" => format!("{}", 10000 + i),
                _ => unreachable!(),
            };
            let action = match i % 3 {
                0 => "BLOCK",
                1 => "DIRECT",
                _ => "PROXY",
            };
            rules.push(crate::config::RuleConf {
                kind: kind.to_string(),
                value,
                action: action.to_string(),
                source: Some(format!("src{}", i % 4)),
                meta: None,
                no_resolve: i % 7 == 0,
                enabled: true,
            });
        }
        let mut cfg = Config::default();
        cfg.rules = rules.clone();
        check(&RuleEngine::from_config(&cfg));
        // 第二份去掉动态种类（UID/Script 等），让 LRU 缓存路径也参与 parity。
        let static_rules: Vec<_> = rules
            .into_iter()
            .filter(|r| r.kind != "UID" && r.kind != "PROTOCOL")
            .collect();
        cfg.rules = static_rules;
        check(&RuleEngine::from_config(&cfg));
    }

    #[test]
    fn dns_count_matches_kernel_for_condition_and_regex_edges() {
        // 第六轮审计的两个「校验通过、装入 0 条」样本，内核口径必须都是 0。
        let mut e = FilterEngine::new();
        e.load_text("||ads.example^$third-party");
        assert_eq!(
            e.lines, 0,
            "$third-party 在 DNS 层判断不了，内核必须整条跳过"
        );
        assert_eq!(e.skipped_conditional, 1);

        // $important 是内核明确支持的：不能被算作跳过，规则要进 important 集合。
        // （lines 只统计普通拦截集合，important 单独存放，所以这里不看 lines。）
        let mut e = FilterEngine::new();
        e.load_text("||ads.example^$important");
        assert_eq!(e.skipped, 0, "$important 不应被跳过");
        assert!(
            !e.important.is_empty(),
            "$important 规则必须进 important 集合"
        );

        // JVM 认 `\Q…\E`，Rust regex 拒绝。
        let mut e = FilterEngine::new();
        e.load_text(r"DOMAIN-REGEX,^ads\Q.example.com\E$");
        assert_eq!(e.lines, 0);

        // 合法 sing-box DNS 源（日常同步曾被 Kotlin 文本计数误判 0 条）。
        let mut e = FilterEngine::new();
        e.load_singbox_source(r#"{"rules":[{"domain":["ads.example"]}]}"#);
        assert_eq!(e.lines, 1);
    }

    fn rc(
        kind: &str,
        value: &str,
        action: &str,
        meta: Option<crate::hits::RuleMeta>,
    ) -> crate::config::RuleConf {
        crate::config::RuleConf {
            kind: kind.to_string(),
            value: value.to_string(),
            action: action.to_string(),
            source: meta.as_ref().map(|m| m.source_name.clone()),
            meta,
            no_resolve: false,
            enabled: true,
        }
    }

    #[test]
    fn dns_route_keyword_overlap_keeps_earliest_rule() {
        // ads -> REJECT 写在 ad -> DIRECT 前；重叠命中必须仍取序号 0。
        let mut f = FilterEngine::new();
        assert!(f.add_route_order("DOMAIN-KEYWORD", "ads", true, false, None));
        assert!(f.add_route_order("DOMAIN-KEYWORD", "ad", false, true, None));
        assert!(
            f.is_blocked("ads.example.test"),
            "更早的 REJECT 不能被后置 DIRECT 盖掉"
        );
    }

    #[test]
    fn dns_route_proxy_stops_later_suffix_reject() {
        // 精确 PROXY 在前、后缀 REJECT 在后：首条命中是 PROXY，
        // 后面的 REJECT 不能越位把域名判成 NXDOMAIN。
        let mut cfg = Config::default();
        cfg.rules = vec![
            rc("DOMAIN", "test.example.test", "PROXY", None),
            rc("DOMAIN-SUFFIX", "example.test", "REJECT", None),
        ];
        let f = build_filter(&cfg);
        assert!(!f.is_blocked("test.example.test"));
        assert_eq!(
            f.match_detail("test.example.test").decision,
            FilterDecision::Allow
        );
    }

    #[test]
    fn not_geoip_ipv6_is_undecidable_not_block() {
        let mut cfg = Config::default();
        cfg.rules = vec![rc("NOT", "((GEOIP,CN))", "REJECT", None)];
        let e = RuleEngine::from_config(&cfg);
        let a = e.decide(None, "2001:db8::1".parse().unwrap(), 443, ConnKind::Tcp);
        assert_ne!(a, Action::Block, "IPv6 无 GEOIP 数据时 NOT 不能翻成命中");
    }

    #[test]
    fn not_missing_script_is_undecidable_not_block() {
        let mut cfg = Config::default();
        cfg.rules = vec![rc("NOT", "((SCRIPT,missing_script))", "REJECT", None)];
        let e = RuleEngine::from_config(&cfg);
        let a = e.decide(
            Some("example.test"),
            "1.2.3.4".parse().unwrap(),
            443,
            ConnKind::Tcp,
        );
        assert_ne!(a, Action::Block, "脚本缺失时 NOT 不能翻成命中");
    }

    #[test]
    fn html_error_page_and_bom_counts_match_compiler() {
        // 7：HTML 错误页的 <html>/</html> 不能算域名规则；整份 0 条时上层拒绝替换。
        assert_eq!(super::count_route_rules("<html>\n</html>", false), 0);
        // 6：BOM 处理必须与正式加载共用，否则预检 0 条、运行时却能命中。
        assert_eq!(
            super::count_route_rules("\u{feff}DOMAIN,a.example,DIRECT", false),
            1
        );
        let mut f = FilterEngine::new();
        f.load_text("<html>\n</html>\n");
        assert!(!f.is_blocked("example.com"));
    }

    #[test]
    fn not_async_or_non_bool_script_is_undecidable() {
        let mut cfg = Config::default();
        cfg.rules = vec![rc("NOT", "((SCRIPT,async_false))", "REJECT", None)];
        let script: crate::script::ScriptRuleConf = serde_json::from_value(serde_json::json!({
            "name": "async_false",
            "source": "async function match(ctx) { return false; }"
        }))
        .expect("script conf");
        cfg.mitm.scripts.push(script);
        let e = RuleEngine::from_config(&cfg);
        let a = e.decide(
            Some("example.test"),
            "1.2.3.4".parse().unwrap(),
            443,
            ConnKind::Tcp,
        );
        assert_ne!(a, Action::Block, "异步脚本返回 false 不能被 NOT 翻成命中");

        cfg.rules = vec![rc("NOT", "((SCRIPT,number))", "REJECT", None)];
        cfg.mitm.scripts.clear();
        let script: crate::script::ScriptRuleConf = serde_json::from_value(serde_json::json!({
            "name": "number",
            "source": "function match(ctx) { return 0; }"
        }))
        .expect("script conf");
        cfg.mitm.scripts.push(script);
        let e = RuleEngine::from_config(&cfg);
        let a = e.decide(
            Some("example.test"),
            "1.2.3.4".parse().unwrap(),
            443,
            ConnKind::Tcp,
        );
        assert_ne!(a, Action::Block, "非布尔返回值不能被当成确定结果");
    }

    #[test]
    fn route_rule_count_rejects_invalid_protocol() {
        assert_eq!(super::count_route_rules("PROTOCOL,QUIC,DIRECT", false), 0);
        assert_eq!(super::count_route_rules("PROTOCOL,UDP,DIRECT", false), 1);
        assert_eq!(
            super::count_route_rules("DOMAIN,a.example,DIRECT", false),
            1
        );
    }

    #[test]
    fn leading_dot_is_suffix_not_exact() {
        let mut f = FilterEngine::new();
        f.load_text(".example.org\n");
        assert!(f.is_blocked("example.org"), "前导点应覆盖父域");
        assert!(f.is_blocked("ads.example.org"), "前导点应覆盖一级子域");
        assert!(f.is_blocked("a.b.example.org"), "前导点应覆盖多级子域");
        assert!(!f.is_blocked("notexample.org"), "不能扩大成字符串后缀匹配");
    }

    #[test]
    fn dns_text_accepts_clash_payload_and_bare_wildcards() {
        let mut f = FilterEngine::new();
        f.load_text(
            "payload:\n- 'DOMAIN-SUFFIX,ads.example'\n- '*.track.example'\n- '+.plus.example'\n- 'bare.example'\n",
        );
        assert!(f.is_blocked("ads.example"), "Clash payload 列表项应生效");
        assert!(f.is_blocked("x.track.example"), "裸 * 通配应走后缀语义");
        assert!(f.is_blocked("x.plus.example"), "裸 + 通配应走后缀语义");
        assert!(f.is_blocked("bare.example"), "Clash 裸域名仍按精确匹配");
        assert!(!f.is_blocked("x.bare.example"), "裸域名不能扩成后缀");
    }

    #[test]
    fn hosts_line_blocks_every_domain_before_comment() {
        let mut f = FilterEngine::new();
        f.load_text("0.0.0.0 a.example.org b.example.org # trailing comment\n");
        assert!(f.is_blocked("a.example.org"));
        assert!(f.is_blocked("b.example.org"));
        assert_eq!(f.lines, 2, "一行两个域名应计两条");
    }

    #[test]
    fn conditional_exception_is_skipped_not_widened() {
        let mut f = FilterEngine::new();
        f.load_text("||ads.example^\n@@||ads.example^$third-party\n");
        assert!(
            f.is_blocked("ads.example"),
            "DNS 无法判断 $third-party，不能把例外扩成整域放行"
        );
        assert_eq!(f.skipped_conditional, 1);
        let mut g = FilterEngine::new();
        g.load_text("||ads.example^\n@@||ads.example^\n");
        assert!(!g.is_blocked("ads.example"), "无条件例外仍按原语义放行");
    }

    #[test]
    fn forced_block_ignores_in_table_allow_and_skips_ip() {
        let mut f = FilterEngine::new();
        f.add_line_with("DOMAIN-SUFFIX,ads.example,DIRECT", true);
        f.add_line_with("IP-CIDR,1.2.3.0/24,DIRECT", true);
        f.add_line_with("DOMAIN-SUFFIX,block.example,REJECT", true);
        assert!(
            f.is_blocked("ads.example"),
            "整表 REJECT 不能保留表内 DIRECT"
        );
        assert!(f.is_blocked("sub.block.example"));
        assert_eq!(f.lines, 2, "IP 行由分流引用执行，DNS 层不计入");
        assert_eq!(f.skipped, 1);
    }

    #[test]
    fn domain_test_target_placeholder_does_not_match_cidr() {
        let mut cfg = Config::default();
        cfg.rules = vec![rc("IP-CIDR", "0.0.0.0/0", "REJECT", None)];
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: Some("ads.example"),
            ip: "0.0.0.0".parse().unwrap(),
            port: 0,
            source_port: None,
            kind: ConnKind::Tcp,
            uid: None,
        };
        assert_ne!(
            engine.decide_input(&input).0,
            Action::Block,
            "0.0.0.0 只是测试占位，不能参与 IP-CIDR 匹配"
        );
        assert!(engine.has_ip_rules());
    }

    #[test]
    fn explicit_allow_requires_confirmed_decision() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            crate::config::RuleConf {
                kind: "PROTOCOL".into(),
                value: "TCP".into(),
                action: "DIRECT".into(),
                source: None,
                meta: None,
                no_resolve: false,
                enabled: true,
            },
            crate::config::RuleConf {
                kind: "DOMAIN-SUFFIX".into(),
                value: "safe.example".into(),
                action: "DIRECT".into(),
                source: Some("本地规则".into()),
                meta: Some(crate::hits::RuleMeta {
                    section: "local".into(),
                    key: "safe".into(),
                    rule_id: "local-safe".into(),
                    source_type: "route".into(),
                    source_id: "__local_rules__".into(),
                    source_name: "本地规则".into(),
                    order: 1,
                }),
                no_resolve: false,
                enabled: true,
            },
        ];
        let f = build_filter(&cfg);
        assert!(
            !f.is_explicit_allow("safe.example"),
            "前面仍有端口条件待判定时，不能提前确认本地 DIRECT 白名单"
        );
    }

    #[test]
    fn dns_ip_rule_is_deferred_behind_later_domain_block() {
        let mut cfg = Config::default();
        cfg.mode = "rule".into();
        cfg.rules = vec![
            rc("IP-CIDR", "10.0.0.0/8", "DIRECT", None),
            rc("DOMAIN-SUFFIX", "blocked.example", "REJECT", None),
        ];
        let f = build_filter(&cfg);
        assert!(
            f.is_blocked("blocked.example"),
            "连接层延后的 IP 规则不能在 DNS 层抢在域名 REJECT 前占位"
        );
    }

    #[test]
    fn dns_pre_matching_block_sorts_before_normal_direct() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            rc("DOMAIN-SUFFIX", "ads.example.test", "DIRECT", None),
            rc(
                "DOMAIN-SUFFIX",
                "ads.example.test",
                "BLOCK,pre-matching",
                None,
            ),
        ];
        let f = build_filter(&cfg);
        assert!(
            f.is_blocked("ads.example.test"),
            "pre-matching 拦截必须先于普通直连"
        );
        assert_eq!(
            f.match_detail("ads.example.test").decision,
            FilterDecision::Important
        );
    }

    #[test]
    fn dns_local_exact_direct_skips_ad_sets() {
        let mut meta = crate::hits::RuleMeta::config_fallback("route", "local-direct", 1);
        meta.source_id = "__local_rules__".into();
        meta.source_name = "本地规则".into();
        let mut cfg = Config::default();
        cfg.rules = vec![rc("DOMAIN", "direct.example.test", "DIRECT", Some(meta))];
        let mut f = build_filter(&cfg);
        f.load_text("||direct.example.test^");
        assert!(
            !f.is_blocked("direct.example.test"),
            "本地精确 DIRECT 必须豁免 DNS 广告表"
        );
        assert_eq!(
            f.match_detail("direct.example.test").decision,
            FilterDecision::Allow
        );
        assert!(
            f.is_explicit_allow("direct.example.test"),
            "CNAME / Host 别名路径必须复用本地 DIRECT 的显式放行"
        );
    }

    #[test]
    fn dns_allow_keyword_and_regex_are_whitelists() {
        let mut f = FilterEngine::new();
        f.load_text("DOMAIN-KEYWORD,ads,REJECT");
        f.load_text("DOMAIN-KEYWORD,ads.example,DIRECT");
        assert!(
            !f.is_blocked("ads.example.test"),
            "关键词 DIRECT 必须能解除拦截"
        );
        assert!(f.is_blocked("ads.other.test"), "其它命中仍应拦截");

        let mut g = FilterEngine::new();
        g.load_text("DOMAIN-SUFFIX,ads.example.test,REJECT");
        g.load_text(r"DOMAIN-REGEX,^ads\.example\.test$,DIRECT");
        assert!(
            !g.is_blocked("ads.example.test"),
            "正则 DIRECT 必须能解除拦截"
        );

        let mut h = FilterEngine::new();
        h.load_text("DOMAIN-SUFFIX,ads.example.test,REJECT");
        h.load_text("DOMAIN-WILDCARD,*.example.test,DIRECT");
        assert!(
            !h.is_blocked("ads.example.test"),
            "通配 DIRECT 必须能解除拦截"
        );
    }

    #[test]
    fn dns_pure_domain_and_not_logic_is_evaluated() {
        let mut f = FilterEngine::new();
        assert!(f.add_route_order(
            "AND",
            "((DOMAIN-SUFFIX,blocked.test),(NOT,((DOMAIN,ok.blocked.test))))",
            true,
            false,
            None,
        ));
        assert!(f.is_blocked("x.blocked.test"));
        assert!(
            !f.is_blocked("ok.blocked.test"),
            "NOT 子项必须参与 DNS 求值"
        );

        let mut g = FilterEngine::new();
        assert!(
            !g.add_route_order(
                "AND",
                "((DOMAIN,example.test),(PORT,443))",
                true,
                false,
                None
            ),
            "含端口条件的逻辑树 DNS 无法判断，必须整条跳过"
        );
        assert!(!g.is_blocked("example.test"));
    }

    #[test]
    fn dns_suffix_value_with_trailing_root_dot_matches() {
        let mut f = FilterEngine::new();
        assert!(f.add_route_order("DOMAIN-SUFFIX", "ads.example.test.", true, false, None));
        assert!(f.is_blocked("ads.example.test"));
        assert!(f.is_blocked("x.ads.example.test"));
    }

    #[test]
    fn dns_meta_keeps_exact_and_suffix_sources_apart() {
        let mut exact = crate::hits::RuleIdentity::config_fallback("dns", "exact", 1);
        exact.source_name = Arc::from("精确来源");
        let mut suffix = crate::hits::RuleIdentity::config_fallback("dns", "suffix", 2);
        suffix.source_name = Arc::from("后缀来源");
        let mut f = FilterEngine::new();
        f.block_exact("example.test", exact);
        f.block_suffix("example.test", suffix);
        assert_eq!(
            f.match_detail("example.test").meta.source_name.as_ref(),
            "精确来源"
        );
        assert_eq!(
            f.match_detail("a.example.test").meta.source_name.as_ref(),
            "后缀来源"
        );
    }

    #[test]
    fn geoip_inside_logic_still_requests_database() {
        let tree = RuleKind::Logic(
            LogicOp::And,
            vec![LogicTerm {
                kind: RuleKind::GeoIp("CN".into()),
                value: "CN".into(),
            }],
        );
        assert!(kind_has_geoip(&tree, false));
        assert!(!kind_has_geoip(&tree, true));
    }

    #[test]
    fn nested_ip_condition_honors_no_resolve() {
        let mut cfg = Config::default();
        let mut rule = rc(
            "AND",
            "((DOMAIN,example.test),(IP-CIDR,10.0.0.0/8))",
            "BLOCK",
            None,
        );
        rule.no_resolve = true;
        cfg.rules = vec![rule];
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: Some("example.test"),
            ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
            port: 443,
            source_port: None,
            kind: ConnKind::Tcp,
            uid: None,
        };
        let dom = Some("example.test".to_string());
        assert!(
            !engine.rule_matches(0, &input, &dom, &dom, false, Some("example.test")),
            "AND 内 IP 条件也必须遵守 no-resolve"
        );
        assert!(
            engine.rule_matches(0, &input, &dom, &dom, false, None),
            "没有域名目标时 IP 条件仍应正常匹配"
        );
    }

    #[test]
    fn disabled_uid_rule_is_not_compiled() {
        let cfg = Config {
            rules: vec![
                crate::config::RuleConf {
                    kind: "UID".into(),
                    value: "10100".into(),
                    action: "BLOCK".into(),
                    source: None,
                    meta: None,
                    no_resolve: false,
                    enabled: false,
                },
                rc("MATCH", "", "DIRECT", None),
            ],
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        let input = MatchInput {
            domain: Some("example.com"),
            ip: "1.2.3.4".parse().unwrap(),
            port: 443,
            source_port: None,
            kind: ConnKind::Tcp,
            uid: Some(10100),
        };
        assert_eq!(engine.decide_input(&input).0, Action::Direct);
    }

    #[test]
    fn protocol_rule_occupies_dns_order_before_later_domain_block() {
        let cfg = Config {
            rules: vec![
                rc("PROTOCOL", "TCP", "DIRECT", None),
                rc("DOMAIN-SUFFIX", "blocked.example", "REJECT", None),
            ],
            ..Config::default()
        };
        let filter = build_filter(&cfg);
        assert!(
            !filter.is_blocked("blocked.example"),
            "PROTOCOL 规则在连接层可能先命中，DNS 不能越过它直接拦截"
        );
    }

    #[test]
    fn dns_only_skips_opaque_port_rule_and_keeps_later_domain_block() {
        let cfg = Config {
            mode: "dns_only".into(),
            rules: vec![
                rc("PORT", "443", "DIRECT", None),
                rc("DOMAIN-SUFFIX", "blocked.example", "REJECT", None),
            ],
            ..Config::default()
        };
        let filter = build_filter(&cfg);
        assert!(
            filter.is_blocked("blocked.example"),
            "仅 DNS 模式应忽略连接层端口规则，后面的域名拦截必须执行"
        );
    }

    #[test]
    fn invalid_port_does_not_occupy_dns_order() {
        let cfg = Config {
            rules: vec![
                rc("PORT", "70000", "DIRECT", None),
                rc("DOMAIN-SUFFIX", "blocked.example", "REJECT", None),
            ],
            ..Config::default()
        };
        let filter = build_filter(&cfg);
        assert!(
            filter.is_blocked("blocked.example"),
            "编译失败的端口规则不能挡住后面的合法域名拦截"
        );
    }

    #[test]
    fn disabled_script_is_not_available_to_script_rule() {
        let cfg = Config {
            mitm: crate::mitm::MitmConfig {
                scripts: vec![crate::script::ScriptRuleConf {
                    name: "disabled".into(),
                    phase: "request".into(),
                    pattern: ".*".into(),
                    source: "function match(){return true}".into(),
                    enable: false,
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Config::default()
        };
        let engine = RuleEngine::from_config(&cfg);
        assert!(engine.rule_scripts.is_empty());
    }
}
