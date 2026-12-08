//! 分流规则集直读：内核按壳层下发的本地文件路径自行解析。
//!
//! 3.9.3 之前由 Kotlin 展开成十万级 `RuleItem` 再序列化成 JSON 下发，
//! 十万条量级单次应用约 3 秒。现在壳层只下发「文件路径 + 类型 + 策略」，
//! 由本模块在 `from_config` 时展开，代价只有读文件与按行扫描。
//!
//! 解析口径与壳层 `RuleSetExpander` 完全一致（同一份测试语料两边都跑）：
//! - Surge/Loon 文本：`TYPE,value[,policy][,no-resolve]`，值可含逗号（正则量词）。
//! - Clash `payload:`：`- 'DOMAIN-SUFFIX,x'`、`+.x`、`*.x`、裸域名、行内 `['a','b']`。
//! - DOMAIN-SET：纯域名列表。
//! - sing-box source JSON：`{"rules":[{"domain":[],"domain_suffix":[],...}]}`；
//!   含 `ip_cidr`/`port`/`invert` 等非域名条件时整条跳过（AND 语义，避免误杀）。
//! - `.srs` 二进制不解析，直接跳过并记一条日志。

use crate::config::RuleConf;
use crate::hits::RuleMeta;

/// 参与连接级匹配的规则类型；与壳层 `RuleSetExpander.LIST_TYPES` 对齐。
/// `URL-REGEX` / `USER-AGENT` 不在此列：它们由壳层下沉到 MITM 分区。
const LIST_TYPES: [&str; 14] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "PORT",
    "DST-PORT",
    "DEST-PORT",
    "SRC-PORT",
    "PROTOCOL",
    // 壳层把外部规则集里的包名规则先展开成 UID；内核按 UID 规则直接匹配。
    "UID",
];

const POLICIES: [&str; 7] = [
    "REJECT",
    "REJECT-DROP",
    "REJECT-TINYGIF",
    "REJECT-NO-DROP",
    "BLOCK",
    "DIRECT",
    "PROXY",
];

const TRAILING_OPTIONS: [&str; 6] = [
    "no-resolve",
    "no-drop",
    "pre-matching",
    "force-remote-dns",
    "dns-failed",
    "extended-matching",
];

/// 单次直读结果，供 `from_config` 打日志与统计。
#[derive(Clone)]
pub struct LoadReport {
    pub rules: Vec<RuleConf>,
    pub format: &'static str,
    pub skipped: usize,
}

pub(crate) struct Line {
    pub(crate) kind: String,
    pub(crate) value: String,
    pub(crate) action: String,
    pub(crate) no_resolve: bool,
    pub(crate) pre_match: bool,
    pub(crate) extended_match: bool,
}

fn is_policy(token: &str) -> bool {
    let t = token.trim().to_ascii_uppercase();
    POLICIES.contains(&t.as_str()) || t.starts_with("REJECT-")
}

fn is_trailing(token: &str) -> bool {
    TRAILING_OPTIONS.contains(&token.trim().to_ascii_lowercase().as_str())
}

pub(crate) fn unquote(text: &str) -> String {
    text.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
}

/// 与壳层 `RuleLineParser.split` 同口径：先从右侧剥掉已知修饰符，再定位策略段。
/// 这样 `DOMAIN-REGEX,^ad{1,3}$,REJECT,extended-matching` 里正则自身的逗号
/// 不会被当成字段分隔符，REJECT 也不会被拼进正则值。
pub(crate) fn split_line(raw: &str, require_action: bool) -> Option<Line> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() < 2 {
        return None;
    }
    let kind = parts[0].trim().to_ascii_uppercase();
    if kind.is_empty() {
        return None;
    }
    // 尾随修饰符先从右侧剥离；策略位只在剩余字段里找。
    let mut end = parts.len();
    let mut trailing: Vec<String> = Vec::new();
    while end > 2 && is_trailing(parts[end - 1]) {
        trailing.insert(0, parts[end - 1].trim().to_string());
        end -= 1;
    }
    let flag = |name: &str| trailing.iter().any(|t| t.eq_ignore_ascii_case(name));
    if end < 2 {
        return None;
    }
    if end == 2 {
        if require_action {
            return None;
        }
        let value = unquote(parts[1]);
        return if value.is_empty() {
            None
        } else {
            Some(Line {
                kind,
                value,
                action: String::new(),
                no_resolve: flag("no-resolve"),
                pre_match: flag("pre-matching"),
                extended_match: flag("extended-matching"),
            })
        };
    }
    let action_idx = if is_policy(parts[end - 1]) {
        Some(end - 1)
    } else if is_policy(parts[2]) {
        Some(2)
    } else if require_action {
        // 保持旧语义：末段当作策略位，交给上层判 unsupported。
        Some(end - 1)
    } else {
        None
    };
    let Some(idx) = action_idx else {
        let value = unquote(&parts[1..end].join(","));
        return if value.is_empty() {
            None
        } else {
            Some(Line {
                kind,
                value,
                action: String::new(),
                no_resolve: flag("no-resolve"),
                pre_match: flag("pre-matching"),
                extended_match: flag("extended-matching"),
            })
        };
    };
    if idx < 1 {
        return None;
    }
    let value = unquote(&parts[1..idx].join(","));
    if value.is_empty() {
        return None;
    }
    // 策略后的字段与前面剥出的修饰符一起参与判定。
    for p in &parts[idx + 1..end] {
        let p = p.trim();
        if !p.is_empty() {
            trailing.push(p.to_string());
        }
    }
    Some(Line {
        kind,
        value,
        action: parts[idx].trim().to_string(),
        no_resolve: trailing
            .iter()
            .any(|t| t.eq_ignore_ascii_case("no-resolve")),
        pre_match: trailing
            .iter()
            .any(|t| t.eq_ignore_ascii_case("pre-matching")),
        extended_match: trailing
            .iter()
            .any(|t| t.eq_ignore_ascii_case("extended-matching")),
    })
}

/// 解析 Clash 行内列表：`payload: ['DOMAIN,a', 'DOMAIN,b']`。
/// 返回 `None` 表示这行不是行内列表；返回 `Some([])` 表示列表为空。
/// 调用方必须逐项再解析，绝不能把原行重新交给自身，否则 `[DOMAIN,a]`
/// 这种没有引号分隔符的写法会无限递归并让内核退出。
pub(crate) fn inline_list_entries(line: &str) -> Option<Vec<String>> {
    let mut text = line.trim();
    // Clash 简写：`payload: ['DOMAIN,a', 'DOMAIN,b']`。前缀必须在找括号前
    // 剥掉，否则首项会带上 `payload: [`、末项带上 `]`，看似解析成功却全是坏条目。
    if let Some(head) = text.get(..8) {
        if head.eq_ignore_ascii_case("payload:") {
            text = text[8..].trim();
        }
    }
    if text.is_empty() {
        return Some(Vec::new());
    }
    let has_bracket = text.starts_with('[') && text.ends_with(']');
    let quoted_sep = text.contains("', '") || text.contains("\", \"");
    if !has_bracket && !quoted_sep {
        return None;
    }
    let body = if has_bracket {
        &text[1..text.len() - 1]
    } else {
        text
    };
    // `[Rule]`、`[Host]` 是段名，不是列表；只有含逗号/引号的方括号
    // 才按行内列表继续拆，避免把段名当成一条规则。
    if has_bracket && !body.contains(',') && !body.contains('\'') && !body.contains('"') {
        return None;
    }
    // 方括号里没有引号时，逗号是规则自身的字段分隔符（`[DOMAIN,a]`），
    // 不是列表分隔符；整段按单条规则处理，绝不能拆成 `DOMAIN` 和 `a`。
    let quoted = body.contains('\'') || body.contains('"');
    if has_bracket && !quoted && !quoted_sep {
        return Some(vec![body.trim().to_string()]);
    }
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            current.push(ch);
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            ',' => {
                entries.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if quote.is_some() {
        return None;
    }
    entries.push(current.trim().to_string());
    Some(
        entries
            .into_iter()
            .map(|e| {
                e.trim()
                    .trim_matches('\'')
                    .trim_matches('"')
                    .trim()
                    .to_string()
            })
            .filter(|e| !e.is_empty())
            .collect(),
    )
}

/// 兼容旧调用：不是行内列表时按单条原行处理。
pub(crate) fn split_inline_list(line: &str) -> Vec<String> {
    inline_list_entries(line).unwrap_or_else(|| vec![line.trim().to_string()])
}

/// `.srs` 或其它二进制内容：控制字符占比过高即判定二进制，避免把中文注释误判。
fn looks_binary(text: &str) -> bool {
    if text.starts_with("SRS") {
        return true;
    }
    let sample: String = text.chars().take(2048).collect();
    if sample.is_empty() {
        return false;
    }
    let mut bad = 0usize;
    let mut total = 0usize;
    for c in sample.chars() {
        total += 1;
        let code = c as u32;
        if (code < 0x20 && c != '\n' && c != '\r' && c != '\t') || code == 0x7f {
            bad += 1;
        }
    }
    bad > 8 && bad * 10 > total
}

fn meta_for(
    base: Option<&RuleMeta>,
    kind: &str,
    value: &str,
    action: &str,
    order: i64,
) -> RuleMeta {
    let mut m = base
        .cloned()
        .unwrap_or_else(|| RuleMeta::config_fallback("route", "", order));
    m.section = "route".to_string();
    m.key = format!("{kind}|{value}|{action}");
    if m.source_type.is_empty() {
        m.source_type = "route".to_string();
    }
    if m.source_id.is_empty() {
        m.source_id = "config".to_string();
    }
    if m.source_name.is_empty() {
        m.source_name = "当前配置".to_string();
    }
    m.order = order;
    // rule id 在壳层由 sha256(source|section|key)[..12] 生成；内核侧用 key 本身
    // 作为稳定标识，重载前后一致即可，不参与匹配。
    if m.rule_id.is_empty() {
        m.rule_id = m.key.clone();
    }
    m
}

/// 规则集/编译入口共用的域名格式校验。
/// 允许下划线（`_dnslink` 等实际存在的 DNS 名），但拒绝 `/`、`<`、`>`、
/// 空格等 HTML/错误页字符；通配符只允许出现在标签位置。
pub(crate) fn valid_domain_value(kind: &str, value: &str) -> bool {
    let mut v = value.trim().trim_matches('.').trim_end_matches('.');
    if v.is_empty() || v.len() > 253 {
        return false;
    }
    if kind == "DOMAIN-WILDCARD" {
        v = v.strip_prefix("*.").unwrap_or(v);
        if v.is_empty() {
            return false;
        }
    }
    for label in v.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        for b in label.bytes() {
            let wildcard = kind == "DOMAIN-WILDCARD" && b == b'*';
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || wildcard) {
                return false;
            }
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}

struct Builder<'a> {
    action: String,
    source: Option<String>,
    base_meta: Option<&'a RuleMeta>,
    /// 壳层给规则集行分配的排序槽位；展开条目按 `slot * 1_000_000 + i` 单调递增，
    /// 既保持与相邻手写规则的相对顺序，又不会和别的来源的 order 撞车。
    slot: i64,
    out: Vec<RuleConf>,
    seq: i64,
    skipped: usize,
}

impl<'a> Builder<'a> {
    fn new(
        action: &str,
        source: Option<String>,
        base_meta: Option<&'a RuleMeta>,
        slot: i64,
    ) -> Self {
        Self {
            action: action.to_string(),
            source,
            base_meta,
            slot,
            out: Vec::new(),
            seq: 0,
            skipped: 0,
        }
    }

    fn push(&mut self, kind: &str, value: &str, no_resolve: bool) {
        self.push_opts(kind, value, no_resolve, false, false)
    }

    fn push_opts(
        &mut self,
        kind: &str,
        value: &str,
        no_resolve: bool,
        pre_match: bool,
        extended_match: bool,
    ) {
        if !LIST_TYPES.contains(&kind) || value.is_empty() {
            self.skipped += 1;
            return;
        }
        // 裸域名分支（HTML 错误页 `<html>`/`</html>`、订阅 404 页面）会
        // 被当成 DOMAIN 规则混进来。这里与内核编译入口共用域名格式校验，
        // 不合法直接跳过；整份文件只剩这类行时，外层可用条数为 0 拒绝替换。
        if matches!(kind, "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-WILDCARD")
            && !valid_domain_value(kind, value)
        {
            self.skipped += 1;
            return;
        }
        let order = self.slot.saturating_mul(1_000_000).saturating_add(self.seq);
        self.seq += 1;
        // 展开规则集时不能丢逐条修饰符：pre-matching 被丢掉后，原本优先的
        // REJECT 会退化成普通规则，被前面的 DIRECT 挡住。
        let action = if pre_match || extended_match {
            let mut action = self.action.clone();
            if pre_match {
                action.push_str(",pre-matching");
            }
            if extended_match {
                action.push_str(",extended-matching");
            }
            action
        } else {
            self.action.clone()
        };
        self.out.push(RuleConf {
            kind: kind.to_string(),
            value: value.to_string(),
            action: action.clone(),
            source: self.source.clone(),
            meta: Some(meta_for(self.base_meta, kind, value, &action, order)),
            no_resolve,
            enabled: true,
        });
    }
}

fn parse_domain_list(content: &str, b: &mut Builder) {
    for raw in content.lines() {
        let line = unquote(raw);
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with(';')
        {
            continue;
        }
        if line.chars().any(|c| c.is_whitespace()) {
            b.skipped += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("*.") {
            b.push("DOMAIN-WILDCARD", &format!("*.{rest}"), false);
        } else if let Some(rest) = line.strip_prefix('.') {
            b.push("DOMAIN-SUFFIX", rest, false);
        } else {
            b.push("DOMAIN", &line, false);
        }
    }
}

/// 把一份规则文本按内核同一口径展开（不落盘、不带来源），供 JNI 预检条数。
pub fn parse_text_rules(content: &str, domain_set: bool) -> Vec<RuleConf> {
    // 预检、计数和正式加载共用同一份 BOM 处理：旧实现 load() 会剥 BOM，
    // 但 count_route_rules/parse_text_rules 不剥，带 BOM 的合法规则会被
    // 预检算成 0 条并拒绝。
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut b = Builder::new("PROXY", None, None, 0);
    if content.trim_start().starts_with('{') {
        if parse_singbox(content, &mut b).is_none() {
            b.skipped += 1;
        }
    } else if domain_set {
        parse_domain_list(content, &mut b);
    } else {
        parse_text(content, &mut b);
    }
    b.out
}

fn parse_text(content: &str, b: &mut Builder) {
    for raw in content.lines() {
        let mut line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with(';')
        {
            continue;
        }
        // `payload:` 单独一行，或 Clash 简写的 `payload: ['DOMAIN,a', ...]`。
        // 必须走 get()：规则行可能是中文注释/非 ASCII，`line[..8]` 在字节 8
        // 落在多字节字符中间会 panic，整个规则集加载失败。
        if let Some(head) = line.get(..8) {
            if head.eq_ignore_ascii_case("payload:") {
                line = line[8..].trim();
                if line.is_empty() {
                    continue;
                }
            }
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim();
        }
        // 行内列表必须由共用解析器一次性拆开再逐项解析。`[DOMAIN,a]`
        // 没有 `', '` 分隔符，旧实现会把整行原样返回，调用方再解析时
        // 无限递归，最终内核栈溢出退出。
        let entries = match inline_list_entries(line) {
            Some(v) => v,
            None if line.starts_with('[') || line.ends_with(']') => {
                b.skipped += 1;
                continue;
            }
            None => vec![line.to_string()],
        };
        for entry in entries {
            let e = unquote(&entry);
            if e.is_empty() {
                b.skipped += 1;
                continue;
            }
            if let Some(rest) = e.strip_prefix("+.") {
                if rest.is_empty() || rest.chars().any(|c| c.is_whitespace()) {
                    b.skipped += 1;
                } else {
                    b.push("DOMAIN-SUFFIX", rest, false);
                }
                continue;
            }
            if e.starts_with("*.") {
                if e.chars().any(|c| c.is_whitespace()) {
                    b.skipped += 1;
                } else {
                    b.push("DOMAIN-WILDCARD", &e, false);
                }
                continue;
            }
            if !e.contains(',') {
                if e.chars().any(|c| c.is_whitespace()) {
                    b.skipped += 1;
                } else if e.len() > 1 && e.starts_with('.') {
                    // 4.0.6：Loon/域名集的前导点后缀写法 `.example.com`（= 后缀匹配），
                    // 不能当 Clash 裸域名精确匹配——带前导点的 DOMAIN 永远匹配不上
                    // xxx.example.com，会让整张直连表（11 万域名）静默失效、全走 FINAL。
                    // 与 parse_domain_list 同口径：去前导点按 DOMAIN-SUFFIX。
                    b.push("DOMAIN-SUFFIX", e.trim_start_matches('.'), false);
                } else {
                    // Clash 裸域名（无前导点）按精确匹配处理。
                    b.push("DOMAIN", &e, false);
                }
                continue;
            }
            match split_line(&e, false) {
                Some(l) => b.push_opts(
                    &l.kind,
                    &l.value,
                    l.no_resolve,
                    l.pre_match,
                    l.extended_match,
                ),
                None => b.skipped += 1,
            }
        }
    }
}

fn parse_singbox(content: &str, b: &mut Builder) -> Option<&'static str> {
    let v: serde_json::Value = serde_json::from_str(content).ok()?;
    let rules = v.get("rules")?.as_array()?;
    let supported = ["domain", "domain_suffix", "domain_keyword", "domain_regex"];
    for rule in rules {
        let Some(obj) = rule.as_object() else {
            b.skipped += 1;
            continue;
        };
        // sing-box 条件之间是 AND：有非域名条件就整条跳过，绝不只留域名条件误杀。
        if obj.keys().any(|k| !supported.contains(&k.as_str())) {
            b.skipped += 1;
            continue;
        }
        let before = b.out.len();
        for key in supported {
            let Some(arr) = obj.get(key).and_then(|a| a.as_array()) else {
                continue;
            };
            let kind = match key {
                "domain" => "DOMAIN",
                "domain_suffix" => "DOMAIN-SUFFIX",
                "domain_keyword" => "DOMAIN-KEYWORD",
                _ => "DOMAIN-REGEX",
            };
            for item in arr {
                if let Some(val) = item.as_str() {
                    let val = val.trim();
                    if !val.is_empty() {
                        b.push(kind, val, false);
                    }
                }
            }
        }
        if b.out.len() == before {
            b.skipped += 1;
        }
    }
    Some("sing-box-json")
}

/// 读文件并展开成可下发的规则行（带进程内缓存）。
///
/// 分流引擎（`RuleEngine::from_config`）和 DNS 过滤器（`build_filter` 的 REJECT
/// 引用行）读的是同一份规则集文件。缓存让「只解析一次」成立，避免为了补 DNS
/// 拦截把十万条规则再扫一遍、把启动时间翻倍。
pub fn load_shared(
    path: &str,
    domain_set: bool,
    action: &str,
    source: Option<String>,
    base_meta: Option<&RuleMeta>,
    slot: i64,
    no_resolve: bool,
) -> LoadReport {
    // 缓存键必须直接绑定已读到的正文：等长原地修改且保留 mtime 时，
    // 仅靠 stat 会命中旧条目。这里读一次文件算 SHA-256，未命中再用同一份
    // 字节解析，避免为了指纹多读一遍十万行规则集。
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            crate::logging::warn(
                "rule",
                format!(
                    "规则集直读失败 {}：{}（该规则集本次不生效）",
                    file_name(path),
                    e
                ),
            );
            return LoadReport {
                rules: Vec::new(),
                format: "missing",
                skipped: 1,
            };
        }
    };
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(&bytes));
    // 缓存键必须绑定来源身份（source_id/类型），否则同一份文件换绑来源后
    // 会命中旧条目、把旧 source_id 带回给规则诊断。
    let key = format!(
        "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
        path,
        digest,
        domain_set as u8,
        action,
        source.as_deref().unwrap_or(""),
        slot,
        no_resolve as u8,
        base_meta
            .map(|m| format!("{}:{}", m.source_name, m.order))
            .unwrap_or_default(),
        base_meta.map(|m| m.source_id.as_str()).unwrap_or(""),
        base_meta.map(|m| m.source_type.as_str()).unwrap_or("")
    );
    if let Ok(cache) = cache().lock() {
        if let Some(hit) = cache.get(&key) {
            // 命中缓存也按本次调用重新绑定来源身份与排序槽位：
            // 规则内容来自缓存，来源归属永远以当前加载参数为准。
            return rebind(hit.clone(), action, source, base_meta, slot);
        }
    }
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            crate::logging::warn(
                "rule",
                format!(
                    "规则集直读失败 {}：{}（该规则集本次不生效）",
                    file_name(path),
                    e
                ),
            );
            return LoadReport {
                rules: Vec::new(),
                format: "missing",
                skipped: 1,
            };
        }
    };
    let report = load_text(
        path, &text, domain_set, action, source, base_meta, slot, no_resolve,
    );
    if report.format == "missing" {
        // 读取失败（权限/文件暂不可读）不写缓存：恢复可读后必须能重新加载，
        // 不能一直返回 0 条。
        return report;
    }
    if let Ok(mut cache) = cache().lock() {
        // 一次热重载会读 10 个规则集，两次相邻重载（保存/回滚）解析的是同一批文件。
        // 旧实现容量 8 且按插入顺序淘汰，10 个规则集会互相挤出，第二次全部重读重解析。
        // 规则集数量有限，留 64 条足以覆盖多套配置并存。
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(key, report.clone());
    }
    report
}

/// 缓存重绑只替换引用动作，逐条 `pre-matching` / `extended-matching` 必须保留。
/// 这些修饰符是展开阶段写进 action 的，直接覆盖成裸动作会让热重载后的优先级
/// 与首次加载不一致。
fn preserve_action_modifiers(base: &str, expanded: &str) -> String {
    let mut action = base.to_string();
    for token in expanded.split(',').skip(1) {
        let token = token.trim();
        if !token.eq_ignore_ascii_case("pre-matching")
            && !token.eq_ignore_ascii_case("extended-matching")
        {
            continue;
        }
        if !action
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case(token))
        {
            action.push(',');
            action.push_str(token);
        }
    }
    action
}

/// 把缓存命中的解析结果重新绑定到本次调用的来源身份。
fn rebind(
    mut report: LoadReport,
    action: &str,
    source: Option<String>,
    base_meta: Option<&RuleMeta>,
    slot: i64,
) -> LoadReport {
    for (i, rule) in report.rules.iter_mut().enumerate() {
        let order = slot.saturating_mul(1_000_000).saturating_add(i as i64);
        let rebound_action = preserve_action_modifiers(action, &rule.action);
        rule.action = rebound_action.clone();
        rule.source = source.clone();
        rule.meta = Some(meta_for(
            base_meta,
            &rule.kind,
            &rule.value,
            &rebound_action,
            order,
        ));
    }
    report
}

static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, LoadReport>>> =
    std::sync::OnceLock::new();

fn cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, LoadReport>> {
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 读文件并展开成可下发的规则行。
pub fn load(
    path: &str,
    domain_set: bool,
    action: &str,
    source: Option<String>,
    base_meta: Option<&RuleMeta>,
    slot: i64,
    no_resolve: bool,
) -> LoadReport {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            crate::logging::warn(
                "rule",
                format!(
                    "规则集直读失败 {}：{}（该规则集本次不生效）",
                    file_name(path),
                    e
                ),
            );
            return LoadReport {
                rules: Vec::new(),
                format: "missing",
                skipped: 1,
            };
        }
    };
    load_text(
        path, &text, domain_set, action, source, base_meta, slot, no_resolve,
    )
}

fn load_text(
    path: &str,
    text: &str,
    domain_set: bool,
    action: &str,
    source: Option<String>,
    base_meta: Option<&RuleMeta>,
    slot: i64,
    no_resolve: bool,
) -> LoadReport {
    let text = text.to_string();
    // UTF-8 BOM 会让首行（可能是 `# NAME` 或第一条规则）识别不到，读入即去掉。
    let text = text
        .strip_prefix('\u{feff}')
        .map(|t| t.to_string())
        .unwrap_or(text);
    if text.trim().is_empty() {
        return LoadReport {
            rules: Vec::new(),
            format: "empty",
            skipped: 1,
        };
    }
    if looks_binary(&text) {
        crate::logging::warn(
            "rule",
            format!("规则集 {} 是二进制格式，端上不解析", file_name(path)),
        );
        return LoadReport {
            rules: Vec::new(),
            format: "binary",
            skipped: 1,
        };
    }
    let mut b = Builder::new(action, source, base_meta, slot);
    let format = if text.trim_start().starts_with('{') {
        match parse_singbox(&text, &mut b) {
            Some(f) => f,
            None => {
                b.skipped += 1;
                "json-invalid"
            }
        }
    } else if domain_set {
        parse_domain_list(&text, &mut b);
        "domain-set"
    } else {
        parse_text(&text, &mut b);
        "text"
    };
    if no_resolve {
        // 集合整体带 no-resolve（Clash `RULE-SET,...,no-resolve`）时对 IP 类整体生效。
        for r in b.out.iter_mut() {
            r.no_resolve = true;
        }
    }
    LoadReport {
        rules: b.out,
        format,
        skipped: b.skipped,
    }
}

fn file_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_rebinds_source_identity_on_reuse() {
        let dir = std::env::temp_dir().join(format!("nm-ruleset-rebind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("set.txt");
        std::fs::write(&path, "a.example\nb.example\n").unwrap();
        let p = path.to_str().unwrap();
        let first = load_shared(p, false, "proxy", Some("mod_a".into()), None, 7, false);
        assert_eq!(first.rules.len(), 2);
        assert_eq!(first.rules[0].source.as_deref(), Some("mod_a"));
        // 同一份文件换绑来源：命中缓存也必须按当前来源重建身份，
        // 否则规则诊断会显示旧 source。
        let second = load_shared(p, false, "proxy", Some("mod_b".into()), None, 7, false);
        assert_eq!(second.rules.len(), 2);
        assert_eq!(second.rules[0].source.as_deref(), Some("mod_b"));
        assert_eq!(second.rules[1].source.as_deref(), Some("mod_b"));
        assert_eq!(
            second.rules[1].meta.as_ref().unwrap().order,
            7_000_001,
            "排序槽位按本次 slot 重新绑定"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_rebind_keeps_per_line_modifiers() {
        let dir = std::env::temp_dir().join(format!("nm-ruleset-mod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mods.txt");
        std::fs::write(
            &path,
            "DOMAIN-SUFFIX,ads.example.test,REJECT,pre-matching\n\
             DOMAIN-SUFFIX,track.example.test,REJECT,extended-matching\n",
        )
        .unwrap();
        let p = path.to_str().unwrap();
        let first = load_shared(p, false, "block", Some("mod_a".into()), None, 7, false);
        assert_eq!(first.rules.len(), 2);
        assert!(first.rules[0].action.contains("pre-matching"));
        assert!(first.rules[1].action.contains("extended-matching"));

        // 命中缓存后只换来源：逐条修饰符不能被裸引用动作覆盖，否则首次加载
        // 会拦、热重载后同样的规则却因优先级退化而放行。
        let second = load_shared(p, false, "block", Some("mod_b".into()), None, 8, false);
        assert_eq!(second.rules[0].action, "block,pre-matching");
        assert_eq!(second.rules[1].action, "block,extended-matching");
        assert_eq!(second.rules[0].source.as_deref(), Some("mod_b"));
        assert_eq!(second.rules[0].meta.as_ref().unwrap().order, 8_000_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_key_catches_same_mtime_content_replacement() {
        use std::fs::FileTimes;
        let dir = std::env::temp_dir().join(format!("nm-ruleset-mtime-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("swap.txt");
        std::fs::write(&path, "one.example\n").unwrap();
        // 固定一个较早的修改时间，模拟「替换方保留原 mtime」。
        let fixed =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(fixed).set_accessed(fixed))
            .unwrap();
        let p = path.to_str().unwrap();
        let first = load_shared(p, false, "proxy", Some("mod".into()), None, 1, false);
        assert_eq!(first.rules.len(), 1);

        // 内容从 1 条扩到 2 条，随后把 mtime 改回同一个值：只按 mtime 做键会读到旧结果。
        std::fs::write(&path, "one.example\ntwo.example\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(fixed).set_accessed(fixed))
            .unwrap();
        let second = load_shared(p, false, "proxy", Some("mod".into()), None, 1, false);
        assert_eq!(
            second.rules.len(),
            2,
            "内容变了必须重新加载，不能命中旧缓存"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_not_cached() {
        let dir = std::env::temp_dir().join(format!("nm-ruleset-miss-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("late.txt");
        let p = path.to_str().unwrap();
        let missing = load_shared(p, false, "proxy", Some("mod_a".into()), None, 3, false);
        assert_eq!(missing.format, "missing");
        assert!(missing.rules.is_empty());
        // 文件变得可读后必须重新加载：读取失败的结果不能留在缓存里。
        std::fs::write(&path, "one.example\n").unwrap();
        let recovered = load_shared(p, false, "proxy", Some("mod_a".into()), None, 3, false);
        assert_eq!(recovered.format, "text");
        assert_eq!(recovered.rules.len(), 1, "恢复后应读到 1 条规则");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn surge_text_with_regex_comma_and_no_resolve() {
        let c = "\
# NAME: 测试
DOMAIN-SUFFIX,example.com,PROXY
DOMAIN-REGEX,^ads{1,3}\\.foo\\.com$,REJECT
IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
URL-REGEX,^https://x,REJECT
";
        let r = load_from_text(c, false, "proxy", 3);
        assert_eq!(r.format, "text");
        let kinds: Vec<String> = r.rules.iter().map(|x| x.kind.clone()).collect();
        assert_eq!(
            kinds,
            vec!["DOMAIN-SUFFIX", "DOMAIN-REGEX", "IP-CIDR"],
            "URL-REGEX 不在连接级规则内"
        );
        assert_eq!(
            r.rules[1].value, "^ads{1,3}\\.foo\\.com$",
            "正则量词里的逗号不能被切走"
        );
        assert!(r.rules[2].no_resolve);
        assert!(r.skipped >= 1, "URL-REGEX 计为跳过");
    }

    #[test]
    fn clash_payload_and_short_forms() {
        let c = "\
payload:
  - 'DOMAIN-SUFFIX,apple.com'
  - '+.google.com'
  - '*.wild.io'
  - 'bare.example'
  - DOMAIN,inline.example
";
        let r = load_from_text(c, false, "proxy", 1);
        let kinds: Vec<String> = r.rules.iter().map(|x| x.kind.clone()).collect();
        assert_eq!(
            kinds,
            vec![
                "DOMAIN-SUFFIX",
                "DOMAIN-SUFFIX",
                "DOMAIN-WILDCARD",
                "DOMAIN",
                "DOMAIN"
            ]
        );
        assert_eq!(r.rules[1].value, "google.com");
        assert_eq!(r.rules[2].value, "*.wild.io");
    }

    #[test]
    fn leading_dot_bare_domain_is_suffix_in_ruleset() {
        // 4.0.6：direct.txt 是域名集（`.example.com` 前导点 = 后缀匹配），若被当
        // 规则集导入，前导点裸域名必须按后缀匹配，否则整张直连表静默失效、全走 FINAL。
        let c = ".biliapi.com\n.bilivideo.com\nplain.example\n";
        let r = load_from_text(c, false, "direct", 1);
        let kinds: Vec<String> = r.rules.iter().map(|x| x.kind.clone()).collect();
        assert_eq!(kinds, vec!["DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN"]);
        assert_eq!(r.rules[0].value, "biliapi.com");
        assert_eq!(r.rules[1].value, "bilivideo.com");
        // 无前导点的 Clash 裸域名仍是精确匹配，语义不变。
        assert_eq!(r.rules[2].value, "plain.example");
    }

    #[test]
    fn clash_inline_list_line() {
        let c = "payload: ['DOMAIN,a.com', 'DOMAIN,b.com']\n";
        let r = load_from_text(c, false, "block", 1);
        assert_eq!(r.rules.len(), 2);
        assert_eq!(r.rules[0].value, "a.com");
        assert_eq!(r.rules[1].action, "block");
    }

    #[test]
    fn inline_list_parser_handles_payload_and_brackets() {
        assert_eq!(
            inline_list_entries("payload: ['DOMAIN,a.com', 'DOMAIN,b.com']").unwrap(),
            vec!["DOMAIN,a.com", "DOMAIN,b.com"]
        );
        assert_eq!(
            inline_list_entries("[DOMAIN,a.com]").unwrap(),
            vec!["DOMAIN,a.com"]
        );
        assert_eq!(
            inline_list_entries("[DOMAIN,a.com,no-resolve]").unwrap(),
            vec!["DOMAIN,a.com,no-resolve"]
        );
        assert_eq!(inline_list_entries("[Rule]"), None);
        assert_eq!(inline_list_entries("[DOMAIN,a.com"), None);
    }

    #[test]
    fn bracketed_single_rule_does_not_recurse() {
        let r = load_from_text("[DOMAIN,a.com]\n", false, "block", 1);
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].value, "a.com");
        assert_eq!(r.skipped, 0);
    }

    #[test]
    fn domain_set_list() {
        let c = "\
# comment
example.com
.foo.com
*.bar.com
bad line
";
        let r = load_from_text(c, true, "direct", 1);
        assert_eq!(r.format, "domain-set");
        let kinds: Vec<String> = r.rules.iter().map(|x| x.kind.clone()).collect();
        assert_eq!(kinds, vec!["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"]);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn singbox_json_and_non_domain_condition_skipped() {
        let c = r#"{"version":3,"rules":[
            {"domain":["exact.foo.com"],"domain_suffix":["suffix.foo.com"],"domain_keyword":["adserv"],"domain_regex":["^ads\\d+\\.foo\\.com$"]},
            {"domain":["portonly.example"],"port":[443]}
        ]}"#;
        let r = load_from_text(c, false, "block", 1);
        assert_eq!(r.format, "sing-box-json");
        assert_eq!(r.rules.len(), 4);
        assert_eq!(r.skipped, 1, "带端口条件的整条跳过");
        assert!(!r.rules.iter().any(|x| x.value == "portonly.example"));
    }

    #[test]
    fn utf8_bom_does_not_swallow_first_rule() {
        let r = load_from_text(
            "\u{feff}DOMAIN-SUFFIX,bom.example\nDOMAIN,a.example\n",
            false,
            "block",
            9,
        );
        assert_eq!(r.rules.len(), 2);
        assert_eq!(r.rules[0].value, "bom.example");
    }

    #[test]
    fn binary_and_empty_are_reported() {
        let r = load_from_text("SRS\u{0}\u{1}\u{2}binary", false, "block", 1);
        assert_eq!(r.format, "binary");
        assert!(r.rules.is_empty());
        let r = load_from_text("   \n", false, "block", 1);
        assert_eq!(r.format, "empty");
    }

    #[test]
    fn meta_order_is_monotonic_inside_slot() {
        let meta = RuleMeta {
            section: "route".into(),
            key: "x".into(),
            rule_id: "abc".into(),
            source_type: "route".into(),
            source_id: "mod_1".into(),
            source_name: "广告拦截".into(),
            order: 7,
        };
        let b = {
            let mut b = Builder::new("block", Some("广告拦截".into()), Some(&meta), meta.order);
            b.push("DOMAIN", "a.com", false);
            b.push("DOMAIN", "b.com", false);
            b
        };
        assert_eq!(b.out[0].meta.as_ref().unwrap().order, 7_000_000);
        assert_eq!(b.out[1].meta.as_ref().unwrap().order, 7_000_001);
        assert_eq!(b.out[0].meta.as_ref().unwrap().source_id, "mod_1");
        assert_eq!(b.out[0].meta.as_ref().unwrap().source_name, "广告拦截");
    }

    #[test]
    fn non_ascii_lines_do_not_panic_on_payload_probe() {
        // 评审 R6：`line[..8]` 在字节 8 落在多字节字符内部会 panic，整个规则集加载失败。
        // 这里用全中文注释/规则行（每字 3 字节）压边界：只要不 panic、正常规则仍被
        // 解析出来即可（中文行本身按宽松口径当裸域名收，不在本测试的断言范围）。
        let content = "广告域名广告\n中文中文中文\nDOMAIN-SUFFIX,ok.example\n";
        let report = load_from_text(content, false, "REJECT", 0);
        assert!(
            report.rules.iter().any(|r| r.value == "ok.example"),
            "正常规则应仍然解析出来"
        );
    }

    fn load_from_text(content: &str, domain_set: bool, action: &str, slot: i64) -> LoadReport {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "namu-ruleset-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("set.txt");
        std::fs::write(&path, content).expect("write");
        load(
            path.to_str().expect("utf8 path"),
            domain_set,
            action,
            Some("测试规则集".into()),
            None,
            slot,
            false,
        )
    }

    #[test]
    fn regex_trailing_bracket_and_per_line_pre_matching_survive_expansion() {
        let c = "\
DOMAIN-REGEX,^ads[ab]$,REJECT,pre-matching
DOMAIN-SUFFIX,ext.example,PROXY,extended-matching
";
        let block = load_from_text(
            "DOMAIN-REGEX,^ads[ab]$,REJECT,pre-matching\n",
            false,
            "REJECT",
            7,
        );
        assert_eq!(block.rules.len(), 1);
        assert_eq!(
            block.rules[0].value, "^ads[ab]$",
            "正则末尾的 ] 不能被当成列表括号截掉"
        );
        assert_eq!(block.rules[0].action, "REJECT,pre-matching");

        let extended = load_from_text(
            "DOMAIN-SUFFIX,ext.example,PROXY,extended-matching\n",
            false,
            "PROXY",
            7,
        );
        assert_eq!(extended.rules.len(), 1);
        assert_eq!(extended.rules[0].action, "PROXY,extended-matching");
        assert_eq!(extended.rules[0].value, "ext.example");
    }

    #[test]
    fn regex_quantifier_comma_with_trailing_modifier_stays_whole() {
        let l = split_line(
            "DOMAIN-REGEX,^ad{1,3}s\\.example$,REJECT,extended-matching",
            true,
        )
        .expect("带量词逗号和修饰符的正则应能解析");
        assert_eq!(l.value, r"^ad{1,3}s\.example$");
        assert_eq!(l.action, "REJECT");
        assert!(l.extended_match, "尾随 extended-matching 必须保留");

        // 规则集无策略路径同样不能把 REJECT 拼进正则。
        let l2 = split_line(
            "DOMAIN-REGEX,^ad{1,3}s\\.example$,REJECT,pre-matching",
            false,
        )
        .expect("规则集行应能解析");
        assert_eq!(l2.value, r"^ad{1,3}s\.example$");
        assert_eq!(l2.action, "REJECT");
        assert!(l2.pre_match);
    }

    #[test]
    fn payload_list_still_strips_outer_brackets() {
        let c = "payload: ['DOMAIN,a.example', 'DOMAIN-SUFFIX,b.example']";
        let r = load_from_text(c, false, "proxy", 8);
        assert_eq!(r.rules.len(), 2);
        assert_eq!(r.rules[0].kind, "DOMAIN");
        assert_eq!(r.rules[1].kind, "DOMAIN-SUFFIX");
    }

    #[test]
    fn cache_key_tracks_content_when_size_and_mtime_are_preserved() {
        let dir = std::env::temp_dir().join(format!("nm-ruleset-content-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("set.txt");
        std::fs::write(&path, "a.example\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let p = path.to_str().unwrap();
        let first = load_shared(p, false, "direct", None, None, 0, false);
        assert_eq!(first.rules.len(), 1);
        assert_eq!(first.rules[0].value, "a.example");

        // 等长正文 + 保留 mtime：stat 完全没变，但缓存必须按新正文失效。
        std::fs::write(&path, "b.example\n").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        let second = load_shared(p, false, "direct", None, None, 0, false);
        assert_eq!(second.rules.len(), 1);
        assert_eq!(second.rules[0].value, "b.example");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
