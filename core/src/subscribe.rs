use crate::config::{Node, ProxyGroup, RuleConf};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(v) = URL_SAFE_NO_PAD.decode(cleaned.as_bytes()) {
        return Some(v);
    }
    let padded = format!("{}{}", cleaned, "=".repeat((4 - cleaned.len() % 4) % 4));
    URL_SAFE
        .decode(padded.as_bytes())
        .or_else(|_| STANDARD.decode(padded.as_bytes()))
        .ok()
}

pub struct ParseResult {
    pub nodes: Vec<Node>,
    pub rules: Vec<RuleConf>,
    pub groups: Vec<String>,
    /// Clash proxy-groups 的完整策略组对象；M4 起传给 Kotlin 侧。
    pub proxy_groups: Vec<ProxyGroup>,
    /// 未能导入的条目总数（未知 scheme、协议不支持、参数不支持、无效 URI）。
    pub unsupported: usize,
    pub final_policy: Option<String>,
    pub warnings: Vec<String>,
    pub routing: bool,
    /// 逐条诊断；raw 字段已脱敏，可安全展示/写日志。
    pub diagnostics: Vec<NodeDiagnostic>,
    pub diagnostic_counts: DiagnosticCounts,
    pub total_lines: usize,
    /// Clash rule-providers：名称/地址/行为，Kotlin 侧负责下载、缓存和展开。
    pub rule_providers: Vec<RuleProviderConf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleProviderConf {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub behavior: String,
    pub path: String,
    pub interval: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DiagnosticCounts {
    pub unknown_scheme: usize,
    pub unsupported_protocol: usize,
    pub unsupported_param: usize,
    pub invalid: usize,
    /// 伪装成节点的订阅信息行（「剩余流量」「套餐到期」等），已跳过且逐条可见。
    #[serde(default)]
    pub info_line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDiagnostic {
    pub line: usize,
    pub scheme: String,
    pub category: String,
    pub reason: String,
    /// 原文的脱敏形式：保留 scheme/host/port/非敏感参数，掩掉 userinfo 与 token/password 等。
    pub raw: String,
}

impl ParseResult {
    pub fn to_json(&self) -> String {
        json!({
            "nodes": self.nodes,
            "rules": self.rules,
            "groups": self.groups,
            "proxy_groups": self.proxy_groups,
            "unsupported": self.unsupported,
            "final": self.final_policy,
            "warnings": self.warnings,
            "routing": self.routing,
            "diagnostics": self.diagnostics,
            "diagnostic_counts": self.diagnostic_counts,
            "total_lines": self.total_lines,
            "rule_providers": self.rule_providers,
        })
        .to_string()
    }
}

fn empty_result(routing: bool) -> ParseResult {
    ParseResult {
        nodes: vec![],
        rules: vec![],
        groups: vec![],
        proxy_groups: vec![],
        unsupported: 0,
        final_policy: None,
        warnings: vec![],
        routing,
        diagnostics: vec![],
        diagnostic_counts: DiagnosticCounts::default(),
        total_lines: 0,
        rule_providers: vec![],
    }
}

fn count_diagnostics(diags: &[NodeDiagnostic]) -> DiagnosticCounts {
    let mut c = DiagnosticCounts::default();
    for d in diags {
        match d.category.as_str() {
            "unknown_scheme" => c.unknown_scheme += 1,
            "unsupported_protocol" => c.unsupported_protocol += 1,
            "unsupported_param" => c.unsupported_param += 1,
            "info_line" => c.info_line += 1,
            _ => c.invalid += 1,
        }
    }
    c
}

/// URI 原文脱敏：userinfo 整体替换；常见凭据参数值替换；VMess/全 Base64 SS 整段隐藏。
fn redact_uri(raw: &str) -> String {
    let line = raw.trim();
    let Some((scheme, rest)) = line.split_once("://") else {
        return line.to_string();
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let (main, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    if scheme_lower == "vmess" {
        return format!(
            "{}://<redacted>{}",
            scheme,
            if fragment.is_empty() {
                ""
            } else {
                "#<redacted>"
            }
        );
    }
    if scheme_lower == "ss" && !main.contains('@') {
        return format!(
            "{}://<redacted>{}",
            scheme,
            if fragment.is_empty() {
                ""
            } else {
                "#<redacted>"
            }
        );
    }
    let (body, query) = main.split_once('?').unwrap_or((main, ""));
    let body = if let Some(at) = body.rfind('@') {
        format!("<redacted>@{}", &body[at + 1..])
    } else {
        body.to_string()
    };
    let mut q = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let sensitive = matches!(
            k.to_ascii_lowercase().as_str(),
            "password"
                | "passwd"
                | "pwd"
                | "token"
                | "access_token"
                | "secret"
                | "auth"
                | "authorization"
                | "uuid"
                | "key"
                | "private_key"
        );
        q.push(if sensitive {
            format!("{}=<redacted>", k)
        } else {
            format!("{}={}", k, v)
        });
    }
    let mut out = format!("{}://{}", scheme, body);
    if !q.is_empty() {
        out.push('?');
        out.push_str(&q.join("&"));
    }
    if !fragment.is_empty() {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

fn diagnose_uri(raw: &str, line: usize) -> NodeDiagnostic {
    let lower = raw.trim().to_ascii_lowercase();
    let scheme = lower.split("://").next().unwrap_or("").to_string();
    let known_uri = matches!(
        scheme.as_str(),
        "ss" | "trojan"
            | "vless"
            | "vmess"
            | "socks5"
            | "socks"
            | "http"
            | "https"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "anytls"
            | "wireguard"
            | "wg"
            | "snell"
    );
    let known_unsupported = matches!(
        scheme.as_str(),
        "hysteria" | "ssr" | "shadowtls" | "juicity" | "mieru" | "ssh" | "h2" | "http2"
    );
    let (category, reason) = if known_unsupported {
        (
            "unsupported_protocol",
            format!("{} 协议暂不支持，已跳过", scheme),
        )
    } else if !known_uri {
        (
            "unknown_scheme",
            format!(
                "未知 URI scheme：{}",
                if scheme.is_empty() { "无" } else { &scheme }
            ),
        )
    } else {
        classify_uri_failure(raw, &scheme)
    };
    NodeDiagnostic {
        line,
        scheme,
        category: category.into(),
        reason,
        raw: redact_uri(raw),
    }
}

fn classify_uri_failure(raw: &str, scheme: &str) -> (&'static str, String) {
    if scheme == "vmess" {
        return classify_vmess_failure(raw);
    }
    if scheme == "tuic" {
        let Ok(u) = Url::parse(raw.trim()) else {
            return ("invalid", "URI 格式无效".into());
        };
        if u.host_str().is_none() {
            return ("invalid", "TUIC 缺少有效主机".into());
        }
        let uuid = percent_encoding::percent_decode_str(u.username())
            .decode_utf8_lossy()
            .to_string();
        let pw = u.password().map(|p| {
            percent_encoding::percent_decode_str(p)
                .decode_utf8_lossy()
                .to_string()
        });
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let pw = pw
            .filter(|p| !p.is_empty())
            .or_else(|| q.get("password").cloned());
        if crate::proto::tuic::parse_uuid(&uuid).is_none() {
            return ("invalid", "TUIC UUID 格式无效".into());
        }
        if pw.filter(|p| !p.is_empty()).is_none() {
            return ("invalid", "TUIC 缺少密码".into());
        }
        return ("invalid", "TUIC 节点字段无效".into());
    }
    if scheme == "hysteria2" || scheme == "hy2" {
        let Some((u, _)) = hysteria2_url(raw.trim()) else {
            return ("invalid", "URI 格式无效".into());
        };
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        if q.get("pinSHA256")
            .is_some_and(|pin| crate::proto::hysteria2::parse_cert_pin(pin).is_none())
        {
            return (
                "invalid",
                "Hysteria2 证书指纹必须是 32 字节 SHA-256 十六进制".into(),
            );
        }
        let obfs = q.get("obfs").map(|v| v.trim()).unwrap_or("");
        let psk = q
            .get("obfs-password")
            .or_else(|| q.get("obfs_password"))
            .map(|v| v.trim())
            .unwrap_or("");
        if !obfs.is_empty()
            && !obfs.eq_ignore_ascii_case("salamander")
            && !obfs.eq_ignore_ascii_case("gecko")
        {
            return (
                "unsupported_param",
                format!(
                    "Hysteria2 仅支持 Salamander/Gecko 混淆，{} 暂不支持，已跳过",
                    obfs
                ),
            );
        }
        if obfs.is_empty() && !psk.is_empty() {
            return (
                "invalid",
                "Hysteria2 指定了 obfs-password 但缺少 obfs=salamander".into(),
            );
        }
        if (obfs.eq_ignore_ascii_case("salamander") || obfs.eq_ignore_ascii_case("gecko"))
            && psk.is_empty()
        {
            return ("invalid", "Hysteria2 混淆缺少 obfs-password".into());
        }
        if u.username().is_empty() {
            return ("invalid", "Hysteria2 缺少认证密码".into());
        }
    }
    let Ok(u) = Url::parse(raw.trim()) else {
        return ("invalid", "URI 格式无效".into());
    };
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    match scheme {
        "vless" => {
            let reality = q
                .get("security")
                .map(|s| s.eq_ignore_ascii_case("reality"))
                .unwrap_or(false);
            if reality && q.get("pbk").map(|s| s.trim().is_empty()).unwrap_or(true) {
                return ("invalid", "VLESS Reality 缺少 pbk 公钥".into());
            }
            if let Some(f) = q.get("flow").filter(|f| !f.is_empty()) {
                if f != "xtls-rprx-vision" {
                    return (
                        "unsupported_param",
                        format!("不支持 flow={}（仅 xtls-rprx-vision）", f),
                    );
                }
            }
            if let Some(net) = q.get("type").or_else(|| q.get("network")) {
                if !net_supported(net) {
                    return (
                        "unsupported_param",
                        format!("不支持传输类型 {}（仅 tcp/ws/grpc/httpupgrade）", net),
                    );
                }
                if reality && net != "tcp" {
                    return ("unsupported_param", format!("Reality 不支持 {} 传输", net));
                }
            }
            ("invalid", "VLESS 缺少 UUID 或主机/端口无效".into())
        }
        "trojan" => {
            let reality = q
                .get("security")
                .map(|s| s.eq_ignore_ascii_case("reality"))
                .unwrap_or(false);
            if reality && q.get("pbk").map(|s| s.trim().is_empty()).unwrap_or(true) {
                return ("invalid", "Trojan Reality 缺少 pbk 公钥".into());
            }
            if q.get("flow").map(|f| !f.is_empty()).unwrap_or(false) {
                return ("unsupported_param", "Trojan 不支持 flow".into());
            }
            if let Some(net) = q.get("type").or_else(|| q.get("network")) {
                if !net_supported(net) {
                    return (
                        "unsupported_param",
                        format!("不支持传输类型 {}（仅 tcp/ws/grpc/httpupgrade）", net),
                    );
                }
                if reality && net != "tcp" {
                    return ("unsupported_param", format!("Reality 不支持 {} 传输", net));
                }
            }
            ("invalid", "Trojan 缺少密码或主机/端口无效".into())
        }
        "ss" => {
            if q.contains_key("plugin") {
                ("unsupported_param", "不支持 SIP003 plugin".into())
            } else {
                ("invalid", "SS 缺少有效凭据/主机/端口".into())
            }
        }
        "http" | "https" => {
            if u.username().is_empty() && u.password().is_none() && u.port().is_none() {
                ("invalid", "HTTP(S) 代理需要端口或认证信息".into())
            } else {
                ("invalid", "HTTP(S) 代理 URL 无效".into())
            }
        }
        _ => ("invalid", format!("{} URI 缺少有效主机/端口", scheme)),
    }
}

pub fn parse_subscription(text: &str) -> ParseResult {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return empty_result(false);
    }
    // 先尝试 Clash / YAML
    if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(trimmed) {
        if value.get("proxies").is_some() {
            return parse_clash(&value);
        }
    }
    // base64 订阅
    if !trimmed.contains("://") {
        if let Some(decoded) = b64_decode(trimmed) {
            if let Ok(s) = String::from_utf8(decoded) {
                if s.contains("://") {
                    return parse_uri_list(&s);
                }
            }
        }
        let diagnostic = NodeDiagnostic {
            line: 1,
            scheme: "text".into(),
            category: "invalid".into(),
            reason: "未识别的订阅格式：需要 Base64 节点列表、URI 行或 Clash YAML".into(),
            raw: "（非 URI 订阅文本已隐藏）".into(),
        };
        let counts = count_diagnostics(std::slice::from_ref(&diagnostic));
        return ParseResult {
            nodes: vec![],
            rules: vec![],
            groups: vec![],
            proxy_groups: vec![],
            unsupported: 1,
            final_policy: None,
            warnings: diagnostic_warnings(std::slice::from_ref(&diagnostic), &counts),
            routing: false,
            diagnostics: vec![diagnostic],
            diagnostic_counts: counts,
            total_lines: trimmed.lines().count().max(1),
            rule_providers: vec![],
        };
    }
    parse_uri_list(trimmed)
}

fn yaml_str(v: &serde_yaml::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}
/// 取字符串或字符串列表（Clash 的 `allowed-ips` / `h2-opts.host` 都写成 YAML 列表）。
/// 只用 yaml_str 会整条丢掉列表型配置，表现是限定网段的隧道被当成全流量。
fn yaml_str_list(v: &serde_yaml::Value, key: &str) -> Option<String> {
    let x = v.get(key)?;
    if let Some(s) = x.as_str() {
        let t = s.trim();
        return if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    let seq = x.as_sequence()?;
    let parts: Vec<String> = seq
        .iter()
        .filter_map(|i| i.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}
fn yaml_u16(v: &serde_yaml::Value, key: &str) -> u16 {
    // 超过 u16 的端口视为无效（0 会被调用方拒绝），避免 as u16 静默回绕到别的端口
    match v.get(key).and_then(|x| x.as_u64()) {
        Some(n) if n <= 65535 => n as u16,
        _ => 0,
    }
}

fn yaml_u64(v: &serde_yaml::Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}
fn yaml_bool(v: &serde_yaml::Value, key: &str) -> Option<bool> {
    v.get(key).and_then(|x| x.as_bool())
}

fn diagnostic_summary(c: &DiagnosticCounts) -> String {
    let mut parts = Vec::new();
    if c.unknown_scheme > 0 {
        parts.push(format!("未知 scheme {}", c.unknown_scheme));
    }
    if c.unsupported_protocol > 0 {
        parts.push(format!("已知不支持协议 {}", c.unsupported_protocol));
    }
    if c.unsupported_param > 0 {
        parts.push(format!("不支持参数 {}", c.unsupported_param));
    }
    if c.invalid > 0 {
        parts.push(format!("无效条目 {}", c.invalid));
    }
    if c.info_line > 0 {
        parts.push(format!("订阅信息行 {}", c.info_line));
    }
    if parts.is_empty() {
        return String::new();
    }
    format!(
        "跳过 {} 个节点：{}",
        c.unknown_scheme + c.unsupported_protocol + c.unsupported_param + c.invalid + c.info_line,
        parts.join("，")
    )
}

fn diagnostic_warnings(diags: &[NodeDiagnostic], counts: &DiagnosticCounts) -> Vec<String> {
    if diags.is_empty() {
        return vec![];
    }
    let mut out = vec![diagnostic_summary(counts)];
    for d in diags.iter().take(3) {
        out.push(format!("第 {} 行 {}：{}", d.line, d.scheme, d.reason));
    }
    out
}

/// 内核已实现的传输类型。wss 是 ws over tls，归一化成 ws。
fn net_supported(net: &str) -> bool {
    matches!(
        net.to_ascii_lowercase().as_str(),
        "tcp" | "ws" | "wss" | "grpc" | "gun" | "h2" | "http2" | "httpupgrade"
    )
}

/// 归一化传输名，写进 Node.transport；tcp 返回 None 以保持旧配置形态。
fn net_transport(net: &str) -> Option<String> {
    match net.to_ascii_lowercase().as_str() {
        "ws" | "wss" => Some("ws".into()),
        "grpc" | "gun" => Some("grpc".into()),
        "h2" | "http2" => Some("h2".into()),
        "httpupgrade" => Some("httpupgrade".into()),
        _ => None,
    }
}

/// 显式写了 `type=tcp` / `network: tcp` 时必须把 tcp 原样保存。
/// 否则 Node.transport_kind 只能靠 ws_path 猜，带 path 的 TCP 节点会被拨成 WebSocket。
/// 没写传输类型的旧配置仍返回 None，保持历史推断。
fn explicit_net_transport(net: &str, explicit: bool) -> Option<String> {
    if explicit && net.trim().eq_ignore_ascii_case("tcp") {
        Some("tcp".into())
    } else {
        net_transport(net)
    }
}

fn ss_method_supported(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aes128-gcm"
            | "aes-256-gcm"
            | "aes256-gcm"
            | "chacha20-ietf-poly1305"
            | "chacha20-poly1305"
    )
}

/// SIP003 插件内核没有实现；只要显式出现 plugin/plugin-opts 就必须拒绝，
/// 不能把带插件的节点当普通 SS 导入后必然连不上。
fn ss_plugin_present(v: &serde_yaml::Value) -> bool {
    v.get("plugin")
        .and_then(|x| x.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || v.get("plugin-opts").is_some()
}

/// 从 Clash 节点取 h2 参数：`h2-opts: { path, host[] }`。
/// host 在 Clash 里是数组（可多值），我们只取第一个用于 Host 头。
fn clash_h2_opts(v: &serde_yaml::Value) -> (Option<String>, Option<String>) {
    let opts = v.get("h2-opts");
    let path = opts
        .and_then(|o| yaml_str(o, "path"))
        .or_else(|| yaml_str(v, "h2-path"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let host = opts
        .and_then(|o| o.get("host"))
        .and_then(|h| {
            if let Some(s) = h.as_str() {
                Some(s.trim().to_string())
            } else {
                h.as_sequence()
                    .and_then(|seq| seq.first())
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_string())
            }
        })
        .or_else(|| yaml_str(v, "h2-host"))
        .filter(|s| !s.is_empty());
    (path, host)
}

/// 从 Clash 节点取 gRPC 参数：serviceName 与 multiMode。
/// Clash Meta 写在 `grpc-opts` 下；部分转换器直接平铺成 `grpc-service-name`。
fn clash_grpc_opts(v: &serde_yaml::Value) -> (Option<String>, Option<bool>) {
    let opts = v.get("grpc-opts");
    let service = opts
        .and_then(|o| yaml_str(o, "grpc-service-name"))
        .or_else(|| yaml_str(v, "grpc-service-name"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let multi = opts
        .and_then(|o| yaml_bool(o, "grpc-multi-mode"))
        .or_else(|| yaml_bool(v, "grpc-multi-mode"));
    (service, multi)
}

/// httpupgrade 的 path/Host：mihomo 主要写在 `ws-opts`，也有用 `http-opts` 的。
fn clash_httpupgrade_opts(v: &serde_yaml::Value) -> (Option<String>, Option<String>) {
    let opts = v.get("http-opts").or_else(|| v.get("ws-opts"));
    let path = opts
        .and_then(|o| yaml_str(o, "path"))
        .or_else(|| yaml_str(v, "path"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let host = opts
        .and_then(|o| o.get("headers"))
        .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")))
        .or_else(|| yaml_str(v, "host"));
    (path, host)
}

fn clash_diagnostic(v: &serde_yaml::Value, line: usize) -> NodeDiagnostic {
    let kind = yaml_str(v, "type").unwrap_or_else(|| "unknown".into());
    let server = yaml_str(v, "server").unwrap_or_default();
    let port = yaml_u16(v, "port");
    let name = yaml_str(v, "name").unwrap_or_default();
    let (category, reason) = if server.is_empty() || port == 0 {
        ("invalid", format!("{} 节点缺少有效 server/port", kind))
    } else if kind == "ss" || kind == "shadowsocks" {
        let method = yaml_str(v, "cipher")
            .or_else(|| yaml_str(v, "method"))
            .unwrap_or_default();
        if ss_plugin_present(v) {
            (
                "unsupported_param",
                "Shadowsocks SIP003 插件暂不支持".into(),
            )
        } else if !ss_method_supported(&method) {
            (
                "unsupported_param",
                format!("Shadowsocks 不支持加密方式 {}", method),
            )
        } else {
            ("invalid", "Shadowsocks 节点字段无效".into())
        }
    } else if kind == "socks5" || kind == "socks" {
        if yaml_bool(v, "tls").unwrap_or(false) {
            (
                "unsupported_param",
                "SOCKS5 over TLS 暂不支持（缺 TLS 通路）".into(),
            )
        } else {
            ("invalid", "SOCKS5 节点字段无效".into())
        }
    } else if kind == "wireguard" || kind == "wg" {
        let private_key = yaml_str(v, "private-key")
            .or_else(|| yaml_str(v, "private_key"))
            .or_else(|| yaml_str(v, "privatekey"))
            .unwrap_or_default();
        let public_key = yaml_str(v, "public-key")
            .or_else(|| yaml_str(v, "public_key"))
            .or_else(|| yaml_str(v, "publickey"))
            .unwrap_or_default();
        let psk = yaml_str(v, "pre-shared-key")
            .or_else(|| yaml_str(v, "preshared-key"))
            .or_else(|| yaml_str(v, "presharedkey"));
        if crate::proto::wireguard::parse_key(&private_key, "私钥").is_err() {
            ("invalid", "WireGuard 私钥格式无效".into())
        } else if crate::proto::wireguard::parse_key(&public_key, "对端公钥").is_err() {
            ("invalid", "WireGuard 对端公钥格式无效".into())
        } else if psk
            .as_deref()
            .is_some_and(|k| crate::proto::wireguard::parse_key(k, "预共享密钥").is_err())
        {
            ("invalid", "WireGuard 预共享密钥格式无效".into())
        } else {
            ("invalid", "WireGuard 节点字段无效".into())
        }
    } else if kind == "vless" {
        let uuid = yaml_str(v, "uuid").unwrap_or_default();
        if uuid.is_empty() {
            ("invalid", "VLESS 缺少 UUID".into())
        } else if crate::proto::vless::parse_uuid(&uuid).is_err() {
            ("invalid", "VLESS UUID 格式无效".into())
        } else {
            let reality = v.get("reality-opts").is_some();
            let flow = yaml_str(v, "flow").map(|f| !f.is_empty()).unwrap_or(false);
            let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
            if reality || flow || !net_supported(&net) {
                (
                    "unsupported_param",
                    format!(
                        "VLESS 参数不支持（reality={} flow={} network={}）",
                        reality, flow, net
                    ),
                )
            } else {
                ("invalid", "VLESS 节点字段无效".into())
            }
        }
    } else if kind == "vmess" {
        let uuid = yaml_str(v, "uuid").unwrap_or_default();
        if uuid.is_empty() {
            ("invalid", "VMess 缺少 UUID".into())
        } else if crate::proto::vless::parse_uuid(&uuid).is_err() {
            ("invalid", "VMess UUID 格式无效".into())
        } else {
            let aid = v.get("alterId").and_then(|x| x.as_u64()).unwrap_or(0);
            let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
            let cipher = yaml_str(v, "cipher").unwrap_or_else(|| "auto".into());
            if aid > 0 {
                (
                    "unsupported_param",
                    "VMess 不支持 alterId>0（旧 MD5 认证）".into(),
                )
            } else if !net_supported(&net) {
                (
                    "unsupported_param",
                    format!("VMess 不支持传输类型 {}（仅 tcp/ws）", net),
                )
            } else if !matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
            ) {
                (
                    "unsupported_param",
                    format!("VMess 不支持加密方式 {}", cipher),
                )
            } else {
                ("invalid", "VMess 节点字段无效".into())
            }
        }
    } else if kind == "tuic" {
        let uuid = yaml_str(v, "uuid").unwrap_or_default();
        let password = yaml_str(v, "password").unwrap_or_default();
        if crate::proto::tuic::parse_uuid(&uuid).is_none() {
            ("invalid", "TUIC UUID 格式无效".into())
        } else if password.is_empty() {
            ("invalid", "TUIC 缺少密码".into())
        } else {
            ("invalid", "TUIC 节点字段无效".into())
        }
    } else if kind == "trojan" {
        let reality = v.get("reality-opts").is_some();
        let flow = yaml_str(v, "flow").map(|f| !f.is_empty()).unwrap_or(false);
        let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
        if reality || flow || !net_supported(&net) {
            (
                "unsupported_param",
                format!(
                    "Trojan 参数不支持（reality={} flow={} network={}）",
                    reality, flow, net
                ),
            )
        } else {
            ("invalid", "Trojan 节点字段无效".into())
        }
    } else {
        (
            "unsupported_protocol",
            format!("{} 协议暂不支持，已跳过", kind),
        )
    };
    let raw = format!(
        "{}://{}:{}{}",
        kind,
        server,
        port,
        if name.is_empty() {
            String::new()
        } else {
            format!("（{}）", name)
        }
    );
    NodeDiagnostic {
        line,
        scheme: kind,
        category: category.into(),
        reason,
        raw,
    }
}

/// 订阅里同名节点很常见（同一条目被多个分组引用、服务商复用名称）。
/// 重名会让内核策略校验判全局错误拒绝启动，壳层列表按名字做 key 也会
/// 在滚动渲染到重名项时崩溃。解析层统一加数字后缀重命名，节点全部保留。
fn dedup_node_names(nodes: &mut [Node]) -> Vec<String> {
    let mut seen: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut renamed = Vec::new();
    for n in nodes.iter_mut() {
        let base = n.name.clone();
        let count = seen.get(&base).copied().unwrap_or(0) + 1;
        seen.insert(base.clone(), count);
        if count > 1 {
            let mut c = count;
            let mut candidate = format!("{} {}", base, c);
            while seen.contains_key(&candidate) {
                c += 1;
                candidate = format!("{} {}", base, c);
            }
            seen.insert(candidate.clone(), 1);
            n.name = candidate.clone();
            renamed.push(candidate);
        }
    }
    renamed
}

fn parse_clash(value: &serde_yaml::Value) -> ParseResult {
    let mut nodes = Vec::new();
    let mut diagnostics: Vec<NodeDiagnostic> = Vec::new();
    let mut warnings = Vec::new();
    let mut total_lines = 0usize;
    if let Some(list) = value.get("proxies").and_then(|p| p.as_sequence()) {
        for (idx, item) in list.iter().enumerate() {
            total_lines += 1;
            match clash_node(item) {
                Some(n) => nodes.push(n),
                None => diagnostics.push(clash_diagnostic(item, idx + 1)),
            }
        }
    }
    for r in dedup_node_names(&mut nodes) {
        warnings.push(format!("重复节点名，已重命名为 {}", r));
    }
    let node_names: std::collections::HashSet<String> =
        nodes.iter().map(|n| n.name.clone()).collect();
    let mut groups = Vec::new();
    let mut proxy_groups: Vec<ProxyGroup> = Vec::new();
    let mut group_names = std::collections::HashSet::new();
    if let Some(list) = value.get("proxy-groups").and_then(|p| p.as_sequence()) {
        for g in list {
            let Some(name) = yaml_str(g, "name") else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            if !group_names.insert(name.clone()) {
                warnings.push(format!("重复策略组名 {}，已跳过后者", name));
                continue;
            }
            groups.push(name.clone());
            let kind = match yaml_str(g, "type")
                .unwrap_or_else(|| "select".into())
                .to_ascii_lowercase()
                .as_str()
            {
                "url-test" | "urltest" => "url-test",
                "fallback" => "fallback",
                "load-balance" | "loadbalance" | "balance" => "load-balance",
                _ => "select",
            };
            let mut members = Vec::new();
            if let Some(list) = g.get("proxies").and_then(|p| p.as_sequence()) {
                for m in list {
                    if let Some(member) = m.as_str() {
                        let m = member.trim();
                        if m.is_empty() {
                            continue;
                        }
                        if m.eq_ignore_ascii_case("DIRECT")
                            || m.eq_ignore_ascii_case("REJECT")
                            || m.eq_ignore_ascii_case("PROXY")
                        {
                            warnings.push(format!("策略组 {} 忽略内置成员 {}", name, m));
                            continue;
                        }
                        // 成员可能引用后面的组，这里只去重，导入后再由内核校验解析链。
                        if !members.iter().any(|x: &String| x == m) {
                            members.push(m.to_string());
                        }
                    }
                }
            }
            if members.is_empty() {
                warnings.push(format!("策略组 {} 没有有效成员，已跳过", name));
                continue;
            }
            let test_url =
                yaml_str(g, "url").unwrap_or_else(|| "http://www.gstatic.com/generate_204".into());
            let interval = yaml_u64(g, "interval").unwrap_or(600);
            let timeout = yaml_u64(g, "timeout").unwrap_or(5_000);
            let tolerance = yaml_u64(g, "tolerance").unwrap_or(50);
            proxy_groups.push(ProxyGroup {
                name,
                kind: kind.into(),
                members,
                test_url,
                interval,
                timeout,
                tolerance,
                failure_threshold: 3,
                recovery_threshold: 2,
                no_node_action: "global".into(),
                lb_mode: yaml_str(g, "strategy")
                    .or_else(|| yaml_str(g, "lbmode"))
                    .unwrap_or_default(),
                switch_interval: yaml_u64(g, "switch-interval").unwrap_or(30),
            });
        }
    }
    let mut rules = Vec::new();
    let mut final_policy = None;
    let mut rule_providers = Vec::new();
    if let Some(map) = value.get("rule-providers").and_then(|p| p.as_mapping()) {
        for (key, item) in map {
            let Some(name) = key.as_str() else {
                continue;
            };
            let behavior = yaml_str(item, "behavior").unwrap_or_else(|| "classical".into());
            if !matches!(
                behavior.to_ascii_lowercase().as_str(),
                "domain" | "ipcidr" | "classical"
            ) {
                warnings.push(format!(
                    "规则集 {} 的 behavior={} 不支持（仅 domain/ipcidr/classical）",
                    name, behavior
                ));
            }
            rule_providers.push(RuleProviderConf {
                name: name.trim().to_string(),
                kind: yaml_str(item, "type").unwrap_or_else(|| "http".into()),
                url: yaml_str(item, "url").unwrap_or_default(),
                behavior,
                path: yaml_str(item, "path").unwrap_or_default(),
                interval: yaml_u64(item, "interval").unwrap_or(86_400),
            });
        }
    }
    if let Some(list) = value.get("rules").and_then(|p| p.as_sequence()) {
        for r in list {
            if let Some(s) = r.as_str() {
                let Some((kind, rest)) = s.split_once(',') else {
                    continue;
                };
                let kind_up = kind.trim().to_ascii_uppercase();
                if kind_up == "MATCH" || kind_up == "FINAL" {
                    let target = rest.trim();
                    let (action, warning) = map_clash_target(target, &node_names, &group_names);
                    if let Some(w) = warning {
                        warnings.push(w);
                    }
                    final_policy = Some(action);
                    continue;
                }
                if kind_up == "RULE-SET" || kind_up == "DOMAIN-SET" {
                    let lower = rest.to_ascii_lowercase();
                    let no_resolve = lower.ends_with(",no-resolve");
                    let clean = if no_resolve {
                        &rest[..rest.len() - ",no-resolve".len()]
                    } else {
                        rest
                    };
                    let parts: Vec<&str> = clean.split(',').map(|p| p.trim()).collect();
                    if parts.len() >= 2 && !parts[0].is_empty() {
                        let (action, warning) =
                            map_clash_target(parts[1], &node_names, &group_names);
                        if let Some(w) = warning {
                            warnings.push(format!(
                                "规则集 {} 的策略 {} 未定义，展开后的规则按 proxy（当前选中节点）回落{}",
                                parts[0],
                                parts[1],
                                if w.contains("未定义") { String::new() } else { format!("（{}）", w) }
                            ));
                        }
                        rules.push(RuleConf {
                            kind: kind_up,
                            value: parts[0].to_string(),
                            action,
                            source: Some("订阅".into()),
                            meta: None,
                            no_resolve,
                            enabled: true,
                        });
                    } else {
                        warnings.push(format!("规则集引用格式无效: {}", s));
                    }
                    continue;
                }
                if !supported_clash_rule(&kind_up) {
                    warnings.push(format!("跳过不支持的规则: {}", s));
                    continue;
                }
                let lower = rest.to_ascii_lowercase();
                let no_resolve = lower.ends_with(",no-resolve");
                let rest = if no_resolve {
                    &rest[..rest.len() - ",no-resolve".len()]
                } else {
                    rest
                };
                let parts: Vec<&str> = rest.split(',').collect();
                if parts.len() >= 2 {
                    let target = parts[parts.len() - 1].trim();
                    let (action, warning) = map_clash_target(target, &node_names, &group_names);
                    if let Some(w) = warning {
                        warnings.push(w);
                    }
                    rules.push(RuleConf {
                        kind: kind_up,
                        value: parts[..parts.len() - 1].join(","),
                        action,
                        source: Some("订阅".into()),
                        meta: None,
                        no_resolve,
                        enabled: true,
                    });
                }
            }
        }
    }
    let counts = count_diagnostics(&diagnostics);
    warnings.extend(diagnostic_warnings(&diagnostics, &counts));
    ParseResult {
        nodes,
        rules,
        groups,
        proxy_groups,
        unsupported: diagnostics.len(),
        final_policy,
        warnings,
        routing: true,
        diagnostic_counts: counts,
        diagnostics,
        total_lines,
        rule_providers,
    }
}

fn supported_clash_rule(kind: &str) -> bool {
    matches!(
        kind,
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "GEOIP"
            | "PORT"
            | "DST-PORT"
            | "DEST-PORT"
            | "SRC-PORT"
            | "PROTOCOL"
    )
}

fn map_clash_target(
    target: &str,
    node_names: &std::collections::HashSet<String>,
    group_names: &std::collections::HashSet<String>,
) -> (String, Option<String>) {
    let t = target.trim();
    // 组名优先：Clash 默认组经常直接叫 Proxy。
    if group_names.contains(t) {
        return (t.to_string(), None);
    }
    if node_names.contains(t) {
        return (format!("node:{}", t), None);
    }
    if t.eq_ignore_ascii_case("DIRECT") {
        return ("direct".into(), None);
    }
    if t.eq_ignore_ascii_case("REJECT") || t.eq_ignore_ascii_case("REJECT-DROP") {
        return ("block".into(), None);
    }
    if t.eq_ignore_ascii_case("PROXY") {
        return ("proxy".into(), None);
    }
    (
        "proxy".into(),
        Some(format!("未知策略 {}，相关规则回落到当前选中节点", t)),
    )
}

fn clash_node(v: &serde_yaml::Value) -> Option<Node> {
    let kind = yaml_str(v, "type")?;
    // Clash/Mihomo 的 server 必须是可拨号主机；空字符串曾被当成有效节点，
    // 刷新时用它替换同来源的可用线路，导入数量还显示成功。
    let server = yaml_str(v, "server")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(v, "port");
    if port == 0 {
        return None;
    }
    let name = yaml_str(v, "name").unwrap_or_else(|| format!("{}:{}", server, port));
    match kind.as_str() {
        "ss" | "shadowsocks" => {
            if ss_plugin_present(v) {
                return None;
            }
            let method = yaml_str(v, "cipher").or_else(|| yaml_str(v, "method"))?;
            if !ss_method_supported(&method) {
                return None;
            }
            let password = yaml_str(v, "password")?;
            Some(Node {
                name,
                kind: "ss".into(),
                server,
                port,
                method: Some(method),
                password: Some(password),
                uuid: None,
                sni: None,
                insecure: None,
                tls: None,
                ws_path: None,
                ws_host: None,
                flow: None,
                udp: yaml_bool(v, "udp"),
                ..Default::default()
            })
        }
        "vmess" => {
            if v.get("alterId").and_then(|x| x.as_u64()).unwrap_or(0) > 0 {
                return None;
            }
            let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
            let net_explicit = v.get("network").and_then(|x| x.as_str()).is_some();
            if !net_supported(&net) {
                return None;
            }
            let cipher = yaml_str(v, "cipher").unwrap_or_else(|| "auto".into());
            if !matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
            ) {
                return None;
            }
            let transport = explicit_net_transport(&net, net_explicit);
            // h2c（明文 h2）没有实现：非 TLS 的 h2 在导入期就拒绝，
            // 否则会"导入成功、连接时 TLS 握手必失败"。
            if transport.as_deref() == Some("h2") && !yaml_bool(v, "tls").unwrap_or(false) {
                return None;
            }
            // Clash YAML 直接落库 UUID 时也必须做与分享链接/拨号层相同的校验。
            // 否则非法 UUID 会作为“有效节点”计入导入数量，刷新时把可用旧订阅替换掉。
            let uuid = yaml_str(v, "uuid").filter(|u| !u.is_empty())?;
            crate::proto::vless::parse_uuid(&uuid).ok()?;
            let (grpc_service_name, grpc_multi_mode) = if transport.as_deref() == Some("grpc") {
                clash_grpc_opts(v)
            } else {
                (None, None)
            };
            // httpupgrade 与 h2 都把 path/host 存进同一组槽位（两者语义一致）。
            let (hu_path, hu_host) = match transport.as_deref() {
                Some("httpupgrade") => clash_httpupgrade_opts(v),
                Some("h2") => clash_h2_opts(v),
                _ => (None, None),
            };
            let ws = transport.as_deref() == Some("ws");
            Some(Node {
                name,
                kind: "vmess".into(),
                server,
                port,
                method: Some(cipher),
                password: None,
                uuid: Some(uuid),
                sni: yaml_str(v, "servername").or_else(|| yaml_str(v, "sni")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(yaml_bool(v, "tls").unwrap_or(false)),
                ws_path: if ws {
                    Some(
                        v.get("ws-opts")
                            .and_then(|w| yaml_str(w, "path"))
                            .unwrap_or_else(|| "/".into()),
                    )
                } else {
                    hu_path
                },
                ws_host: if ws {
                    v.get("ws-opts")
                        .and_then(|w| w.get("headers"))
                        .and_then(|h| yaml_str(h, "Host"))
                        .or_else(|| yaml_str(v, "host"))
                } else {
                    hu_host
                },
                flow: None,
                udp: Some(false),
                transport,
                grpc_service_name,
                grpc_multi_mode,
                ..Default::default()
            })
        }
        // Snell：Clash 用 psk + version。obfs 混淆层未实现，带 obfs 的节点直接拒绝，
        // 避免"能导入但握手就失败"的假支持。
        "snell" => {
            if v.get("obfs-opts").is_some() || yaml_str(v, "obfs").is_some() {
                return None;
            }
            let psk = yaml_str(v, "psk").or_else(|| yaml_str(v, "password"))?;
            if psk.is_empty() {
                return None;
            }
            // 版本存 method 槽位（Snell 没有加密方法名，这个字段天然空置）。
            let version = v.get("version").and_then(|x| x.as_u64()).unwrap_or(1);
            if !(1..=3).contains(&version) {
                return None;
            }
            Some(Node {
                name,
                kind: "snell".into(),
                server,
                port,
                method: Some(version.to_string()),
                password: Some(psk),
                uuid: None,
                sni: None,
                insecure: None,
                tls: None,
                ws_path: None,
                ws_host: None,
                flow: None,
                // 只做 TCP 隧道，UDP 不转发：显式关掉，避免上层误判可用。
                udp: Some(false),
                ..Default::default()
            })
        }
        // WireGuard：Clash 用 private-key / public-key / ip 这组字段。
        // 映射进通用槽位：password=私钥、reality_public_key=对端公钥、ws_host=本地地址。
        "wireguard" | "wg" => {
            let private_key = yaml_str(v, "private-key")
                .or_else(|| yaml_str(v, "private_key"))
                .or_else(|| yaml_str(v, "privatekey"))?;
            let public_key = yaml_str(v, "public-key")
                .or_else(|| yaml_str(v, "public_key"))
                .or_else(|| yaml_str(v, "publickey"))?;
            if crate::proto::wireguard::parse_key(&private_key, "私钥").is_err()
                || crate::proto::wireguard::parse_key(&public_key, "对端公钥").is_err()
            {
                return None;
            }
            // 双栈：ip 与 ipv6 同时存在时都要带上，只取其一会让另一族的目标
            // 用错源地址（smoltcp 直接连不上）。内核按逗号取第一个作主地址。
            let v4 = yaml_str(v, "ip").or_else(|| yaml_str(v, "address"));
            let v6 = yaml_str(v, "ipv6");
            let address = match (v4, v6) {
                (Some(a), Some(b)) if !a.trim().is_empty() && !b.trim().is_empty() => {
                    format!("{},{}", a.trim(), b.trim())
                }
                (Some(a), _) if !a.trim().is_empty() => a,
                (_, Some(b)) if !b.trim().is_empty() => b,
                _ => return None,
            };
            let psk = match yaml_str(v, "pre-shared-key")
                .or_else(|| yaml_str(v, "preshared-key"))
                .or_else(|| yaml_str(v, "presharedkey"))
            {
                Some(k) => {
                    // 显式写了就必须校验；非法值不能静默变成“无 PSK”节点。
                    if crate::proto::wireguard::parse_key(&k, "预共享密钥").is_err() {
                        return None;
                    }
                    Some(k)
                }
                None => None,
            };
            Some(Node {
                name,
                kind: "wireguard".into(),
                server,
                port,
                method: None,
                password: Some(private_key),
                uuid: None,
                sni: None,
                insecure: None,
                tls: None,
                ws_path: None,
                ws_host: Some(address),
                flow: None,
                reality_public_key: Some(public_key),
                mtu: yaml_u64(v, "mtu").map(|m| (m as u16).clamp(576, 1500)),
                preshared_key: psk,
                allowed_ips: yaml_str_list(v, "allowed-ips")
                    .or_else(|| yaml_str_list(v, "allowed_ips")),
                // IP 隧道里我们只跑用户态 TCP，UDP 不转发：显式关掉，避免上层误判可用。
                udp: Some(false),
                ..Default::default()
            })
        }
        "trojan" => {
            let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
            let net_explicit = v.get("network").and_then(|x| x.as_str()).is_some();
            if !net_supported(&net) {
                return None;
            }
            let transport = explicit_net_transport(&net, net_explicit);
            if transport.as_deref() == Some("h2") && !yaml_bool(v, "tls").unwrap_or(false) {
                return None;
            }
            let reality = v.get("reality-opts");
            let reality_public_key = reality.and_then(|r| yaml_str(r, "public-key"));
            let reality_short_id = reality.and_then(|r| yaml_str(r, "short-id"));
            if reality.is_some() && reality_public_key.is_none() {
                return None;
            }
            // 4.0.7：net_transport("tcp") 返回 None（TCP 无独立传输层），
            // 旧写法 `!= Some("tcp")` 会把所有 Reality+TCP 节点判死、全部导入失败。
            // 只有明确是非 TCP 传输（ws/grpc/httpupgrade）才拒绝 Reality。
            if reality.is_some() && transport.as_deref().is_some_and(|t| t != "tcp") {
                return None;
            }
            let (grpc_service_name, grpc_multi_mode) = if transport.as_deref() == Some("grpc") {
                clash_grpc_opts(v)
            } else {
                (None, None)
            };
            // httpupgrade 与 h2 都把 path/host 存进同一组槽位（两者语义一致）。
            let (hu_path, hu_host) = match transport.as_deref() {
                Some("httpupgrade") => clash_httpupgrade_opts(v),
                Some("h2") => clash_h2_opts(v),
                _ => (None, None),
            };
            Some(Node {
                name,
                kind: "trojan".into(),
                server,
                port,
                method: None,
                password: yaml_str(v, "password"),
                uuid: None,
                sni: yaml_str(v, "sni").or_else(|| yaml_str(v, "servername")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(true),
                ws_path: v
                    .get("ws-opts")
                    .and_then(|w| yaml_str(w, "path"))
                    .or_else(|| yaml_str(v, "path"))
                    .or(hu_path),
                ws_host: v
                    .get("ws-opts")
                    .and_then(|w| w.get("headers"))
                    .and_then(|h| yaml_str(h, "Host"))
                    .or_else(|| yaml_str(v, "host"))
                    .or(hu_host),
                flow: yaml_str(v, "flow"),
                reality_public_key,
                reality_short_id,
                client_fingerprint: yaml_str(v, "client-fingerprint"),
                udp: yaml_bool(v, "udp"),
                transport,
                grpc_service_name,
                grpc_multi_mode,
                ..Default::default()
            })
        }
        "vless" => {
            // 传输类型覆盖 tcp/ws/grpc/httpupgrade；REALITY 仍只支持 TCP。
            let net = yaml_str(v, "network").unwrap_or_else(|| "tcp".into());
            let net_explicit = v.get("network").and_then(|x| x.as_str()).is_some();
            if !net_supported(&net) {
                return None;
            }
            let transport = explicit_net_transport(&net, net_explicit);
            if transport.as_deref() == Some("h2") && !yaml_bool(v, "tls").unwrap_or(false) {
                return None;
            }
            let uuid = yaml_str(v, "uuid").filter(|u| !u.is_empty())?;
            crate::proto::vless::parse_uuid(&uuid).ok()?;
            let reality = v.get("reality-opts");
            let reality_public_key = reality.and_then(|r| yaml_str(r, "public-key"));
            let reality_short_id = reality.and_then(|r| yaml_str(r, "short-id"));
            if reality.is_some() && reality_public_key.is_none() {
                return None;
            }
            let flow = yaml_str(v, "flow").filter(|f| !f.is_empty());
            if let Some(f) = flow.as_deref() {
                if f != "xtls-rprx-vision" {
                    return None;
                }
            }
            if reality.is_some() && yaml_str(v, "network").as_deref() == Some("ws") {
                return None;
            }
            // 4.0.7：net_transport("tcp") 返回 None（TCP 无独立传输层），
            // 旧写法 `!= Some("tcp")` 会把所有 Reality+TCP 节点判死、全部导入失败。
            // 只有明确是非 TCP 传输（ws/grpc/httpupgrade）才拒绝 Reality。
            if reality.is_some() && transport.as_deref().is_some_and(|t| t != "tcp") {
                return None;
            }
            let tls_on = reality.is_some()
                || yaml_bool(v, "tls")
                    .or_else(|| yaml_str(v, "tls").map(|t| t == "tls"))
                    .unwrap_or(false);
            let (grpc_service_name, grpc_multi_mode) = if transport.as_deref() == Some("grpc") {
                clash_grpc_opts(v)
            } else {
                (None, None)
            };
            // httpupgrade 与 h2 都把 path/host 存进同一组槽位（两者语义一致）。
            let (hu_path, hu_host) = match transport.as_deref() {
                Some("httpupgrade") => clash_httpupgrade_opts(v),
                Some("h2") => clash_h2_opts(v),
                _ => (None, None),
            };
            Some(Node {
                name,
                kind: "vless".into(),
                server,
                port,
                method: None,
                password: None,
                uuid: Some(uuid),
                sni: yaml_str(v, "servername").or_else(|| yaml_str(v, "sni")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(tls_on),
                ws_path: v
                    .get("ws-opts")
                    .and_then(|w| yaml_str(w, "path"))
                    .or_else(|| yaml_str(v, "path"))
                    .or(hu_path),
                ws_host: v
                    .get("ws-opts")
                    .and_then(|w| w.get("headers"))
                    .and_then(|h| yaml_str(h, "Host"))
                    .or_else(|| yaml_str(v, "host"))
                    .or(hu_host),
                flow,
                reality_public_key,
                reality_short_id,
                client_fingerprint: yaml_str(v, "client-fingerprint"),
                udp: yaml_bool(v, "udp"),
                transport,
                grpc_service_name,
                grpc_multi_mode,
                ..Default::default()
            })
        }
        "hysteria2" | "hy2" => {
            let password = yaml_str(v, "password").filter(|p| !p.is_empty())?;
            let (method, flow) = hysteria2_obfs(
                yaml_str(v, "obfs").as_deref(),
                yaml_str(v, "obfs-password").as_deref(),
            )?;
            Some(Node {
                name,
                kind: "hysteria2".into(),
                server,
                port,
                method,
                password: Some(password),
                uuid: None,
                sni: yaml_str(v, "sni").or_else(|| yaml_str(v, "servername")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(true),
                ws_path: None,
                ws_host: None,
                flow,
                // Clash/mihomo 用 `ports`（也接受 mihomo 的 `mport` 别名），
                port_hop: hysteria2_port_hop(
                    yaml_str(v, "ports")
                        .or_else(|| yaml_str(v, "mport"))
                        .as_deref(),
                ),
                pin_sha256: validated_hysteria2_pin(
                    ["pinSHA256", "pin-sha256", "fingerprint"]
                        .into_iter()
                        .find_map(|key| v.get(key))
                        .map(|pin| pin.as_str().unwrap_or("")),
                )?,
                udp: Some(yaml_bool(v, "udp").unwrap_or(true)),
                ..Default::default()
            })
        }
        "anytls" => {
            let password = yaml_str(v, "password").filter(|p| !p.is_empty())?;
            Some(Node {
                name,
                kind: "anytls".into(),
                server,
                port,
                method: None,
                password: Some(password),
                uuid: None,
                sni: yaml_str(v, "sni").or_else(|| yaml_str(v, "servername")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(true),
                ws_path: None,
                ws_host: None,
                flow: None,
                udp: Some(false),
                ..Default::default()
            })
        }
        "tuic" => {
            let uuid = yaml_str(v, "uuid").filter(|u| !u.is_empty())?;
            if crate::proto::tuic::parse_uuid(&uuid).is_none() {
                return None;
            }
            let password = yaml_str(v, "password").filter(|p| !p.is_empty())?;
            Some(Node {
                name,
                kind: "tuic".into(),
                server,
                port,
                method: None,
                password: Some(password),
                uuid: Some(uuid),
                sni: yaml_str(v, "sni").or_else(|| yaml_str(v, "servername")),
                insecure: yaml_bool(v, "skip-cert-verify"),
                tls: Some(true),
                ws_path: None,
                ws_host: None,
                flow: None,
                udp: Some(yaml_bool(v, "udp").unwrap_or(true)),
                ..Default::default()
            })
        }
        "socks5" | "socks" => {
            // 内核 SOCKS5 客户端只有明文通路；带 tls 的节点导入期明确拒绝，
            // 不能保存成“看似可用”的节点。
            if yaml_bool(v, "tls").unwrap_or(false) {
                return None;
            }
            Some(Node {
                name,
                kind: "socks5".into(),
                server,
                port,
                method: None,
                password: yaml_str(v, "password"),
                uuid: yaml_str(v, "username"),
                sni: None,
                insecure: None,
                tls: Some(false),
                ws_path: None,
                ws_host: None,
                flow: None,
                udp: yaml_bool(v, "udp"),
                ..Default::default()
            })
        }
        "http" | "https" => Some(Node {
            name,
            kind: "http".into(),
            server,
            port,
            method: None,
            password: yaml_str(v, "password"),
            uuid: yaml_str(v, "username"),
            sni: yaml_str(v, "sni").or_else(|| yaml_str(v, "servername")),
            insecure: yaml_bool(v, "skip-cert-verify"),
            tls: Some(kind == "https" || yaml_bool(v, "tls").unwrap_or(false)),
            ws_path: None,
            ws_host: None,
            flow: None,
            udp: yaml_bool(v, "udp"),
            ..Default::default()
        }),
        _ => None,
    }
}

/// 机场把「剩余流量」「套餐到期」这类订阅信息伪装成合法分享链接（vmess json 的 ps
/// 字段就是这行字），解析能过、连不上也没意义。只按节点名判定，并明确写进诊断，
/// 让用户能查「被丢了哪条」，不静默丢弃、不做「连不上再删」。
fn info_line_name(name: &str) -> bool {
    const KEYS: [&str; 9] = [
        "套餐",
        "剩余流量",
        "到期",
        "过期",
        "有效期",
        "续费",
        "官网",
        "过滤掉",
        "重置流量",
    ];
    let n = name.trim();
    !n.is_empty() && KEYS.iter().any(|k| n.contains(k))
}

fn info_line_diagnostic(raw: &str, line: usize, scheme: &str, name: &str) -> NodeDiagnostic {
    NodeDiagnostic {
        line,
        scheme: scheme.to_string(),
        category: "info_line".into(),
        reason: format!("订阅信息行（「{}」），已跳过，不计入节点", name.trim()),
        raw: redact_uri(raw),
    }
}

fn parse_uri_list(text: &str) -> ParseResult {
    let mut nodes = Vec::new();
    let mut diagnostics: Vec<NodeDiagnostic> = Vec::new();
    let mut total_lines = 0usize;
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total_lines += 1;
        match parse_uri(line) {
            Some(n) => {
                if info_line_name(&n.name) {
                    diagnostics.push(info_line_diagnostic(
                        line,
                        line_no + 1,
                        line.split("://").next().unwrap_or(""),
                        &n.name,
                    ));
                } else {
                    nodes.push(n)
                }
            }
            None => diagnostics.push(diagnose_uri(line, line_no + 1)),
        }
    }
    let counts = count_diagnostics(&diagnostics);
    let mut warnings = diagnostic_warnings(&diagnostics, &counts);
    for r in dedup_node_names(&mut nodes) {
        warnings.push(format!("重复节点名，已重命名为 {}", r));
    }
    ParseResult {
        nodes,
        rules: vec![],
        groups: vec![],
        proxy_groups: vec![],
        unsupported: diagnostics.len(),
        final_policy: None,
        warnings,
        routing: false,
        diagnostics,
        diagnostic_counts: counts,
        total_lines,
        rule_providers: vec![],
    }
}

fn parse_uri(line: &str) -> Option<Node> {
    let scheme = line.split("://").next()?.to_ascii_lowercase();
    match scheme.as_str() {
        "ss" => parse_ss(line),
        "trojan" => parse_trojan(line),
        "vless" => parse_vless(line),
        "vmess" => parse_vmess(line),
        "hysteria2" | "hy2" => parse_hysteria2(line),
        "tuic" => parse_tuic(line),
        "anytls" => parse_anytls(line),
        "wireguard" | "wg" => parse_wireguard(line),
        "snell" => parse_snell(line),
        "socks5" | "socks" => parse_socks(line),
        "http" | "https" => parse_http(line),
        _ => None,
    }
}

/// Url 对非特殊 scheme 的 IPv6 主机会保留方括号，内核连接需要裸地址。
fn host_of(u: &Url) -> Option<String> {
    u.host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
}

fn decode_name(u: &Url) -> String {
    let raw = u.fragment().unwrap_or("");
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .to_string()
}

/// 分享链接的 `udp=false` 开关：只认明确的布尔写法，未知值按缺省（跟随协议能力）。
fn uri_udp(q: &HashMap<String, String>) -> Option<bool> {
    q.get("udp")
        .and_then(|v| match v.to_ascii_lowercase().as_str() {
            "false" | "0" => Some(false),
            "true" | "1" => Some(true),
            _ => None,
        })
}

/// Hysteria2 的 `obfs`/`obfs-password` 映射。
/// 接受 Salamander（每包 8B salt + BLAKE2b-256）与 Gecko（Salamander 上的握手分片）；
/// 其他算法明确拒绝。
fn hysteria2_obfs(
    obfs: Option<&str>,
    password: Option<&str>,
) -> Option<(Option<String>, Option<String>)> {
    let obfs = obfs.map(str::trim).filter(|v| !v.is_empty());
    let password = password.map(str::trim).filter(|v| !v.is_empty());
    match (obfs, password) {
        (None, None) => Some((None, None)),
        (Some(kind), Some(psk))
            if kind.eq_ignore_ascii_case("salamander") || kind.eq_ignore_ascii_case("gecko") =>
        {
            Some((Some(kind.to_ascii_lowercase()), Some(psk.into())))
        }
        _ => None,
    }
}

/// 规范化端口列表，跳过无效段。空列表回落到节点主端口。
fn hysteria2_port_hop(expr: Option<&str>) -> Option<String> {
    let valid: Vec<_> = expr?
        .split(',')
        .map(str::trim)
        .filter_map(|segment| {
            if let Some((lo, hi)) = segment.split_once('-') {
                let (lo, hi) = (
                    lo.trim().parse::<u16>().ok()?,
                    hi.trim().parse::<u16>().ok()?,
                );
                return (lo != 0 && lo <= hi).then(|| format!("{lo}-{hi}"));
            }
            let port = segment.parse::<u16>().ok()?;
            (port != 0).then(|| port.to_string())
        })
        .collect();
    (!valid.is_empty()).then(|| valid.join(","))
}

/// 官方多端口 URI 把范围放在 authority。通用 URL 解析器只能读单端口，
/// 因此先保留范围，再用其中第一个端口解析其余字段。
fn hysteria2_url(line: &str) -> Option<(Url, Option<String>)> {
    match Url::parse(line) {
        Ok(url) => return Some((url, None)),
        Err(url::ParseError::InvalidPort) => {}
        Err(_) => return None,
    }
    let (scheme, rest) = line.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);
    let (host, expr) = authority.rsplit_once(':')?;
    if !expr.contains([',', '-']) {
        return None;
    }
    let ports = hysteria2_port_hop(Some(expr))?;
    let first = ports.split([',', '-']).next()?;
    let url = Url::parse(&format!("{scheme}://{host}:{first}{suffix}")).ok()?;
    Some((url, Some(ports)))
}

fn validated_hysteria2_pin(value: Option<&str>) -> Option<Option<String>> {
    match value {
        Some(pin) => crate::proto::hysteria2::parse_cert_pin(pin).map(|_| Some(pin.to_owned())),
        None => Some(None),
    }
}

/// Hysteria2 分享链接支持官方 authority 范围及常见的 mport / ports 参数。
fn parse_hysteria2(line: &str) -> Option<Node> {
    let (u, authority_ports) = hysteria2_url(line)?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let (method, flow) = hysteria2_obfs(
        q.get("obfs").map(String::as_str),
        q.get("obfs-password")
            .or_else(|| q.get("obfs_password"))
            .map(String::as_str),
    )?;
    let mut password = percent_encoding::percent_decode_str(u.username())
        .decode_utf8()
        .ok()?
        .into_owned();
    if password.is_empty() {
        return None;
    }
    if let Some(part) = u.password() {
        password.push(':');
        password.push_str(
            &percent_encoding::percent_decode_str(part)
                .decode_utf8()
                .ok()?,
        );
    }
    let insecure = q
        .get("insecure")
        .or_else(|| q.get("allowInsecure"))
        .or_else(|| q.get("skip-cert-verify"))
        .map(|v| matches!(v.as_str(), "1" | "true" | "True" | "TRUE"));
    let udp = uri_udp(&q).unwrap_or(true);
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "hysteria2".into(),
        server: host,
        port,
        method,
        password: Some(password),
        uuid: None,
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure,
        // Hysteria2 固定跑在 QUIC/TLS 上，没有明文模式。
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow,
        port_hop: authority_ports.or_else(|| {
            hysteria2_port_hop(
                q.get("mport")
                    .or_else(|| q.get("ports"))
                    .map(String::as_str),
            )
        }),
        pin_sha256: validated_hysteria2_pin(q.get("pinSHA256").map(String::as_str))?,
        // Hysteria2 UDP relay 已接入 QUIC DATAGRAM；允许 `udp=false` 查询参数关闭。
        udp: Some(udp),
        ..Default::default()
    })
}

/// TUIC 分享链接：`tuic://uuid:password@host:port?sni=...&insecure=1#name`。
/// 兼容 `tuic://uuid@host:port?password=...` 的旧写法；UUID 必须能被内核解析成
/// 16 字节认证 label，密码缺一不可。
/// `wireguard://<私钥>@host:port?publickey=&address=&presharedkey=&mtu=&allowedips=#name`
/// 私钥/公钥是 base64（可能含 + / =），必须先百分号解码再按长度校验。
fn parse_wireguard(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(51820);
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let private_key = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    let public_key = q
        .get("publickey")
        .or_else(|| q.get("public-key"))
        .or_else(|| q.get("peer"))
        .cloned()?;
    // 长度校验放在解析期：进到内核再失败，用户只会看到「连不上」。
    crate::proto::wireguard::parse_key(&private_key, "私钥").ok()?;
    crate::proto::wireguard::parse_key(&public_key, "对端公钥").ok()?;
    let address = q
        .get("address")
        .or_else(|| q.get("ip"))
        .cloned()
        .filter(|s| !s.trim().is_empty())?;
    let preshared = q
        .get("presharedkey")
        .or_else(|| q.get("pre-shared-key"))
        .or_else(|| q.get("preshared-key"))
        .cloned()
        .filter(|s| !s.trim().is_empty());
    if let Some(psk) = preshared.as_deref() {
        crate::proto::wireguard::parse_key(psk, "预共享密钥").ok()?;
    }
    let mtu = q
        .get("mtu")
        .and_then(|m| m.parse::<u16>().ok())
        .map(|m| m.clamp(576, 1500));
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "wireguard".into(),
        server: host,
        port,
        method: None,
        password: Some(private_key),
        uuid: None,
        sni: None,
        insecure: None,
        tls: None,
        ws_path: None,
        // 复用 ws_host 存本地隧道地址（10.x.x.x/32），与 Clash 分支一致。
        ws_host: Some(address),
        flow: None,
        reality_public_key: Some(public_key),
        preshared_key: preshared,
        mtu,
        allowed_ips: q
            .get("allowedips")
            .or_else(|| q.get("allowed-ips"))
            .cloned(),
        udp: Some(false),
        ..Default::default()
    })
}

/// `snell://<psk>@host:port?version=2#name`
fn parse_snell(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let psk = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    if psk.is_empty() {
        return None;
    }
    let version = q
        .get("version")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1);
    if !(1..=3).contains(&version) {
        return None;
    }
    if q.get("obfs").is_some() {
        return None;
    }
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "snell".into(),
        server: host,
        port,
        method: Some(version.to_string()),
        password: Some(psk),
        uuid: None,
        sni: None,
        insecure: None,
        tls: None,
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(false),
        ..Default::default()
    })
}

fn parse_tuic(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let uuid = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    if crate::proto::tuic::parse_uuid(&uuid).is_none() {
        return None;
    }
    let password = u
        .password()
        .map(|p| {
            percent_encoding::percent_decode_str(p)
                .decode_utf8_lossy()
                .to_string()
        })
        .filter(|p| !p.is_empty())
        .or_else(|| q.get("password").cloned().filter(|p| !p.is_empty()))?;
    let insecure = q
        .get("insecure")
        .or_else(|| q.get("allowInsecure"))
        .or_else(|| q.get("skip-cert-verify"))
        .map(|v| matches!(v.as_str(), "1" | "true" | "True" | "TRUE"));
    let udp = uri_udp(&q).unwrap_or(true);
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "tuic".into(),
        server: host,
        port,
        method: None,
        password: Some(password),
        uuid: Some(uuid),
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure,
        // TUIC 固定跑在 QUIC/TLS 上，没有明文模式。
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        // TUIC UDP relay 已接入；仍允许 `udp=false` 查询参数显式关闭。
        udp: Some(udp),
        ..Default::default()
    })
}

fn decode_ss_userinfo(raw: &str) -> Option<(String, String)> {
    // SIP002 允许 `method:password` 明文（可百分号编码），也允许整段 Base64。
    // 先按百分号解码后的明文找冒号；解不出来再回退 Base64。
    let plain = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .ok()?
        .to_string();
    if let Some((method, password)) = plain.split_once(':') {
        if !method.trim().is_empty() && !password.is_empty() {
            return Some((method.trim().to_string(), password.to_string()));
        }
    }
    let decoded = b64_decode(raw)?;
    let cred = String::from_utf8(decoded).ok()?;
    let (method, password) = cred.split_once(':')?;
    if method.trim().is_empty() || password.is_empty() {
        return None;
    }
    Some((method.trim().to_string(), password.to_string()))
}

fn parse_ss(line: &str) -> Option<Node> {
    let body = line.strip_prefix("ss://")?;
    // SIP003 plugin 需要额外的本地插件进程；内核没有实现，不能静默丢掉 query 后
    // 把带插件的节点当普通 SS 导入（否则用户会得到一个必然连不上的节点）。
    let before_fragment = body.split_once('#').map(|(a, _)| a).unwrap_or(body);
    if let Some((_, query)) = before_fragment.split_once('?') {
        if query.split('&').any(|p| {
            p.split_once('=')
                .map(|(k, _)| k.eq_ignore_ascii_case("plugin"))
                .unwrap_or(false)
        }) {
            return None;
        }
    }
    let (main, fragment) = match body.split_once('#') {
        Some((a, b)) => (a, Some(b.to_string())),
        None => (body, None),
    };
    let main = main.split('?').next().unwrap_or(main);
    let name = fragment
        .map(|f| {
            percent_encoding::percent_decode_str(&f)
                .decode_utf8_lossy()
                .to_string()
        })
        .unwrap_or_default();

    if let Some((userinfo, hostpart)) = main.rsplit_once('@') {
        let (method, password) = decode_ss_userinfo(userinfo)?;
        if !ss_method_supported(&method) {
            return None;
        }
        let (host, port) = split_host_port(hostpart)?;
        return Some(Node {
            name: if name.is_empty() {
                format!("{}:{}", host, port)
            } else {
                name
            },
            kind: "ss".into(),
            server: host,
            port,
            method: Some(method),
            password: Some(password),
            uuid: None,
            sni: None,
            insecure: None,
            tls: None,
            ws_path: None,
            ws_host: None,
            flow: None,
            udp: None,
            ..Default::default()
        });
    }
    // 全 base64 旧格式
    let decoded = b64_decode(main)?;
    let text = String::from_utf8(decoded).ok()?;
    let (cred, hostpart) = text.rsplit_once('@')?;
    let (method, password) = cred.split_once(':')?;
    if !ss_method_supported(method) {
        return None;
    }
    let (host, port) = split_host_port(hostpart)?;
    Some(Node {
        name: if name.is_empty() {
            format!("{}:{}", host, port)
        } else {
            name
        },
        kind: "ss".into(),
        server: host,
        port,
        method: Some(method.to_string()),
        password: Some(password.to_string()),
        uuid: None,
        sni: None,
        insecure: None,
        tls: None,
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: None,
        ..Default::default()
    })
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim_end_matches('/');
    let (host, port) = if s.starts_with('[') {
        let end = s.find(']')?;
        let host = s[1..end].to_string();
        let port = s[end + 1..].trim_start_matches(':').parse::<u16>().ok()?;
        (host, port)
    } else {
        let (h, p) = s.rsplit_once(':')?;
        (h.to_string(), p.parse::<u16>().ok()?)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

/// AnyTLS 分享链接：`anytls://password@host:port?sni=...&insecure=1`。
/// AnyTLS 认证密码放在 userinfo；TLS 固定开启，协议本身不做 UDP。
fn parse_anytls(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let password = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    if password.is_empty() {
        return None;
    }
    let insecure = q
        .get("insecure")
        .or_else(|| q.get("allowInsecure"))
        .or_else(|| q.get("skip-cert-verify"))
        .map(|v| matches!(v.as_str(), "1" | "true" | "True" | "TRUE"));
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "anytls".into(),
        server: host,
        port,
        method: None,
        password: Some(password),
        uuid: None,
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure,
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(false),
        ..Default::default()
    })
}

fn parse_trojan(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let password = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    // Trojan 只支持 TCP/WS；Reality 只接 TCP。flow 是 VLESS Vision 的参数，
    // Trojan 节点带 flow 仍然拒绝。
    if q.get("flow").map(|f| !f.is_empty()).unwrap_or(false) {
        return None;
    }
    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let reality = security == "reality";
    let reality_public_key = q.get("pbk").cloned();
    if reality && reality_public_key.is_none() {
        return None;
    }
    let network = q
        .get("type")
        .cloned()
        .or_else(|| q.get("network").cloned())
        .unwrap_or_else(|| "tcp".into());
    if !net_supported(&network) {
        return None;
    }
    let transport = net_transport(&network);
    // 4.0.7：同上，TCP 的 transport 是 None，不能要求它等于 Some("tcp")。
    if reality && transport.as_deref().is_some_and(|t| t != "tcp") {
        return None;
    }
    let insecure = q.get("allowInsecure").map(|v| v == "1" || v == "true");
    let grpc_service_name = if transport.as_deref() == Some("grpc") {
        q.get("serviceName")
            .or_else(|| q.get("servicename"))
            .or_else(|| q.get("path"))
            .cloned()
            .map(|s| s.trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let grpc_multi_mode = q.get("mode").map(|m| m.eq_ignore_ascii_case("multi"));
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "trojan".into(),
        server: host,
        port,
        method: None,
        password: Some(password),
        uuid: None,
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure,
        tls: Some(true),
        ws_path: q.get("path").cloned(),
        ws_host: q.get("host").cloned(),
        flow: None,
        reality_public_key,
        reality_short_id: q.get("sid").cloned(),
        client_fingerprint: q.get("fp").cloned(),
        udp: uri_udp(&q),
        transport,
        grpc_service_name,
        grpc_multi_mode,
        ..Default::default()
    })
}

fn parse_vless(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let port = u.port().unwrap_or(443);
    let uuid = u.username().to_string();
    if uuid.is_empty() {
        return None;
    }
    // 与 Clash 导入、拨号层使用同一套 UUID 校验：非空但格式错误的 VLESS
    // 链接曾被计入有效节点，刷新时顶掉同来源的可用线路。
    if crate::proto::vless::parse_uuid(&uuid).is_err() {
        return None;
    }
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    // 传输类型：tcp/ws/grpc/httpupgrade；Reality 只接 TCP。
    let network_raw = q.get("type").cloned().unwrap_or_default();
    let network_explicit = !network_raw.trim().is_empty();
    let network = if network_raw.trim().is_empty() {
        "tcp".to_string()
    } else {
        network_raw
    };
    if !net_supported(&network) {
        return None;
    }
    let transport = explicit_net_transport(&network, network_explicit);
    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let reality = security == "reality";
    let reality_public_key = q.get("pbk").cloned();
    if reality && reality_public_key.is_none() {
        return None;
    }
    // 4.0.7：同上，TCP 的 transport 是 None，不能要求它等于 Some("tcp")。
    if reality && transport.as_deref().is_some_and(|t| t != "tcp") {
        return None;
    }
    let flow = q.get("flow").cloned().filter(|f| !f.is_empty());
    if let Some(f) = flow.as_deref() {
        if f != "xtls-rprx-vision" {
            return None;
        }
    }
    // VLESS 分享链接规范：security 缺省为 none（明文 TCP），不能默认按 TLS 处理。
    // gRPC 例外：它本身就要求 TLS，服务端按 h2 提供服务，这里强制置位。
    let tls = reality || security == "tls" || transport.as_deref() == Some("grpc");
    // 明文 h2 拨号层明确拒绝；导入期就拦下，避免保存必然连不上的节点。
    if transport.as_deref() == Some("h2") && !tls {
        return None;
    }
    let path_host = transport.as_deref() == Some("ws")
        || transport.as_deref() == Some("h2")
        || transport.as_deref() == Some("httpupgrade");
    // gRPC 的 serviceName 在分享链接里是 serviceName=；也有写 path= 的。
    let grpc_service_name = if transport.as_deref() == Some("grpc") {
        q.get("serviceName")
            .or_else(|| q.get("servicename"))
            .or_else(|| q.get("path"))
            .cloned()
            .map(|s| s.trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let grpc_multi_mode = q.get("mode").map(|m| m.eq_ignore_ascii_case("multi"));
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "vless".into(),
        server: host,
        port,
        method: Some(network),
        password: None,
        uuid: Some(uuid),
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure: q.get("allowInsecure").map(|v| v == "1" || v == "true"),
        tls: Some(tls),
        ws_path: if path_host {
            q.get("path").cloned()
        } else {
            None
        },
        ws_host: if path_host {
            q.get("host").cloned()
        } else {
            None
        },
        flow,
        reality_public_key,
        reality_short_id: q.get("sid").cloned(),
        client_fingerprint: q.get("fp").cloned(),
        udp: uri_udp(&q),
        transport,
        grpc_service_name,
        grpc_multi_mode,
        ..Default::default()
    })
}

fn vmess_json(line: &str) -> Option<Value> {
    let body = line.trim().strip_prefix("vmess://")?;
    let payload = body.split('#').next().unwrap_or(body);
    let decoded = b64_decode(payload)?;
    serde_json::from_slice::<Value>(&decoded).ok()
}

fn vmess_aid(v: &Value) -> u64 {
    v.get("aid")
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0)
}

fn vmess_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn parse_vmess(line: &str) -> Option<Node> {
    let v = vmess_json(line)?;
    let add = vmess_str(&v, "add")
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = v.get("port").and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
    })?;
    let id = vmess_str(&v, "id").trim();
    if add.is_empty() || !(1..=65535).contains(&port) || id.is_empty() {
        return None;
    }
    // 旧 MD5 认证（alterId > 0）明确不做；AEAD 只接受 alterId=0。
    if vmess_aid(&v) > 0 {
        return None;
    }
    let net_raw = vmess_str(&v, "net").to_ascii_lowercase();
    let net_explicit = !net_raw.trim().is_empty();
    let net = if net_raw.is_empty() {
        "tcp".to_string()
    } else {
        net_raw
    };
    if !net_supported(&net) {
        return None;
    }
    let transport = explicit_net_transport(&net, net_explicit);
    let scy = {
        let s = vmess_str(&v, "scy").to_ascii_lowercase();
        if s.is_empty() {
            "auto".to_string()
        } else {
            s
        }
    };
    if !matches!(
        scy.as_str(),
        "auto" | "aes-128-gcm" | "aes128-gcm" | "chacha20-poly1305" | "chacha20"
    ) {
        return None;
    }
    crate::proto::vless::parse_uuid(id).ok()?;
    let fragment = line
        .split_once('#')
        .map(|(_, f)| {
            percent_encoding::percent_decode_str(f)
                .decode_utf8_lossy()
                .to_string()
        })
        .unwrap_or_default();
    let name = if !fragment.is_empty() {
        fragment
    } else {
        let ps = vmess_str(&v, "ps").trim();
        if ps.is_empty() {
            format!("{}:{}", add, port)
        } else {
            ps.to_string()
        }
    };
    let tls = match v.get("tls") {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(raw)) => {
            let r = raw.to_ascii_lowercase();
            r == "tls" || r == "true" || r == "1"
        }
        _ => false,
    };
    // 明文 h2 拨号层会拒绝，分享链接必须在导入期就拒绝，避免“导入成功、连接必失败”。
    if transport.as_deref() == Some("h2") && !tls {
        return None;
    }
    let ws = transport.as_deref() == Some("ws");
    // h2 与 ws 共用 ws_path/ws_host 槽位：proto/h2.rs 用它们作 :path 与 Host。
    // 分享链接的 path/host 之前只在 ws 时保存，VMess H2 会退回默认 / 和 SNI。
    let h2_style = matches!(transport.as_deref(), Some("h2") | Some("httpupgrade"));
    // gRPC：vmess 链接里 serviceName 写在 `path`；multiMode 看 `type` 后缀或 mode。
    let grpc_service_name = if transport.as_deref() == Some("grpc") {
        let p = vmess_str(&v, "path").trim().trim_matches('/').to_string();
        if p.is_empty() {
            None
        } else {
            Some(p)
        }
    } else {
        None
    };
    let grpc_multi_mode = if transport.as_deref() == Some("grpc") {
        Some(vmess_str(&v, "mode").eq_ignore_ascii_case("multi"))
    } else {
        None
    };
    let insecure = v
        .get("allowInsecure")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
        || v.get("verify").and_then(|x| x.as_bool()) == Some(false);
    Some(Node {
        name,
        kind: "vmess".into(),
        server: add.to_string(),
        port: port as u16,
        method: Some(scy),
        password: None,
        uuid: Some(id.to_string()),
        sni: {
            let s = vmess_str(&v, "sni").trim();
            if s.is_empty() {
                let h = vmess_str(&v, "host").trim();
                if h.is_empty() {
                    None
                } else {
                    Some(h.to_string())
                }
            } else {
                Some(s.to_string())
            }
        },
        insecure: Some(insecure),
        tls: Some(tls),
        ws_path: if ws || h2_style {
            let p = vmess_str(&v, "path").trim();
            Some(if p.is_empty() {
                "/".into()
            } else {
                p.to_string()
            })
        } else {
            None
        },
        ws_host: if ws || h2_style {
            let h = vmess_str(&v, "host").trim();
            if h.is_empty() {
                None
            } else {
                Some(h.to_string())
            }
        } else {
            None
        },
        flow: None,
        udp: Some(false),
        transport,
        grpc_service_name,
        grpc_multi_mode,
        ..Default::default()
    })
}

fn classify_vmess_failure(raw: &str) -> (&'static str, String) {
    let Some(v) = vmess_json(raw) else {
        return ("invalid", "VMess 链接不是有效的 Base64 JSON".into());
    };
    if vmess_aid(&v) > 0 {
        return (
            "unsupported_param",
            "不支持 alterId>0（旧 MD5 认证）".into(),
        );
    }
    let net = vmess_str(&v, "net").to_ascii_lowercase();
    if !net.is_empty() && !net_supported(&net) {
        return (
            "unsupported_param",
            format!("不支持传输类型 {}（仅 tcp/ws/grpc/httpupgrade）", net),
        );
    }
    let scy = vmess_str(&v, "scy").to_ascii_lowercase();
    if !scy.is_empty()
        && !matches!(
            scy.as_str(),
            "auto" | "aes-128-gcm" | "aes128-gcm" | "chacha20-poly1305" | "chacha20"
        )
    {
        return ("unsupported_param", format!("不支持加密方式 {}", scy));
    }
    ("invalid", "VMess 缺少有效 add/port/id".into())
}

fn parse_socks(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    // socks5+tls 没有 TLS 通路，导入期明确拒绝，不能把 tls 参数丢掉后当明文节点。
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let wants_tls = q
        .get("tls")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        || q.get("security")
            .is_some_and(|v| v.eq_ignore_ascii_case("tls"));
    if wants_tls {
        return None;
    }
    let port = u.port().unwrap_or(1080);
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "socks5".into(),
        server: host,
        port,
        method: None,
        password: Some(
            percent_encoding::percent_decode_str(u.password().unwrap_or(""))
                .decode_utf8_lossy()
                .to_string(),
        ),
        uuid: Some(
            percent_encoding::percent_decode_str(u.username())
                .decode_utf8_lossy()
                .to_string(),
        ),
        sni: None,
        insecure: None,
        tls: None,
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: None,
        ..Default::default()
    })
}

fn parse_http(line: &str) -> Option<Node> {
    let u = Url::parse(line).ok()?;
    let host = host_of(&u)?;
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let port = u
        .port()
        .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let user = percent_encoding::percent_decode_str(u.username())
        .decode_utf8_lossy()
        .to_string();
    let pass = u.password().map(|p| {
        percent_encoding::percent_decode_str(p)
            .decode_utf8_lossy()
            .to_string()
    });
    if user.is_empty() && pass.is_none() && u.port().is_none() {
        return None;
    }
    let insecure = q
        .get("allowInsecure")
        .or_else(|| q.get("insecure"))
        .or_else(|| q.get("skip-cert-verify"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    Some(Node {
        node_id: String::new(),
        name: {
            let n = decode_name(&u);
            if n.is_empty() {
                format!("{}:{}", host, port)
            } else {
                n
            }
        },
        kind: "http".into(),
        server: host,
        port,
        method: None,
        password: pass,
        uuid: if user.is_empty() { None } else { Some(user) },
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        insecure: Some(insecure),
        tls: Some(u.scheme() == "https"),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: None,
        ..Default::default()
    })
}

pub fn parse_to_json(text: &str) -> String {
    parse_subscription(text).to_json()
}

#[allow(dead_code)]
pub fn value_of(json_text: &str) -> Option<Value> {
    serde_json::from_str(json_text).ok()
}

#[cfg(test)]
mod tests {
    /// Clash 订阅的 `ports` 与分享链接的 `mport` 必须落到 Node.port_hop：
    /// 内核的导入器不认这两个字段时，端口跳跃只在壳层生效，内核仍拨固定端口。
    #[test]
    fn clash_http_keeps_tls_sni_verify_and_socks5_tls_is_rejected() {
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: http
name: h
server: proxy.example
port: 443
username: u
password: p
tls: true
sni: edge.example
skip-cert-verify: true
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("HTTP TLS 节点应可导入");
        assert_eq!(n.tls, Some(true));
        assert_eq!(n.sni.as_deref(), Some("edge.example"));
        assert_eq!(n.insecure, Some(true));

        let s = serde_yaml::from_str::<serde_yaml::Value>(
            "type: socks5\nname: s\nserver: proxy.example\nport: 1080\ntls: true\n",
        )
        .unwrap();
        assert!(
            super::clash_node(&s).is_none(),
            "SOCKS5 over TLS 缺 TLS 通路，导入期必须拒绝"
        );
        let d = super::clash_diagnostic(&s, 1);
        assert!(d.reason.contains("SOCKS5 over TLS"), "{}", d.reason);
    }

    #[test]
    fn ss_accepts_sip002_percent_userinfo_and_rejects_unsupported() {
        let n = super::parse_ss("ss://aes-256-gcm:p%40ss@1.2.3.4:8388#node")
            .expect("SIP002 非 Base64 用户信息应可解析");
        assert_eq!(n.method.as_deref(), Some("aes-256-gcm"));
        assert_eq!(n.password.as_deref(), Some("p@ss"));

        assert!(
            super::parse_ss("ss://2022-blake3-aes-128-gcm:p@1.2.3.4:8388#node").is_none(),
            "未知加密方式必须在导入期拒绝"
        );
        assert!(
            super::parse_ss("ss://aes-256-gcm:p@1.2.3.4:8388?plugin=obfs-local#node").is_none(),
            "SIP003 插件必须在导入期拒绝"
        );

        let y = serde_yaml::from_str::<serde_yaml::Value>(
            "type: ss\nname: s\nserver: 1.2.3.4\nport: 8388\ncipher: 2022-blake3-aes-128-gcm\npassword: p\n",
        )
        .unwrap();
        assert!(super::clash_node(&y).is_none());
        let y2 = serde_yaml::from_str::<serde_yaml::Value>(
            "type: ss\nname: s\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\nplugin: obfs\n",
        )
        .unwrap();
        assert!(super::clash_node(&y2).is_none());
    }

    #[test]
    fn explicit_tcp_is_not_turned_into_websocket() {
        let n = super::parse_vless(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&path=%2Fx&host=a.example&security=none#n",
        )
        .expect("显式 TCP VLESS 应可解析");
        assert_eq!(n.transport.as_deref(), Some("tcp"));
        assert!(n.ws_path.is_none(), "显式 TCP 不能保存 ws path");
        assert!(n.ws_host.is_none(), "显式 TCP 不能保存 ws host");
        assert_eq!(n.transport_kind(), "tcp");
    }

    #[test]
    fn vmess_h2_keeps_path_host_and_rejects_plaintext_h2() {
        use base64::Engine as _;
        let json = r#"{"v":"2","ps":"h2","add":"1.2.3.4","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"h2","host":"h2.example","path":"/h2","tls":"tls"}"#;
        let link = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(json)
        );
        let n = super::parse_vmess(&link).expect("VMess H2 应可解析");
        assert_eq!(n.transport.as_deref(), Some("h2"));
        assert_eq!(n.ws_path.as_deref(), Some("/h2"));
        assert_eq!(n.ws_host.as_deref(), Some("h2.example"));

        let plain = json.replace("\"tls\":\"tls\"", "\"tls\":\"\"");
        let link = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(plain)
        );
        assert!(
            super::parse_vmess(&link).is_none(),
            "明文 H2 拨号层拒绝，导入期必须同步拒绝"
        );
    }

    #[test]
    fn wireguard_invalid_explicit_psk_is_rejected_not_silently_dropped() {
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: wireguard
name: wg
server: 1.2.3.4
port: 51820
private-key: "0000000000000000000000000000000000000000000000000000000000000000"
public-key: "1111111111111111111111111111111111111111111111111111111111111111"
ip: 10.0.0.2/32
pre-shared-key: bad
"#,
        )
        .unwrap();
        assert!(
            super::clash_node(&y).is_none(),
            "显式非法 PSK 必须拒绝，不能生成无 PSK 节点"
        );
        let d = super::clash_diagnostic(&y, 7);
        assert!(d.reason.contains("预共享密钥"), "{}", d.reason);
    }

    #[test]
    fn hysteria2_port_hop_from_clash_and_link() {
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: hysteria2
name: hy
server: h
port: 443
password: p
sni: a.com
ports: 20000-20010,30000
obfs: salamander
obfs-password: s
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("hy2 节点应可导入");
        assert_eq!(n.port_hop.as_deref(), Some("20000-20010,30000"));

        // mihomo 的别名 mport
        let y2 = serde_yaml::from_str::<serde_yaml::Value>(
            "type: hysteria2\nname: hy2\nserver: h\nport: 443\npassword: p\nmport: 41000-41002\n",
        )
        .unwrap();
        let n2 = super::clash_node(&y2).expect("hy2 节点应可导入");
        assert_eq!(n2.port_hop.as_deref(), Some("41000-41002"));

        let official =
            super::parse_hysteria2("hysteria2://p@[2001:db8::1]:20000-20005,30000/?sni=a.com#hy")
                .expect("官方 IPv6 多端口链接应可解析");
        assert_eq!(official.server, "2001:db8::1");
        assert_eq!(official.port, 20000);
        assert_eq!(official.port_hop.as_deref(), Some("20000-20005,30000"));
        assert_eq!(official.name, "hy");

        // 兼容带 mport 查询参数的分享链接。
        let link = super::parse_hysteria2("hysteria2://p@h:443/?sni=a.com&mport=20000-30000,50000")
            .expect("hy2 链接应可解析");
        assert_eq!(link.port_hop.as_deref(), Some("20000-30000,50000"));
        // 也接受 ports 别名
        let link2 = super::parse_hysteria2("hysteria2://p@h:443/?ports=30000-30010")
            .expect("hy2 链接应可解析");
        assert_eq!(link2.port_hop.as_deref(), Some("30000-30010"));
        // 坏表达式不阻断导入，只回落固定端口
        let bad =
            super::parse_hysteria2("hysteria2://p@h:443/?mport=abc").expect("hy2 链接应可解析");
        assert!(bad.port_hop.is_none(), "非法端口表达式不能写进节点");
        assert_eq!(bad.port, 443);
    }

    #[test]
    fn wireguard_allowed_ips_accepts_yaml_list() {
        // Clash 标准写法是 YAML 列表；只读 as_str 会整条丢掉，
        // 结果限定网段的隧道被当成全流量。
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: wireguard
name: wg
server: h
port: 51820
private-key: aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
public-key: i7P7iHlkSpXA4j7g0aiGsFKI/lTwvsp/zEJo739zN7s=
ip: 10.0.0.2
allowed-ips:
  - 10.8.0.0/16
  - 192.168.0.0/16
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("WG 节点应可导入");
        assert_eq!(
            n.allowed_ips.as_deref(),
            Some("10.8.0.0/16,192.168.0.0/16"),
            "列表型 allowed-ips 必须拼成逗号串保留"
        );
        // 字符串写法仍要兼容
        let y2 = serde_yaml::from_str::<serde_yaml::Value>(
            "type: wireguard\nname: wg\nserver: h\nport: 51820\nprivate-key: aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\npublic-key: i7P7iHlkSpXA4j7g0aiGsFKI/lTwvsp/zEJo739zN7s=\nip: 10.0.0.2\nallowed-ips: 0.0.0.0/0\n",
        )
        .unwrap();
        let n2 = super::clash_node(&y2).unwrap();
        assert_eq!(n2.allowed_ips.as_deref(), Some("0.0.0.0/0"));
    }

    #[test]
    fn clash_vmess_and_vless_invalid_uuid_are_rejected_at_import() {
        let vmess = serde_yaml::from_str::<serde_yaml::Value>(
            "type: vmess\nname: bad-vmess\nserver: h\nport: 443\nuuid: not-a-uuid\n",
        )
        .unwrap();
        assert!(super::clash_node(&vmess).is_none());
        let vmess_diag = super::clash_diagnostic(&vmess, 1);
        assert!(vmess_diag.reason.contains("UUID"), "{}", vmess_diag.reason);

        let vless = serde_yaml::from_str::<serde_yaml::Value>(
            "type: vless\nname: bad-vless\nserver: h\nport: 443\nuuid: 1234\n",
        )
        .unwrap();
        assert!(super::clash_node(&vless).is_none());
        let vless_diag = super::clash_diagnostic(&vless, 1);
        assert!(vless_diag.reason.contains("UUID"), "{}", vless_diag.reason);
    }

    #[test]
    fn vless_share_link_invalid_uuid_is_rejected() {
        let v: Value = serde_json::from_str(&parse_to_json(
            "vless://not-a-uuid@example.com:443?security=tls#bad",
        ))
        .unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
        assert_eq!(v["diagnostics"][0]["category"], "invalid");
        let diag = &v["diagnostics"][0];
        assert!(
            diag["reason"].as_str().unwrap_or("").contains("UUID"),
            "诊断必须说明 UUID 无效：{}",
            diag
        );
    }

    #[test]
    fn clash_node_empty_server_is_rejected() {
        let yaml = "proxies:\n  - {name: empty, type: vless, server: '', port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
        assert_eq!(v["diagnostics"][0]["category"], "invalid");
        assert!(v["diagnostics"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("server"));
    }

    #[test]
    fn h2c_nodes_are_rejected_at_import_time() {
        // h2c（明文 h2）没实现：导入期就必须拒，不能导入后才在 TLS 握手失败。
        let plain = serde_yaml::from_str::<serde_yaml::Value>(
            "type: vmess\nname: x\nserver: h\nport: 1\nuuid: 11111111-1111-1111-1111-111111111111\nnetwork: h2\ntls: false\n",
        )
        .unwrap();
        assert!(super::clash_node(&plain).is_none(), "h2 无 TLS 必须拒绝");
        let tls = serde_yaml::from_str::<serde_yaml::Value>(
            "type: vmess\nname: x\nserver: h\nport: 1\nuuid: 11111111-1111-1111-1111-111111111111\nnetwork: h2\ntls: true\n",
        )
        .unwrap();
        assert!(super::clash_node(&tls).is_some(), "h2 + TLS 必须照常导入");
    }

    #[test]
    fn snell_defaults_to_v1_like_reference_impl() {
        // 未写版本时必须按 v1 处理：写 v3 会让 v1 节点的加密算法选错、握手必失败。
        let n = super::parse_uri("snell://p@1.2.3.4:8388#x").expect("snell:// 应可导入");
        assert_eq!(n.method.as_deref(), Some("1"));
    }

    #[test]
    fn snell_clash_node_maps_psk_and_version() {
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: snell
name: snell-hk
server: sn.example.com
port: 8388
psk: "my-secret"
version: 2
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("snell 节点必须被识别");
        assert_eq!(n.kind, "snell");
        assert_eq!(n.password.as_deref(), Some("my-secret"));
        // 版本寄存在 method 槽位，内核按它选 AEAD 与 cmd 字节。
        assert_eq!(n.method.as_deref(), Some("2"));
        assert_eq!(n.udp, Some(false));
    }

    #[test]
    fn snell_with_obfs_is_rejected_not_faked() {
        // obfs 层没实现：宁可导入期丢弃，也不要给一个握手必失败的节点。
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            "type: snell\nname: x\nserver: h\nport: 1\npsk: p\nversion: 2\nobfs-opts:\n  mode: http\n",
        )
        .unwrap();
        assert!(super::clash_node(&y).is_none());
    }

    #[test]
    fn snell_uri_roundtrip() {
        let n = super::parse_uri("snell://pass123@1.2.3.4:8388?version=3#hkg")
            .expect("snell:// 必须可导入");
        assert_eq!(n.kind, "snell");
        assert_eq!(n.password.as_deref(), Some("pass123"));
        assert_eq!(n.method.as_deref(), Some("3"));
        assert!(
            super::parse_uri("snell://p@1.2.3.4:8388?version=4").is_none(),
            "v4 未实现必须拒绝"
        );
    }

    #[test]
    fn h2_transport_is_accepted_and_maps_opts() {
        // 4.0.9 之前 h2 不在 net_supported 里，整条节点会被静默丢弃。
        assert!(super::net_supported("h2"));
        assert!(super::net_supported("H2"));
        assert_eq!(super::net_transport("h2"), Some("h2".to_string()));

        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: vless
name: h2-node
server: h2.example.com
port: 443
uuid: 11111111-2222-3333-4444-555555555555
network: h2
tls: true
h2-opts:
  host:
    - cdn.example.com
  path: /tunnel
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("h2 节点必须被识别");
        assert_eq!(n.transport.as_deref(), Some("h2"));
        assert_eq!(n.ws_path.as_deref(), Some("/tunnel"));
        assert_eq!(n.ws_host.as_deref(), Some("cdn.example.com"));
    }

    #[test]
    fn wireguard_clash_node_parses_all_fields() {
        // Clash 的 wireguard 用 private-key/public-key/ip 这组字段，
        // 私钥必须进 password、对端公钥进 reality_public_key，否则内核拿不到密钥。
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
type: wireguard
name: wg-hk
server: wg.example.com
port: 51820
private-key: "ERERERERERERERERERERERERERERERERERERERERERE="
public-key: "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI="
ip: 10.7.0.2/32
mtu: 1380
allowed-ips: 0.0.0.0/0
"#,
        )
        .unwrap();
        let n = super::clash_node(&y).expect("wireguard 必须被识别");
        assert_eq!(n.kind, "wireguard");
        assert_eq!(n.server, "wg.example.com");
        assert_eq!(n.port, 51820);
        assert_eq!(n.ws_host.as_deref(), Some("10.7.0.2/32"));
        assert_eq!(n.mtu, Some(1380));
        assert!(n.password.as_deref().unwrap().starts_with("ERER"));
        assert!(n.reality_public_key.as_deref().unwrap().starts_with("IiIi"));
        assert_eq!(n.udp, Some(false));
    }

    #[test]
    fn wireguard_clash_node_rejects_bad_key() {
        let y = serde_yaml::from_str::<serde_yaml::Value>(
            "type: wireguard\nserver: h\nport: 51820\nprivate-key: short\npublic-key: x\nip: 10.0.0.2/32\n",
        )
        .unwrap();
        assert!(super::clash_node(&y).is_none(), "非法私钥必须在导入期丢弃");
    }

    #[test]
    fn wireguard_uri_roundtrip_from_share_link() {
        // 与壳层 shareLink() 生成的格式对齐；私钥的 = 经百分号编码后必须还原。
        let key = "ERERERERERERERERERERERERERERERERERERERERERE=";
        let peer = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";
        let line = format!(
            "wireguard://{}@wg.example.com:51820?publickey={}&address=10.7.0.2%2F32&mtu=1380#wg-hk",
            key.replace('=', "%3D"),
            peer.replace('=', "%3D"),
        );
        let n = super::parse_uri(&line).expect("wireguard:// 必须可导入");
        assert_eq!(n.kind, "wireguard");
        assert_eq!(n.port, 51820);
        assert_eq!(n.password.as_deref(), Some(key));
        assert_eq!(n.reality_public_key.as_deref(), Some(peer));
        assert_eq!(n.ws_host.as_deref(), Some("10.7.0.2/32"));
        assert_eq!(n.mtu, Some(1380));
    }

    #[test]
    fn wireguard_uri_rejects_bad_key() {
        let line = "wireguard://short@1.2.3.4:51820?publickey=also-short&address=10.0.0.2%2F32";
        assert!(super::parse_uri(line).is_none(), "非法密钥必须在导入期拒绝");
    }

    use super::*;

    fn first(text: &str) -> Value {
        let v: Value = serde_json::from_str(&parse_to_json(text)).unwrap();
        v["nodes"][0].clone()
    }

    #[test]
    fn hysteria2_uri_is_parsed_as_real_node() {
        let n =
            first("hysteria2://secret@hy.example.com:8443?sni=cdn.example.com&insecure=1#hy2-node");
        assert_eq!(n["type"], "hysteria2");
        assert_eq!(n["server"], "hy.example.com");
        assert_eq!(n["port"], 8443);
        assert_eq!(n["password"], "secret");
        assert_eq!(n["sni"], "cdn.example.com");
        assert_eq!(n["insecure"], true);
        assert_eq!(n["tls"], true);
        assert_eq!(n["udp"], true);
        assert_eq!(n["name"], "hy2-node");
    }

    #[test]
    fn hysteria2_preserves_full_auth_and_rejects_invalid_pins() {
        let pin = "AB".repeat(32);
        let uri = format!(
            "hysteria2://demo:my%40p%3Ass@hy.example.com:20000-20002/?insecure=1&pinSHA256={pin}"
        );
        let parsed = super::parse_subscription(&uri);
        let node = &parsed.nodes[0];
        assert_eq!(node.password.as_deref(), Some("demo:my@p:ss"));
        assert_eq!(node.port_hop.as_deref(), Some("20000-20002"));
        assert_eq!(node.pin_sha256.as_deref(), Some(pin.as_str()));
        assert_eq!(node.insecure, Some(true));

        let legacy = super::parse_hysteria2("hy2://demo%3Apass@hy.example.com").unwrap();
        assert_eq!(legacy.password.as_deref(), Some("demo:pass"));

        let invalid = super::parse_subscription(
            "hy2://pw@hy.example.com:20000-20002/?insecure=1&pinSHA256=bad",
        );
        assert!(invalid.nodes.is_empty());
        assert!(invalid
            .diagnostics
            .iter()
            .any(|d| d.reason.contains("证书指纹")));
        let invalid_yaml = super::parse_subscription(
            "proxies:\n  - {name: hy, type: hy2, server: hy.example.com, port: 443, password: pw, fingerprint: false}",
        );
        assert!(invalid_yaml.nodes.is_empty());
    }

    #[test]
    fn hysteria2_salamander_obfs_is_parsed() {
        let n = first(
            "hysteria2://secret@hy.example.com:8443?obfs=salamander&obfs-password=obfs-pass#o",
        );
        assert_eq!(n["type"], "hysteria2");
        assert_eq!(n["method"], "salamander");
        assert_eq!(n["flow"], "obfs-pass");
    }

    #[test]
    fn hysteria2_gecko_obfs_is_parsed() {
        let n =
            first("hysteria2://secret@hy.example.com:8443?obfs=gecko&obfs-password=obfs-pass#o");
        assert_eq!(n["type"], "hysteria2");
        assert_eq!(n["method"], "gecko");
        assert_eq!(n["flow"], "obfs-pass");
    }

    #[test]
    fn hysteria2_non_salamander_obfs_is_rejected_with_precise_diagnostic() {
        let v: Value = serde_json::from_str(&parse_to_json(
            "hysteria2://secret@hy.example.com:8443?obfs=shadow&obfs-password=x#o",
        ))
        .unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
        assert_eq!(v["diagnostics"][0]["category"], "unsupported_param");
        let reason = v["diagnostics"][0]["reason"].as_str().unwrap();
        assert!(reason.contains("Salamander/Gecko"), "{reason}");
        assert!(reason.contains("shadow"), "{reason}");
    }

    #[test]
    fn clash_hysteria2_node_is_parsed() {
        let yaml = "proxies:\n  - {name: hy, type: hysteria2, server: hy.example.com, port: 8443, password: pw, sni: cdn.example.com, skip-cert-verify: true, obfs: salamander, obfs-password: obfs-pass}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(v["nodes"][0]["type"], "hysteria2");
        assert_eq!(v["nodes"][0]["password"], "pw");
        assert_eq!(v["nodes"][0]["sni"], "cdn.example.com");
        assert_eq!(v["nodes"][0]["insecure"], true);
        assert_eq!(v["nodes"][0]["udp"], true);
        assert_eq!(v["nodes"][0]["method"], "salamander");
        assert_eq!(v["nodes"][0]["flow"], "obfs-pass");
    }

    #[test]
    fn clash_hysteria2_gecko_node_is_parsed() {
        let yaml = "proxies:\n  - {name: hy, type: hysteria2, server: hy.example.com, port: 8443, password: pw, obfs: gecko, obfs-password: obfs-pass}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(v["nodes"][0]["type"], "hysteria2");
        assert_eq!(v["nodes"][0]["method"], "gecko");
        assert_eq!(v["nodes"][0]["flow"], "obfs-pass");
    }

    #[test]
    fn hysteria2_udp_can_be_disabled_by_query() {
        let n = first("hysteria2://secret@hy.example.com:8443?udp=false#no-udp");
        assert_eq!(n["type"], "hysteria2");
        assert_eq!(n["udp"], false);
    }

    #[test]
    fn tuic_uri_is_parsed_as_real_node() {
        let n = first(
            "tuic://11111111-1111-4111-8111-111111111111:demo-pass@tuic.example.com:443?sni=cdn.example.com&insecure=1#tuic-node",
        );
        assert_eq!(n["type"], "tuic");
        assert_eq!(n["uuid"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(n["password"], "demo-pass");
        assert_eq!(n["sni"], "cdn.example.com");
        assert_eq!(n["insecure"], true);
        assert_eq!(n["tls"], true);
        assert_eq!(n["udp"], true);
        assert_eq!(n["name"], "tuic-node");
    }

    #[test]
    fn tuic_legacy_query_password_is_accepted() {
        let n = first(
            "tuic://11111111-1111-4111-8111-111111111111@tuic.example.com:443?password=legacy#t",
        );
        assert_eq!(n["type"], "tuic");
        assert_eq!(n["password"], "legacy");
    }

    #[test]
    fn tuic_udp_can_be_disabled_by_query() {
        let n = first("tuic://11111111-1111-4111-8111-111111111111:demo-pass@tuic.example.com:443?udp=false#no-udp");
        assert_eq!(n["type"], "tuic");
        assert_eq!(n["udp"], false);
    }

    #[test]
    fn tuic_invalid_uuid_is_rejected() {
        let v: Value = serde_json::from_str(&parse_to_json(
            "tuic://not-a-uuid:pass@tuic.example.com:443#bad",
        ))
        .unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
        assert_eq!(v["diagnostics"][0]["category"], "invalid");
        let reason = v["diagnostics"][0]["reason"].as_str().unwrap();
        assert!(reason.contains("UUID"), "{reason}");
    }

    #[test]
    fn clash_anytls_node_is_parsed() {
        let yaml = "proxies:\n  - {name: at, type: anytls, server: anytls.example.com, port: 443, password: pw, sni: cdn.example.com, skip-cert-verify: true}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(v["nodes"][0]["type"], "anytls");
        assert_eq!(v["nodes"][0]["password"], "pw");
        assert_eq!(v["nodes"][0]["sni"], "cdn.example.com");
        assert_eq!(v["nodes"][0]["insecure"], true);
        assert_eq!(v["nodes"][0]["udp"], false);
    }

    #[test]
    fn clash_tuic_node_is_parsed() {
        let yaml = "proxies:\n  - {name: tu, type: tuic, server: tuic.example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, password: pw, sni: cdn.example.com, skip-cert-verify: true}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(v["nodes"][0]["type"], "tuic");
        assert_eq!(
            v["nodes"][0]["uuid"],
            "11111111-1111-4111-8111-111111111111"
        );
        assert_eq!(v["nodes"][0]["password"], "pw");
        assert_eq!(v["nodes"][0]["sni"], "cdn.example.com");
        assert_eq!(v["nodes"][0]["insecure"], true);
        assert_eq!(v["nodes"][0]["udp"], true);
    }

    #[test]
    fn clash_tuic_without_password_is_rejected() {
        let yaml = "proxies:\n  - {name: tu, type: tuic, server: tuic.example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
        assert_eq!(v["diagnostics"][0]["category"], "invalid");
    }

    #[test]
    fn clash_hysteria2_without_password_is_rejected() {
        let yaml =
            "proxies:\n  - {name: hy, type: hysteria2, server: hy.example.com, port: 8443}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert!(v["nodes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn node_level_udp_switch_is_parsed() {
        // 分享链接：udp=false / udp=true
        let t = first("trojan://pw@example.com:443?udp=false#t");
        assert_eq!(t["udp"], false);
        let v = first(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&udp=true#v",
        );
        assert_eq!(v["udp"], true);

        // Clash YAML：节点级 udp: false
        let yaml = "proxies:\n  - {name: t, type: trojan, server: example.com, port: 443, password: pw, udp: false}\n";
        let parsed: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(parsed["nodes"][0]["udp"], false);
    }

    #[test]
    fn duplicate_node_names_are_renamed_not_dropped() {
        // 重名节点会让内核策略校验拒绝启动、壳层列表 key 碰撞崩溃；
        // 解析层必须加后缀保留全部节点。
        let text = "ss://YWVzLTEyOC1nY206cHc=@1.2.3.4:8388#dup\nss://YWVzLTEyOC1nY206cHc=@1.2.3.5:8388#dup\nss://YWVzLTEyOC1nY206cHc=@1.2.3.6:8388#dup";
        let v: Value = serde_json::from_str(&parse_to_json(text)).unwrap();
        let names: Vec<&str> = v["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["dup", "dup 2", "dup 3"]);
        // Clash 订阅同样去重。
        let yaml = "proxies:\n  - {name: n, type: trojan, server: a.com, port: 443, password: pw}\n  - {name: n, type: trojan, server: b.com, port: 443, password: pw}\n";
        let v: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(v["nodes"][0]["name"], "n");
        assert_eq!(v["nodes"][1]["name"], "n 2");
    }

    #[test]
    fn socks5_percent_decodes_credentials() {
        let n = first("socks5://user%40name:p%40ss@1.2.3.4:1080#%E4%B8%AD%E6%96%87");
        assert_eq!(n["uuid"], "user@name");
        assert_eq!(n["password"], "p@ss");
        assert_eq!(n["name"], "中文");
        assert_eq!(n["server"], "1.2.3.4");
        assert_eq!(n["port"], 1080);
    }

    #[test]
    fn socks5_chinese_user_and_ipv6() {
        let n = first("socks5://%E7%94%A8%E6%88%B7:pw@[2001:db8::1]:1080#v6");
        assert_eq!(n["uuid"], "用户");
        assert_eq!(n["server"], "2001:db8::1");
        assert_eq!(n["port"], 1080);
    }

    #[test]
    fn http_percent_decodes_credentials_and_tls() {
        let n = first("https://u%3Aser:p%2Fass@example.com:8443#h");
        assert_eq!(n["uuid"], "u:ser");
        assert_eq!(n["password"], "p/ass");
        assert_eq!(n["system_proxy"], Value::Null);
        assert_eq!(n["tls"], true);
        assert_eq!(n["server"], "example.com");
        assert_eq!(n["port"], 8443);
    }

    #[test]
    fn http_empty_password_is_none() {
        let n = first("http://user@example.com:8080#h");
        assert_eq!(n["uuid"], "user");
        assert_eq!(n["password"], Value::Null);
        assert_eq!(n["tls"], false);
    }
    #[test]
    fn vmess_aead_uri_parses_tcp_and_ws() {
        let tcp = r#"{"v":"2","ps":"HK","add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"tcp","tls":"tls","sni":"example.com"}"#;
        let uri = format!(
            "vmess://{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, tcp)
        );
        let n = first(&uri);
        assert_eq!(n["type"], "vmess");
        assert_eq!(n["server"], "example.com");
        assert_eq!(n["port"], 443);
        assert_eq!(n["uuid"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(n["tls"], true);
        assert_eq!(n["method"], "auto");

        let ws = r#"{"v":"2","ps":"WS","add":"example.com","port":8443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"scy":"aes-128-gcm","net":"ws","path":"/ws","host":"cdn.example.com","tls":"tls","sni":"cdn.example.com"}"#;
        let uri = format!(
            "vmess://{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ws)
        );
        let n = first(&uri);
        assert_eq!(n["type"], "vmess");
        assert_eq!(n["ws_path"], "/ws");
        assert_eq!(n["ws_host"], "cdn.example.com");
        assert_eq!(n["tls"], true);
        assert_eq!(n["method"], "aes-128-gcm");
    }

    #[test]
    fn vmess_clash_proxy_parses() {
        let yaml = "proxies:\n  - {name: vm, type: vmess, server: example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws, headers: {Host: cdn.example.com}}, servername: cdn.example.com}\n";
        let n = first(yaml);
        assert_eq!(n["type"], "vmess");
        assert_eq!(n["method"], "auto");
        assert_eq!(n["tls"], true);
        assert_eq!(n["ws_path"], "/ws");
        assert_eq!(n["ws_host"], "cdn.example.com");
    }

    #[test]
    fn vmess_alter_id_is_rejected_with_diagnostic() {
        let body = r#"{"v":"2","ps":"old","add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":2,"net":"tcp"}"#;
        let uri = format!(
            "vmess://{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, body)
        );
        let parsed: Value = serde_json::from_str(&parse_to_json(&uri)).unwrap();
        assert_eq!(parsed["nodes"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["diagnostics"][0]["category"], "unsupported_param");
    }

    #[test]
    fn clash_rule_providers_and_rule_set_refs_are_parsed() {
        let yaml = r#"
proxies:
  - name: HK
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://example.com/ads.yaml
  cnip:
    type: http
    behavior: ipcidr
    url: https://example.com/cn.yaml
rules:
  - RULE-SET,ads,BLOCK
  - RULE-SET,cnip,DIRECT,no-resolve
  - MATCH,Proxy
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK]
"#;
        let parsed: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(parsed["rule_providers"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["rule_providers"][0]["name"], "ads");
        assert_eq!(parsed["rule_providers"][0]["behavior"], "domain");
        assert_eq!(parsed["rules"][0]["type"], "RULE-SET");
        assert_eq!(parsed["rules"][0]["value"], "ads");
        assert_eq!(parsed["rules"][1]["no_resolve"], true);
        assert_eq!(parsed["final"], "Proxy");
    }

    #[test]
    fn clash_geoip_rule_is_preserved_for_diagnostics() {
        let yaml = r#"
proxies:
  - name: HK
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
rules:
  - GEOIP,JP,Proxy
  - MATCH,DIRECT
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK]
"#;
        let parsed: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        assert_eq!(parsed["rules"][0]["type"], "GEOIP");
        assert_eq!(parsed["rules"][0]["value"], "JP");
    }

    #[test]
    fn unknown_rule_set_policy_warns_with_fallback_target() {
        let yaml = r#"
proxies:
  - name: HK
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://example.com/ads.yaml
rules:
  - RULE-SET,ads,NoSuchGroup
"#;
        let parsed: Value = serde_json::from_str(&parse_to_json(yaml)).unwrap();
        let warnings = parsed["warnings"].as_array().unwrap();
        let text = warnings
            .iter()
            .filter_map(|w| w.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("规则集 ads"), "warning={text}");
        assert!(text.contains("proxy"), "warning={text}");
    }
}
