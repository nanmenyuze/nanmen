//! 兼容性基线：把 compat/fixtures 中的固定样本喂给现有订阅解析器，
//! 记录当前真实行为。这里不断言“应该支持”，只锁定基线，供后续逐项改进。

use nanmen_core::subscribe::parse_to_json;
use serde_json::Value;

fn parse(path: &str) -> Value {
    let candidates = [
        format!("../compat/fixtures/{path}"),
        format!("compat/fixtures/{path}"),
    ];
    let text = candidates
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_else(|| panic!("fixture not found: {path}"));
    serde_json::from_str(&parse_to_json(&text)).unwrap()
}

fn nodes(v: &Value) -> usize {
    v["nodes"].as_array().map(|a| a.len()).unwrap_or(0)
}

fn unsupported(v: &Value) -> usize {
    v["unsupported"].as_u64().unwrap_or(0) as usize
}

fn diag_count(v: &Value, key: &str) -> usize {
    v["diagnostic_counts"][key].as_u64().unwrap_or(0) as usize
}

fn diagnostics(v: &Value) -> &Vec<Value> {
    v["diagnostics"].as_array().unwrap()
}

fn warnings(v: &Value) -> Vec<String> {
    v["warnings"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn ss_sip002_imports() {
    let v = parse("nodes/ss-sip002.txt");
    assert_eq!(nodes(&v), 1);
    assert_eq!(v["nodes"][0]["type"], "ss");
    assert_eq!(unsupported(&v), 0);
}

#[test]
fn ss_legacy_imports() {
    let v = parse("nodes/ss-legacy.txt");
    assert_eq!(nodes(&v), 1);
    assert_eq!(v["nodes"][0]["type"], "ss");
}

#[test]
fn vmess_and_hysteria2_are_imported() {
    let vmess = parse("nodes/vmess.txt");
    assert_eq!(nodes(&vmess), 1);
    assert_eq!(unsupported(&vmess), 0);
    assert_eq!(vmess["nodes"][0]["type"], "vmess");
    let hy2 = parse("nodes/hysteria2.txt");
    assert_eq!(nodes(&hy2), 1);
    assert_eq!(unsupported(&hy2), 0);
    assert_eq!(hy2["nodes"][0]["type"], "hysteria2");
    assert_eq!(hy2["nodes"][0]["udp"], true);
}

#[test]
fn ssr_is_diagnosed_and_wireguard_is_imported() {
    let ssr = parse("nodes/ssr.txt");
    assert_eq!(nodes(&ssr), 0);
    assert_eq!(unsupported(&ssr), 1);
    assert_eq!(diag_count(&ssr, "unsupported_protocol"), 1);
    assert_eq!(diagnostics(&ssr)[0]["category"], "unsupported_protocol");
    assert!(!warnings(&ssr).is_empty());
    // 4.1.1 起 WireGuard 可导入（基线 cases.json N13 已同步改为 supported）。
    let wg = parse("nodes/wireguard.txt");
    assert_eq!(nodes(&wg), 1, "wireguard:// 必须被导入");
    assert_eq!(unsupported(&wg), 0);
    assert_eq!(wg["nodes"][0]["type"], "wireguard");
    assert_eq!(wg["nodes"][0]["server"], "wg.example.com");
    assert_eq!(wg["nodes"][0]["mtu"], 1280);
    assert_eq!(
        wg["nodes"][0]["udp"], false,
        "IP 隧道只跑 TCP，UDP 显式关闭"
    );
    assert!(wg["nodes"][0]["preshared_key"].is_string());
    assert_eq!(wg["nodes"][0]["allowed_ips"], "0.0.0.0/0");
}

#[test]
fn vless_reality_is_imported_and_grpc_is_supported() {
    let v = parse("nodes/vless-reality.txt");
    assert_eq!(nodes(&v), 1);
    assert_eq!(unsupported(&v), 0);
    assert_eq!(v["nodes"][0]["type"], "vless");
    assert_eq!(
        v["nodes"][0]["reality_public_key"],
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    assert_eq!(v["nodes"][0]["reality_short_id"], "0123456789abcdef");
    assert_eq!(v["nodes"][0]["client_fingerprint"], "chrome");

    // 4.0.4 起内核已支持 gRPC/HTTPUpgrade 传输，这里从「拒绝」改为锁定「可导入」。
    let v = parse("nodes/vless-grpc.txt");
    assert_eq!(nodes(&v), 1);
    assert_eq!(unsupported(&v), 0);
    assert_eq!(v["nodes"][0]["type"], "vless");
    assert_eq!(v["nodes"][0]["method"], "grpc");
    assert_eq!(v["nodes"][0]["transport"], "grpc");
    assert_eq!(v["nodes"][0]["grpc_service_name"], "grpc-demo");
}

#[test]
fn reality_over_tcp_is_not_rejected_for_vless_and_trojan() {
    // 4.0.7 回归：net_transport("tcp") 是 None，旧判定把它当成非 TCP，
    // 导致 VLESS/Trojan 的 Reality 节点全部导入失败。
    for line in [
        "vless://11111111-1111-4111-8111-111111111111@a.example.com:443?encryption=none&security=reality&sni=a.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef&fp=chrome&type=tcp#R1",
        "trojan://pw@a.example.com:443?security=reality&sni=a.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef&fp=chrome&type=tcp#R2",
    ] {
        let v: serde_json::Value =
            serde_json::from_str(&nanmen_core::subscribe::parse_to_json(line)).unwrap();
        assert_eq!(nodes(&v), 1, "Reality+TCP 必须可导入: {line}");
        assert_eq!(unsupported(&v), 0);
    }
    // Reality 套 WS 仍必须拒绝。
    let bad = "vless://11111111-1111-4111-8111-111111111111@a.example.com:443?encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=ws#R3";
    let v: serde_json::Value =
        serde_json::from_str(&nanmen_core::subscribe::parse_to_json(bad)).unwrap();
    assert_eq!(nodes(&v), 0);
    assert_eq!(unsupported(&v), 1);
}

#[test]
fn tuic_and_anytls_are_imported() {
    let tuic = parse("nodes/tuic.txt");
    assert_eq!(nodes(&tuic), 1);
    assert_eq!(unsupported(&tuic), 0);
    assert_eq!(tuic["nodes"][0]["type"], "tuic");
    assert_eq!(tuic["nodes"][0]["password"], "demo-pass");

    let anytls = parse("nodes/anytls.txt");
    assert_eq!(nodes(&anytls), 1);
    assert_eq!(unsupported(&anytls), 0);
    assert_eq!(anytls["nodes"][0]["type"], "anytls");
    assert_eq!(anytls["nodes"][0]["password"], "demo-pass");
}

#[test]
fn mixed_valid_and_unknown_nodes_are_all_counted() {
    let base = std::fs::read_to_string("../compat/fixtures/nodes/ss-sip002.txt")
        .or_else(|_| std::fs::read_to_string("compat/fixtures/nodes/ss-sip002.txt"))
        .unwrap();
    let text = format!(
        "{base}\ntuic://11111111-1111-4111-8111-111111111111:p@example.com:443#T\nfoo://bar#X\n"
    );
    let v: Value = serde_json::from_str(&parse_to_json(&text)).unwrap();
    assert_eq!(nodes(&v), 2);
    assert_eq!(v["total_lines"].as_u64().unwrap(), 3);
    assert_eq!(unsupported(&v), 1);
    assert_eq!(diag_count(&v, "unsupported_protocol"), 0);
    assert_eq!(diag_count(&v, "unknown_scheme"), 1);
}

#[test]
fn diagnostic_raw_is_redacted() {
    let v: Value = serde_json::from_str(&parse_to_json(
        "vless://uuid-secret@example.com:443?security=reality&flow=xtls-rprx-vision&token=abc#x",
    ))
    .unwrap();
    let d = &v["diagnostics"][0];
    let raw = d["raw"].as_str().unwrap();
    assert!(!raw.contains("uuid-secret"), "{raw}");
    assert!(!raw.contains("token=abc"), "{raw}");
    assert!(raw.contains("<redacted>"), "{raw}");
}

#[test]
fn vless_tcp_ws_trojan_and_socks_import() {
    for path in [
        "nodes/vless-tcp.txt",
        "nodes/vless-ws.txt",
        "nodes/trojan-tcp.txt",
        "nodes/trojan-ws.txt",
        "nodes/socks5.txt",
    ] {
        let v = parse(path);
        assert_eq!(nodes(&v), 1, "{path}");
    }
}

#[test]
fn http_and_https_proxy_import() {
    for path in ["nodes/http.txt", "nodes/https.txt"] {
        let v = parse(path);
        assert_eq!(nodes(&v), 1, "{path}");
        assert_eq!(v["nodes"][0]["type"], "http", "{path}");
        assert_eq!(v["nodes"][0]["tls"], path.ends_with("https.txt"), "{path}");
    }
}

#[test]
fn base64_subscription_decodes_uris() {
    let v = parse("subscriptions/base64-list.txt");
    assert_eq!(nodes(&v), 2);
    assert!(v["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["type"] == "ss"));
    assert!(v["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["type"] == "trojan"));
}

#[test]
fn clash_subscription_imports_nodes_rules_groups() {
    let v = parse("subscriptions/clash-basic.yaml");
    assert_eq!(nodes(&v), 3);
    assert_eq!(v["rules"].as_array().unwrap().len(), 3);
    assert_eq!(v["groups"].as_array().unwrap().len(), 1);
    assert_eq!(v["proxy_groups"].as_array().unwrap().len(), 1);
    assert_eq!(v["proxy_groups"][0]["name"], "Proxy");
    assert_eq!(v["final"], "Proxy");
}

#[test]
fn loon_and_shadowrocket_conf_are_not_subscription_formats() {
    for path in [
        "subscriptions/loon-main.conf",
        "subscriptions/shadowrocket.conf",
    ] {
        let v = parse(path);
        assert_eq!(nodes(&v), 0, "{path}");
        assert_eq!(v["routing"], false, "{path}");
    }
}
