use nanmen_core::config::{Config, RuleConf};
use nanmen_core::engine::{Action, ConnKind, MatchInput, RuleEngine};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

fn rule(kind: &str, value: &str, action: &str) -> RuleConf {
    RuleConf {
        kind: kind.into(),
        value: value.into(),
        action: action.into(),
        source: None,
        meta: None,
        no_resolve: false,
        enabled: true,
    }
}

fn input<'a>(domain: Option<&'a str>, ip: Ipv4Addr, port: u16) -> MatchInput<'a> {
    MatchInput {
        domain,
        ip: IpAddr::V4(ip),
        port,
        kind: ConnKind::Tcp,
        source_port: None,
        uid: None,
    }
}

#[test]
fn indexed_rules_keep_original_priority() {
    let mut cfg = Config::default();
    cfg.mode = "rule".into();
    cfg.final_policy = "direct".into();
    cfg.rules = vec![
        rule("DOMAIN-SUFFIX", "example.com", "proxy"),
        rule("DOMAIN", "api.example.com", "direct"),
        rule("IP-CIDR", "1.2.3.0/24", "proxy"),
        rule("PORT", "443", "direct"),
    ];
    let engine = RuleEngine::from_config(&cfg);
    // 后缀先于精确域名，索引不能提升后面的精确规则优先级。
    assert_eq!(
        engine
            .decide_input(&input(
                Some("api.example.com"),
                Ipv4Addr::new(8, 8, 8, 8),
                80
            ))
            .0,
        Action::Proxy
    );
    // 有域名时地址规则延后，PORT 仍按原语义先于 IP-CIDR。
    assert_eq!(
        engine
            .decide_input(&input(Some("other.test"), Ipv4Addr::new(1, 2, 3, 4), 443))
            .0,
        Action::Direct
    );
    assert_eq!(
        engine
            .decide_input(&input(None, Ipv4Addr::new(1, 2, 3, 4), 80))
            .0,
        Action::Proxy
    );
}

#[test]
fn decision_cache_is_bounded_and_reports_hot_hits() {
    let mut cfg = Config::default();
    cfg.mode = "rule".into();
    cfg.final_policy = "direct".into();
    cfg.rules = vec![rule("DOMAIN", "example.com", "proxy")];
    let engine = RuleEngine::from_config(&cfg);
    let sample = input(Some("example.com"), Ipv4Addr::new(8, 8, 8, 8), 443);
    assert_eq!(engine.decide_input(&sample).0, Action::Proxy);
    assert_eq!(engine.decide_input(&sample).0, Action::Proxy);
    assert_eq!(engine.decision_cache_snapshot(), (1, 1, 1));
    for i in 0..4100 {
        let domain = format!("host-{i}.test");
        let item = input(Some(&domain), Ipv4Addr::new(8, 8, 8, 8), 80);
        let _ = engine.decide_input(&item);
    }
    let (_, _, entries) = engine.decision_cache_snapshot();
    assert!(entries <= 4096, "cache must stay bounded: {entries}");
}

/// 性能验收用例默认不阻塞常规测试；发布前显式运行并保存输出。
#[test]
#[ignore]
fn decision_latency_report() {
    let mut cfg = Config::default();
    cfg.mode = "rule".into();
    cfg.final_policy = "direct".into();
    cfg.rules = (0..10_000)
        .map(|i| rule("DOMAIN-SUFFIX", &format!("ad-{i}.example"), "reject"))
        .collect();
    let engine = RuleEngine::from_config(&cfg);
    let mut cold = Vec::new();
    for i in 0..500 {
        let domain = format!("miss-{i}.outside");
        let item = input(Some(&domain), Ipv4Addr::new(8, 8, 8, 8), 443);
        let start = Instant::now();
        let _ = engine.decide_input(&item);
        cold.push(start.elapsed().as_nanos() as u64);
    }
    let item = input(Some("hit.ad-9999.example"), Ipv4Addr::new(8, 8, 8, 8), 443);
    let _ = engine.decide_input(&item);
    let mut hot = Vec::new();
    for _ in 0..2_000 {
        let start = Instant::now();
        let _ = engine.decide_input(&item);
        hot.push(start.elapsed().as_nanos() as u64);
    }
    cold.sort_unstable();
    hot.sort_unstable();
    println!(
        "decision 10000 rules: cold P95={}us, hot P95={}us, cache={:?}",
        cold[(cold.len() - 1) * 95 / 100] as f64 / 1000.0,
        hot[(hot.len() - 1) * 95 / 100] as f64 / 1000.0,
        engine.decision_cache_snapshot(),
    );
}

/// 后缀规则必须按标签边界匹配：notjd.com / a.jd.com.evil.cn 不能吃掉 jd.com 的判定。
#[test]
fn suffix_rule_stops_at_label_boundary() {
    let mut cfg = Config::default();
    cfg.mode = "rule".into();
    cfg.final_policy = "direct".into();
    cfg.rules = vec![
        rule("DOMAIN-SUFFIX", "jd.com", "reject"),
        rule("DOMAIN-SUFFIX", "360buyimg.com", "reject"),
    ];
    let engine = RuleEngine::from_config(&cfg);
    let ip = Ipv4Addr::new(1, 2, 3, 4);
    for host in ["jd.com", "api.m.jd.com", "a.b.jd.com", "img10.360buyimg.com"] {
        assert_eq!(
            engine.decide_input(&input(Some(host), ip, 443)).0,
            Action::Block,
            "{host} 应命中后缀规则"
        );
    }
    for host in [
        "notjd.com",
        "evil-jd.com",
        "a.jd.com.evil.cn",
        "jd.com.evil.cn",
        "jdcom",
        "X360buyimg.com",
        "360buyimg.com.evil.cn",
    ] {
        assert_eq!(
            engine.decide_input(&input(Some(host), ip, 443)).0,
            Action::Direct,
            "{host} 不应命中后缀规则"
        );
    }
}

/// 同一 IP 上的邻居域名不能继承别人的缓存判定：广告域不能用正常域的热缓存放过。
#[test]
fn shared_ip_neighbours_never_inherit_cached_decision() {
    let mk = || {
        let mut cfg = Config::default();
        cfg.mode = "rule".into();
        cfg.final_policy = "direct".into();
        cfg.rules = vec![rule("DOMAIN", "ad.example.com", "reject")];
        RuleEngine::from_config(&cfg)
    };
    let ip = Ipv4Addr::new(9, 9, 9, 9);
    // 先把正常域名刷热，再查同 IP 的广告域。
    let engine = mk();
    assert_eq!(
        engine.decide_input(&input(Some("img.example.com"), ip, 443)).0,
        Action::Direct
    );
    assert_eq!(
        engine.decide_input(&input(Some("ad.example.com"), ip, 443)).0,
        Action::Block,
        "广告域吃到了同 IP 邻居的缓存判定"
    );
    // 反向顺序同样不能串。
    let engine = mk();
    assert_eq!(
        engine.decide_input(&input(Some("ad.example.com"), ip, 443)).0,
        Action::Block
    );
    assert_eq!(
        engine.decide_input(&input(Some("img.example.com"), ip, 443)).0,
        Action::Direct
    );
    // 同域名换 IP 也必须重新判定（IP 参与 key，不会拿旧 IP 的结果）。
    assert_eq!(
        engine
            .decide_input(&input(Some("ad.example.com"), Ipv4Addr::new(8, 8, 8, 8), 443))
            .0,
        Action::Block
    );
}
