//! 官方服务端互操作实测（默认忽略，需本机测试环境）。
//!
//! 准备：
//! 1. sing-box 1.14.x 以 /tmp/interop/sb-all.json 启动（SS/SOCKS/HTTP/Trojan/
//!    VLESS/VMess/TUIC/WS/H2/gRPC/Hy2/AnyTLS，含 24450-24452 端口跳跃入站）；
//! 2. mihomo 以 snell v3 监听 127.0.0.1:25020；
//! 3. 127.0.0.1:28080 返回 NAMU_INTEROP_OK 的 HTTP 服务。
//! 运行：cargo test --test interop_official -- --ignored --test-threads=1 --nocapture
//! 通过判据：每个用例打印 `RESULT ok=true`。

use nanmen_core::config::{Node, Target};
use nanmen_core::mitm::http1::{decode_chunked, Buffered};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn base(kind: &str, port: u16) -> Node {
    Node {
        name: kind.into(),
        kind: kind.into(),
        server: "127.0.0.1".into(),
        port,
        password: Some("testpass".into()),
        udp: Some(true),
        ..Default::default()
    }
}
fn tls_node(kind: &str, port: u16) -> Node {
    Node {
        sni: Some("test.local".into()),
        insecure: Some(true),
        tls: Some(true),
        ..base(kind, port)
    }
}
fn target() -> Target {
    Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: 28080,
        domain: None,
    }
}
/// 跑一条用例并返回是否真的拿到 `NAMU_INTEROP_OK`。
///
/// 只 println 不返回结果的话，连接失败也会被测试框架当成通过——
/// 互操作测试的价值全在断言上，必须把结果汇总回调用方。
async fn roundtrip(
    label: &str,
    r: std::io::Result<nanmen_core::outbound::BoxStream>,
) -> (String, bool) {
    match r {
        Err(e) => {
            println!("{label} CONNECT ERR: {e}");
            (label.into(), false)
        }
        Ok(mut s) => {
            if let Err(e) = s
                .write_all(
                    b"GET /hello.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .await
            {
                println!("{label} WRITE ERR: {e}");
                return (label.into(), false);
            }
            let mut buf = Vec::new();
            const RESPONSE_LIMIT: u64 = 64 * 1024;
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                s.take(RESPONSE_LIMIT).read_to_end(&mut buf),
            )
            .await;
            let ok = matches!(read, Ok(Ok(n)) if (n as u64) < RESPONSE_LIMIT)
                && complete_http_response(&buf).await;
            println!("{label} RESULT ok={ok} bytes={} read={read:?}", buf.len());
            (label.into(), ok)
        }
    }
}

async fn complete_http_response(data: &[u8]) -> bool {
    let Some(end) = data.windows(4).position(|line| line == b"\r\n\r\n") else {
        return false;
    };
    let Ok(headers) = std::str::from_utf8(&data[..end]) else {
        return false;
    };
    let mut lines = headers.split("\r\n");
    let mut status_line = lines.next().unwrap_or_default().split_ascii_whitespace();
    if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || !matches!(
            status_line
                .next()
                .and_then(|status| status.parse::<u16>().ok()),
            Some(200..=299)
        )
    {
        return false;
    }
    let body = &data[end + 4..];
    let mut chunked = false;
    let mut has_length = false;
    for (key, value) in lines.filter_map(|line| line.split_once(':')) {
        if key.eq_ignore_ascii_case("Transfer-Encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") {
                return false;
            }
            chunked = true;
        }
        if key.eq_ignore_ascii_case("Content-Length") {
            if value.trim().parse::<usize>() != Ok(body.len()) {
                return false;
            }
            has_length = true;
        }
    }
    let decoded;
    let body = if chunked {
        let mut raw = Vec::new();
        // 复用 HTTP 正文处理器，确保终止分块和 trailer 都已读完。
        if has_length
            || Buffered::new(body).pipe_chunked(&mut raw).await.is_err()
            || raw.len() != body.len()
        {
            return false;
        }
        let Some(payload) = decode_chunked(&raw) else {
            return false;
        };
        decoded = payload;
        &decoded[..]
    } else {
        body
    };
    body.windows(b"NAMU_INTEROP_OK".len())
        .any(|part| part == b"NAMU_INTEROP_OK")
}

#[tokio::test]
async fn rejects_truncated_http_even_with_the_success_marker() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nNAMU_INTEROP_OK";
    assert!(complete_http_response(ok).await);
    let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nNAMU_INTEROP_OK";
    assert!(!complete_http_response(truncated).await);
    assert!(!complete_http_response(b"HTTP/1.1 404 Not Found\r\n\r\nNAMU_INTEROP_OK").await);
    let chunks =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nf\r\nNAMU_INTEROP_OK\r\n0\r\n\r\n";
    assert!(complete_http_response(chunks).await);
    assert!(!complete_http_response(&chunks[..chunks.len() - 2]).await);
}

/// 汇总所有用例，任一失败就让测试失败（附失败清单）。
async fn assert_all(jobs: Vec<tokio::task::JoinHandle<(String, bool)>>) {
    let mut failed = Vec::new();
    for j in jobs {
        match j.await {
            Ok((_, true)) => {}
            Ok((label, false)) => failed.push(label),
            Err(e) => failed.push(format!("用例 panic: {e}")),
        }
    }
    assert!(
        failed.is_empty(),
        "互操作未通过（{} 项）: {:?}",
        failed.len(),
        failed
    );
}

async fn conn_to(
    f: impl std::future::Future<Output = std::io::Result<nanmen_core::outbound::BoxStream>>,
) -> std::io::Result<nanmen_core::outbound::BoxStream> {
    match tokio::time::timeout(std::time::Duration::from_secs(12), f).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connect timeout",
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "需要本机 sing-box/mihomo 互操作服务端"]
async fn interop_all() {
    let uuid = "11111111-1111-1111-1111-111111111111";
    let mut jobs = Vec::new();
    macro_rules! t {
        ($label:expr, $fut:expr) => {
            jobs.push(tokio::spawn(
                async move { roundtrip($label, $fut.await).await },
            ));
        };
    }

    t!(
        "SS",
        nanmen_core::proto::ss::connect(
            &{
                let mut n = base("ss", 25001);
                n.method = Some("chacha20-ietf-poly1305".into());
                n
            },
            target()
        )
    );
    t!(
        "SOCKS5",
        nanmen_core::proto::socks::connect_socks5(&base("socks5", 25002), target())
    );
    t!(
        "HTTP",
        nanmen_core::proto::socks::connect_http(&base("http", 25003), target())
    );
    t!(
        "TROJAN",
        nanmen_core::proto::trojan::connect(&tls_node("trojan", 25004), target())
    );
    t!(
        "VLESS",
        nanmen_core::proto::vless::connect(
            &{
                let mut n = base("vless", 25005);
                n.uuid = Some(uuid.into());
                n.tls = Some(false);
                n
            },
            target()
        )
    );
    t!(
        "VMESS",
        nanmen_core::proto::vmess::connect(
            &{
                let mut n = base("vmess", 25006);
                n.uuid = Some(uuid.into());
                n.tls = Some(false);
                n.method = Some("auto".into());
                n
            },
            target()
        )
    );
    t!(
        "TUIC",
        nanmen_core::proto::tuic::connect(
            &{
                let mut n = tls_node("tuic", 25008);
                n.uuid = Some(uuid.into());
                n
            },
            target()
        )
    );
    t!(
        "HY2",
        nanmen_core::proto::hysteria2::connect(&tls_node("hysteria2", 24443), target())
    );
    t!(
        "HY2-OBFS",
        nanmen_core::proto::hysteria2::connect(
            &{
                let mut n = tls_node("hysteria2", 24445);
                n.method = Some("salamander".into());
                n.flow = Some("obfspass".into());
                n
            },
            target()
        )
    );
    t!(
        "ANYTLS",
        nanmen_core::proto::anytls::connect(&tls_node("anytls", 24444), target())
    );
    t!(
        "SNELL3",
        conn_to(nanmen_core::proto::snell::connect(
            &{
                let mut n = base("snell", 25020);
                n.method = Some("3".into());
                n
            },
            target()
        ))
    );
    assert_all(jobs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "需要本机 sing-box/mihomo 互操作服务端"]
async fn interop_transports() {
    let uuid = "11111111-1111-1111-1111-111111111111";
    let mut jobs = Vec::new();
    macro_rules! t {
        ($label:expr, $fut:expr) => {
            jobs.push(tokio::spawn(
                async move { roundtrip($label, $fut.await).await },
            ));
        };
    }
    let ws = |kind: &str, port: u16| Node {
        uuid: Some(uuid.into()),
        transport: Some("ws".into()),
        ws_path: Some("/ws".into()),
        ws_host: Some("test.local".into()),
        ..base(kind, port)
    };
    t!(
        "VLESS-WS",
        conn_to(nanmen_core::proto::vless::connect(
            &{
                let mut n = ws("vless", 25011);
                n.tls = Some(false);
                n
            },
            target()
        ))
    );
    t!(
        "VMESS-WS",
        conn_to(nanmen_core::proto::vmess::connect(
            &{
                let mut n = ws("vmess", 25012);
                n.method = Some("auto".into());
                n
            },
            target()
        ))
    );
    let h2 = {
        let mut n = tls_node("vless", 25013);
        n.uuid = Some(uuid.into());
        n.transport = Some("h2".into());
        n.ws_path = Some("/h2".into());
        n.ws_host = Some("test.local".into());
        n
    };
    t!(
        "VLESS-H2",
        conn_to(nanmen_core::proto::vless::connect(&h2, target()))
    );
    let grpc = {
        let mut n = tls_node("vless", 25014);
        n.uuid = Some(uuid.into());
        n.transport = Some("grpc".into());
        n.grpc_service_name = Some("TestSvc".into());
        n
    };
    t!(
        "VLESS-GRPC",
        conn_to(nanmen_core::proto::vless::connect(&grpc, target()))
    );
    assert_all(jobs).await;
}

/// 只跑 VLESS 三条传输（TCP / H2 / gRPC），用于验证桥接层改动：
/// 半关闭要真的变成 END_STREAM（否则服务端回包不完整），错误要能回到调用方。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "需要本机 sing-box 互操作服务端（VLESS TCP/H2/gRPC）"]
async fn interop_vless_bridge() {
    let uuid = "11111111-1111-1111-1111-111111111111";
    let mut jobs = Vec::new();
    macro_rules! t {
        ($label:expr, $fut:expr) => {
            jobs.push(tokio::spawn(
                async move { roundtrip($label, $fut.await).await },
            ));
        };
    }

    t!(
        "VLESS",
        nanmen_core::proto::vless::connect(
            &{
                let mut n = base("vless", 25005);
                n.uuid = Some(uuid.into());
                n.tls = Some(false);
                n
            },
            target()
        )
    );
    let h2 = {
        let mut n = tls_node("vless", 25013);
        n.uuid = Some(uuid.into());
        n.transport = Some("h2".into());
        n.ws_path = Some("/h2".into());
        n.ws_host = Some("test.local".into());
        n
    };
    t!(
        "VLESS-H2",
        conn_to(nanmen_core::proto::vless::connect(&h2, target()))
    );
    let grpc = {
        let mut n = tls_node("vless", 25014);
        n.uuid = Some(uuid.into());
        n.transport = Some("grpc".into());
        n.grpc_service_name = Some("TestSvc".into());
        n
    };
    t!(
        "VLESS-GRPC",
        conn_to(nanmen_core::proto::vless::connect(&grpc, target()))
    );
    assert_all(jobs).await;
}

/// 端口跳跃：服务端在 24450-24452 三个端口起同样的 hy2，客户端配范围后
/// 连续多次连接都必须成功（随机选中的端口都有服务端在听）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "需要本机 sing-box/mihomo 互操作服务端"]
async fn interop_hy2_port_hop() {
    let mut failed = Vec::new();
    for i in 0..6 {
        let mut n = tls_node("hysteria2", 24443);
        n.port_hop = Some("24450-24452".into());
        let r = conn_to(nanmen_core::proto::hysteria2::connect(&n, target())).await;
        let label: String = format!("HY2-HOP#{i}");
        let (_, ok) = roundtrip(&label, r).await;
        if !ok {
            failed.push(i);
        }
    }
    assert!(
        failed.is_empty(),
        "端口跳跃有连接失败: {failed:?}（6 次连接必须全部命中在听的端口）"
    );
}
