//! MITM 端到端集成测试：
//! 本地 TLS 源站 ←(真实 TLS)← MITM 编排 ←(duplex + 信任测试 CA 的 TLS 客户端)← 测试
//! 覆盖：URL 拒绝、JSON 响应体改写、gzip 响应改写、普通透传、keep-alive、
//! 握手失败自动放行、统计计数。

use nanmen_core::config::Target;
use nanmen_core::engine::Action;
use nanmen_core::mitm::http1::{self, Buffered};
use nanmen_core::mitm::{MitmConfig, MitmRuleConf, MitmState};
use nanmen_core::netstack::{Ctx, MitmRoute};
use nanmen_core::script::{ScriptMessage, ScriptPhase, ScriptRuleConf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
fn tmp_ca(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("namu_mitm_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name).to_string_lossy().to_string();
    let _ = std::fs::remove_file(&p);
    p
}

fn rule(pattern: &str, action: &str, body_pattern: &str, replacement: &str) -> MitmRuleConf {
    MitmRuleConf {
        pattern: pattern.into(),
        action: action.into(),
        body_pattern: body_pattern.into(),
        replacement: replacement.into(),
        header_field: String::new(),
        source: None,
        raw: String::new(),
    }
}

fn proto_varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

fn proto_string_field(num: u8, text: &str) -> Vec<u8> {
    let mut out = proto_varint(u64::from(num) << 3 | 2);
    out.extend_from_slice(&proto_varint(text.len() as u64));
    out.extend_from_slice(text.as_bytes());
    out
}

fn proto_bytes_field(num: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = proto_varint(u64::from(num) << 3 | 2);
    out.extend_from_slice(&proto_varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn ws_reload_wait_advances_to_next_change() {
    let state = Arc::new(MitmState::build(&MitmConfig::default()));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state, stats);
    // 没有热重载时必须挂起，不能立刻返回导致 ws 循环空转。
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(50),
        ctx.wait_for_next_mitm_reload()
    )
    .await
    .is_err());
    let waiter = {
        let ctx = ctx.clone();
        tokio::spawn(async move { ctx.wait_for_next_mitm_reload().await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    ctx.mitm_reload_version.fetch_add(1, Ordering::Relaxed);
    ctx.mitm_changed.send_replace(());
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("本轮重载必须唤醒等待者")
        .expect("等待任务不应 panic");
    // 同一次通知已被消费；下一次调用必须等新的代次，不能再拿旧通知返回。
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(50),
        ctx.wait_for_next_mitm_reload()
    )
    .await
    .is_err());
}

fn test_ctx(state: Arc<MitmState>, stats: Arc<nanmen_core::stats::Stats>) -> Arc<Ctx> {
    let cfg = nanmen_core::config::Config::default();
    let filter = Arc::new(nanmen_core::engine::build_filter(&cfg));
    let rules = Arc::new(RwLock::new(Arc::new(
        nanmen_core::engine::RuleEngine::from_config(&cfg),
    )));
    let dns = Arc::new(RwLock::new(Arc::new(nanmen_core::dns::DnsEngine::new(
        &cfg.dns,
        filter,
        stats.clone(),
        "nxdomain",
        true,
        false,
        false,
    ))));
    let strategy = Arc::new(nanmen_core::strategy::StrategySet::from_config(&cfg));
    Arc::new(Ctx {
        cfg: RwLock::new(cfg),
        rules,
        dns,
        stats,
        shutdown: Arc::new(AtomicBool::new(false)),
        nodes: Arc::new(RwLock::new(Arc::new(Vec::new()))),
        selected: Arc::new(RwLock::new(None)),
        strategy: Arc::new(RwLock::new(strategy)),
        health: Arc::new(nanmen_core::strategy::HealthRegistry::new()),
        decision: Arc::new(RwLock::new(())),
        mitm: Arc::new(RwLock::new(state)),
        mitm_changed: tokio::sync::watch::channel(()).0,
        mitm_reload_version: std::sync::atomic::AtomicU64::new(1),
        mitm_route_generation: std::sync::atomic::AtomicU64::new(1),
        udp_route_generation: std::sync::atomic::AtomicU64::new(1),
        uid_map: Arc::new(RwLock::new(nanmen_core::uidmap::UidMap::default())),
        uid_pending: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        uid_waits: Arc::new(Mutex::new(std::collections::HashMap::new())),
        uid_wake: Arc::new(tokio::sync::Notify::new()),
        conns: Arc::new(RwLock::new(nanmen_core::conns::ConnTable::new())),
        quic_clear: Arc::new(AtomicBool::new(false)),
    })
}

/// 自签源站：按路径返回固定内容（含 gzip 场景）。
async fn spawn_origin() -> (u16, Arc<rcgen::KeyPair>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["api.test.local".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut io = Buffered::new(tls);
                while let Ok(Some(req)) = http1::read_request(&mut io).await {
                    if req.path == "/bounded-chunks" {
                        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2000\r\n";
                        io.stream.write_all(head).await.unwrap();
                        io.stream.write_all(&vec![b'x'; 8192]).await.unwrap();
                        io.stream
                            .write_all(b"\r\n0\r\nX-End: ok\r\n\r\n")
                            .await
                            .unwrap();
                        io.stream.flush().await.unwrap();
                        continue;
                    }

                    if req.path == "/etag" {
                        let inm = http1::get_header(&req.headers, "if-none-match").is_some();
                        let headers: http1::Headers = vec![
                            ("ETag".into(), "\"v1\"".into()),
                            ("Content-Type".into(), "text/plain".into()),
                            (
                                "Content-Length".into(),
                                if inm { "0".into() } else { "5".into() },
                            ),
                            ("Connection".into(), "close".into()),
                        ];
                        let body: &[u8] = if inm { b"" } else { b"hello" };
                        let resp = http1::serialize_response(
                            if inm { 304 } else { 200 },
                            if inm { "Not Modified" } else { "OK" },
                            &headers,
                            body,
                        );
                        let _ = io.stream.write_all(&resp).await;
                        let _ = io.stream.flush().await;
                        break;
                    }

                    if req.path == "/chunked-trailer" {
                        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum, Content-Digest\r\nConnection: close\r\n\r\n";
                        io.stream.write_all(head).await.unwrap();
                        io.stream
                            .write_all(b"8\r\nhello ad\r\n0\r\nX-Checksum: abc\r\nContent-Digest: sha-256=:AAAA:\r\n\r\n")
                            .await
                            .unwrap();
                        io.stream.flush().await.unwrap();
                        break;
                    }

                    if req.path == "/early-hints" {
                        io.stream
                            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </base.css>; rel=preload\r\n\r\n")
                            .await
                            .unwrap();
                    }
                    let (status, ctype, body): (u16, &str, Vec<u8>) = match req.path.as_str() {
                        "/feed" => (
                            200,
                            "application/json",
                            br#"{"items":[1,2],"ad_items":[{"id":9}],"ok":1}"#.to_vec(),
                        ),
                        "/gz" => {
                            let plain = br#"{"list":[1],"ad_items":[7],"tail":2}"#;
                            (200, "application/json", http1::gzip_encode(plain).unwrap())
                        }
                        "/deflate" | "/deflate-digest" => (
                            200,
                            "text/plain",
                            http1::deflate_encode(b"hello ad").unwrap(),
                        ),
                        "/cond-put" => (
                            if http1::get_header(&req.headers, "if-none-match").is_some() {
                                412
                            } else {
                                200
                            },
                            "text/plain",
                            b"hello".to_vec(),
                        ),
                        "/echo-encoding" => (
                            200,
                            "text/plain",
                            http1::get_header(&req.headers, "accept-encoding")
                                .unwrap_or("")
                                .as_bytes()
                                .to_vec(),
                        ),
                        "/plain" | "/early-hints" => (200, "text/plain", b"hello".to_vec()),
                        "/digest" => (200, "text/plain", b"hello".to_vec()),
                        "/bin204" => (200, "application/octet-stream", b"\x00\xff\x01ab".to_vec()),
                        "/noclen" => (200, "text/plain", b"hello".to_vec()),
                        "/echo" => (200, "application/json", req.body.clone()),
                        "/big" => (200, "text/plain", vec![b'x'; 3 * 1024 * 1024]),
                        _ => (404, "text/plain", b"nf".to_vec()),
                    };
                    let mut headers: http1::Headers = vec![
                        ("Content-Type".into(), ctype.into()),
                        ("Content-Length".into(), body.len().to_string()),
                        ("Connection".into(), "close".into()),
                    ];
                    if req.path == "/gz" {
                        headers.push(("Content-Encoding".into(), "gzip".into()));
                    }
                    if req.path == "/deflate" || req.path == "/deflate-digest" {
                        headers.push(("Content-Encoding".into(), "deflate".into()));
                    }
                    if req.path == "/digest" || req.path == "/deflate-digest" {
                        headers.push((
                            "Content-Digest".into(),
                            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:".into(),
                        ));
                    }
                    let resp = http1::serialize_response(status, "OK", &headers, &body);
                    if io.stream.write_all(&resp).await.is_err() {
                        break;
                    }
                    let _ = io.stream.flush().await;
                    break; // 源站按 connection: close 处理
                }
            });
        }
    });
    (port, Arc::new(key))
}

fn client_config(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .unwrap();
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn h2_client_config(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut cfg = (*client_config(ca_der)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

/// 完成 h2 握手的源站：`/gz` 返回 gzip JSON，其余路径返回 hello。
/// 记录 TLS accept 次数，用于验证一条下游连接上的多个 RPC 只握手一次。
async fn spawn_h2_origin() -> (u16, Arc<rcgen::KeyPair>, Arc<AtomicUsize>) {
    let (port, key, accepts, _) = spawn_h2_origin_with_fail(0).await;
    (port, key, accepts)
}

/// `fail_first` 个 TCP 连接会被直接丢弃，用于模拟上游瞬时不可用。
async fn spawn_h2_origin_with_fail(
    fail_first: usize,
) -> (u16, Arc<rcgen::KeyPair>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    spawn_h2_origin_with_body(fail_first, b"hello").await
}

/// P2 专用源站：/hang-headers 收到请求后一直不回响应头；
/// /stall-body 先发头和 `first`，再停住等客户端动作。
/// 两者都通过 poll_reset 观察上游流是否被 MITM 取消，并把阶段名回传测试。
async fn spawn_h2_cancel_watch_origin() -> (u16, tokio::sync::mpsc::UnboundedReceiver<&'static str>)
{
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["grpc.test.local".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path().to_string();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = tx.send("accepted");
                        match path.as_str() {
                            "/hang-headers" => {
                                let _ = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                                let _ = tx.send("headers");
                            }
                            "/stall-body" => {
                                let response = http::Response::builder()
                                    .status(200)
                                    .header("content-type", "text/plain")
                                    .body(())
                                    .unwrap();
                                let Ok(mut send) = respond.send_response(response, false) else {
                                    return;
                                };
                                // 先让响应头到达 MITM，确保下游取消发生在正文预读阶段，
                                // 而不是又落回“等响应头”分支。
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                if send
                                    .send_data(bytes::Bytes::from_static(b"first"), false)
                                    .is_err()
                                {
                                    return;
                                }
                                let _ = tx.send("body-started");
                                let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                                let _ = tx.send("body");
                            }
                            _ => {
                                let response =
                                    http::Response::builder().status(200).body(()).unwrap();
                                if let Ok(mut send) = respond.send_response(response, false) {
                                    let _ = send.send_data(bytes::Bytes::from_static(b"ok"), true);
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    (port, rx)
}

async fn spawn_h2_origin_with_body(
    fail_first: usize,
    plain_body: &'static [u8],
) -> (u16, Arc<rcgen::KeyPair>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["grpc.test.local".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let tcp_accepts_task = tcp_accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let seen = tcp_accepts_task.fetch_add(1, Ordering::Relaxed) + 1;
            if seen <= fail_first {
                drop(sock);
                continue;
            }
            let acceptor = acceptor.clone();
            let accepts = accepts_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::Relaxed);
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path().to_string();
                    if path.starts_with("/upload-trailer/") {
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut echo = Vec::new();
                            while let Some(chunk) = body.data().await {
                                let chunk = chunk.unwrap();
                                body.flow_control().release_capacity(chunk.len()).unwrap();
                                echo.extend_from_slice(&chunk);
                            }
                            echo.push(b':');
                            if let Some(trailers) = body.trailers().await.unwrap() {
                                if let Some(checksum) = trailers.get("x-checksum") {
                                    echo.extend_from_slice(checksum.as_bytes());
                                }
                            }
                            let response = http::Response::builder().status(200).body(()).unwrap();
                            let mut send = respond.send_response(response, false).unwrap();
                            send.send_data(echo.into(), true).unwrap();
                        });
                        continue;
                    }

                    // /duplex：收到首段请求体后先回一段响应，再继续等剩余请求体，
                    // 用于验证 MITM 不会等上传结束才读上游响应。
                    if path == "/duplex" {
                        // 必须把单流处理放到独立任务，否则这里 await 请求体会停住
                        // 连接 future，源站的响应帧永远发不出去。
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            let first = match req_body.data().await {
                                Some(Ok(chunk)) => chunk,
                                _ => return,
                            };
                            let len = first.len();
                            let _ = req_body.flow_control().release_capacity(len);
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            if send
                                .send_data(bytes::Bytes::from_static(b"first"), false)
                                .is_err()
                            {
                                return;
                            }
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let _ = send.send_data(bytes::Bytes::from_static(b"last"), true);
                        });
                        continue;
                    }
                    // /stall：先发响应头和一段正文，再停住 5s。用于验证正文预读
                    // 超时后不能把响应头一起扣着，已读前缀要按原编码先下发。
                    if path == "/stall" {
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            if send
                                .send_data(bytes::Bytes::from_static(b"first"), false)
                                .is_err()
                            {
                                return;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            let _ = send.send_data(bytes::Bytes::from_static(b"last"), true);
                        });
                        continue;
                    }

                    // /echo-headers：回显请求 Content-Type/Content-Length 与正文，用于验证
                    // Loon 请求 mock 改写后上游收到的头与正文一致。
                    if path == "/echo-headers" {
                        tokio::spawn(async move {
                            let ctype = req
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let clen = req
                                .headers()
                                .get("content-length")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let digest = req
                                .headers()
                                .get("content-digest")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let mut req_body = req.into_body();
                            let mut got = Vec::new();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                got.extend_from_slice(&chunk);
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let value = serde_json::json!({
                                "content-type": ctype,
                                "content-length": clen,
                                "content-digest": digest,
                                "body": String::from_utf8_lossy(&got),
                            });
                            let body = serde_json::to_vec(&value).unwrap();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .header("content-length", body.len().to_string())
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(body), true);
                        });
                        continue;
                    }
                    // /echo：读完整请求体后原样返回，用于验证 h2 请求体被改写。
                    if path == "/echo" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            let mut got = Vec::new();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                got.extend_from_slice(&chunk);
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .header("content-length", got.len().to_string())
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(got), true);
                        });
                        continue;
                    }
                    // /bin：二进制响应，用于验证二进制直通分支的 $done() 中止。
                    if path == "/bin" {
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/octet-stream")
                                .header("content-length", "5")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"hello"), true);
                        });
                        continue;
                    }
                    // /grpc-slow-204：先发一段正文再拖 2s；脚本改 204 后必须立即
                    // 结束下游流，不能等源站把剩余正文推完。
                    if path == "/grpc-slow-204" {
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/octet-stream")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"partial"), false);
                            tokio::time::sleep(std::time::Duration::from_millis(2000)).await;
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        });
                        continue;
                    }
                    // /slow：一直读到请求体结束才响应；客户端中途 RST 时源站侧不会回包。
                    if path == "/slow" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"slow"), true);
                        });
                        continue;
                    }
                    // /slow-headers：响应头立即发，正文拖 1.2s；用于验证「状态码
                    // 已确定不匹配的响应脚本」不能把响应头压到正文收完。
                    if path == "/slow-headers" {
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                            let _ = send.send_data(bytes::Bytes::from_static(b"needle"), true);
                        });
                        continue;
                    }
                    // /grpc-bidi：请求体仍在上传时先回一条消息，用于验证双向流逐帧改写。
                    if path == "/grpc-bidi" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            let first = match req_body.data().await {
                                Some(Ok(chunk)) => chunk,
                                _ => return,
                            };
                            let len = first.len();
                            let _ = req_body.flow_control().release_capacity(len);
                            let inner = proto_string_field(1, "inner ad");
                            let mut payload = proto_string_field(1, "top ad");
                            payload.extend_from_slice(&proto_bytes_field(2, &inner));
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            if send
                                .send_data(bytes::Bytes::from(grpc_frame(&payload)), false)
                                .is_err()
                            {
                                return;
                            }
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        });
                        continue;
                    }
                    // /grpc-stream：不写 content-length，先发首条消息，停 1s 再发第二条并结束。
                    // 用于验证 gRPC 正文改写是逐条消息下发的，而不是等 END_STREAM 才发。
                    if path == "/grpc-stream" {
                        tokio::spawn(async move {
                            let inner = proto_string_field(1, "inner ad");
                            let mut payload = proto_string_field(1, "top ad");
                            payload.extend_from_slice(&proto_bytes_field(2, &inner));
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            if send
                                .send_data(bytes::Bytes::from(grpc_frame(&payload)), false)
                                .is_err()
                            {
                                return;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                            let tail = grpc_frame(&proto_string_field(1, "tail ad"));
                            let _ = send.send_data(bytes::Bytes::from(tail), false);
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        });
                        continue;
                    }
                    // /grpc-stream-gzip：gRPC 外层 content-encoding=gzip。
                    // 逐帧改写只处理 grpc-encoding，外层压缩必须整段透传。
                    if path == "/grpc-stream-gzip" {
                        tokio::spawn(async move {
                            let payload = proto_string_field(1, "top ad");
                            let wire = http1::gzip_encode(&grpc_frame(&payload)).unwrap();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("content-encoding", "gzip")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(wire), true);
                        });
                        continue;
                    }
                    // /etag：带 if-none-match 直接 304（无正文），否则 200 + ETag。
                    // 用来验证「请求脚本改址后缓存预判必须看最终 URL」。
                    if path == "/etag" {
                        tokio::spawn(async move {
                            let inm = req.headers().contains_key("if-none-match");
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            if inm {
                                let response = http::Response::builder()
                                    .status(304)
                                    .header("etag", "\"v1\"")
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(response, true);
                                return;
                            }
                            let response = http::Response::builder()
                                .status(200)
                                .header("etag", "\"v1\"")
                                .header("content-type", "text/plain")
                                .header("content-length", "5")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"hello"), true);
                        });
                        continue;
                    }
                    // /cond-put：带 if-none-match 时按前置条件失败回 412，否则 200。
                    // PUT 的 If-None-Match 是防覆盖语义，正文改写不能把它摘掉。
                    if path == "/cond-put" {
                        tokio::spawn(async move {
                            let inm = req.headers().contains_key("if-none-match");
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let status = if inm { 412 } else { 200 };
                            let response = http::Response::builder()
                                .status(status)
                                .header("content-type", "text/plain")
                                .header("content-length", "5")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"hello"), true);
                        });
                        continue;
                    }
                    // /grpc-big-small：先发一条超过 body_limit 的 gRPC 消息（分两段写），
                    // 再发一条小消息。超限消息只透传自己，后面小消息仍应被改写。
                    if path == "/grpc-big-small" {
                        tokio::spawn(async move {
                            let big = grpc_frame(&proto_string_field(1, &"a".repeat(6000)));
                            let split = big.len() / 2;
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            if send
                                .send_data(bytes::Bytes::copy_from_slice(&big[..split]), false)
                                .is_err()
                            {
                                return;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            if send
                                .send_data(bytes::Bytes::copy_from_slice(&big[split..]), false)
                                .is_err()
                            {
                                return;
                            }
                            let tail = grpc_frame(&proto_string_field(1, "tail ad"));
                            let _ = send.send_data(bytes::Bytes::from(tail), false);
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        });
                        continue;
                    }
                    // /deflate：按客户端协商回 zlib 压缩的正文，验证改写后仍以
                    // 客户端接受的 deflate 发出，而不是擅自退回明文。
                    if path == "/deflate" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let plain = b"hello ad";
                            let wire = http1::deflate_encode(plain).unwrap();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .header("content-encoding", "deflate")
                                .header("content-length", wire.len().to_string())
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(wire), true);
                        });
                        continue;
                    }
                    // /echo-encoding：回显请求的 Accept-Encoding，用于验证编码协商。
                    if path == "/echo-encoding" {
                        tokio::spawn(async move {
                            let enc = req
                                .headers()
                                .get("accept-encoding")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let body = enc.into_bytes();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .header("content-length", body.len().to_string())
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(body), true);
                        });
                        continue;
                    }
                    // /deflate-digest：deflate 正文 + Content-Digest，用于验证
                    // 「只改响应头」时不能把正文偷偷重压成 gzip 而留下旧摘要。
                    if path == "/deflate-digest" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let wire = http1::deflate_encode(b"hello ad").unwrap();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .header("content-encoding", "deflate")
                                .header("content-length", wire.len().to_string())
                                .header("content-digest", "sha-256=:AAAA:")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(wire), true);
                        });
                        continue;
                    }

                    // /grpc-stream-digest：流式 gRPC 消息改写后，尾部摘要必须失效。
                    if path == "/grpc-stream-digest" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let payload = proto_string_field(1, "top ad");
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from(grpc_frame(&payload)), false);
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert(
                                "content-digest",
                                http::HeaderValue::from_static("sha-256=:AAAA:"),
                            );
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            trailers.insert("x-keep", http::HeaderValue::from_static("1"));
                            let _ = send.send_trailers(trailers);
                        });
                        continue;
                    }

                    // /digest-trailer：正文以 trailer 结束，尾部带摘要字段。
                    // 用来验证正文改写后旧摘要不能原样转发。
                    if path == "/digest-trailer" {
                        tokio::spawn(async move {
                            let mut req_body = req.into_body();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let len = chunk.len();
                                let _ = req_body.flow_control().release_capacity(len);
                            }
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .header("trailer", "content-digest, x-keep")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(b"hello"), false);
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert(
                                "content-digest",
                                http::HeaderValue::from_static("sha-256=:AAAA:"),
                            );
                            trailers.insert("x-keep", http::HeaderValue::from_static("1"));
                            let _ = send.send_trailers(trailers);
                        });
                        continue;
                    }
                    let (ctype, encoding, body, with_len) = if path == "/grpc" {
                        let inner = proto_string_field(1, "inner ad");
                        let mut payload = proto_string_field(1, "top ad");
                        payload.extend_from_slice(&proto_bytes_field(2, &inner));
                        ("application/grpc", None, grpc_frame(&payload), true)
                    } else if path == "/gz" {
                        let plain = br#"{"list":[1],"ad_items":[7],"tail":2}"#;
                        (
                            "application/json",
                            Some("gzip"),
                            http1::gzip_encode(plain).unwrap(),
                            true,
                        )
                    } else if path == "/gz-big" {
                        (
                            "text/plain",
                            Some("gzip"),
                            http1::gzip_encode(&vec![b'x'; 8192]).unwrap(),
                            true,
                        )
                    } else if path == "/binary" {
                        ("application/octet-stream", None, vec![0, 255, 2], true)
                    } else if path == "/big" {
                        // 故意不写 content-length，用来触发 DATA 超限回退路径。
                        ("text/plain", None, vec![b'x'; 9000], false)
                    } else {
                        ("text/plain", None, plain_body.to_vec(), true)
                    };
                    let mut builder = http::Response::builder()
                        .status(if path == "/created" { 201 } else { 200 })
                        .header("content-type", ctype);
                    if with_len {
                        builder = builder.header("content-length", body.len().to_string());
                    }
                    if let Some(enc) = encoding {
                        builder = builder.header("content-encoding", enc);
                    }
                    let response = builder.body(()).unwrap();
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    let _ = send.send_data(bytes::Bytes::from(body), true);
                }
            });
        }
    });
    (port, Arc::new(key), accepts, tcp_accepts)
}

async fn client_request(
    tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
    path: &str,
) -> (u16, Vec<u8>) {
    let (status, body, _headers) = client_request_headers(tls, "GET", path, &[], None).await;
    (status, body)
}

async fn client_request_headers(
    tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, Vec<u8>, Vec<(String, String)>) {
    let custom_encoding = extra
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
    let mut req = format!("{} {} HTTP/1.1\r\nHost: api.test.local\r\n", method, path);
    if !custom_encoding {
        req.push_str("Accept-Encoding: gzip\r\n");
    }
    for (k, v) in extra {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    let mut raw = req.into_bytes();
    if let Some(b) = body {
        raw.extend_from_slice(b);
    }
    tls.write_all(&raw).await.unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    let head = http1::read_response_head(&mut io).await.unwrap();
    let framing = http1::response_framing(&head, method);
    let body = match framing {
        http1::Framing::Length(n) => io.read_n(n as usize).await.unwrap(),
        http1::Framing::None => Vec::new(),
        http1::Framing::Eof => io.read_to_end_limit(1 << 20).await.unwrap().0,
        http1::Framing::Chunked => {
            let raw = io.read_to_end_limit(1 << 20).await.unwrap().0;
            http1::decode_chunked(&raw).unwrap()
        }
    };
    (head.status, body, head.headers)
}

/// 启一个 h2 MITM 并返回已完成 h2 握手的客户端 TLS。
async fn start_h2_mitm(
    ca_path: &str,
    origin_port: u16,
    cfg: MitmConfig,
) -> (
    Arc<MitmState>,
    Arc<nanmen_core::stats::Stats>,
    tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
) {
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let tls = connect_h2_mitm(ctx, ca_path, origin_port).await;
    (state, stats, tls)
}

async fn connect_h2_mitm(
    ctx: Arc<Ctx>,
    ca_path: &str,
    origin_port: u16,
) -> tokio_rustls::client::TlsStream<tokio::io::DuplexStream> {
    connect_h2_mitm_with_action(ctx, ca_path, origin_port, Action::Direct).await
}

async fn connect_h2_mitm_with_action(
    ctx: Arc<Ctx>,
    ca_path: &str,
    origin_port: u16,
    action: impl Into<MitmRoute> + Send + 'static,
) -> tokio_rustls::client::TlsStream<tokio::io::DuplexStream> {
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(ca_path).unwrap();
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = ctx.mitm();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            action,
            ctx2,
            st2,
            None,
            47,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    connector.connect(name, client_side).await.unwrap()
}

async fn h2_get_body(send: &mut h2::client::SendRequest<bytes::Bytes>, path: &str) -> Vec<u8> {
    let url = format!("https://grpc.test.local{path}");
    let req = http::Request::get(url).body(()).unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut stream = response.into_body();
        let mut body = Vec::new();
        while let Some(data) = stream.data().await {
            let data = data.unwrap();
            body.extend_from_slice(&data);
            stream.flow_control().release_capacity(data.len()).unwrap();
        }
        body
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn h2_response_scripts_match_the_final_outbound_url() {
    let ca_path = tmp_ca("e2e_h2_response_url.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r"^https://grpc\.test\.local/from-loon$ header https://grpc.test.local/plain".into(),
        ],
        scripts: vec![
            ScriptRuleConf {
                name: "update URL".into(),
                phase: "request".into(),
                pattern: r"/from-script$".into(),
                source: "$done({url:'https://grpc.test.local/echo'});".into(),
                ..Default::default()
            },
            ScriptRuleConf {
                name: "response script on final URL".into(),
                phase: "response".into(),
                pattern: r"/(plain|echo)$".into(),
                source: "$done({body:'final URL:'+$response.body});".into(),
                ..Default::default()
            },
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(
        h2_get_body(&mut send, "/from-loon").await,
        b"final URL:hello"
    );
    assert_eq!(h2_get_body(&mut send, "/from-script").await, b"final URL:");

    let req = http::Request::post("https://grpc.test.local/from-script")
        .header("content-length", "8")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"streamed"), true)
        .unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 200);
    let mut chunks = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout(wait, chunks.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        body.extend_from_slice(&chunk);
        chunks.flow_control().release_capacity(chunk.len()).unwrap();
    }
    assert_eq!(body, b"final URL:streamed");
    let _ = std::fs::remove_file(&ca_path);
}

async fn local_socks_route(name: &str, origin_port: u16) -> nanmen_core::config::Node {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0; 3];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                client.write_all(&[5, 0]).await.unwrap();

                let mut header = [0; 4];
                client.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[..3], &[5, 1, 0]);
                let length = match header[3] {
                    1 => 4,
                    3 => client.read_u8().await.unwrap() as usize,
                    other => panic!("unexpected SOCKS address type {other}"),
                };
                client.read_exact(&mut vec![0; length + 2]).await.unwrap();
                // The test fixture always forwards to its assigned loopback origin.
                let mut origin = tokio::net::TcpStream::connect(("127.0.0.1", origin_port))
                    .await
                    .unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });
    nanmen_core::config::Node {
        node_id: name.into(),
        name: name.into(),
        kind: "socks5".into(),
        server: "127.0.0.1".into(),
        port,
        ..Default::default()
    }
}

#[tokio::test]
async fn h2_current_route_is_used_by_old_and_new_downstream_connections() {
    let ca_path = tmp_ca("e2e_h2_route_generation.pem");
    let (origin_a, _, _, _) = spawn_h2_origin_with_body(0, b"route A").await;
    let (origin_b, _, _, _) = spawn_h2_origin_with_body(0, b"route B").await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        pool_enabled: true,
        upstream_insecure: true,
        ..Default::default()
    };
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let state = Arc::new(MitmState::build_with_stats(&cfg, Some(stats.clone())));
    let ctx = test_ctx(state, stats.clone());
    let a = local_socks_route("a", origin_a).await;
    let b = local_socks_route("b", origin_b).await;
    *ctx.nodes.write().unwrap() = Arc::new(vec![a, b]);
    *ctx.selected.write().unwrap() = Some("a".into());

    let tls = connect_h2_mitm_with_action(ctx.clone(), &ca_path, origin_a, Action::Proxy).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(h2_get_body(&mut send, "/plain").await, b"route A");
    {
        let _decision = ctx.decision.write().unwrap();
        *ctx.selected.write().unwrap() = Some("b".into());
        ctx.mitm_route_generation.fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(h2_get_body(&mut send, "/plain").await, b"route B");

    let tls = connect_h2_mitm_with_action(ctx, &ca_path, origin_a, Action::Proxy).await;
    let (mut new_send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(h2_get_body(&mut new_send, "/plain").await, b"route B");
    assert_eq!(stats.mitm_pool_h2_hit.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_reject_rewrite_passthrough_keepalive() {
    let ca_path = tmp_ca("e2e_ca.pem");
    let (port, _origin_key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        rules: vec![
            rule(r"^https://api\.test\.local/ad", "reject", "", ""),
            rule(
                r"^https://api\.test\.local/(feed|gz)",
                "body",
                r#""ad_items":\[[^\]]*\],"#,
                "",
            ),
        ],
        scripts: vec![ScriptRuleConf {
            name: "conflicting response script".into(),
            phase: "response".into(),
            pattern: r"/feed$".into(),
            source: "$done({body:'unexpected script result'});".into(),
            ..Default::default()
        }],
        upstream_insecure: true, // 源站是自签证书
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    assert!(state.active());
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();
    let ccfg = client_config(ca.ca_der());

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port,
        domain: Some("api.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "api.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            1,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(ccfg);
    let name = rustls::pki_types::ServerName::try_from("api.test.local").unwrap();
    let mut tls = connector.connect(name, client_side).await.unwrap();

    // 1) 广告 URL 被拒绝（204），连接保持
    let (status, body) = client_request(&mut tls, "/ad?id=1").await;
    assert_eq!(status, 204);
    assert!(body.is_empty());
    // 2) JSON 响应体广告字段被删除
    let (status, body) = client_request(&mut tls, "/feed").await;
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"items":[1,2],"ok":1}"#);
    // 3) gzip 响应同样可改写。改写后按原 Content-Encoding 重新压缩回给客户端
    // （客户端声明了 gzip 就必须按 gzip 收），所以这里先解压再断言明文。
    let (status, body) = client_request(&mut tls, "/gz").await;
    assert_eq!(status, 200);
    let plain = if body.starts_with(&[0x1f, 0x8b]) {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&body[..])
            .read_to_end(&mut out)
            .unwrap();
        out
    } else {
        body
    };
    assert_eq!(plain, br#"{"list":[1],"tail":2}"#);
    // 4) 无规则命中的内容原样透传
    let (status, body) = client_request(&mut tls, "/plain").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"hello");

    assert_eq!(stats.mitm_conns.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_rejected.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_rewritten.load(Ordering::Relaxed), 2);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_scripts_mutate_request_response_and_short_circuit() {
    let ca_path = tmp_ca("e2e_script_ca.pem");
    let (port, _origin_key) = spawn_origin().await;
    let req_src = Arc::new(std::sync::RwLock::new(Vec::new()));
    {
        let mut v = req_src.write().unwrap();
        v.push(ScriptRuleConf {
            name: "rewrite request body".into(),
            phase: "request".into(),
            pattern: r"^https://api\.test\.local/echo$".into(),
            source: "$done({body:\"script-body\"});".into(),
            requires_body: true,
            ..Default::default()
        });
        v.push(ScriptRuleConf {
            name: "local response".into(),
            phase: "request".into(),
            pattern: r"^https://api\.test\.local/short$".into(),
            source: "$done({response:{status:201,headers:{\"x-local\":\"1\"},body:\"local\"}});"
                .into(),
            ..Default::default()
        });
        v.push(ScriptRuleConf {
            name: "rewrite response".into(),
            phase: "response".into(),
            pattern: r"^https://api\.test\.local/echo$".into(),
            source: "$done({headers:{\"content-type\":\"text/plain\",\"x-script\":\"yes\"},body:\"resp:\"+$response.body});".into(),
            ..Default::default()
        });
    }
    let scripts = req_src.read().unwrap().clone();
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        scripts,
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    assert!(state.active());
    assert_eq!(state.engine.scripts.rules.len(), 3);
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();
    let ccfg = client_config(ca.ca_der());

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port,
        domain: Some("api.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "api.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            2,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(ccfg);
    let name = rustls::pki_types::ServerName::try_from("api.test.local").unwrap();
    let mut tls = connector.connect(name, client_side).await.unwrap();

    // 请求脚本改正文 + 响应脚本改正文/头：一次往返同时覆盖两个阶段。
    let (status, body, headers) =
        client_request_headers(&mut tls, "POST", "/echo", &[], Some(b"client-body")).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"resp:script-body");
    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-script") && v == "yes"));

    // 请求脚本本地短路：不上源站，直接返回 201。
    let (status, body) = client_request(&mut tls, "/short").await;
    assert_eq!(status, 201);
    assert_eq!(body, b"local");

    // 未命中脚本的请求保持透传。
    let (status, body) = client_request(&mut tls, "/plain").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"hello");
    assert!(stats.mitm_rewritten.load(Ordering::Relaxed) >= 2);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_handshake_failure_marks_bypass() {
    // 单次握手失败只跳过当前连接；同一域名连续 3 次失败才临时放行。
    let ca_path = tmp_ca("e2e_bypass.pem");
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["pinned.test.local".into()],
        rules: vec![],
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    assert!(state.should_mitm("pinned.test.local"));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: 443,
        domain: Some("pinned.test.local".into()),
    };
    // 放行粒度是 (UID, 域名, 目的IP)：这里另取一个地址代表同域名的主栈通道。
    let tg_ip: std::net::IpAddr = target.ip;
    let other_ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let ccfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(ccfg);
    let name = rustls::pki_types::ServerName::try_from("pinned.test.local").unwrap();

    // 前两次失败：域名仍继续解密，不能因为一次偶发失败就封 300 秒。
    for i in 1..=2u64 {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let ctx2 = ctx.clone();
        let st2 = state.clone();
        let tg = target.clone();
        tokio::spawn(async move {
            nanmen_core::mitm::handle(
                server_side,
                "pinned.test.local".into(),
                tg,
                Action::Direct,
                ctx2,
                st2,
                Some(10001),
                i,
            )
            .await;
        });
        // 客户端不信任 MITM CA（模拟 cert pinning）：握手必须失败
        let result = connector.connect(name.clone(), client_side).await;
        assert!(result.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            state.should_mitm_uid_ip("pinned.test.local", Some(10001), tg_ip),
            "第 {} 次失败不应封通道",
            i
        );
        assert_eq!(stats.mitm_failed.load(Ordering::Relaxed), i);
    }

    // 第三次连续失败：判定该域名确实无法解密，进入临时放行。
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    let tg = target.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "pinned.test.local".into(),
            tg,
            Action::Direct,
            ctx2,
            st2,
            Some(10001),
            3,
        )
        .await;
    });
    let result = connector.connect(name.clone(), client_side).await;
    assert!(result.is_err());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // 这个域名从头到尾一次都没握手成功，属于「整域确实无法解密」：
    // 三次后整域放行（老行为），同域名的所有地址都不再解密。
    assert!(!state.should_mitm_uid_ip("pinned.test.local", Some(10001), tg_ip));
    assert!(
        !state.should_mitm_uid_ip("pinned.test.local", Some(10001), other_ip),
        "冷域名放行是整域的"
    );
    assert!(state.should_mitm_uid_ip("pinned.test.local", Some(10002), tg_ip));
    assert_eq!(stats.mitm_failed.load(Ordering::Relaxed), 3);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_grpc_reject_uses_trailers() {
    let ca_path = tmp_ca("e2e_h2_grpc.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(r"^https://grpc\.test\.local/ad", "reject", "", "")],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            42,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/ad")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    // 请求体已结束，不需要再发 DATA。
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    while let Some(chunk) = body.data().await {
        chunk.unwrap();
    }
    let trailers = body
        .trailers()
        .await
        .unwrap()
        .expect("gRPC 必须有 trailers");
    assert_eq!(trailers.get("grpc-status").unwrap(), "7");
    assert_eq!(stats.mitm_conns.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_rejected.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_file(&ca_path);
}

/// 4.4.5：未命中的正文规则不能挡掉纯头脚本；脚本把状态改成 204 后
/// 二进制响应也必须只发头，不能带原正文与 Content-Length。
#[tokio::test]
async fn h1_header_only_script_turns_binary_response_into_bodyless_204() {
    let ca_path = tmp_ca("e2e_h1_204_bodyless.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        // 这条正文规则的替换串在响应里不存在，等于「条件明确为假」。
        rules: vec![rule(
            r"^https://api\.test\.local/bin204$",
            "body",
            "never-present",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            phase: "response".into(),
            pattern: r"^https://api\.test\.local/bin204$".into(),
            source: "$done({status:204});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, headers) =
        client_request_headers(&mut tls, "GET", "/bin204", &[], None).await;
    assert_eq!(status, 204);
    assert!(body.is_empty(), "204 不得带正文，实际 {} 字节", body.len());
    assert!(
        !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length")),
        "204 不得带 Content-Length: {:?}",
        headers
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_script_200_to_205_sends_no_body_and_drops_digest() {
    let ca_path = tmp_ca("e2e_h1_205_bodyless.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        // 正文规则指向别的路径，本条请求只跑纯头脚本（脚本与正文改写在同一条上互斥）。
        rules: vec![rule(
            r"^https://api\.test\.local/never$",
            "body",
            "hello",
            "world",
        )],
        scripts: vec![ScriptRuleConf {
            phase: "response".into(),
            pattern: r"^https://api\.test\.local/plain$".into(),
            source: "$done({status:205});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, headers) =
        client_request_headers(&mut tls, "GET", "/plain", &[], None).await;
    // 205 与 204/304 同属无正文状态：脚本把 200 改成 205 后不得再发原正文。
    assert_eq!(status, 205);
    assert!(body.is_empty(), "205 不得带正文，实际 {} 字节", body.len());
    // 205 需要显式零长度，客户端不能按源站旧长度/分块头继续等正文。
    let cl: Vec<_> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone())
        .collect();
    assert_eq!(
        cl,
        vec!["0".to_string()],
        "205 Content-Length: {:?}",
        headers
    );
    assert!(
        !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("content-encoding")),
        "205 不得保留旧组帧头: {:?}",
        headers
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_deflate_rewrite_keeps_client_accepted_encoding() {
    let ca_path = tmp_ca("e2e_h1_deflate.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        rules: vec![rule(
            r"^https://api\.test\.local/deflate$",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, headers) = client_request_headers(
        &mut tls,
        "GET",
        "/deflate",
        &[("Accept-Encoding", "deflate, identity;q=0")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding")
                && v.eq_ignore_ascii_case("deflate")),
        "客户端只接受 deflate 时，改写后必须仍以 deflate 发出: {:?}",
        headers
    );
    let plain = http1::decode_content(&body, "deflate").expect("deflate 应可解码");
    assert_eq!(plain, b"hello x");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_conditional_put_keeps_if_none_match_precondition() {
    let ca_path = tmp_ca("e2e_h1_cond_put.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        rules: vec![rule(
            r"^https://api\.test\.local/cond-put$",
            "body",
            "hello",
            "seen",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, _body, _headers) = client_request_headers(
        &mut tls,
        "PUT",
        "/cond-put",
        &[("If-None-Match", "\"v1\""), ("Content-Type", "text/plain")],
        Some(b"ad"),
    )
    .await;
    assert_eq!(status, 412, "写请求的 If-None-Match 前置条件必须保留");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_accept_encoding_without_intersection_skips_rewrite() {
    let ca_path = tmp_ca("e2e_h1_encoding_no_intersection.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/echo-encoding$/ && ${response.body} ~= /nope/ then response.body.replace("nope", "x")"#.into(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, _headers) = client_request_headers(
        &mut tls,
        "GET",
        "/echo-encoding",
        &[("Accept-Encoding", "br, identity;q=0")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    // 只接受 br 且拒绝 identity：没有可解码/可重压的交集，保留原协商。
    assert_eq!(body, b"br, identity;q=0");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_body_rewrite_drops_content_digest() {
    let ca_path = tmp_ca("e2e_h1_content_digest.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        rules: vec![rule(
            r"^https://api\.test\.local/digest$",
            "body",
            "hello",
            "world",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, headers) =
        client_request_headers(&mut tls, "GET", "/digest", &[], None).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"world");
    // 源站摘要描述的是 "hello"，改写后必须移除，否则校验正文的客户端会拒收。
    assert!(
        !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-digest")),
        "正文改写后不得保留 Content-Digest: {:?}",
        headers
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_second_authority_outside_connection_gets_421() {
    let ca_path = tmp_ca("e2e_h2_authority_421.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let config = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(r"^https://grpc\.test\.local/ad", "reject", "", "")],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_state, _stats, tls) = start_h2_mitm(&ca_path, port, config).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    // 第一条流：连接域名的 REJECT 正常命中。
    let request = http::Request::get("https://grpc.test.local/ad")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 204);
    // 第二条流换了 :authority：不能沿用连接域名的规则，必须 421 让客户端换连接。
    let request = http::Request::get("https://other.test.local/ad")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 421);
    let _ = std::fs::remove_file(&ca_path);
}

/// 越界的 :authority 如果本身判定为拦截，就不再 421：直接按拦截应答，
/// 省掉「客户端重连一次、再被 BLOCK」的那一轮握手。
#[tokio::test]
async fn h2_crossed_authority_that_is_blocked_answers_locally() {
    let ca_path = tmp_ca("e2e_h2_crossed_authority_block.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let config = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into(), "ad.test.local".into()],
        rules: vec![rule(r"^https://ad\.test\.local/", "reject", "", "")],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_state, _stats, tls) = start_h2_mitm(&ca_path, port, config).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    // 连接域名是 grpc.test.local，流里换成被拦截的 ad.test.local：
    // 必须就地拦截（204），不能 421。
    let request = http::Request::get("https://ad.test.local/track")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(
        response.await.unwrap().status(),
        204,
        "越界的广告域应就地拦截，而不是让客户端重连"
    );
    // 未被拦截的越界域名仍然 421，防串闸不能因为这条改动失效。
    let request = http::Request::get("https://ok.test.local/api")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 421);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_binary_response_runs_binary_script() {
    let ca_path = tmp_ca("e2e_h2_binary_script.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let config = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            phase: "response".into(),
            pattern: r"/binary$".into(),
            source:
                "const b = $response.body; $done({body: new Uint8Array([b[0] + 1, b[1], b[2]])});"
                    .into(),
            binary_body_mode: true,
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, stats, tls) = start_h2_mitm(&ca_path, port, config).await;
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get("https://grpc.test.local/binary")
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(request, true).unwrap();
    let received = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut body = response.await.unwrap().into_body();
        let mut output = Vec::new();
        while let Some(chunk) = body.data().await {
            output.extend_from_slice(&chunk.unwrap());
        }
        output
    })
    .await
    .unwrap();
    assert_eq!(received, [1, 255, 2]);
    assert_eq!(stats.mitm_reqs.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_no_rule.load(Ordering::Relaxed), 0);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_scripts_mutate_request_and_response() {
    let ca_path = tmp_ca("e2e_h2_script.pem");
    let (origin_port, _origin_key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![
            ScriptRuleConf {
                name: "h2 request".into(),
                phase: "request".into(),
                pattern: r"^https://grpc\.test\.local/echo$".into(),
                source: "$done({body:\"h2-body\"});".into(),
                requires_body: true,
                ..Default::default()
            },
            ScriptRuleConf {
                name: "h2 response".into(),
                phase: "response".into(),
                pattern: r"^https://grpc\.test\.local/echo$".into(),
                source: "$done({headers:{\"content-type\":\"text/plain\"},body:\"h2-resp:\"+$response.body});".into(),
                ..Default::default()
            },
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (state, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    assert_eq!(state.engine.scripts.rules.len(), 2);
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/echo")
        .body(())
        .unwrap();
    let (resp_fut, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"client-body"), true)
        .unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        got.extend_from_slice(&chunk);
        body.flow_control().release_capacity(len).unwrap();
    }
    assert_eq!(got, b"h2-resp:h2-body");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_passthrough_streams_body() {
    let ca_path = tmp_ca("e2e_h2_pass.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            43,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/plain")
        .header("content-type", "text/plain")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(b"abc"), true)
        .unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"hello");
    assert_eq!(stats.mitm_conns.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_rejected.load(Ordering::Relaxed), 0);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_response_body_rewrite_decodes_gzip() {
    let ca_path = tmp_ca("e2e_h2_rewrite.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/gz",
            "body",
            r#""ad_items":\[[^\]]*\],"#,
            "",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            44,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/gz")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("content-encoding").is_none());
    let header_len = resp
        .headers()
        .get("content-length")
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert_eq!(header_len, br#"{"list":[1],"tail":2}"#.len());
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, br#"{"list":[1],"tail":2}"#);
    assert_eq!(stats.mitm_rewritten.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_reuses_one_upstream_connection_for_concurrent_streams() {
    let ca_path = tmp_ca("e2e_h2_reuse.pem");
    let (origin_port, _origin_key, origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            45,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let started = std::time::Instant::now();
    let mut futures = Vec::new();
    for path in ["/plain?rpc=1", "/plain?rpc=2"] {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("https://grpc.test.local{}", path))
            .body(())
            .unwrap();
        let (resp_fut, _body) = send.send_request(req, true).unwrap();
        futures.push(resp_fut);
    }
    for resp_fut in futures {
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            chunk.unwrap();
        }
    }
    // 一条下游 h2 连接上的两个 RPC 共用一条上游 TLS/h2 连接。
    assert_eq!(origin_accepts.load(Ordering::Relaxed), 1);
    eprintln!(
        "h2 reuse: 2 RPC, upstream TLS accepts={}, elapsed={:?}",
        origin_accepts.load(Ordering::Relaxed),
        started.elapsed()
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_upstream_connect_retries_transient_failure() {
    let ca_path = tmp_ca("e2e_h2_retry.pem");
    let (origin_port, _origin_key, origin_accepts, origin_tcp_accepts) =
        spawn_h2_origin_with_fail(1).await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            47,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"hello");
    // 第一次 TCP 连接被上游丢掉，第二次成功；客户端仍拿到 200。
    assert_eq!(origin_tcp_accepts.load(Ordering::Relaxed), 2);
    assert_eq!(origin_accepts.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_concurrent_streams_share_one_failed_connect_result() {
    // 首连失败时，同批首页请求必须共享一次建连结果（含短期失败），不能逐个
    // 拿连接槽锁重拨。两条流同时到达，源站只应看到 leader 的两次 TCP 尝试。
    let ca_path = tmp_ca("e2e_h2_shared_fail.pem");
    let (origin_port, _origin_key, _origin_accepts, origin_tcp_accepts) =
        spawn_h2_origin_with_fail(2).await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats);
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            49,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = |path: &'static str| {
        http::Request::get(format!("https://grpc.test.local{path}"))
            .body(())
            .unwrap()
    };
    let (first, _) = send.send_request(request("/a"), true).unwrap();
    let (second, _) = send.send_request(request("/b"), true).unwrap();
    let wait = std::time::Duration::from_secs(5);
    let _ = tokio::join!(
        tokio::time::timeout(wait, first),
        tokio::time::timeout(wait, second)
    );
    assert_eq!(
        origin_tcp_accepts.load(Ordering::Relaxed),
        2,
        "两条并发流只能共享 leader 的两次拨号，不能逐条重拨"
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_body_overflow_falls_back_to_raw_stream() {
    let ca_path = tmp_ca("e2e_h2_overflow.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(r"^https://grpc\.test\.local/big", "body", "x", "y")],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();

    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("grpc.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "grpc.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            46,
        )
        .await;
    });

    let connector = tokio_rustls::TlsConnector::from(h2_client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("grpc.test.local").unwrap();
    let tls = connector.connect(name, client_side).await.unwrap();
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/big")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got.len(), 9000);
    assert!(got.iter().all(|b| *b == b'x'));
    assert_eq!(stats.mitm_rewritten.load(Ordering::Relaxed), 0);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_body_limit_passthrough() {
    let ca_path = tmp_ca("e2e_limit.pem");
    let (port, _k) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        rules: vec![rule(
            r"^https://api\.test\.local/feed",
            "body",
            "items",
            "ITEMS",
        )],
        upstream_insecure: true,
        body_limit: 4096, // 最小上限 also 足够 /feed；用 /plain 验证无规则透传不受影响
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats.clone());
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(&ca_path).unwrap();
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port,
        domain: Some("api.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "api.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            3,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("api.test.local").unwrap();
    let mut tls = connector.connect(name, client_side).await.unwrap();
    let (status, body) = client_request(&mut tls, "/feed").await;
    assert_eq!(status, 200);
    // 正则 items 同时命中 ad_items 内部子串，两处都被替换（符合 replace_all 语义）
    assert_eq!(body, br#"{"ITEMS":[1,2],"ad_ITEMS":[{"id":9}],"ok":1}"#);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_duplex_response_before_request_end() {
    let ca_path = tmp_ca("e2e_h2_duplex.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/duplex")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(b"part1"), false)
        .unwrap();
    // 客户端发完首段后等回包；MITM 必须先转发响应头/首段，而不是等上传结束。
    let resp = tokio::time::timeout(std::time::Duration::from_secs(3), resp_fut)
        .await
        .expect("MITM 未在上传结束前转回响应")
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_secs(3), body.data())
        .await
        .expect("未收到源站首段响应")
        .unwrap()
        .unwrap();
    assert_eq!(first.as_ref(), b"first");
    let _ = body.flow_control().release_capacity(first.len());

    req_body
        .send_data(bytes::Bytes::from_static(b"part2"), false)
        .unwrap();
    req_body.send_data(bytes::Bytes::new(), true).unwrap();
    let last = tokio::time::timeout(std::time::Duration::from_secs(3), body.data())
        .await
        .expect("未收到源站尾段响应")
        .unwrap()
        .unwrap();
    assert_eq!(last.as_ref(), b"last");
    let _ = body.flow_control().release_capacity(last.len());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_small_window_streams_without_stalling() {
    let ca_path = tmp_ca("e2e_h2_small_window.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(1024)
        .initial_connection_window_size(1024);
    let (mut send, conn): (h2::client::SendRequest<bytes::Bytes>, _) =
        builder.handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let big_req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/big")
        .body(())
        .unwrap();
    let (big_resp, _big_body) = send.send_request(big_req, true).unwrap();
    let short_req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (short_resp, _short_body) = send.send_request(short_req, true).unwrap();

    // 先读完短请求：小窗口下它也必须能完成。
    let short = tokio::time::timeout(std::time::Duration::from_secs(5), short_resp)
        .await
        .expect("短请求被大响应拖死")
        .unwrap();
    let mut short_body = short.into_body();
    let mut short_buf = Vec::new();
    while let Some(chunk) = short_body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        short_buf.extend_from_slice(&chunk);
        let _ = short_body.flow_control().release_capacity(len);
    }
    assert_eq!(short_buf, b"hello");

    let big = tokio::time::timeout(std::time::Duration::from_secs(8), big_resp)
        .await
        .expect("大响应头超时")
        .unwrap();
    assert_eq!(big.status(), 200);
    let mut big_body = big.into_body();
    let mut big_buf = Vec::new();
    let read_all = async {
        while let Some(chunk) = big_body.data().await {
            let chunk = chunk.unwrap();
            let len = chunk.len();
            big_buf.extend_from_slice(&chunk);
            let _ = big_body.flow_control().release_capacity(len);
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(8), read_all)
        .await
        .expect("小窗口下大响应停住");
    assert_eq!(big_buf.len(), 9000);
    assert!(big_buf.iter().all(|b| *b == b'x'));
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_canceled_upload_keeps_upstream_connection() {
    let ca_path = tmp_ca("e2e_h2_cancel.pem");
    let (origin_port, _origin_key, origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/slow")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(b"partial"), false)
        .unwrap();
    req_body.send_reset(h2::Reason::CANCEL);
    drop(resp_fut);
    // 给 MITM 一点时间处理上传流被取消，而不是整条上游连接失效。
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let next = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (next_resp, _next_body) = send.send_request(next, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), next_resp)
        .await
        .expect("取消一个上传后，后续 RPC 未能继续")
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        got.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    assert_eq!(got, b"hello");
    // 取消单个上传不应让共享上游连接重建。
    assert_eq!(origin_accepts.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_file(&ca_path);
}

#[test]
fn rewrite_budget_caps_and_releases() {
    let budget = nanmen_core::mitm::RewriteBudget::new(10);
    let p1 = budget.try_acquire(6).unwrap();
    let p2 = budget.try_acquire(4).unwrap();
    assert!(budget.try_acquire(1).is_none());
    drop(p1);
    let p3 = budget.try_acquire(6).unwrap();
    drop(p2);
    drop(p3);
    assert!(budget.try_acquire(10).is_some());
}

#[tokio::test]
async fn rewrite_budget_waits_for_a_release_and_respects_timeout() {
    let budget = nanmen_core::mitm::RewriteBudget::new(10);
    let held = budget.try_acquire(10).unwrap();
    assert!(budget
        .acquire_within(1, std::time::Duration::ZERO)
        .await
        .is_none());

    let waiter_budget = budget.clone();
    let waiter = tokio::spawn(async move {
        waiter_budget
            .acquire_within(10, std::time::Duration::from_secs(1))
            .await
    });
    tokio::task::yield_now().await;
    drop(held);
    assert!(waiter.await.unwrap().is_some());
}

#[tokio::test]
async fn mitm_reload_retires_h2_after_in_flight_stream() {
    let ca_path = tmp_ca("e2e_h2_hot_reload.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let mut cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let old = Arc::new(MitmState::build(&cfg));
    let ctx = test_ctx(old.clone(), Arc::new(nanmen_core::stats::Stats::new()));
    let tls = connect_h2_mitm(ctx.clone(), &ca_path, port).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(connection);
    let request = http::Request::post("https://grpc.test.local/duplex")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"first"), false)
        .unwrap();

    let wait = std::time::Duration::from_secs(3);
    let mut body = tokio::time::timeout(wait, response)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let first = tokio::time::timeout(wait, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&first[..], b"first");
    body.flow_control().release_capacity(first.len()).unwrap();

    cfg.rules.push(rule(r"/plain$", "body", "hello", "updated"));
    ctx.replace_mitm(Arc::new(MitmState::build(&cfg)));
    upload
        .send_data(bytes::Bytes::from_static(b"last"), true)
        .unwrap();
    let last = tokio::time::timeout(wait, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&last[..], b"last");
    body.flow_control().release_capacity(last.len()).unwrap();
    while let Some(chunk) = tokio::time::timeout(wait, body.data()).await.unwrap() {
        assert!(chunk.unwrap().is_empty());
    }
    let _ = tokio::time::timeout(wait, driver)
        .await
        .expect("旧 h2 连接应收到 GOAWAY 并退场");

    let tls = connect_h2_mitm(ctx, &ca_path, port).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let mut body = tokio::time::timeout(wait, response)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let updated = tokio::time::timeout(wait, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&updated[..], b"updated");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_counts_decompressed_over_limit_and_preserves_original_gzip() {
    let ca_path = tmp_ca("e2e_h2_gzip_budget.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(r"/gz-big$", "body", "x", "y")],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, stats, tls) = start_h2_mitm(&ca_path, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/gz-big")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.headers().get("content-encoding").unwrap(), "gzip");
    let mut body = response.into_body();
    let mut encoded = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        encoded.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len()).unwrap();
    }
    assert_eq!(encoded, http1::gzip_encode(&vec![b'x'; 8192]).unwrap());
    assert_eq!(stats.mitm_body_bypassed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.mitm_rewritten.load(Ordering::Relaxed), 0);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_grpc_body_rewrites_protobuf_fields() {
    let ca_path = tmp_ca("e2e_h2_grpc_body.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(r"^https://grpc\.test\.local/grpc", "body", "ad", "x")],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("application/grpc"));
    let content_length = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .expect("改写后应写回新的 content-length");
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        got.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    // 帧头保留；顶层与嵌套 protobuf 字符串都应从 ad 改成 x。
    assert_eq!(got[0], 0);
    assert!(got.windows(5).any(|w| w == b"top x"));
    assert!(got.windows(7).any(|w| w == b"inner x"));
    assert_eq!(content_length, got.len());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_h2_grpc_streaming_sends_first_message_before_end() {
    let ca_path = tmp_ca("e2e_h2_grpc_stream.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("content-length").is_none());
    let mut body = resp.into_body();

    // 源站首条消息后要停 1s 才发第二条：内核必须在 END_STREAM 之前就把首条改写下发。
    let first = tokio::time::timeout(std::time::Duration::from_millis(400), body.data())
        .await
        .expect("首条 gRPC 消息必须流式到达，不能等整个响应结束")
        .unwrap()
        .unwrap();
    assert!(
        first.windows(5).any(|w| w == b"top x"),
        "首条消息的字段应已改写: {:?}",
        String::from_utf8_lossy(&first)
    );
    let _ = body.flow_control().release_capacity(first.len());

    let mut rest = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        rest.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    assert!(
        rest.windows(6).any(|w| w == b"tail x"),
        "第二条消息同样应改写: {:?}",
        String::from_utf8_lossy(&rest)
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_grpc_header_script_204_sends_no_data_frames() {
    let ca_path = tmp_ca("e2e_h2_grpc_204.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream",
            "body",
            "ad",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            name: "204 headers".into(),
            phase: "response".into(),
            pattern: r"/grpc-stream$".into(),
            source: "$done({status:204});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert!(resp.headers().get("content-length").is_none());
    let got = collect_h2_payload(resp.into_body()).await;
    assert!(
        got.is_empty(),
        "204 不得再下发 gRPC DATA 帧，实际收到 {} 字节",
        got.len()
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_grpc_over_limit_message_passthrough_resumes_rewrite() {
    let ca_path = tmp_ca("e2e_h2_grpc_big_small.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-big-small",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-big-small")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let got = collect_h2_payload(resp.into_body()).await;
    // 第一条消息超限只能原样透传；它之后的小消息必须恢复改写。
    assert!(
        got.windows(6).any(|w| w == b"tail x"),
        "超限消息之后的帧应恢复改写: {} 字节",
        got.len()
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_deflate_rewrite_keeps_client_accepted_encoding() {
    let ca_path = tmp_ca("e2e_h2_deflate.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/deflate",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/deflate")
        // 只接受 deflate，明确拒绝 identity。
        .header("accept-encoding", "deflate, identity;q=0")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("deflate"),
        "客户端只接受 deflate 时，改写后不能退回明文"
    );
    let wire = collect_h2_payload(resp.into_body()).await;
    let plain = http1::decode_content(&wire, "deflate").expect("deflate 应可解码");
    assert_eq!(plain, b"hello x");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_grpc_post_only_script_does_not_buffer_get_stream() {
    let ca_path = tmp_ca("e2e_h2_grpc_post_only.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream",
            "body",
            "ad",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            name: "post only".into(),
            phase: "response".into(),
            pattern: r"/grpc-stream$".into(),
            condition: r#"${method} == POST"#.into(),
            requires_body: true,
            source: "$done({body:'never'});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_millis(400), body.data())
        .await
        .expect("只匹配 POST 的脚本不能让 GET 流整包缓冲")
        .unwrap()
        .unwrap();
    assert!(first.windows(5).any(|w| w == b"top x"));
    let _ = body.flow_control().release_capacity(first.len());
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn grpc_bidi_first_message_is_rewritten_while_upload_open() {
    let ca_path = tmp_ca("e2e_h2_grpc_bidi.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-bidi",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/grpc-bidi")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    // 发一个合法空 gRPC 帧，只为触发源站「收到首段请求体」；不结束上传。
    req_body
        .send_data(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]), false)
        .unwrap();

    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_millis(400), body.data())
        .await
        .expect("上传未结束时源站首条消息也必须流式到达")
        .unwrap()
        .unwrap();
    assert!(
        first.windows(5).any(|w| w == b"top x"),
        "双向流的首条消息必须被改写: {:?}",
        String::from_utf8_lossy(&first)
    );
    let _ = body.flow_control().release_capacity(first.len());

    req_body.send_data(bytes::Bytes::new(), true).unwrap();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        let _ = body.flow_control().release_capacity(len);
    }
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_body_preread_timeout_streams_prefix_without_waiting_for_end() {
    let ca = tmp_ca("h2_body_preread_timeout.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/stall",
            "body",
            "first",
            "changed",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let started = std::time::Instant::now();
    let req = http::Request::get("https://grpc.test.local/stall")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(4), resp_fut)
        .await
        .expect("正文预读超时后响应头必须及时下发")
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "响应头被正文预读拖住了: {:?}",
        started.elapsed()
    );
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_secs(1), body.data())
        .await
        .expect("已读前缀必须立即下发")
        .unwrap()
        .unwrap();
    assert_eq!(&first[..], b"first");
    let _ = body.flow_control().release_capacity(first.len());
    let mut rest = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        rest.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    assert_eq!(rest, b"last");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_downstream_cancel_stops_waiting_for_upstream_headers() {
    let ca = tmp_ca("h2_cancel_headers.pem");
    let (port, mut events) = spawn_h2_cancel_watch_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["grpc.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/hang-headers")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, true).unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
        .await
        .expect("源站未收到请求")
        .unwrap();
    assert_eq!(first, "accepted");
    // 下游取消：客户端退出/刷新时旧请求不能继续占着上游流。
    req_body.send_reset(h2::Reason::CANCEL);
    drop(resp_fut);
    let stage = tokio::time::timeout(std::time::Duration::from_secs(1), events.recv())
        .await
        .expect("下游取消后，MITM 仍在等上游响应头")
        .unwrap();
    assert_eq!(stage, "headers");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_downstream_cancel_stops_buffering_upstream_body() {
    let ca = tmp_ca("h2_cancel_body.pem");
    let (port, mut events) = spawn_h2_cancel_watch_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/stall-body",
            "body",
            "first",
            "changed",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/stall-body")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, true).unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
        .await
        .expect("源站未收到请求")
        .unwrap();
    assert_eq!(first, "accepted");
    let started = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
        .await
        .expect("源站未发出正文前缀")
        .unwrap();
    assert_eq!(started, "body-started");
    // 此时 MITM 正为正文改写缓冲，下游取消必须立刻停读并释放额度。
    req_body.send_reset(h2::Reason::CANCEL);
    drop(resp_fut);
    let stage = tokio::time::timeout(std::time::Duration::from_secs(1), events.recv())
        .await
        .expect("下游取消后，MITM 仍在等上游正文")
        .unwrap();
    assert_eq!(stage, "body");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn grpc_header_only_script_does_not_buffer_stream() {
    let ca_path = tmp_ca("e2e_h2_grpc_hdrscript.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream",
            "body",
            "ad",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            name: "gRPC header only".into(),
            phase: "response".into(),
            pattern: r"/grpc-stream$".into(),
            source: r#"$done({headers:{"x-audit":"1"}});"#.into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resp.headers().get("x-audit").and_then(|v| v.to_str().ok()),
        Some("1"),
        "仅改头的脚本必须在发头前执行"
    );
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_millis(400), body.data())
        .await
        .expect("仅改头脚本不应把 gRPC 流拖成整包缓冲")
        .unwrap()
        .unwrap();
    assert!(first.windows(5).any(|w| w == b"top x"));
    let _ = body.flow_control().release_capacity(first.len());
    let _ = std::fs::remove_file(&ca_path);
}

async fn start_h1_mitm(
    ca_path: &str,
    origin_port: u16,
    cfg: MitmConfig,
) -> tokio_rustls::client::TlsStream<tokio::io::DuplexStream> {
    let state = Arc::new(MitmState::build(&cfg));
    let stats = Arc::new(nanmen_core::stats::Stats::new());
    let ctx = test_ctx(state.clone(), stats);
    let ca = nanmen_core::mitm::ca::MitmCa::load_or_generate(ca_path).unwrap();
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: origin_port,
        domain: Some("api.test.local".into()),
    };
    let ctx2 = ctx.clone();
    let st2 = state.clone();
    tokio::spawn(async move {
        nanmen_core::mitm::handle(
            server_side,
            "api.test.local".into(),
            target,
            Action::Direct,
            ctx2,
            st2,
            None,
            48,
        )
        .await;
    });
    let connector = tokio_rustls::TlsConnector::from(client_config(ca.ca_der()));
    let name = rustls::pki_types::ServerName::try_from("api.test.local").unwrap();
    connector.connect(name, client_side).await.unwrap()
}

#[tokio::test]
async fn mitm_loon_old_rewrite_http1_headers_body_redirect_mock_request_json() {
    let ca_path = tmp_ca("e2e_loon_h1.pem");
    let (port, _origin_key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        loon_rewrites: vec![
            r#"^https://api\.test\.local/feed response-body-replace-regex "\"ad_items\":\[[^\]]*\]," """#.to_string(),
            r"^https://api\.test\.local/feed response-header-add X-Loon yes".to_string(),
            r"^https://api\.test\.local/feed request-header-add X-Req 1".to_string(),
            r"^https://api\.test\.local/ad 302 https://example.com/new".to_string(),
            r"^https://api\.test\.local/plain header https://api.test.local/feed".to_string(),
            r"^https://api\.test\.local/feed response-header-add X-Order yes".to_string(),
            r"^https://api\.test\.local/drop reject".to_string(),
            r"^https://api\.test\.local/noclen response-header-del Content-Length".to_string(),
            r#"^https://api\.test\.local/mock mock-response-body data-type=json data="{\"ok\":1}" status-code=201"#.to_string(),
            r"^https://api\.test\.local/echo request-body-json-add data.enabled true".to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;

    let (status, body, headers) = client_request_headers(&mut tls, "GET", "/feed", &[], None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v.get("ad_items").is_none());
    assert_eq!(v["ok"], 1);
    assert_eq!(http1::get_header(&headers, "x-loon"), Some("yes"));
    assert_eq!(http1::get_header(&headers, "x-order"), Some("yes"));

    // URL 替换：/plain -> /feed。不同 URL 正则只在原 URL 命中时收集响应动作，
    // 因此 /feed 的响应头规则不会因替换后的 URL 再匹配一次。
    let (status, body, _headers) =
        client_request_headers(&mut tls, "GET", "/plain", &[], None).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["ok"], 1);

    // 响应头删除 Content-Length 后，透传路径仍必须补回组帧头。
    let (status, body, headers) =
        client_request_headers(&mut tls, "GET", "/noclen", &[], None).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"hello");
    assert_eq!(http1::get_header(&headers, "content-length"), Some("5"));

    let (status, _body, headers) = client_request_headers(&mut tls, "GET", "/ad", &[], None).await;
    assert_eq!(status, 302);
    assert_eq!(
        http1::get_header(&headers, "location"),
        Some("https://example.com/new")
    );

    let (status, body, _headers) =
        client_request_headers(&mut tls, "GET", "/mock", &[], None).await;
    assert_eq!(status, 201);
    assert_eq!(body, br#"{"ok":1}"#);

    let (status, body, _headers) = client_request_headers(
        &mut tls,
        "POST",
        "/echo",
        &[("Content-Type", "application/json")],
        Some(br#"{"a":1}"#),
    )
    .await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["data"]["enabled"], true);
    assert_eq!(v["a"], 1);

    // Loon `reject` = 直接断开，不能返回 204。
    let req = b"GET /drop HTTP/1.1\r\nHost: api.test.local\r\n\r\n".to_vec();
    let _ = tls.write_all(&req).await;
    let _ = tls.flush().await;
    let mut io = Buffered::new(&mut tls);
    let closed = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        http1::read_response_head(&mut io),
    )
    .await;
    assert!(
        closed.is_err() || closed.unwrap().is_err(),
        "reject 必须断开而不是返回 204"
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_loon_new_syntax_h2_response_json_headers_and_request_json() {
    let ca_path = tmp_ca("e2e_loon_h2.pem");
    let (port, _origin_key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/gz/ then response.header.add("X-Loon", "1"); response.json.add("data.added", true)"#.to_string(),
            r#"request if ${url} ~= /^https:\/\/grpc\.test\.local\/echo/ then request.json.add("added", true)"#.to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/gz")
        .body(())
        .unwrap();
    let (resp_fut, _b) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.headers().get("x-loon").unwrap(), "1");
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    let v: serde_json::Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(v["data"]["added"], true);
    assert_eq!(v["tail"], 2);

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/echo")
        .header("content-type", "application/json")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(br#"{"a":1}"#), true)
        .unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    let v: serde_json::Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(v["added"], true);
    assert_eq!(v["a"], 1);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_loon_response_over_limit_passthrough() {
    let ca_path = tmp_ca("e2e_loon_big.pem");
    let (port, _origin_key) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["api.test.local".into()],
        // 3MiB 响应超过 2MiB 改写上限：必须原样透传，不能被截断或放大。
        loon_rewrites: vec![
            r"^https://api\.test\.local/big response-body-replace-regex x y".to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca_path, port, cfg).await;
    let (status, body, _headers) = client_request_headers(&mut tls, "GET", "/big", &[], None).await;
    assert_eq!(status, 200);
    assert_eq!(body.len(), 3 * 1024 * 1024);
    assert!(body.iter().all(|b| *b == b'x'));
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn mitm_loon_h2_request_mock_rewrites_content_type_and_length() {
    let ca_path = tmp_ca("e2e_loon_h2_mock.pem");
    let (port, _origin_key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r#"^https://grpc\.test\.local/echo mock-request-body data-type=text data="mock-body""#
                .to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.test.local/echo-headers")
        .header("content-type", "application/json")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(br#"{"a":1}"#), true)
        .unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    let v: serde_json::Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(v["content-type"], "text/plain");
    assert_eq!(v["content-length"], "9");
    assert_eq!(v["body"], "mock-body");
    let _ = std::fs::remove_file(&ca_path);
}

#[derive(Debug)]
struct IdleNoVerify(Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for IdleNoVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _s: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// 空闲/备用连接：客户端完成 TLS（ALPN h2）但不发 h2 preface。
/// 应按空闲连接安静回收（Ok），而不是当成错误 warn。回归「h2 服务端握手超时」噪声。
#[tokio::test]
async fn h2_idle_client_preface_is_reclaimed_quietly() {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["idle.test.local".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        acceptor.accept(sock).await.unwrap()
    });

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ccfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(IdleNoVerify(provider)))
        .with_no_client_auth();
    let mut ccfg = ccfg;
    ccfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
    let sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("idle.test.local").unwrap();
    let _client_tls = connector.connect(name, sock).await.unwrap();
    let server_tls = server.await.unwrap();
    // 客户端保持连接但永不发 preface。

    let state = Arc::new(MitmState::build(&MitmConfig::default()));
    let stats = Arc::new(nanmen_core::stats::Stats::default());
    let ctx = test_ctx(state.clone(), stats);
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: 443,
        domain: Some("idle.test.local".into()),
    };
    let res = nanmen_core::mitm::h2::serve_with_preface_timeout(
        server_tls,
        "idle.test.local".into(),
        target,
        Action::Direct,
        ctx,
        state,
        1,
        Arc::new(nanmen_core::mitm::ConnTrace::default()),
        std::time::Duration::from_millis(200),
    )
    .await;
    assert!(res.is_ok(), "空闲连接应安静回收，实际: {:?}", res.err());
}

/// 并发配额耗尽时，旧实现会 try_acquire 失败即原样透传并标 skipped，
/// 等于把模块本该改写的正文吃掉。这里锁定：不得静默跳过，必须排队，
/// 排不上就明确报错且正文保持原样。
#[tokio::test]
async fn script_slot_exhaustion_fails_loudly_instead_of_silent_bypass() {
    let cfg = MitmConfig {
        enabled: true,
        hostnames: vec!["slot.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "slot".into(),
            phase: "request".into(),
            pattern: r"^https://slot\.test\.local/x$".into(),
            source: "$done({body:\"rewritten\"});".into(),
            requires_body: true,
            timeout_ms: 50,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut state = MitmState::build(&cfg);
    // 配额归零，模拟并发打满
    state.script_slots = Arc::new(tokio::sync::Semaphore::new(0));
    let state = Arc::new(state);

    let msg = ScriptMessage {
        url: "https://slot.test.local/x".into(),
        method: "GET".into(),
        status: 200,
        headers: Vec::new(),
        body: "orig".into(),
        body_bytes: None,
    };
    let r = state
        .run_scripts(ScriptPhase::Request, "https://slot.test.local/x", &msg)
        .await;

    assert!(!r.skipped, "配额不足不得静默跳过: {:?}", r.errors);
    assert_eq!(r.matched, 1, "命中的脚本数必须体现在结果里");
    assert!(
        r.errors.iter().any(|e| e.contains("排队超时")),
        "排不上时应明确报排队失败: {:?}",
        r.errors
    );
    assert_eq!(r.message.body, "orig", "未执行时正文必须原样透传");
}

/// 配额被占满但随后释放：必须排队等到许可并照常执行，
/// 模块应得的结果不能因内部限流而丢失。
#[tokio::test]
async fn script_slot_waits_then_applies_rewrite() {
    let cfg = MitmConfig {
        enabled: true,
        hostnames: vec!["slot.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "slot".into(),
            phase: "request".into(),
            pattern: r"^https://slot\.test\.local/x$".into(),
            source: "$done({body:\"rewritten\"});".into(),
            requires_body: true,
            timeout_ms: 300,
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = Arc::new(MitmState::build(&cfg));
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            state
                .script_slots
                .clone()
                .try_acquire_owned()
                .expect("4 个许可应能全部占用"),
        );
    }
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        drop(held);
    });

    let msg = ScriptMessage {
        url: "https://slot.test.local/x".into(),
        method: "GET".into(),
        status: 200,
        headers: Vec::new(),
        body: "orig".into(),
        body_bytes: None,
    };
    let r = state
        .run_scripts(ScriptPhase::Request, "https://slot.test.local/x", &msg)
        .await;

    assert!(!r.skipped, "排队成功不得标记跳过");
    assert!(r.errors.is_empty(), "排队后应正常执行: {:?}", r.errors);
    assert_eq!(
        r.message.body, "rewritten",
        "模块应得的改写结果不能被并发状况吃掉"
    );
}

#[tokio::test]
async fn response_rules_receive_the_real_method_status_and_headers() {
    let (port1, _) = spawn_origin().await;
    let (port2, _, _) = spawn_h2_origin().await;
    fn config(ca: &str, host: &str) -> MitmConfig {
        let pattern = format!(r"^https:\/\/{}\/echo$", regex::escape(host));
        MitmConfig {
            enabled: true,
            ca_file: ca.into(),
            hostnames: vec![host.into()],
            upstream_insecure: true,
            scripts: vec![ScriptRuleConf {
                name: "POST response".into(),
                phase: "response".into(),
                condition: format!(r#"${{url}} ~= /{pattern}/ && ${{request.method}} == "POST""#),
                source: "$done({body:'post:'+$response.body});".into(),
                ..Default::default()
            }],
            loon_rewrites: vec![
                format!(
                    r#"response if ${{url}} ~= /{pattern}/ && ${{response.status}} == 200 && ${{response.header['Content-Type']}} == "application/json" then response.header.add("X-Status-Rule", "yes")"#
                ),
                format!(
                    r#"response if ${{url}} ~= /{pattern}/ && ${{response.status}} == 201 then response.header.add("X-Wrong-Status", "yes")"#
                ),
            ],
            ..Default::default()
        }
    }
    let ca1 = tmp_ca("post_method_h1.pem");
    let ca2 = tmp_ca("post_method_h2.pem");
    let mut h1 = start_h1_mitm(&ca1, port1, config(&ca1, "api.test.local")).await;
    let (status, h1_body, headers) =
        client_request_headers(&mut h1, "POST", "/echo", &[], Some(b"sent")).await;
    assert_eq!(status, 200);
    assert_eq!(h1_body, b"post:sent");
    assert_eq!(http1::get_header(&headers, "X-Status-Rule"), Some("yes"));
    assert_eq!(http1::get_header(&headers, "X-Wrong-Status"), None);

    let (_, _, tls) = start_h2_mitm(&ca2, port2, config(&ca2, "grpc.test.local")).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::post("https://grpc.test.local/echo")
        .header("content-length", "4")
        .body(())
        .unwrap();
    let (response, mut upload) = h2.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"sent"), true)
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get("x-status-rule").unwrap(), "yes");
        assert!(!response.headers().contains_key("x-wrong-status"));
        let mut body = response.into_body();
        let mut h2_body = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            h2_body.extend_from_slice(&chunk);
        }
        assert_eq!(h2_body, b"post:sent");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h1_forwards_final_response_after_early_hints() {
    let ca = tmp_ca("early_hints.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["api.test.local".into()],
        upstream_insecure: true,
        ..Default::default()
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    tls.write_all(
        b"GET /early-hints HTTP/1.1\r\nHost: api.test.local\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let hints = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(hints.status, 103);
        assert_eq!(
            http1::get_header(&hints.headers, "Link"),
            Some("</base.css>; rel=preload")
        );
        let response = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(io.read_n(5).await.unwrap(), b"hello");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_local_redirect_and_mock_keep_headers() {
    let ca = tmp_ca("h2_terminal_headers.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r"^https://grpc\.test\.local/redirect$ 302 https://grpc.test.local/plain".into(),
            r#"^https://grpc\.test\.local/mock$ mock-response-body data-type=json data="{\"ok\":1}" status-code=201"#.into(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut h2, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let request = http::Request::get("https://grpc.test.local/redirect")
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 302);
        assert_eq!(
            response.headers().get("location").unwrap(),
            "https://grpc.test.local/plain"
        );
        let request = http::Request::get("https://grpc.test.local/mock")
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 201);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/json"
        );
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        let mut body = response.into_body();
        assert_eq!(body.data().await.unwrap().unwrap().as_ref(), br#"{"ok":1}"#);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_open_connection_follows_updated_strategy_group_selection() {
    use nanmen_core::config::{Config, ProxyGroup};
    use nanmen_core::strategy::{StrategySet, Transport};

    let ca = tmp_ca("h2_group_update.pem");
    let (port_a, _, _, _) = spawn_h2_origin_with_body(0, b"route A").await;
    let (port_b, _, _, _) = spawn_h2_origin_with_body(0, b"route B").await;
    let state = Arc::new(MitmState::build(&MitmConfig {
        enabled: true,
        ca_file: ca.clone(),
        hostnames: vec!["grpc.test.local".into()],
        pool_enabled: true,
        upstream_insecure: true,
        ..Default::default()
    }));
    let ctx = test_ctx(state, Arc::new(nanmen_core::stats::Stats::new()));
    let cfg = Config {
        nodes: vec![
            local_socks_route("a", port_a).await,
            local_socks_route("b", port_b).await,
        ],
        proxy_groups: vec![ProxyGroup {
            name: "test-group".into(),
            kind: "select".into(),
            members: vec!["a".into(), "b".into()],
            ..Default::default()
        }],
        group_selections: [("test-group".into(), "a".into())].into(),
        ..Default::default()
    };
    *ctx.nodes.write().unwrap() = Arc::new(cfg.nodes.clone());
    *ctx.strategy.write().unwrap() = Arc::new(StrategySet::from_config(&cfg));
    let initial = ctx.strategy_snapshot();
    let selected = initial
        .resolve_group("test-group", Transport::Tcp, &ctx.health)
        .unwrap()
        .node;
    assert_eq!(selected, "a");
    let route = MitmRoute::for_group(
        "test-group".into(),
        format!("grpc.test.local:{port_a}"),
        initial,
        Action::Node(selected),
    );
    let tls = connect_h2_mitm_with_action(ctx.clone(), &ca, port_a, route).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"route A");
    {
        let _guard = ctx.decision.write().unwrap();
        let next = ctx
            .strategy_snapshot()
            .with_node_selection("test-group", "b")
            .unwrap();
        *ctx.strategy.write().unwrap() = Arc::new(next);
    }
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"route B");
}

fn rule_context_config(ca: &str, host: &str) -> MitmConfig {
    MitmConfig {
        enabled: true,
        ca_file: ca.into(),
        hostnames: vec![host.into()],
        upstream_insecure: true,
        ..Default::default()
    }
}

async fn collect_h2_payload(mut stream: h2::RecvStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.unwrap();
        stream.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    bytes
}

#[tokio::test]
async fn response_script_conditions_see_request_headers_on_h1_and_h2() {
    fn config(ca: &str, host: &str) -> MitmConfig {
        let host_pattern = regex::escape(host);
        MitmConfig {
            scripts: vec![ScriptRuleConf {
                name: "request header selector".into(),
                phase: "response".into(),
                condition: format!(
                    r#"${{url}} ~= /^https:\/\/{host_pattern}\/plain$/ && ${{request.header['X-Mode']}} == "filter""#
                ),
                source: "$done({body:'matched:'+$response.body});".into(),
                ..Default::default()
            }],
            ..rule_context_config(ca, host)
        }
    }
    let (p1, _) = spawn_origin().await;
    let (p2, _, _) = spawn_h2_origin().await;
    let ca1 = tmp_ca("response_selection_h1.pem");
    let ca2 = tmp_ca("response_selection_h2.pem");
    let mut tls = start_h1_mitm(&ca1, p1, config(&ca1, "api.test.local")).await;
    assert_eq!(client_request(&mut tls, "/plain").await.1, b"hello");
    assert_eq!(
        client_request_headers(&mut tls, "GET", "/plain", &[("X-Mode", "filter")], None)
            .await
            .1,
        b"matched:hello"
    );
    let (_, _, tls) = start_h2_mitm(&ca2, p2, config(&ca2, "grpc.test.local")).await;
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(h2_get_body(&mut sender, "/plain").await, b"hello");
    let req = http::Request::get("https://grpc.test.local/plain")
        .header("x-mode", "filter")
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(req, true).unwrap();
    let body = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        collect_h2_payload(response.await.unwrap().into_body()).await
    })
    .await
    .unwrap();
    assert_eq!(body, b"matched:hello");
}

#[tokio::test]
async fn loon_response_body_predicates_wait_for_the_decoded_body() {
    fn config(ca: &str, host: &str) -> MitmConfig {
        let host_pattern = regex::escape(host);
        let prefix = format!(r"${{url}} ~= /^https:\/\/{host_pattern}\/plain$/");
        MitmConfig {
            loon_rewrites: vec![
                format!(
                    r#"response if {prefix} && ${{response.body}} ~= /hello/ then response.body.replace("hello", "seen")"#
                ),
                format!(
                    r#"response if {prefix} && ${{response.body}} !~ /hello/ then response.header.add("X-No-Hello", "yes")"#
                ),
                format!(
                    r#"response if {prefix} && ${{response.body}} ~= /hello/ then response.header.add("X-Saw-Hello", "yes")"#
                ),
            ],
            ..rule_context_config(ca, host)
        }
    }
    let (p1, _) = spawn_origin().await;
    let (p2, _, _) = spawn_h2_origin().await;
    let ca1 = tmp_ca("loon_body_context_h1.pem");
    let ca2 = tmp_ca("loon_body_context_h2.pem");
    let mut tls = start_h1_mitm(&ca1, p1, config(&ca1, "api.test.local")).await;
    let (_, body, headers) = client_request_headers(&mut tls, "GET", "/plain", &[], None).await;
    assert_eq!(body, b"seen");
    assert_eq!(http1::get_header(&headers, "X-No-Hello"), None);
    assert_eq!(http1::get_header(&headers, "X-Saw-Hello"), Some("yes"));

    let cfg = MitmConfig {
        loon_rewrites: [config(&ca2, "grpc.test.local").loon_rewrites, vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/created$/ && ${response.status} == 201 then response.body.replace("hello", "created")"#.into(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/gz$/ && ${response.body} ~= /ad_items/ then response.body.replace("ad_items", "rewritten")"#.into(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/big$/ && ${response.body} !~ /x/ then response.header.add("X-No-X", "yes")"#.into(),
        ]].concat(),
        body_limit: 4096,
        ..rule_context_config(&ca2, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca2, p2, cfg).await;
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let req = http::Request::get("https://grpc.test.local/plain")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(req, true).unwrap();
        let response = response.await.unwrap();
        assert!(!response.headers().contains_key("x-no-hello"));
        assert_eq!(response.headers()["x-saw-hello"], "yes");
        assert_eq!(collect_h2_payload(response.into_body()).await, b"seen");
        let req = http::Request::get("https://grpc.test.local/created")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(req, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 201);
        assert_eq!(collect_h2_payload(response.into_body()).await, b"created");
        let gzip_body = h2_get_body(&mut sender, "/gz").await;
        assert!(String::from_utf8(gzip_body).unwrap().contains("rewritten"));
        let req = http::Request::get("https://grpc.test.local/big")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(req, true).unwrap();
        let response = response.await.unwrap();
        assert!(!response.headers().contains_key("x-no-x"));
        assert_eq!(
            collect_h2_payload(response.into_body()).await,
            vec![b'x'; 9000]
        );
    })
    .await
    .unwrap();
}

/// 收完整 h2 响应：状态、正文、尾部。
async fn h2_response_with_trailers(
    send: &mut h2::client::SendRequest<bytes::Bytes>,
    path: &str,
) -> (http::StatusCode, Vec<u8>, Option<http::HeaderMap>) {
    let url = format!("https://grpc.test.local{path}");
    let req = http::Request::get(url).body(()).unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    let status = response.status();
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while let Some(data) = tokio::time::timeout(wait, stream.data()).await.unwrap() {
        let data = data.unwrap();
        body.extend_from_slice(&data);
        stream.flow_control().release_capacity(data.len()).unwrap();
    }
    let trailers = tokio::time::timeout(wait, stream.trailers())
        .await
        .unwrap()
        .unwrap();
    (status, body, trailers)
}

#[tokio::test]
async fn h2_response_script_runs_when_body_rule_misses() {
    let ca = tmp_ca("h2_script_on_body_rule_miss.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/plain$/ && ${response.body} ~= /nope/ then response.body.replace("nope", "x")"#.into(),
        ],
        scripts: vec![ScriptRuleConf {
            name: "header script on miss".into(),
            phase: "response".into(),
            pattern: r"/plain$".into(),
            source: r#"$done({headers:{"x-audit":"1"}, body:$response.body});"#.into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 200);
    // 正文规则存在但正则没匹配：脚本必须接手（H1 同口径）。
    assert_eq!(
        response
            .headers()
            .get("x-audit")
            .map(|v| v.to_str().unwrap()),
        Some("1"),
        "正文规则未命中时不能连累脚本"
    );
    assert_eq!(collect_h2_payload(response.into_body()).await, b"hello");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_request_script_url_change_keeps_cache_probe_on_new_url() {
    let ca = tmp_ca("h2_script_url_cache_probe.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        scripts: vec![
            ScriptRuleConf {
                name: "rewrite url".into(),
                phase: "request".into(),
                pattern: r"/from-script$".into(),
                source: "$done({url:'https://grpc.test.local/etag'});".into(),
                ..Default::default()
            },
            ScriptRuleConf {
                name: "rewrite etag body".into(),
                phase: "response".into(),
                pattern: r"/etag$".into(),
                // 脚本读 $response.body：真实配置由端上标记 requires_body。
                requires_body: true,
                source: "$done({body:'script:'+$response.body});".into(),
                ..Default::default()
            },
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/from-script")
        .header("if-none-match", "\"v1\"")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    // 改址后的 URL 有响应脚本：缓存预判必须按新 URL 删掉校验头，
    // 否则源站回 304，脚本只能拿到空正文。
    assert_eq!(response.status(), 200);
    assert_eq!(
        collect_h2_payload(response.into_body()).await,
        b"script:hello"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_cache_probe_sees_buffered_request_body() {
    let ca = tmp_ca("h2_cache_probe_request_body.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "response on request body".into(),
            phase: "response".into(),
            condition:
                r#"${url} ~= /^https:\/\/grpc\.test\.local\/etag$/ && ${request.body} ~= /ad/"#
                    .into(),
            requires_body: true,
            source: "$done({body:'seen'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    // 用 GET + 正文：只有读请求才会为拿正文摘掉 If-None-Match；
    // PUT/POST 上的 If-None-Match 是防覆盖前置条件，本版起必须保留。
    let req = http::Request::get("https://grpc.test.local/etag")
        .header("content-length", "2")
        .header("if-none-match", "\"v1\"")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"ad"), true)
        .unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    // 已缓冲的请求正文必须传给缓存预判：条件可能看 $request.body，
    // 传空字节会让预判误判成「不可能改正文」而保留校验头，源站回 304。
    assert_eq!(response.status(), 200);
    assert_eq!(collect_h2_payload(response.into_body()).await, b"seen");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_conditional_put_keeps_if_none_match_precondition() {
    let ca = tmp_ca("h2_cond_put.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        // 正文规则让这条请求进入「可能改写正文」路径；旧实现会因此摘掉
        // If-None-Match，源站把 412 变成 200，条件写成了无条件覆盖。
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/cond-put$/ then response.body.replace("hello", "seen")"#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::put("https://grpc.test.local/cond-put")
        .header("if-none-match", "\"v1\"")
        .header("content-type", "text/plain")
        .header("content-length", "2")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"ad"), true)
        .unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    assert_eq!(
        response.status(),
        412,
        "写请求的 If-None-Match 前置条件必须保留"
    );
    let _ = collect_h2_payload(response.into_body()).await;
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_rewritten_body_clears_digest_trailer() {
    let ca = tmp_ca("h2_digest_trailer.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/digest-trailer$/ then response.body.replace("hello", "seen")"#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let (status, body, trailers) = h2_response_with_trailers(&mut send, "/digest-trailer").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"seen");
    let trailers = trailers.expect("源站尾部必须转发");
    // 正文已改，旧摘要描述的是源站原始字节，必须清掉；其他尾字段保留。
    assert!(
        trailers.get("content-digest").is_none(),
        "改写后不能保留旧 content-digest"
    );
    assert_eq!(trailers.get("x-keep").unwrap(), "1");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_overflow_fallback_still_runs_header_script() {
    let ca = tmp_ca("h1_overflow_header_script.pem");
    let (port, _) = spawn_origin().await;
    // body_limit 有 4096 下限：原文 5 字节、改写后 5000 字节才会进「改写后超限」。
    let grown = "y".repeat(5000);
    let cfg = MitmConfig {
        loon_rewrites: vec![
            format!(
                r#"response if ${{url}} ~= /^https:\/\/api\.test\.local\/plain$/ then response.body.replace("hello", "{grown}")"#
            ),
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/plain$/ then response.header.add("X-Audit", "1")"#.into(),
        ],
        body_limit: 4096,
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, headers) =
        client_request_headers(&mut tls, "GET", "/plain", &[], None).await;
    assert_eq!(status, 200);
    // 改写后超限：正文回退原文，但只改头的脚本必须生效。
    assert_eq!(body, b"hello");
    assert_eq!(http1::get_header(&headers, "X-Audit"), Some("1"));
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn gzip_post_runs_header_script_with_an_unrelated_body_rule() {
    let (port, _, _) = spawn_h2_origin().await;
    let ca = tmp_ca("gzip_post_header_script.pem");
    let cfg = MitmConfig {
        scripts: vec![
            ScriptRuleConf {
                name: "body rule for GET".into(),
                phase: "request".into(),
                condition: r#"${url} ~= /^https:\/\/grpc\.test\.local\/echo-headers$/ && ${request.method} == "GET""#.into(),
                requires_body: true,
                source: "$done({});".into(),
                ..Default::default()
            },
            ScriptRuleConf {
                name: "POST header".into(),
                phase: "request".into(),
                pattern: r"^https://grpc\.test\.local/echo-headers$".into(),
                source: r#"$done({headers:{...$request.headers,'content-type':'application/rewritten'}});"#.into(),
                ..Default::default()
            },
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::post("https://grpc.test.local/echo-headers")
        .header("content-type", "text/plain")
        .header("content-encoding", "gzip")
        .body(())
        .unwrap();
    let (response, mut upload) = sender.send_request(req, false).unwrap();
    upload
        .send_data(http1::gzip_encode(b"hello").unwrap().into(), true)
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let json: serde_json::Value =
            serde_json::from_slice(&collect_h2_payload(response.into_body()).await).unwrap();
        assert_eq!(json["content-type"], "application/rewritten");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn buffered_h2_request_keeps_trailers_when_payload_is_unchanged() {
    let (port, _, _) = spawn_h2_origin().await;
    let ca = tmp_ca("buffered_upload_trailers.pem");
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "read body".into(),
            phase: "request".into(),
            pattern: r"^https://grpc\.test\.local/upload-trailer/".into(),
            requires_body: true,
            source: "$done({});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        for payload in [b"hello".as_slice(), b""] {
            let req = http::Request::post("https://grpc.test.local/upload-trailer/read")
                .body(())
                .unwrap();
            let (response, mut upload) = sender.send_request(req, false).unwrap();
            if !payload.is_empty() {
                upload
                    .send_data(bytes::Bytes::copy_from_slice(payload), false)
                    .unwrap();
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-checksum", http::HeaderValue::from_static("verified"));
            upload.send_trailers(trailers).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                collect_h2_payload(response.into_body()).await,
                [payload, b":verified"].concat()
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bounded_h1_chunk_passthrough_finishes_at_the_trailers() {
    let (port, _) = spawn_origin().await;
    let ca = tmp_ca("h1_chunk_limit.pem");
    let cfg = MitmConfig {
        pool_enabled: true,
        body_limit: 4096,
        rules: vec![rule(
            r"^https://api\.test\.local/bounded-chunks$",
            "body",
            "x",
            "y",
        )],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    tls.write_all(b"GET /bounded-chunks HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let response = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(response.status, 200);
        let (raw, remainder) = io.read_chunked_raw_limit(16384).await.unwrap();
        assert!(remainder.is_none());
        assert!(raw.ends_with(b"0\r\nX-End: ok\r\n\r\n"));
        assert_eq!(http1::decode_chunked(&raw).unwrap(), vec![b'x'; 8192]);
        assert_eq!(io.stream.read(&mut [0u8; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bounded_h1_chunk_reader_can_resume_mid_trailers() {
    let response = b"1\r\na\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    let next = b"HTTP/1.1 200 OK\r\n\r\n";
    let mut io = Buffered::new(std::io::Cursor::new([response.as_slice(), next].concat()));
    let (mut raw, remainder) = io.read_chunked_raw_limit(18).await.unwrap();
    assert!(raw.len() <= 18);
    assert_eq!(remainder, Some(http1::ChunkedRemainder::Trailers));
    io.pipe_chunked_trailers(&mut raw).await.unwrap();
    assert_eq!(raw, response);
    assert_eq!(io.read_head().await.unwrap().unwrap(), next);
}

#[tokio::test]
async fn response_script_request_object_contains_actual_client_headers() {
    fn config(ca: &str, host: &str) -> MitmConfig {
        MitmConfig {
            scripts: vec![ScriptRuleConf {
                name: "inspect runtime request and response objects".into(),
                phase: "response".into(),
                pattern: format!(r"^https://{}/plain$", regex::escape(host)),
                source: r#"
                    const readHeader = (headers, name) => {
                        const key = Object.keys(headers).find(k => k.toLowerCase() === name);
                        return key ? headers[key] : 'missing';
                    };
                    $done({
                        body: [
                            readHeader($request.headers, 'x-test-mode'),
                            readHeader($request.headers, 'content-type'),
                            readHeader($response.headers, 'content-type'),
                            $response.body
                        ].join('|')
                    });
                "#
                .into(),
                ..Default::default()
            }],
            ..rule_context_config(ca, host)
        }
    }

    let (p1, _) = spawn_origin().await;
    let (p2, _, _) = spawn_h2_origin().await;
    let ca1 = tmp_ca("remaining_js_req_h1.pem");
    let ca2 = tmp_ca("remaining_js_req_h2.pem");
    let mut h1 = start_h1_mitm(&ca1, p1, config(&ca1, "api.test.local")).await;
    let (status, h1_body, _) =
        client_request_headers(&mut h1, "GET", "/plain", &[("x-test-mode", "filter")], None).await;
    assert_eq!(status, 200);

    let (_, _, tls) = start_h2_mitm(&ca2, p2, config(&ca2, "grpc.test.local")).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get("https://grpc.test.local/plain")
        .header("x-test-mode", "filter")
        .body(())
        .unwrap();
    let (response, _) = h2.send_request(request, true).unwrap();
    let h2_body = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        collect_h2_payload(response.into_body()).await
    })
    .await
    .unwrap();

    let expected = "filter|missing|text/plain|hello";
    assert_eq!(
        (
            String::from_utf8(h1_body).unwrap(),
            String::from_utf8(h2_body).unwrap()
        ),
        (expected.into(), expected.into())
    );
}

#[tokio::test]
async fn loon_request_body_conditions_use_post_payload() {
    fn config(ca: &str, host: &str) -> MitmConfig {
        let hosts = regex::escape(host);
        let url = format!(r"${{url}} ~= /^https:\/\/{hosts}\/echo$/");
        MitmConfig {
            loon_rewrites: vec![
                format!(
                    r#"request if {url} && ${{request.body}} ~= /hello/ then request.body.replace("hello", "matched")"#
                ),
                format!(
                    r#"request if {url} && ${{request.body}} !~ /hello/ then request.body.replace("hello", "wrong-branch")"#
                ),
            ],
            ..rule_context_config(ca, host)
        }
    }
    let (p1, _) = spawn_origin().await;
    let (p2, _, _) = spawn_h2_origin().await;
    let ca1 = tmp_ca("remaining_loon_request_h1.pem");
    let ca2 = tmp_ca("remaining_loon_request_h2.pem");
    let cfg = config(&ca1, "api.test.local");
    let parsed = nanmen_core::mitm::loon::parse_loon_rewrites(&cfg.loon_rewrites);
    assert_eq!(parsed.rules.len(), 2, "{:?}", parsed.unsupported);
    let context = nanmen_core::mitm::loon::LoonMatch {
        url: "https://api.test.local/echo",
        method: "POST",
        request_body: b"hello",
        ..Default::default()
    };
    assert!(parsed.rules[0].applies_ctx(&context));
    assert!(!parsed.rules[1].applies_ctx(&context));
    let mut h1 = start_h1_mitm(&ca1, p1, cfg).await;
    let (status, h1_body, _) =
        client_request_headers(&mut h1, "POST", "/echo", &[], Some(b"hello")).await;
    assert_eq!(status, 200);

    let (_, _, tls) = start_h2_mitm(&ca2, p2, config(&ca2, "grpc.test.local")).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::post("https://grpc.test.local/echo")
        .header("content-length", "5")
        .body(())
        .unwrap();
    let (response, mut upload) = h2.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"hello"), true)
        .unwrap();
    let h2_body = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        collect_h2_payload(response.into_body()).await
    })
    .await
    .unwrap();

    assert_eq!(
        (
            String::from_utf8(h1_body).unwrap(),
            String::from_utf8(h2_body).unwrap()
        ),
        ("matched".into(), "matched".into())
    );
}

#[tokio::test]
async fn h2_rewrite_budget_waits_for_short_pressure_and_bypasses_sustained_pressure() {
    let (port, _, _) = spawn_h2_origin().await;
    let ca = tmp_ca("remaining_budget_pressure.pem");
    let cfg = MitmConfig {
        body_limit: 4096,
        rules: vec![rule(
            r"^https://grpc\.test\.local/plain$",
            "body",
            "hello",
            "rewritten",
        )],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (state, stats, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"rewritten");
    let total = state.engine.body_limit
        * nanmen_core::mitm::REWRITE_BUFFER_COPIES
        * nanmen_core::mitm::MAX_CONCURRENT_REWRITE_STREAMS;
    let held = state.rewrite_budget.try_acquire(total).unwrap();
    let short_release = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(45)).await;
        drop(held);
    });
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"rewritten");
    short_release.await.unwrap();
    assert_eq!(stats.mitm_body_bypassed.load(Ordering::Relaxed), 0);

    let held = state.rewrite_budget.try_acquire(total).unwrap();
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"hello");
    assert_eq!(stats.mitm_body_bypassed.load(Ordering::Relaxed), 1);
    drop(held);
    assert_eq!(h2_get_body(&mut h2, "/plain").await, b"rewritten");
}

#[tokio::test]
async fn h1_chunked_body_rewrite_does_not_leak_into_next_request() {
    // 回归：chunked 改写成功后若把原始组帧回填读取缓冲，下一条请求会把
    // 「5\r\nhello\r\n0\r\n\r\n」当成请求行解析，表现为上一条的正文串进下一条。
    fn config(ca: &str, host: &str) -> MitmConfig {
        let host_pattern = regex::escape(host);
        MitmConfig {
            body_limit: 4096,
            loon_rewrites: vec![format!(
                r#"request if ${{url}} ~= /^https:\/\/{host_pattern}\/echo$/ then request.body.replace("hello", "world")"#
            )],
            ..rule_context_config(ca, host)
        }
    }

    let (p1, _) = spawn_origin().await;
    let ca = tmp_ca("h1_chunked_no_leak.pem");
    let h1 = start_h1_mitm(&ca, p1, config(&ca, "api.test.local")).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        io.stream
            .write_all(
                b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head.status, 200);
        let len: usize = http1::get_header(&head.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body = io.read_n(len).await.unwrap();
        assert_eq!(body, b"world", "改写后的正文应到源站");

        // 同一条连接紧接着发 GET：缓冲必须是干净的，正文长度 0。
        io.stream
            .write_all(b"GET /echo HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head2 = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head2.status, 200, "第二条请求必须正常解析");
        let len2: usize = http1::get_header(&head2.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(len2, 0, "GET 不该带回上一条的正文");
        assert_eq!(io.read_n(len2).await.unwrap(), b"");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h1_request_body_preview_keeps_framing_and_next_request_clean() {
    // 回归：预览只给规则读正文，不能改变实际转发的组帧，也不能让正文残留到下一请求。
    // 定长 POST 后同连接 GET 必须干净；chunked POST 必须仍以 chunked 组帧上传。
    fn config(ca: &str, host: &str) -> MitmConfig {
        let host_pattern = regex::escape(host);
        MitmConfig {
            body_limit: 4096,
            loon_rewrites: vec![format!(
                r#"response if ${{url}} ~= /^https:\/\/{host_pattern}\/echo$/ && ${{request.body}} ~= /hello/ then response.header.add("X-Rb", "1")"#
            )],
            ..rule_context_config(ca, host)
        }
    }

    let (p1, _) = spawn_origin().await;
    let ca = tmp_ca("h1_preview_framing.pem");
    let h1 = start_h1_mitm(&ca, p1, config(&ca, "api.test.local")).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        // 定长 POST：响应条件需要正文，触发预览。
        io.stream
            .write_all(b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(
            http1::get_header(&head.headers, "x-rb"),
            Some("1"),
            "响应条件应读到预览的请求正文"
        );
        let len: usize = http1::get_header(&head.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len).await.unwrap(), b"hello");

        // 同连接 GET：定长正文不能串进这一条。
        io.stream
            .write_all(b"GET /echo HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head2 = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head2.status, 200, "定长 POST 后同连接 GET 必须正常");
        let len2: usize = http1::get_header(&head2.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(len2, 0, "GET 不该带回上一条的正文");

        // 分块 POST：预览后必须仍按 chunked 组帧转发，源站才能解析并回包。
        io.stream
            .write_all(b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head3 = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head3.status, 200, "chunked POST 必须收到响应");
        assert_eq!(http1::get_header(&head3.headers, "x-rb"), Some("1"));
        let len3: usize = http1::get_header(&head3.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len3).await.unwrap(), b"hello");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loon_request_body_preview_preserves_oversized_uploads_and_h2_trailers() {
    fn config(ca: &str, host: &str) -> MitmConfig {
        let host_pattern = regex::escape(host);
        MitmConfig {
            body_limit: 4096,
            loon_rewrites: vec![format!(
                r#"request if ${{url}} ~= /^https:\/\/{host_pattern}\/(echo|upload-trailer\/read)$/ && ${{request.body}} !~ /hello/ then request.body.replace("hello", "wrong-branch")"#
            )],
            ..rule_context_config(ca, host)
        }
    }

    let (p1, _) = spawn_origin().await;
    let (p2, _, _) = spawn_h2_origin().await;
    let ca1 = tmp_ca("loom_preview_overflow_h1.pem");
    let ca2 = tmp_ca("loom_preview_overflow_h2.pem");
    let mut payload = b"hello".to_vec();
    payload.resize(5000, b'x');
    let h1 = start_h1_mitm(&ca1, p1, config(&ca1, "api.test.local")).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let head = b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n";
        io.stream.write_all(head).await.unwrap();
        io.stream.flush().await.unwrap();
        assert_eq!(http1::read_response_head(&mut io).await.unwrap().status, 100);
        io.stream.write_all(b"5\r\nhello\r\n").await.unwrap();
        let chunk_size = format!("{:x}\r\n", payload.len() - 5);
        io.stream.write_all(chunk_size.as_bytes()).await.unwrap();
        io.stream.write_all(&payload[5..]).await.unwrap();
        io.stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        io.stream.flush().await.unwrap();
        assert_eq!(http1::read_response_head(&mut io).await.unwrap().status, 200);
        assert_eq!(io.read_n(payload.len()).await.unwrap(), payload);
    }).await.unwrap();

    let (_, _, tls) = start_h2_mitm(&ca2, p2, config(&ca2, "grpc.test.local")).await;
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::post("https://grpc.test.local/upload-trailer/read")
        .body(())
        .unwrap();
    let (response, mut upload) = h2.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::copy_from_slice(&payload), false)
        .unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("verified"));
    upload.send_trailers(trailers).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut expected = payload;
        expected.extend_from_slice(b":verified");
        assert_eq!(collect_h2_payload(response.into_body()).await, expected);
    })
    .await
    .unwrap();
}

/// 原始 H1 源站：不做 HTTP 解析，把收到的全部请求字节留档，
/// 用于断言 chunked 0-chunk 之后的尾部字段确实转发到了源站。
async fn spawn_raw_h1_origin() -> (u16, Arc<std::sync::Mutex<Vec<u8>>>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["api.test.local".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut io = tokio::io::BufReader::new(tls);
                let mut buf = Vec::new();
                loop {
                    let mut line = Vec::new();
                    let read = tokio::time::timeout(
                        std::time::Duration::from_millis(300),
                        tokio::io::AsyncBufReadExt::read_until(&mut io, b'\n', &mut line),
                    )
                    .await;
                    match read {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(_)) => buf.extend_from_slice(&line),
                    }
                    // 0-chunk 之后读到空行：请求（含 trailer）结束。
                    if line == b"\r\n" && buf.windows(5).any(|w| w == b"\r\n0\r\n") {
                        break;
                    }
                }
                *seen.lock().unwrap() = buf;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut io,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            });
        }
    });
    (port, seen)
}

async fn h1_send_raw(
    tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
    raw: &[u8],
) -> (u16, Vec<u8>) {
    tls.write_all(raw).await.unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    let head = http1::read_response_head(&mut io).await.unwrap();
    let framing = http1::response_framing(&head, "POST");
    let body = match framing {
        http1::Framing::Length(n) => io.read_n(n as usize).await.unwrap(),
        http1::Framing::None => Vec::new(),
        http1::Framing::Eof => io.read_to_end_limit(1 << 20).await.unwrap().0,
        http1::Framing::Chunked => {
            let raw = io.read_to_end_limit(1 << 20).await.unwrap().0;
            http1::decode_chunked(&raw).unwrap()
        }
    };
    (head.status, body)
}

#[tokio::test]
async fn h2_accept_encoding_passthrough_without_body_rewrite() {
    let ca = tmp_ca("h2_accept_encoding_passthrough.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/echo-encoding")
        .header("accept-encoding", "br, identity;q=0")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    // 没有正文改写时不能替客户端重协商：`identity;q=0` 只接受 br，
    // 改成 identity 会让源站回 406。
    assert_eq!(
        collect_h2_payload(response.into_body()).await,
        b"br, identity;q=0"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_accept_encoding_rewrite_negotiates_supported_coding() {
    let ca = tmp_ca("h2_accept_encoding_rewrite.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let rule_for_probe = |ca: &str| {
        MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo-encoding$/ && ${response.body} ~= /nope/ then response.body.replace("nope", "x")"#.into(),
        ],
        ..rule_context_config(ca, "grpc.test.local")
    }
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, rule_for_probe(&ca)).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/echo-encoding")
        .header("accept-encoding", "br, gzip")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    // 需要改写时只协商内核解得了的编码：br 被去掉，gzip 保留。
    assert_eq!(collect_h2_payload(response.into_body()).await, b"gzip");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_accept_encoding_without_intersection_skips_rewrite() {
    let ca = tmp_ca("h2_accept_encoding_no_intersection.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo-encoding$/ && ${response.body} ~= /nope/ then response.body.replace("nope", "x")"#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::get("https://grpc.test.local/echo-encoding")
        .header("accept-encoding", "br, identity;q=0")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    // 只接受 br 且拒绝 identity：没有交集，保留原协商并跳过正文改写。
    assert_eq!(
        collect_h2_payload(response.into_body()).await,
        b"br, identity;q=0"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_rewritten_request_body_drops_content_digest() {
    let ca = tmp_ca("h2_request_digest_strip.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"^https://grpc\.test\.local/echo-headers$ mock-request-body data-type=text data="mock-body""#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let req = http::Request::post("https://grpc.test.local/echo-headers")
        .header("content-type", "text/plain")
        .header("content-length", "5")
        .header("content-digest", "sha-256=:AAAA:")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"plain"), true)
        .unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    let body = collect_h2_payload(response.into_body()).await;
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["body"], "mock-body");
    // 上传字节已变，旧摘要必须清掉，不能再发给源站。
    assert_eq!(value["content-digest"], "", "改写请求体后不能带旧摘要");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_response_body_rule_applies_to_201() {
    let ca = tmp_ca("h2_201_body_rule.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/created$/ then response.body.replace("hello", "created")"#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let (status, body, _) = h2_response_with_trailers(&mut send, "/created").await;
    // 201 与 H1 同口径参与正文规则；204/205/304/HEAD/206 仍受保护。
    assert_eq!(status, 201);
    assert_eq!(body, b"created");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_gzip_upload_mock_body_matches_for_length_and_chunked() {
    let ca = tmp_ca("h1_gzip_mock_body.pem");
    let (port, _) = spawn_origin().await;
    let cfg = || MitmConfig {
        loon_rewrites: vec![
            r#"^https://api\.test\.local/echo$ mock-request-body data-type=text data="mock-body""#
                .into(),
        ],
        ..rule_context_config(&ca, "api.test.local")
    };
    let gz = http1::gzip_encode(b"plain").unwrap();

    let mut tls = start_h1_mitm(&ca, port, cfg()).await;
    let mut raw = format!(
        "POST /echo HTTP/1.1\r\nHost: api.test.local\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        gz.len()
    )
    .into_bytes();
    raw.extend_from_slice(&gz);
    let (status, body) = h1_send_raw(&mut tls, &raw).await;
    assert_eq!(status, 200);
    // 固定长度与 chunked 必须走同一条判断：整段替换两种组帧都生效。
    assert_eq!(body, b"mock-body", "Content-Length 组帧也必须替换");

    let mut tls = start_h1_mitm(&ca, port, cfg()).await;
    let mut raw = b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    raw.extend_from_slice(format!("{:x}\r\n", gz.len()).as_bytes());
    raw.extend_from_slice(&gz);
    raw.extend_from_slice(b"\r\n0\r\n\r\n");
    let (status, body) = h1_send_raw(&mut tls, &raw).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"mock-body", "chunked 组帧必须与固定长度一致");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_unchanged_chunked_body_keeps_trailer() {
    let ca = tmp_ca("h1_chunked_trailer_keep.pem");
    let (port, seen) = spawn_raw_h1_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"request if ${url} ~= /^https:\/\/api\.test\.local\/echo$/ && ${request.body} ~= /nope/ then request.body.replace("nope", "x")"#.into(),
        ],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    let raw = b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: verified\r\n\r\n";
    let (status, _) = h1_send_raw(&mut tls, raw).await;
    assert_eq!(status, 200);
    let got = seen.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&got);
    // 正文没变：必须按原始分块组帧转发，0-chunk 后的尾部字段不能丢。
    assert!(
        text.contains("X-Checksum: verified"),
        "未改写的 chunked 上传必须保留尾部字段，源站实际收到: {text}"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_request_script_body_replacement_consumes_preview_wire() {
    // 回归：预读（响应条件/请求脚本要读正文）会把原始组帧回填进连接缓冲。
    // 脚本改成另一份正文后，那份残留必须抵掉——定长残留会被当成下一条请求行
    // （GET 方法被污染），分块残留（含 0-chunk/trailer）会让下一条请求收不到响应。
    let ca = tmp_ca("h1_script_body_replace_wire.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "replace upload".into(),
            phase: "request".into(),
            pattern: r"/echo$".into(),
            requires_body: true,
            source: "$done({body:'script-body'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        for (label, head) in [
            (
                "定长",
                b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
            ),
            (
                "分块",
                b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
            ),
        ] {
            io.stream.write_all(&head).await.unwrap();
            io.stream.flush().await.unwrap();
            let resp = http1::read_response_head(&mut io).await.unwrap();
            assert_eq!(resp.status, 200, "{label} 上传必须收到响应");
            let len: usize = http1::get_header(&resp.headers, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let body = io.read_n(len).await.unwrap();
            assert_eq!(body, b"script-body", "{label} 上传应写脚本正文");

            // 同连接紧接着 GET：缓冲必须干净，方法不能被上一条正文污染。
            // 走 /plain（不命中上传脚本），能正常解析并拿到 hello 就说明没有残留。
            io.stream
                .write_all(b"GET /plain HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
                .await
                .unwrap();
            io.stream.flush().await.unwrap();
            let next = http1::read_response_head(&mut io).await.unwrap();
            assert_eq!(next.status, 200, "{label} 后同连接 GET 必须正常");
            let nlen: usize = http1::get_header(&next.headers, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            assert_eq!(
                io.read_n(nlen).await.unwrap(),
                b"hello",
                "{label} 残留不能串进 GET"
            );
        }
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_loon_url_rewrite_applies_target_request_and_response_headers() {
    // 回归：H2 的 Loon 候选只看旧 URL，改址后新路径上的请求头/响应头规则全都不执行。
    // 这里响应头规则要求看到「目标路径请求头规则」加的头，两条都生效才拿得到。
    let ca = tmp_ca("h2_loon_rewrite_target_rules.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r"^https://grpc\.test\.local/old$ https://grpc.test.local/plain header".into(),
            r#"request if ${url} ~= /^https:\/\/grpc\.test\.local\/plain$/ then request.header.add("X-Target-Req", "1")"#.into(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/plain$/ && ${request.headers['X-Target-Req']} == '1' then response.header.add("X-Target-Resp", "1")"#.into(),
        ],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get("https://grpc.test.local/old")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    let wait = std::time::Duration::from_secs(4);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("x-target-resp")
            .map(|v| v.to_str().unwrap()),
        Some("1"),
        "改址后目标路径的请求头与响应头规则都必须执行"
    );
    assert_eq!(collect_h2_payload(response.into_body()).await, b"hello");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_url_rewrite_reselects_request_and_response_rules() {
    // 回归三件事：
    // ① Loon 改址后，目标路径规则依赖的请求正文必须预读（否则条件读不到正文、上传原文）；
    // ② Loon 改址后，Surge 响应正文规则按最终 URL 重筛（旧路径规则不能改新路径正文）；
    // ③ 脚本再改址后，Loon 响应头规则同样按最终 URL 重选。
    let ca = tmp_ca("h1_url_rewrite_rules.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r"^https://api\.test\.local/old$ https://api.test.local/echo header".into(),
            r#"request if ${url} ~= /^https:\/\/api\.test\.local\/echo$/ && ${request.body} ~= /hello/ then request.body.replace("hello", "step1")"#.into(),
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/echo$/ then response.header.add("X-New-Path", "1")"#.into(),
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/old$/ then response.header.add("X-Old-Path", "1")"#.into(),
        ],
        // 旧路径与新路径各一条 Surge 正文替换：只能用最终 URL 的那条。
        rules: vec![
            rule(r"^https://api\.test\.local/old", "body", "hello|step1", "BAD-old"),
            rule(r"^https://api\.test\.local/echo", "body", "hello|step1", "world"),
        ],
        scripts: vec![ScriptRuleConf {
            name: "go final".into(),
            phase: "request".into(),
            pattern: r"/to-final$".into(),
            source: "$done({url:'https://api.test.local/echo'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        // ① + ②：Loon 改址 + 正文条件 + 正文替换。
        io.stream
            .write_all(b"POST /old HTTP/1.1\r\nHost: api.test.local\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let resp = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            http1::get_header(&resp.headers, "x-new-path"),
            Some("1"),
            "改址后目标路径的响应头规则要生效"
        );
        assert_eq!(
            http1::get_header(&resp.headers, "x-old-path"),
            None,
            "旧路径响应头规则不能落到新路径响应上"
        );
        let len: usize = http1::get_header(&resp.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(
            io.read_n(len).await.unwrap(),
            b"world",
            "正文条件要按预读的正文求值，且只能用最终 URL 的正文规则"
        );

        // ③：脚本改址后，Loon 响应头规则按最终 URL 选。
        io.stream
            .write_all(b"POST /to-final HTTP/1.1\r\nHost: api.test.local\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let resp2 = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(resp2.status, 200);
        assert_eq!(
            http1::get_header(&resp2.headers, "x-new-path"),
            Some("1"),
            "脚本改址后必须按最终 URL 重建响应规则"
        );
        assert_eq!(http1::get_header(&resp2.headers, "x-old-path"), None);
        let len2: usize = http1::get_header(&resp2.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len2).await.unwrap(), b"world");
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_url_rewrite_reselects_body_and_response_rules() {
    // H2 同口径：Loon 改址 → 目标正文条件要预读、Surge 正文规则按最终 URL 重筛；
    // 请求脚本再改址 → 响应头规则按最终 URL 重建。
    let ca = tmp_ca("h2_url_rewrite_rules.pem");
    let (port, _, _) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r"^https://grpc\.test\.local/old$ https://grpc.test.local/echo header".into(),
            r#"request if ${url} ~= /^https:\/\/grpc\.test\.local\/echo$/ && ${request.body} ~= /hello/ then request.body.replace("hello", "step1")"#.into(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo$/ then response.header.add("X-New-Path", "1")"#.into(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/old$/ then response.header.add("X-Old-Path", "1")"#.into(),
        ],
        rules: vec![
            rule(r"^https://grpc\.test\.local/old", "body", "hello|step1", "BAD-old"),
            rule(r"^https://grpc\.test\.local/echo", "body", "hello|step1", "world"),
        ],
        scripts: vec![ScriptRuleConf {
            name: "go final".into(),
            phase: "request".into(),
            pattern: r"/to-final$".into(),
            source: "$done({url:'https://grpc.test.local/echo'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let wait = std::time::Duration::from_secs(4);
    for path in ["/old", "/to-final"] {
        let request = http::Request::post(format!("https://grpc.test.local{path}"))
            .header("content-length", "5")
            .body(())
            .unwrap();
        let (response, mut upload) = send.send_request(request, false).unwrap();
        upload
            .send_data(bytes::Bytes::from_static(b"hello"), true)
            .unwrap();
        let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(
            response
                .headers()
                .get("x-new-path")
                .map(|v| v.to_str().unwrap()),
            Some("1"),
            "{path} 响应头规则要按最终 URL"
        );
        assert_eq!(response.headers().get("x-old-path"), None, "{path}");
        assert_eq!(
            collect_h2_payload(response.into_body()).await,
            b"world",
            "{path} 正文条件/正文规则都要按最终 URL"
        );
    }
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_head_script_method_change_keeps_client_bodyless() {
    // 回归：脚本把 HEAD 改成 GET 后，上游回正文，但 HEAD 客户端只能收响应头；
    // 正文必须排空，否则同连接的下一条请求会读到上一条的正文。
    let ca = tmp_ca("h1_head_to_get.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        pool_enabled: true,
        scripts: vec![ScriptRuleConf {
            name: "head to get".into(),
            phase: "request".into(),
            pattern: r"/head-script$".into(),
            source: "$done({method:'GET'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        io.stream
            .write_all(b"HEAD /head-script HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let head = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(head.status, 404, "源站按 GET 回 404");
        assert_eq!(
            http1::get_header(&head.headers, "content-length"),
            Some("2"),
            "HEAD 可以声明 GET 会拿到的长度"
        );
        // 正文被错误写出时，这两字节会顶在下一条响应前面，解析直接失败。
        io.stream
            .write_all(b"GET /plain HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let next = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(next.status, 200, "HEAD 响应不能把正文写给客户端");
        let len: usize = http1::get_header(&next.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len).await.unwrap(), b"hello");
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_response_script_argument_condition_still_previews_request_body() {
    // 回归：响应脚本的条件里既有模块参数、又依赖请求正文时，预判必须按模块实际参数
    // 求值；空参数表会把 `${argument.mode} == 'on'` 判成 false，整条规则被误排除，
    // 后面既不预读正文也不会执行脚本。
    let ca = tmp_ca("h1_resp_arg_body.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "arg body".into(),
            phase: "response".into(),
            pattern: r"/echo$".into(),
            condition: r#"${mode} == 'on' && ${request.body} ~= /up/"#.into(),
            arguments: std::collections::HashMap::from([("mode".to_string(), "on".to_string())]),
            source: "$done({body:'rewritten'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        io.stream
            .write_all(
                b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nContent-Length: 2\r\n\r\nup",
            )
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let resp = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(resp.status, 200);
        let len: usize = http1::get_header(&resp.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(
            io.read_n(len).await.unwrap(),
            b"rewritten",
            "参数条件满足时仍要为响应脚本预读请求正文"
        );
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_response_script_input_over_max_size_is_skipped() {
    // 回归：max-size 原来只在输出后检查，4 KiB 的脚本仍能读到完整 9,000 字节响应。
    let ca = tmp_ca("h2_script_input_limit.pem");
    let big: &'static [u8] = Box::leak(vec![b'x'; 9000].into_boxed_slice());
    let (port, _, _, _) = spawn_h2_origin_with_body(0, big).await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "small limit".into(),
            phase: "response".into(),
            pattern: r".*".into(),
            max_size: 4096,
            source: "$done({body:'small'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get("https://grpc.test.local/big")
        .body(())
        .unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(4), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    let payload = collect_h2_payload(response.into_body()).await;
    assert_eq!(payload.len(), 9000, "输入超限时脚本不应改写正文");
    assert!(payload.iter().all(|b| *b == b'x'));
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_loon_duplicate_line_keeps_per_module_arguments() {
    // 回归：两个模块声明同一条 [Rewrite]、[Argument] 不同时，只保留了排在前面的模块。
    // 这里第一条（mode=no）不命中，第二条（mode=yes）必须能改址。
    let ca = tmp_ca("h1_loon_module_args.pem");
    let (port, _) = spawn_origin().await;
    let line = r#"request if ${mode} == 'yes' then url.replace("https://api.test.local/plain")"#;
    let mut args = std::collections::HashMap::new();
    args.insert(
        "modA|line".to_string(),
        std::collections::HashMap::from([("mode".to_string(), "no".to_string())]),
    );
    args.insert(
        "modB|line".to_string(),
        std::collections::HashMap::from([("mode".to_string(), "yes".to_string())]),
    );
    let cfg = MitmConfig {
        loon_rewrites: vec![line.to_string(), line.to_string()],
        loon_rewrite_keys: vec!["modA|line".to_string(), "modB|line".to_string()],
        loon_arguments: args,
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        io.stream
            .write_all(b"GET /old HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let resp = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(resp.status, 200, "后一个模块的同名规则也要生效");
        let len: usize = http1::get_header(&resp.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len).await.unwrap(), b"hello");
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

/// 与 `spawn_origin` 不同：默认按 keep-alive 处理多条请求，只有 `/close-after`
/// 在应答后主动关闭连接（模拟源站空闲超时关连接）。
async fn spawn_keepalive_origin() -> u16 {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["api.test.local".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut io = Buffered::new(tls);
                while let Ok(Some(req)) = http1::read_request(&mut io).await {
                    let close = req.path == "/close-after";
                    let body = if close {
                        b"bye".to_vec()
                    } else {
                        b"hello".to_vec()
                    };
                    let headers: http1::Headers = vec![
                        ("Content-Type".into(), "text/plain".into()),
                        ("Content-Length".into(), body.len().to_string()),
                        // 关键：即使马上要关 socket，也回 keep-alive，
                        // 这样客户端会把「其实已关闭」的连接放进池。
                        ("Connection".into(), "keep-alive".into()),
                    ];
                    let resp = http1::serialize_response(200, "OK", &headers, &body);
                    if io.stream.write_all(&resp).await.is_err() {
                        break;
                    }
                    let _ = io.stream.flush().await;
                    if close {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn h1_pooled_connection_closed_by_origin_is_retried_once() {
    // 回归：源站关掉空闲 keep-alive 连接后，池里仍是死 socket。下一条 GET
    // 命中池后写头/读头失败，旧实现直接回 502；现在应换新连接重试一次。
    let ca = tmp_ca("h1_pool_retry.pem");
    let port = spawn_keepalive_origin().await;
    let cfg = MitmConfig {
        pool_enabled: true,
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        io.stream
            .write_all(b"GET /close-after HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let first = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(first.status, 200);
        let len: usize = http1::get_header(&first.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len).await.unwrap(), b"bye");

        // 源站已在应答后关闭连接；池仍把它当作可复用空闲连接。
        io.stream
            .write_all(b"GET /plain HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
            .await
            .unwrap();
        io.stream.flush().await.unwrap();
        let second = http1::read_response_head(&mut io).await.unwrap();
        assert_eq!(
            second.status, 200,
            "复用已关闭连接失败后必须换新连接重试，而不是回 502"
        );
        let len: usize = http1::get_header(&second.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert_eq!(io.read_n(len).await.unwrap(), b"hello");
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&ca);
}

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("namu_mitm_e2e_{}_{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn h1_response_script_abort_closes_without_response() {
    let ca = tmp_ca("h1_abort.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "abort response".into(),
            phase: "response".into(),
            pattern: r"/plain$".into(),
            requires_body: true,
            source: "$done();".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    tls.write_all(b"GET /plain HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        http1::read_response_head(&mut io),
    )
    .await;
    // $done() 中止：不能先写一份本应放弃的响应头，客户端应直接看到连接结束。
    assert!(
        matches!(result, Ok(Err(_)) | Err(_)),
        "中止后不应收到响应头: {:?}",
        result.map(|r| r.map(|h| h.status))
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_request_mock_reads_data_path_file() {
    let ca = tmp_ca("h1_mock_file.pem");
    let (port, _key) = spawn_origin().await;
    let dir = tmp_dir("h1_mock_file");
    let file = dir.join("body.txt");
    std::fs::write(&file, b"from-file").unwrap();
    let cfg = MitmConfig {
        loon_rewrites: vec![format!(
            r"^https://api\.test\.local/echo mock-request-body data-type=text data-path={}",
            file.display()
        )],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, _headers) = client_request_headers(
        &mut tls,
        "POST",
        "/echo",
        &[("Content-Type", "text/plain")],
        Some(b"orig"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"from-file", "文件型请求替换不能把上传清空");
    let _ = std::fs::remove_file(&ca);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn h2_request_mock_reads_data_path_file() {
    let ca = tmp_ca("h2_mock_file.pem");
    let (port, _key, _accepts) = spawn_h2_origin().await;
    let dir = tmp_dir("h2_mock_file");
    let file = dir.join("body.txt");
    std::fs::write(&file, b"from-file").unwrap();
    let cfg = MitmConfig {
        loon_rewrites: vec![format!(
            r"^https://grpc\.test\.local/echo mock-request-body data-type=text data-path={}",
            file.display()
        )],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::post("https://grpc.test.local/echo")
        .header("content-type", "text/plain")
        .body(())
        .unwrap();
    let (resp_fut, mut upload) = send.send_request(req, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"orig"), true)
        .unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(4), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(collect_h2_payload(resp.into_body()).await, b"from-file");
    let _ = std::fs::remove_file(&ca);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn h1_header_only_script_keeps_deflate_and_digest() {
    let ca = tmp_ca("h1_header_only_deflate.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "header only".into(),
            phase: "response".into(),
            pattern: r"/deflate-digest$".into(),
            requires_body: true,
            source: r#"var h={}; for (var k in $response.headers) { h[k]=$response.headers[k]; } h["X-Script"]="yes"; $done({headers:h,body:$response.body});"#.into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, headers) = client_request_headers(
        &mut tls,
        "GET",
        "/deflate-digest",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        http1::get_header(&headers, "Content-Encoding"),
        Some("deflate"),
        "只改头不能把 deflate 重压成 gzip"
    );
    assert!(
        http1::get_header(&headers, "Content-Digest").is_some(),
        "只改头时源站 Content-Digest 必须保留"
    );
    assert_eq!(
        http1::decode_content(&body, "deflate").unwrap(),
        b"hello ad"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_header_only_script_keeps_deflate_and_digest() {
    let ca = tmp_ca("h2_header_only_deflate.pem");
    let (port, _key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "header only".into(),
            phase: "response".into(),
            pattern: r"/deflate-digest$".into(),
            requires_body: true,
            source: r#"var h={}; for (var k in $response.headers) { h[k]=$response.headers[k]; } h["X-Script"]="yes"; $done({headers:h,body:$response.body});"#.into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/deflate-digest")
        .header("accept-encoding", "gzip")
        .body(())
        .unwrap();
    let (resp_fut, _) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(4), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-encoding").unwrap(), "deflate");
    assert_eq!(
        resp.headers().get("content-digest").unwrap(),
        "sha-256=:AAAA:"
    );
    let wire = collect_h2_payload(resp.into_body()).await;
    assert_eq!(
        http1::decode_content(&wire, "deflate").unwrap(),
        b"hello ad"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_header_only_script_keeps_chunked_trailers() {
    let ca = tmp_ca("h1_header_only_trailer.pem");
    let (port, _key) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "header only".into(),
            phase: "response".into(),
            pattern: r"/chunked-trailer$".into(),
            requires_body: true,
            source: r#"var h={}; for (var k in $response.headers) { h[k]=$response.headers[k]; } h["X-Script"]="yes"; $done({headers:h,body:$response.body});"#.into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    tls.write_all(b"GET /chunked-trailer HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let mut io = Buffered::new(tls);
    let response = http1::read_response_head(&mut io).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        http1::get_header(&response.headers, "Transfer-Encoding"),
        Some("chunked"),
        "正文未变时必须沿用原始分块，不能改成定长"
    );
    let (raw, remainder) = io.read_chunked_raw_limit(16384).await.unwrap();
    assert!(remainder.is_none());
    assert!(
        raw.ends_with(b"0\r\nX-Checksum: abc\r\nContent-Digest: sha-256=:AAAA:\r\n\r\n"),
        "尾部字段必须原样保留: {:?}",
        String::from_utf8_lossy(&raw)
    );
    assert_eq!(http1::decode_chunked(&raw).unwrap(), b"hello ad");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_204_buffered_response_sends_no_trailers() {
    let ca = tmp_ca("h2_204_trailer.pem");
    let (port, _key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "status 204".into(),
            phase: "response".into(),
            pattern: r"/digest-trailer$".into(),
            requires_body: true,
            source: "$done({status:204});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (status, body, trailers) = h2_response_with_trailers(&mut send, "/digest-trailer").await;
    assert_eq!(status, 204);
    assert!(body.is_empty(), "204 不得带正文");
    assert!(
        trailers.is_none(),
        "204 在响应头结束，不得再发源站 trailers"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn grpc_stream_rewrite_drops_stale_digest_trailer() {
    let ca = tmp_ca("grpc_stream_digest.pem");
    let (port, _key, _accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream-digest$",
            "body",
            "ad",
            "x",
        )],
        ..rule_context_config(&ca, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca, port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (status, body, trailers) =
        h2_response_with_trailers(&mut send, "/grpc-stream-digest").await;
    assert_eq!(status, 200);
    assert!(body.windows(5).any(|w| w == b"top x"), "帧内容必须被改写");
    let trailers = trailers.expect("业务 trailers 必须保留");
    assert!(
        trailers.get("content-digest").is_none(),
        "帧已改写，旧 content-digest 必须移除"
    );
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("x-keep").unwrap(), "1");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_header_replacement_restores_content_length_and_keepalive() {
    let ca = tmp_ca("h1_header_replace_framing.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "replace headers only".into(),
            phase: "response".into(),
            pattern: r"/plain$".into(),
            requires_body: true,
            source: "$done({headers:{'x-only':'1'}, body:$response.body});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        for round in 0..2 {
            io.stream
                .write_all(b"GET /plain HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
                .await
                .unwrap();
            io.stream.flush().await.unwrap();
            let head = http1::read_response_head(&mut io).await.unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(
                http1::get_header(&head.headers, "content-length"),
                Some("5"),
                "只改头时必须按实际正文恢复 Content-Length，第 {round} 次"
            );
            assert_eq!(io.read_n(5).await.unwrap(), b"hello");
        }
    })
    .await
    .expect("客户端不能因为丢了长度一直等正文");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_grpc_streaming_survives_header_only_loon_rule() {
    let ca_path = tmp_ca("e2e_h2_grpc_stream_header_rule.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream",
            "body",
            "ad",
            "x",
        )],
        loon_rewrites: vec![
            r"^https://grpc\.test\.local/grpc-stream response-header-add X-Loon-Stream yes"
                .to_string(),
        ],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-loon-stream").unwrap(), "yes");
    assert_eq!(
        resp.headers().get_all("x-loon-stream").iter().count(),
        1,
        "gRPC 流式分支不能把同一条响应头规则执行两次"
    );
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_millis(400), body.data())
        .await
        .expect("只加头的 Loon 规则不能把 gRPC 单向流拖成整包缓冲")
        .unwrap()
        .unwrap();
    assert!(first.windows(5).any(|w| w == b"top x"));
    let _ = body.flow_control().release_capacity(first.len());
    let mut rest = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        rest.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    assert!(rest.windows(6).any(|w| w == b"tail x"));
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_grpc_outer_gzip_is_passed_through_with_encoding_header() {
    let ca_path = tmp_ca("e2e_h2_grpc_outer_gzip.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/grpc-stream-gzip",
            "body",
            "ad",
            "x",
        )],
        upstream_insecure: true,
        body_limit: 4096,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method("GET")
        .uri("https://grpc.test.local/grpc-stream-gzip")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-encoding").unwrap(),
        "gzip",
        "外层 gzip 时不能删 content-encoding"
    );
    let mut body = resp.into_body();
    let mut wire = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        wire.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    let mut decoded = Vec::new();
    use std::io::Read;
    flate2::read::GzDecoder::new(&wire[..])
        .read_to_end(&mut decoded)
        .unwrap();
    assert!(
        decoded.windows(6).any(|w| w == b"top ad"),
        "外层压缩暂不处理时正文必须原样透传"
    );
    assert!(!decoded.windows(5).any(|w| w == b"top x"));
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_response_script_status_mismatch_does_not_wait_for_body() {
    let ca_path = tmp_ca("e2e_h2_script_status_mismatch.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "only 404".into(),
            phase: "response".into(),
            pattern: r"/slow-headers$".into(),
            condition: r#"${url} ~= /slow-headers$/ && ${response.status} == 404 && ${response.body} ~= /needle/"#.into(),
            source: "const b = $response.body; $done({body: b});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/slow-headers")
        .body(())
        .unwrap();
    let started = std::time::Instant::now();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(2), resp_fut)
        .await
        .expect("状态码 200 已排除 404 脚本，响应头不应等正文")
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(700),
        "响应头被正文缓冲拖慢：{:?}",
        started.elapsed()
    );
    let mut body = resp.into_body();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&first[..], b"needle");
    let _ = body.flow_control().release_capacity(first.len());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_script_204_returns_without_waiting_for_origin_end() {
    let ca_path = tmp_ca("e2e_h2_204_early.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "204 headers".into(),
            phase: "response".into(),
            pattern: r"/grpc-slow-204$".into(),
            source: "$done({status:204});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/grpc-slow-204")
        .body(())
        .unwrap();
    let started = std::time::Instant::now();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(1), resp_fut)
        .await
        .expect("脚本改 204 后必须立即返回，不能等源站把长流推完")
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert!(started.elapsed() < std::time::Duration::from_millis(700));
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_binary_passthrough_honors_done_abort() {
    let ca = tmp_ca("h1_bin_abort.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "abort binary".into(),
            phase: "response".into(),
            pattern: r"/bin204$".into(),
            source: "$done();".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let h1 = start_h1_mitm(&ca, port, cfg).await;
    let mut io = Buffered::new(h1);
    io.stream
        .write_all(b"GET /bin204 HTTP/1.1\r\nHost: api.test.local\r\n\r\n")
        .await
        .unwrap();
    io.stream.flush().await.unwrap();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        http1::read_response_head(&mut io),
    )
    .await
    .expect("$done() 中止必须立即断开，不能把二进制正文原样发完");
    assert!(read.is_err(), "中止后不应收到正常响应头");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_binary_passthrough_honors_done_abort() {
    let ca_path = tmp_ca("h2_bin_abort.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "abort binary".into(),
            phase: "response".into(),
            pattern: r"/bin$".into(),
            source: "$done();".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/bin")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), resp_fut).await;
    match outcome {
        Ok(Err(_)) => {}
        Ok(Ok(resp)) => {
            let mut body = resp.into_body();
            let next = tokio::time::timeout(std::time::Duration::from_secs(1), body.data()).await;
            assert!(
                matches!(next, Ok(None) | Ok(Some(Err(_))) | Err(_)),
                "$done() 中止后不能继续下发二进制正文"
            );
        }
        Err(_) => panic!("$done() 中止必须重置流，不能挂住"),
    }
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn compression_fallback_still_runs_header_only_script_on_h1() {
    let ca = tmp_ca("h1_encoding_skip_header_script.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        rules: vec![rule(
            r"^https://api\.test\.local/gz$",
            "body",
            "not-present",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            name: "header only".into(),
            phase: "response".into(),
            pattern: r"/gz$".into(),
            source: "const h={}; for (const k in $response.headers) h[k]=$response.headers[k]; h['x-header-script']='1'; $done({headers:h});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, headers) = client_request_headers(
        &mut h1,
        "GET",
        "/gz",
        &[("accept-encoding", "br, identity;q=0")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-header-script"))
            .map(|(_, v)| v.as_str()),
        Some("1"),
        "压缩协商回退只该跳过正文脚本，头脚本必须继续执行"
    );
    assert_eq!(
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| v.as_str()),
        Some("gzip")
    );
    assert_eq!(
        body,
        http1::gzip_encode(br#"{"list":[1],"ad_items":[7],"tail":2}"#).unwrap()
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_encoding_skip_still_runs_header_only_script() {
    let ca_path = tmp_ca("h2_encoding_skip_header_script.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/gz$",
            "body",
            "not-present",
            "x",
        )],
        scripts: vec![ScriptRuleConf {
            name: "header only".into(),
            phase: "response".into(),
            pattern: r"/gz$".into(),
            source: "const h={}; for (const k in $response.headers) h[k]=$response.headers[k]; h['x-header-script']='1'; $done({headers:h});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/gz")
        .header("accept-encoding", "br, identity;q=0")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.headers().get("x-header-script").unwrap(), "1");
    assert_eq!(resp.headers().get("content-encoding").unwrap(), "gzip");
    let body = collect_h2_payload(resp.into_body()).await;
    assert_eq!(
        body,
        http1::gzip_encode(br#"{"list":[1],"ad_items":[7],"tail":2}"#).unwrap()
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_missing_mock_file_keeps_gzip_upload_bytes() {
    let ca = tmp_ca("h1_missing_mock_gzip.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![format!(
            r"^https://api\.test\.local/echo mock-request-body data-type=text data-path={}",
            "/nonexistent/nanmen-mock-body.txt"
        )],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let plain = b"hello hello hello hello";
    let gz = http1::gzip_encode(plain).unwrap();
    let (status, body, _headers) = client_request_headers(
        &mut h1,
        "POST",
        "/echo",
        &[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
        Some(&gz),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        body, gz,
        "替换文件缺失时必须保留原始压缩上传，不能把定长 gzip 正文清空"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h1_get_to_head_rebuilds_empty_downstream_body() {
    let ca = tmp_ca("h1_get_head.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "get to head".into(),
            phase: "request".into(),
            pattern: r"/plain$".into(),
            source: "$done({method:'HEAD'});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, headers) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client_request_headers(&mut h1, "GET", "/plain", &[], None),
    )
    .await
    .expect("GET 改 HEAD 后不能等一个不会来的正文");
    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.as_str()),
        Some("0")
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_get_to_head_rebuilds_empty_downstream_body() {
    let ca_path = tmp_ca("h2_get_head.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "get to head".into(),
            phase: "request".into(),
            pattern: r"/plain$".into(),
            source: "$done({method:'HEAD'});".into(),
            ..Default::default()
        }],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/plain")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(3), resp_fut)
        .await
        .expect("GET 改 HEAD 后 h2 不能报 PROTOCOL_ERROR 或挂住")
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-length").unwrap(), "0");
    let body = collect_h2_payload(resp.into_body()).await;
    assert!(body.is_empty());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_rewritten_url_response_rule_sees_request_body() {
    let ca = tmp_ca("h1_rewrite_body_rule.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "rewrite url".into(),
            phase: "request".into(),
            pattern: r"/old$".into(),
            source: "$done({url:'https://api.test.local/echo'});".into(),
            ..Default::default()
        }],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/echo$/ && ${request.body} ~= /hello/ then response.header.add("X-Body-Rule", "1")"#.to_string(),
        ],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, _body, headers) =
        client_request_headers(&mut h1, "POST", "/old", &[], Some(b"hello")).await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-body-rule") && v == "1"),
        "改址后的目标响应规则必须能读到 $request.body: {headers:?}"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_rewritten_url_response_rule_sees_request_body() {
    let ca_path = tmp_ca("h2_rewrite_body_rule.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        scripts: vec![ScriptRuleConf {
            name: "rewrite url".into(),
            phase: "request".into(),
            pattern: r"/old$".into(),
            source: "$done({url:'https://grpc.test.local/echo'});".into(),
            ..Default::default()
        }],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo$/ && ${request.body} ~= /hello/ then response.header.add("X-Body-Rule", "1")"#.to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::post("https://grpc.test.local/old")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(b"hello"), true)
        .unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-body-rule").unwrap(),
        "1",
        "改址后的目标响应规则必须能读到 $request.body"
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_request_script_done_empty_keeps_chunked_trailer() {
    let ca = tmp_ca("h1_script_done_trailer.pem");
    let (port, seen) = spawn_raw_h1_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "read but unchanged".into(),
            phase: "request".into(),
            pattern: r"/echo$".into(),
            requires_body: true,
            source: "$done({});".into(),
            ..Default::default()
        }],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut tls = start_h1_mitm(&ca, port, cfg).await;
    let raw = b"POST /echo HTTP/1.1\r\nHost: api.test.local\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: verified\r\n\r\n";
    let (status, _) = h1_send_raw(&mut tls, raw).await;
    assert_eq!(status, 200);
    let got = seen.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&got);
    assert!(
        text.contains("X-Checksum: verified"),
        "脚本只读正文、$done({{}}) 未改字节时必须保留原始分块尾字段，源站实际收到: {text}"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_response_rule_sees_mock_replaced_request_headers() {
    let ca_path = tmp_ca("h2_final_req_headers.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r#"^https://grpc\.test\.local/echo-headers mock-request-body data-type=json data="{}""#.to_string(),
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo-headers$/ && ${request.header['content-type']} == "application/json" then response.header.add("X-Final-Req", "1")"#.to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::post("https://grpc.test.local/echo-headers")
        .header("content-type", "text/plain")
        .body(())
        .unwrap();
    let (resp_fut, mut req_body) = send.send_request(req, false).unwrap();
    req_body
        .send_data(bytes::Bytes::from_static(b"original"), true)
        .unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-final-req").unwrap(),
        "1",
        "H2 响应规则必须看到替换后的请求头"
    );
    let body = collect_h2_payload(resp.into_body()).await;
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["content-type"], "application/json");
    assert_eq!(value["body"], "{}");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_multi_line_accept_encoding_is_merged_for_upstream() {
    let ca = tmp_ca("h1_ae_merge.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        rules: vec![rule(
            r"^https://api\.test\.local/echo-encoding$",
            "body",
            "not-present",
            "x",
        )],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, _) = client_request_headers(
        &mut h1,
        "GET",
        "/echo-encoding",
        &[("accept-encoding", "br"), ("accept-encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        String::from_utf8_lossy(&body),
        "gzip",
        "两行 Accept-Encoding 必须先合并再协商，不能被第一行 br 带偏"
    );
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_multi_line_accept_encoding_is_merged_for_upstream() {
    let ca_path = tmp_ca("h2_ae_merge.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/echo-encoding$",
            "body",
            "not-present",
            "x",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/echo-encoding")
        .header("accept-encoding", "br")
        .header("accept-encoding", "gzip")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = collect_h2_payload(resp.into_body()).await;
    assert_eq!(
        String::from_utf8_lossy(&body),
        "gzip",
        "H2 多行 Accept-Encoding 必须先合并再协商"
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_plain_response_is_406_when_client_rejects_identity() {
    let ca = tmp_ca("h1_identity_refusal.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        rules: vec![rule(
            r"^https://api\.test\.local/plain$",
            "body",
            "not-present",
            "x",
        )],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, _) = client_request_headers(
        &mut h1,
        "GET",
        "/plain",
        &[("accept-encoding", "gzip, identity;q=0")],
        None,
    )
    .await;
    assert_eq!(status, 406, "客户端拒绝 identity，明文 200 不能原样下发");
    assert!(body.is_empty());
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_plain_response_is_406_when_client_rejects_identity() {
    let ca_path = tmp_ca("h2_identity_refusal.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        rules: vec![rule(
            r"^https://grpc\.test\.local/plain$",
            "body",
            "not-present",
            "x",
        )],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/plain")
        .header("accept-encoding", "gzip, identity;q=0")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 406);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_body_condition_header_rule_bypasses_304() {
    let ca = tmp_ca("h1_body_cond_304.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/etag$/ && ${response.body} ~= /hello/ then response.header.add("X-Body-Cond", "1")"#.to_string(),
        ],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, body, headers) = client_request_headers(
        &mut h1,
        "GET",
        "/etag",
        &[("if-none-match", "\"v1\"")],
        None,
    )
    .await;
    assert_eq!(status, 200, "条件读正文的头规则必须绕开 304");
    assert_eq!(body, b"hello");
    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-body-cond") && v == "1"));
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_body_condition_header_rule_bypasses_304() {
    let ca_path = tmp_ca("h2_body_cond_304.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/etag$/ && ${response.body} ~= /hello/ then response.header.add("X-Body-Cond", "1")"#.to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("https://grpc.test.local/etag")
        .header("if-none-match", "\"v1\"")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-body-cond").unwrap(), "1");
    assert_eq!(collect_h2_payload(resp.into_body()).await, b"hello");
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h1_head_body_rule_keeps_cache_validation() {
    let ca = tmp_ca("h1_head_304.pem");
    let (port, _) = spawn_origin().await;
    let cfg = MitmConfig {
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/api\.test\.local\/etag$/ then response.body.replace("hello", "x")"#.to_string(),
        ],
        ..rule_context_config(&ca, "api.test.local")
    };
    let mut h1 = start_h1_mitm(&ca, port, cfg).await;
    let (status, _body, _) = client_request_headers(
        &mut h1,
        "HEAD",
        "/etag",
        &[("if-none-match", "\"v1\"")],
        None,
    )
    .await;
    assert_eq!(status, 304, "HEAD 执行不了正文规则时不能摘缓存校验");
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test]
async fn h2_head_body_rule_keeps_cache_validation() {
    let ca_path = tmp_ca("h2_head_304.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        enabled: true,
        ca_file: ca_path.clone(),
        hostnames: vec!["grpc.test.local".into()],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/etag$/ then response.body.replace("hello", "x")"#.to_string(),
        ],
        upstream_insecure: true,
        ..Default::default()
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::head("https://grpc.test.local/etag")
        .header("if-none-match", "\"v1\"")
        .body(())
        .unwrap();
    let (resp_fut, _req_body) = send.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), 304);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_oversized_upload_with_body_condition_does_not_502() {
    let ca_path = tmp_ca("h2_oversized_condition.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        body_limit: 4096,
        loon_rewrites: vec![
            r#"request if ${url} ~= /^https:\/\/grpc\.test\.local\/echo$/ && ${request.body} ~= /hello/ then request.body.replace("hello", "seen")"#.to_string(),
        ],
        ..rule_context_config(&ca_path, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut payload = b"hello".to_vec();
    payload.resize(5000, b'x');
    let request = http::Request::post("https://grpc.test.local/echo")
        .header("content-length", payload.len().to_string())
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::copy_from_slice(&payload), true)
        .unwrap();
    let body = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let response = response.await.unwrap();
        if response.status() != 200 {
            for item in nanmen_core::logging::dump_since(0) {
                eprintln!("LOG {} {} {}", item.level, item.tag, item.msg);
            }
        }
        assert_eq!(response.status(), 200);
        collect_h2_payload(response.into_body()).await
    })
    .await
    .unwrap();
    assert_eq!(body, payload);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_oversized_upload_with_response_body_condition_does_not_502() {
    let ca_path = tmp_ca("h2_oversized_response_condition.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        body_limit: 4096,
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/echo$/ && ${request.body} ~= /hello/ then response.body.replace("hello", "seen")"#.to_string(),
        ],
        ..rule_context_config(&ca_path, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut payload = b"hello".to_vec();
    payload.resize(5000, b'x');
    let request = http::Request::post("https://grpc.test.local/echo")
        .header("content-length", payload.len().to_string())
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::copy_from_slice(&payload), true)
        .unwrap();
    let body = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        collect_h2_payload(response.into_body()).await
    })
    .await
    .unwrap();
    assert_eq!(body, payload);
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn h2_url_rewrite_preview_keeps_request_trailers() {
    let ca_path = tmp_ca("h2_rewrite_trailers.pem");
    let (origin_port, _origin_key, _origin_accepts) = spawn_h2_origin().await;
    let cfg = MitmConfig {
        scripts: vec![ScriptRuleConf {
            name: "rewrite url".into(),
            phase: "request".into(),
            pattern: r"/old$".into(),
            source: "$done({url:'https://grpc.test.local/upload-trailer/read'});".into(),
            ..Default::default()
        }],
        loon_rewrites: vec![
            r#"response if ${url} ~= /^https:\/\/grpc\.test\.local\/upload-trailer\/read$/ && ${request.body} ~= /hello/ then response.header.add("X-Body-Rule", "1")"#.to_string(),
        ],
        ..rule_context_config(&ca_path, "grpc.test.local")
    };
    let (_, _, tls) = start_h2_mitm(&ca_path, origin_port, cfg).await;
    let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = http::Request::post("https://grpc.test.local/old")
        .body(())
        .unwrap();
    let (response, mut upload) = send.send_request(request, false).unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"hello"), false)
        .unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("verified"));
    upload.send_trailers(trailers).unwrap();
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let response = response.await.unwrap();
        let status = response.status();
        let body = collect_h2_payload(response.into_body()).await;
        (status, body)
    })
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"hello:verified");
    let _ = std::fs::remove_file(&ca_path);
}
