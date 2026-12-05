use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use h3::server;
use http::{Response, StatusCode};
use nanmen_core::config::{Node, Target};
use nanmen_core::proto::hysteria2;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

type Hy2Server = (SocketAddr, String, tokio::task::JoinHandle<io::Result<()>>);

async fn start_hysteria_udp_server(password: String) -> io::Result<Hy2Server> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io_err(format!("生成测试证书失败: {}", e)))?;
    let cert_der = CertificateDer::from(cert.cert);
    let pin = format!("{:x}", Sha256::digest(cert_der.as_ref()));
    let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .map_err(|e| io_err(format!("测试 TLS 配置失败: {}", e)))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|e| io_err(format!("测试 QUIC 配置失败: {}", e)))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    server_config.transport_config(Arc::new(transport));

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;

    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else {
            return Err(io_err("Hysteria2 测试服务端未收到连接"));
        };
        let conn = incoming
            .await
            .map_err(|e| io_err(format!("Hysteria2 测试服务端握手失败: {}", e)))?;
        let mut h3: server::Connection<h3_quinn::Connection, bytes::Bytes> =
            server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| io_err(format!("Hysteria2 h3 服务端初始化失败: {}", e)))?;

        // h3 认证循环和 QUIC DATAGRAM 回显分开：select! 会在每次 accept 时取消
        // read_datagram future，容易在并行跑全量测试时丢掉首个回显。回显任务持有
        // 同一个 connection 的 clone，主循环结束后连接仍由它保活到客户端主动断开。
        let echo_conn = conn.clone();
        let echo = tokio::spawn(async move {
            loop {
                let d = match echo_conn.read_datagram().await {
                    Ok(d) => d,
                    Err(_) => break,
                };
                echo_conn
                    .send_datagram(d)
                    .map_err(|e| io_err(format!("回显 UDP datagram 失败: {}", e)))?;
            }
            Ok::<(), io::Error>(())
        });

        loop {
            let Some(resolver) = h3
                .accept()
                .await
                .map_err(|e| io_err(format!("h3 accept 失败: {}", e)))?
            else {
                break;
            };
            let (req, mut stream) = resolver
                .resolve_request()
                .await
                .map_err(|e| io_err(format!("h3 resolve 失败: {}", e)))?;
            if req.uri().path() == "/auth" {
                let auth = req
                    .headers()
                    .get("hysteria-auth")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != password {
                    return Err(io_err("Hysteria2 测试认证密码不匹配"));
                }
                let response = Response::builder()
                    .status(StatusCode::from_u16(233).unwrap())
                    .header("Hysteria-UDP", "true")
                    .body(())
                    .map_err(|e| io_err(format!("构造认证响应失败: {}", e)))?;
                stream
                    .send_response(response)
                    .await
                    .map_err(|e| io_err(format!("发送认证响应失败: {}", e)))?;
                stream
                    .finish()
                    .await
                    .map_err(|e| io_err(format!("结束认证响应失败: {}", e)))?;
            }
        }
        // 主循环退出（通常客户端已断开）后让回显任务自然结束，避免提前掐断连接。
        let _ = echo.await;
        Ok(())
    });
    Ok((addr, pin, task))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_udp_datagram_round_trip_and_fragments() -> io::Result<()> {
    let password = "hy-udp-pass".to_string();
    let (server_addr, _, server_task) = start_hysteria_udp_server(password.clone()).await?;
    let node = Node {
        name: "hysteria2-udp-e2e".into(),
        kind: "hysteria2".into(),
        server: "127.0.0.1".into(),
        port: server_addr.port(),
        method: None,
        password: Some(password),
        uuid: None,
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(true),
        ..Default::default()
    };
    let target = Target {
        ip: "10.0.0.1".parse().unwrap(),
        port: 5353,
        domain: None,
    };

    let mut assoc = tokio::time::timeout(Duration::from_secs(10), hysteria2::connect_udp(&node))
        .await
        .map_err(|_| io_err("Hysteria2 UDP 建连超时"))??;
    assoc.send_packet(&target, b"small-udp")?;
    let (reply_target, payload) = tokio::time::timeout(Duration::from_secs(5), assoc.recv_packet())
        .await
        .map_err(|_| io_err("Hysteria2 UDP 小报文回包超时"))??;
    assert_eq!(reply_target.ip, target.ip);
    assert_eq!(reply_target.port, target.port);
    assert_eq!(payload, b"small-udp");

    let big: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    assoc.send_packet(&target, &big)?;
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(5), assoc.recv_packet())
        .await
        .map_err(|_| io_err("Hysteria2 UDP 分片回包超时"))??;
    assert_eq!(echoed, big);

    drop(assoc);
    server_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "等待真实的 30 秒端口切换周期"]
async fn hysteria2_quic_session_survives_port_hop() -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::{sleep, timeout};

    let password = "hy-hop-pass".to_string();
    let (backend, _, server_task) = start_hysteria_udp_server(password.clone()).await?;
    let mut ports = Vec::new();
    let mut seen = Vec::new();
    let mut tasks = Vec::new();
    // 两个前端 UDP 端口转发到同一 QUIC 服务端，各自使用独立源地址。
    for _ in 0..2 {
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        upstream.connect(backend).await?;
        ports.push(front.local_addr()?.port().to_string());
        let used = Arc::new(AtomicBool::new(false));
        seen.push(used.clone());
        tasks.push(tokio::spawn(async move {
            let mut peer = None;
            let mut from_client = vec![0; 65535];
            let mut from_server = vec![0; 65535];
            loop {
                tokio::select! {
                    recv = front.recv_from(&mut from_client) => {
                        let (len, addr) = recv?;
                        peer = Some(addr);
                        upstream.send(&from_client[..len]).await?;
                        used.store(true, Ordering::Relaxed);
                    }
                    recv = upstream.recv(&mut from_server) => {
                        let len = recv?;
                        if let Some(addr) = peer {
                            front.send_to(&from_server[..len], addr).await?;
                        }
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        }));
    }

    let node = Node {
        name: "hy2-hopping".into(),
        kind: "hysteria2".into(),
        server: "127.0.0.1".into(),
        port: backend.port(),
        password: Some(password),
        sni: Some("localhost".into()),
        insecure: Some(true),
        port_hop: Some(ports.join(",")),
        ..Default::default()
    };
    let mut session = hysteria2::connect_udp(&node).await?;
    let target = Target {
        ip: "192.0.2.1".parse().unwrap(),
        port: 5353,
        domain: None,
    };
    session.send_packet(&target, b"before-hop")?;
    let (_, before) = timeout(Duration::from_secs(5), session.recv_packet()).await??;
    assert_eq!(before, b"before-hop");

    timeout(Duration::from_secs(43), async {
        while !seen.iter().all(|port| port.load(Ordering::Relaxed)) {
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await?;
    session.send_packet(&target, b"after-hop")?;
    let (_, after) = timeout(Duration::from_secs(5), session.recv_packet()).await??;
    assert_eq!(after, b"after-hop");
    drop(session);
    for task in tasks {
        task.abort();
    }
    server_task.abort();
    Ok(())
}

/// 测试用的服务端 Salamander 解混淆代理：公网口收客户端包，解混淆后转发给
/// 真实 QUIC 服务端；反向把服务端明文包加混淆后回给最近一次客户端地址。
async fn start_obfs_server_proxy(
    target: SocketAddr,
    psk: &'static [u8],
    gecko: bool,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
    let public = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let public_addr = public.local_addr()?;
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    upstream.connect(target).await?;
    let task = tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut gecko_rx = hysteria2::GeckoReassembler::new();
        loop {
            tokio::select! {
                r = async {
                    let mut buf = vec![0u8; 65535];
                    let (n, from) = public.recv_from(&mut buf).await?;
                    Ok::<(Vec<u8>, SocketAddr), io::Error>((buf[..n].to_vec(), from))
                } => {
                    let (packet, from) = r?;
                    client = Some(from);
                    let plain = hysteria2::salamander_unwrap(psk, &packet)
                        .ok_or_else(|| io_err("服务端代理解混淆失败"))?;
                    let plain = if gecko {
                        match gecko_rx.feed(&plain) {
                            Some(packet) => packet,
                            None => continue,
                        }
                    } else {
                        plain
                    };
                    upstream.send(&plain).await?;
                }
                r = async {
                    let mut buf = vec![0u8; 65535];
                    let n = upstream.recv(&mut buf).await?;
                    Ok::<Vec<u8>, io::Error>(buf[..n].to_vec())
                } => {
                    let packet = r?;
                    let wire = if gecko {
                        hysteria2::gecko_wrap_packet(psk, &packet)
                    } else {
                        vec![hysteria2::salamander_wrap(psk, &packet)]
                    };
                    if let Some(addr) = client {
                        for wrapped in wire {
                            public.send_to(&wrapped, addr).await?;
                        }
                    }
                }
            }
        }
    });
    Ok((public_addr, task))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_salamander_obfs_udp_round_trip() -> io::Result<()> {
    let password = "hy-salamander-pass".to_string();
    let (server_addr, _, server_task) = start_hysteria_udp_server(password.clone()).await?;
    let psk: &'static [u8] = b"obfs-pass";
    let (front_addr, proxy_task) = start_obfs_server_proxy(server_addr, psk, false).await?;
    let node = Node {
        name: "hysteria2-salamander-e2e".into(),
        kind: "hysteria2".into(),
        server: front_addr.ip().to_string(),
        port: front_addr.port(),
        method: Some("salamander".into()),
        password: Some(password),
        uuid: None,
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: Some("obfs-pass".into()),
        udp: Some(true),
        ..Default::default()
    };
    let target = Target {
        ip: "10.0.0.2".parse().unwrap(),
        port: 5353,
        domain: None,
    };

    let mut assoc = tokio::time::timeout(Duration::from_secs(10), hysteria2::connect_udp(&node))
        .await
        .map_err(|_| io_err("Salamander UDP 建连超时"))??;
    assoc.send_packet(&target, b"salamander-udp")?;
    let (reply_target, payload) = tokio::time::timeout(Duration::from_secs(5), assoc.recv_packet())
        .await
        .map_err(|_| io_err("Salamander UDP 回包超时"))??;
    assert_eq!(reply_target.ip, target.ip);
    assert_eq!(reply_target.port, target.port);
    assert_eq!(payload, b"salamander-udp");

    drop(assoc);
    proxy_task.abort();
    server_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_gecko_obfs_udp_round_trip() -> io::Result<()> {
    let password = "hy-gecko-pass".to_string();
    let (server_addr, _, server_task) = start_hysteria_udp_server(password.clone()).await?;
    let psk: &'static [u8] = b"gecko-pass";
    let (front_addr, proxy_task) = start_obfs_server_proxy(server_addr, psk, true).await?;
    let node = Node {
        name: "hysteria2-gecko-e2e".into(),
        kind: "hysteria2".into(),
        server: front_addr.ip().to_string(),
        port: front_addr.port(),
        method: Some("gecko".into()),
        password: Some(password),
        uuid: None,
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: Some("gecko-pass".into()),
        udp: Some(true),
        ..Default::default()
    };
    let target = Target {
        ip: "10.0.0.3".parse().unwrap(),
        port: 5353,
        domain: None,
    };

    let mut assoc = tokio::time::timeout(Duration::from_secs(10), hysteria2::connect_udp(&node))
        .await
        .map_err(|_| io_err("Gecko UDP 建连超时"))??;
    assoc.send_packet(&target, b"gecko-udp")?;
    let (reply_target, payload) = tokio::time::timeout(Duration::from_secs(5), assoc.recv_packet())
        .await
        .map_err(|_| io_err("Gecko UDP 回包超时"))??;
    assert_eq!(reply_target.ip, target.ip);
    assert_eq!(reply_target.port, target.port);
    assert_eq!(payload, b"gecko-udp");

    drop(assoc);
    proxy_task.abort();
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn hysteria2_pins_self_signed_leaf_and_keeps_default_chain_validation() -> io::Result<()> {
    let auth = "user:pass".to_owned();
    for (matched, insecure, expected) in [
        (true, true, true),
        (false, true, false),
        (true, false, false),
    ] {
        let (addr, pin, server) = start_hysteria_udp_server(auth.clone()).await?;
        let uri = format!(
            "hy2://{auth}@127.0.0.1:{}/?sni=localhost&insecure={}&pinSHA256={}",
            addr.port(),
            u8::from(insecure),
            if matched { pin } else { "00".repeat(32) },
        );
        let nodes = nanmen_core::subscribe::parse_subscription(&uri).nodes;
        assert_eq!(nodes.len(), 1);
        let result =
            tokio::time::timeout(Duration::from_secs(3), hysteria2::connect_udp(&nodes[0]))
                .await
                .expect("本机 QUIC TLS 握手应在时限内结束");
        assert_eq!(result.is_ok(), expected);
        drop(result);
        server.abort();
    }
    Ok(())
}
