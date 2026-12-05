use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nanmen_core::config::{Node, Target};
use nanmen_core::proto::anytls;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

async fn read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut h = [0u8; 7];
    r.read_exact(&mut h).await?;
    let len = u16::from_be_bytes([h[5], h[6]]) as usize;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await?;
    Ok((h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]), data))
}

async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    cmd: u8,
    sid: u32,
    data: &[u8],
) -> io::Result<()> {
    let mut b = Vec::with_capacity(7 + data.len());
    b.push(cmd);
    b.extend_from_slice(&sid.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    w.write_all(&b).await
}

async fn start_anytls_server(
    password: String,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io_err(format!("生成测试证书失败: {}", e)))?;
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .map_err(|e| io_err(format!("测试 TLS 配置失败: {}", e)))?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let mut tls = acceptor
            .accept(socket)
            .await
            .map_err(|e| io_err(format!("AnyTLS 测试 TLS 握手失败: {}", e)))?;

        let mut auth = [0u8; 32];
        tls.read_exact(&mut auth).await?;
        let expected = Sha256::digest(password.as_bytes());
        if auth != expected[..] {
            return Err(io_err("AnyTLS 测试认证失败"));
        }
        let mut pad_len = [0u8; 2];
        tls.read_exact(&mut pad_len).await?;
        let mut padding = vec![0u8; u16::from_be_bytes(pad_len) as usize];
        tls.read_exact(&mut padding).await?;

        let (settings_cmd, settings_sid, settings) = read_frame(&mut tls).await?;
        if settings_cmd != 4 || settings_sid != 0 {
            return Err(io_err("AnyTLS 测试首帧不是 cmdSettings"));
        }
        // 官方 anytls-go 当前是 v=2；旧断言写死 v=1，客户端一升版这里就误报。
        // 只要求 v 存在且不小于 2，避免以后再升级时又改一遍测试。
        let settings_text = String::from_utf8_lossy(&settings).to_string();
        let version = settings_text
            .lines()
            .find_map(|l| l.strip_prefix("v="))
            .and_then(|v| v.trim().parse::<u32>().ok());
        if !matches!(version, Some(v) if v >= 2) {
            return Err(io_err(format!(
                "AnyTLS 测试 Settings 版本不合法: {settings_text}"
            )));
        }
        let (syn_cmd, syn_sid, syn_data) = read_frame(&mut tls).await?;
        if syn_cmd != 1 || syn_sid != 1 {
            return Err(io_err("AnyTLS 测试第二帧不是 cmdSYN"));
        }
        // 官方语义：SYN 不带数据，目标地址是这条流的首个 PSH。
        if !syn_data.is_empty() {
            return Err(io_err("AnyTLS 测试 SYN 不应携带数据"));
        }
        let (addr_cmd, addr_sid, syn_data) = read_frame(&mut tls).await?;
        if addr_cmd != 2 || addr_sid != 1 {
            return Err(io_err("AnyTLS 测试第三条不是 cmdPSH"));
        }
        if syn_data.is_empty() || syn_data[0] != 3 {
            return Err(io_err("AnyTLS 测试首个 PSH 未携带域名目标"));
        }

        loop {
            let (cmd, sid, data) = match read_frame(&mut tls).await {
                Ok(f) => f,
                Err(_) => break,
            };
            match cmd {
                2 if sid == 1 => {
                    write_frame(&mut tls, 2, 1, &data).await?;
                }
                3 if sid == 1 => {
                    let _ = write_frame(&mut tls, 3, 1, &[]).await;
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    Ok((addr, task))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_tls_auth_settings_syn_and_tcp_echo() -> io::Result<()> {
    let password = "anytls-pass".to_string();
    let (addr, server_task) = start_anytls_server(password.clone()).await?;
    let mut server_task = Some(server_task);
    let node = Node {
        name: "anytls-e2e".into(),
        kind: "anytls".into(),
        server: "127.0.0.1".into(),
        port: addr.port(),
        method: None,
        password: Some(password),
        uuid: None,
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(false),
        ..Default::default()
    };
    let target = Target {
        ip: "127.0.0.1".parse().unwrap(),
        port: 8080,
        domain: Some("example.com".into()),
    };
    let mut stream =
        match tokio::time::timeout(Duration::from_secs(10), anytls::connect(&node, target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let srv =
                    tokio::time::timeout(Duration::from_secs(2), server_task.take().unwrap()).await;
                return Err(io_err(format!("AnyTLS 建连失败: {e}；服务端: {srv:?}")));
            }
            Err(_) => return Err(io_err("AnyTLS 建连超时")),
        };
    if let Err(e) = stream.write_all(b"hello-anytls").await {
        let srv = tokio::time::timeout(Duration::from_secs(2), server_task.take().unwrap()).await;
        return Err(io_err(format!("AnyTLS 写入失败: {e}；服务端: {srv:?}")));
    }
    let mut echo = vec![0u8; 12];
    let result = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo)).await;
    if !matches!(result, Ok(Ok(_))) {
        let srv = tokio::time::timeout(Duration::from_secs(2), server_task.take().unwrap()).await;
        return Err(io_err(format!(
            "AnyTLS 回显失败: {result:?}；服务端: {srv:?}"
        )));
    }
    assert_eq!(echo, b"hello-anytls");
    let _ = stream.shutdown().await;
    if let Some(t) = server_task.take() {
        t.abort();
    }
    Ok(())
}
