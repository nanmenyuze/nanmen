//! VLESS 桥接层的半关闭与错误传递回归。
//!
//! 两条都是「传输层已经做对了、桥接层把信号吞掉」的类型：
//! 1. 客户端 FIN 没有 shutdown 到 h2 → 服务端永远等不到 END_STREAM；
//! 2. gRPC 拒绝（grpc-status）在桥接层只记日志 → 上层只看到正常 EOF。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use nanmen_core::{
    config::{Node, Target},
    proto::vless,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

async fn local_h2() -> (Node, TcpListener, TlsAcceptor) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Node {
        kind: "vless".into(),
        server: addr.ip().to_string(),
        port: addr.port(),
        uuid: Some("11111111-1111-1111-1111-111111111111".into()),
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ..Default::default()
    };
    (node, listener, TlsAcceptor::from(Arc::new(config)))
}

fn target() -> Target {
    Target {
        ip: "93.184.216.34".parse().unwrap(),
        port: 80,
        domain: Some("example.com".into()),
    }
}

/// 客户端写侧关闭必须变成 END_STREAM：服务端收齐字节后能读到流结束，
/// 并把响应送回来；旧实现只 await 读侧、不 shutdown，双方一起超时。
#[tokio::test]
async fn vless_half_close_reaches_h2_end_stream() {
    let (mut node, listener, acceptor) = local_h2().await;
    node.transport = Some("h2".into());
    node.ws_path = Some("/h2".into());
    node.ws_host = Some("localhost".into());

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        let mut conn = ::h2::server::handshake(tls).await.unwrap();
        let (request, mut response) = conn.accept().await.unwrap().unwrap();
        let mut body = request.into_body();
        let mut upload = Vec::new();
        // data() 返回 None 才是 END_STREAM；不结束就会一直 await 到测试超时。
        while let Some(chunk) = body.data().await {
            upload.extend_from_slice(&chunk.unwrap());
        }
        assert!(
            upload.ends_with(b"hello"),
            "请求体应包含 VLESS 头和应用数据: {:?}",
            upload
        );
        let mut download = response
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        download
            .send_data(Bytes::from_static(b"\0\0WORLD"), true)
            .unwrap();
        drop(download);
        // 必须继续驱动连接，响应才会真的写出；直接返回会让 TLS 来不及收尾。
        while conn.accept().await.is_some() {}
    });

    timeout(Duration::from_secs(5), async {
        let mut stream = vless::connect(&node, target()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = [0u8; 5];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"WORLD");
    })
    .await
    .expect("写侧关闭后服务端应看到 END_STREAM 并回包");
    server.abort();
}

/// 服务端先结束下行（响应方向 EOF）时，客户端的上行不能被一起关掉。
/// 用普通 TLS TCP 的 VLESS：这条路径正是 4.2 只修了反方向的现场。
#[tokio::test]
async fn vless_keeps_upload_after_downstream_eof() {
    let (node, listener, acceptor) = local_h2().await;
    let mut node = node;
    node.transport = None;

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(socket).await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);
        // 先结束下行方向，再继续收上行。
        wr.write_all(b"\0\0WORLD").await.unwrap();
        wr.shutdown().await.unwrap();
        let mut uploaded = 0usize;
        let mut buf = [0u8; 4096];
        loop {
            let n = rd.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            uploaded += n;
        }
        assert!(
            uploaded > 32 * 1024,
            "服务端应能继续收到上行数据: {uploaded}"
        );
    });

    timeout(Duration::from_secs(5), async {
        let mut stream = vless::connect(&node, target()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"WORLD");
        // 下行已 EOF：此时继续上传必须被接受，不能报 BrokenPipe。
        stream
            .write_all(&vec![b'x'; 64 * 1024])
            .await
            .expect("下行结束后上行仍应可用");
        stream.shutdown().await.unwrap();
    })
    .await
    .expect("下行 EOF 后上行应保留");
    server.abort();
}

/// gRPC 拒绝要沿着桥接层回到调用方，不能变成「正常 EOF、零字节」。
#[tokio::test]
async fn vless_propagates_grpc_rejection() {
    let (mut node, listener, acceptor) = local_h2().await;
    node.transport = Some("grpc".into());
    node.grpc_service_name = Some("TestSvc".into());

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        let mut conn = ::h2::server::handshake(tls).await.unwrap();
        let (_, mut response) = conn.accept().await.unwrap().unwrap();
        let headers = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", "12");
        let _ = response
            .send_response(headers.body(()).unwrap(), true)
            .unwrap();
        while conn.accept().await.is_some() {}
    });

    timeout(Duration::from_secs(5), async {
        let mut stream = vless::connect(&node, target()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut payload = Vec::new();
        let err = stream
            .read_to_end(&mut payload)
            .await
            .expect_err("gRPC 拒绝不应被当成正常 EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(payload.is_empty());
    })
    .await
    .expect("gRPC 错误应在 5s 内回到调用方");
    server.abort();
}
