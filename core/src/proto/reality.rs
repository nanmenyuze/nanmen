//! VLESS / Trojan 的 REALITY 传输层。
//!
//! REALITY 认证嵌在 TLS 1.3 ClientHello 的 legacy_session_id 里：
//! `AuthKey = HKDF-SHA256(X25519(server_pub, client_priv), salt=random[..20], "REALITY")`，
//! 然后把 `[version(3) | 0 | unix_time(4) | short_id(8)]` 用 AES-256-GCM
//! 加密（nonce=random[20..32]，AAD=session_id 置零后的整段 ClientHello），
//! 得到 32 字节 session_id。服务端证书的 Ed25519 签名位置则被替换成
//! `HMAC-SHA512(AuthKey, cert_pubkey)`，客户端用它确认自己连到的是真 REALITY 服务端。
//!
//! TLS 栈使用 shaped-rustls：它允许在 ClientHello 中固定 X25519 私钥、注入
//! finalizer 并读取最终字节，正好满足 REALITY 的握手期改写需求。

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::hmac;
use sha2::Sha256;
use shaped::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use shaped::client::{
    ClientHelloCipherSuites, ClientHelloContext, ClientHelloCustomizer, ClientHelloKeySharePlan,
    ClientHelloPlan, ClientHelloSessionId, ClientHelloSignatureAlgorithms,
    ClientHelloSupportedGroups, ClientHelloSupportedVersions, FinalizesClientHello,
    FixedX25519KeyShare,
};
use shaped::pki_types::{CertificateDer, ServerName, UnixTime};
use shaped::{
    CipherSuite, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    NamedGroup, ProtocolVersion, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use x509_parser::prelude::*;

use crate::config::Node;
use crate::logging;
use crate::outbound::{io_err, tcp_connect, BoxStream};

const REALITY_VERSION: [u8; 3] = [26, 11, 9];
const SESSION_ID_LEN: usize = 32;
const SESSION_OFFSET: usize = 39;

struct RealityAuth {
    auth_key: Mutex<Option<[u8; 32]>>,
    verified: AtomicBool,
}

impl RealityAuth {
    fn new() -> Self {
        Self {
            auth_key: Mutex::new(None),
            verified: AtomicBool::new(false),
        }
    }

    fn set_key(&self, key: [u8; 32]) {
        *self.auth_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(key);
    }

    fn key(&self) -> Option<[u8; 32]> {
        *self.auth_key.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 在 ClientHello 落盘前完成 REALITY 的 session_id 改写。
struct RealityFinalizer {
    auth: Arc<RealityAuth>,
    private_key: [u8; 32],
    server_public_key: [u8; 32],
    short_id: [u8; 8],
    unix_time: u32,
}

impl std::fmt::Debug for RealityFinalizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityFinalizer")
            .field("private_key", &"<redacted>")
            .field("server_public_key", &"<redacted>")
            .field("short_id", &"<redacted>")
            .finish()
    }
}

impl FinalizesClientHello for RealityFinalizer {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), TlsError> {
        // TLS handshake header(4) + legacy_version(2) + random(32)，session_id
        // 长度固定落在 38，内容从 39 开始。
        if bytes.len() < SESSION_OFFSET + SESSION_ID_LEN
            || bytes[0] != 0x01
            || bytes[38] as usize != SESSION_ID_LEN
        {
            return Err(TlsError::General(
                "REALITY: ClientHello session_id 布局异常".into(),
            ));
        }

        let random: [u8; 32] = bytes[6..38]
            .try_into()
            .map_err(|_| TlsError::General("REALITY: ClientHello random 长度异常".into()))?;

        let shared = StaticSecret::from(self.private_key)
            .diffie_hellman(&PublicKey::from(self.server_public_key));
        let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
        let mut auth_key = [0u8; 32];
        hk.expand(b"REALITY", &mut auth_key)
            .map_err(|_| TlsError::General("REALITY: HKDF 派生失败".into()))?;

        let mut plain = [0u8; 16];
        plain[..3].copy_from_slice(&REALITY_VERSION);
        plain[3] = 0;
        plain[4..8].copy_from_slice(&self.unix_time.to_be_bytes());
        plain[8..].copy_from_slice(&self.short_id);

        // AAD 必须是 session_id 全零的 ClientHello；先清零再取 AAD。
        bytes[SESSION_OFFSET..SESSION_OFFSET + SESSION_ID_LEN].fill(0);
        let aad = bytes.clone();

        let cipher = Aes256Gcm::new_from_slice(&auth_key)
            .map_err(|_| TlsError::General("REALITY: AES-GCM key 初始化失败".into()))?;
        let nonce_bytes: [u8; 12] = random[20..32].try_into().unwrap();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut sealed = plain.to_vec();
        cipher
            .encrypt_in_place(nonce, aad.as_slice(), &mut sealed)
            .map_err(|_| TlsError::General("REALITY: session_id 加密失败".into()))?;
        if sealed.len() != SESSION_ID_LEN {
            return Err(TlsError::General("REALITY: session_id 密文长度异常".into()));
        }
        bytes[SESSION_OFFSET..SESSION_OFFSET + SESSION_ID_LEN].copy_from_slice(&sealed);
        self.auth.set_key(auth_key);
        Ok(())
    }
}

/// ClientHello 塑形：TLS 1.3 + X25519 + Chrome 风格 ALPN/套件。
struct RealityHello {
    private_key: [u8; 32],
    finalizer: Arc<RealityFinalizer>,
}

impl std::fmt::Debug for RealityHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityHello")
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ClientHelloCustomizer for RealityHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, TlsError> {
        if context.is_quic {
            return Ok(None);
        }
        let plan = ClientHelloPlan::new()
            .with_session_id(ClientHelloSessionId::try_from(vec![0u8; SESSION_ID_LEN])?)
            .with_supported_versions(ClientHelloSupportedVersions::try_from(vec![
                ProtocolVersion::TLSv1_3,
            ])?)
            .with_cipher_suites(ClientHelloCipherSuites::try_from(vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ])?)
            .with_supported_groups(ClientHelloSupportedGroups::try_from(vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
            ])?)
            .with_key_share_plan(ClientHelloKeySharePlan::try_from(vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
            ])?)
            // 证书校验只接受 REALITY 的 Ed25519，但 ClientHello 的
            // signature_algorithms 必须覆盖目标站点的 RSA/ECDSA 证书，
            // 否则目标会直接以 handshake_failure 拒绝。
            .with_signature_algorithms(ClientHelloSignatureAlgorithms::try_from(vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ED25519,
            ])?)
            .with_fixed_x25519(FixedX25519KeyShare::new(self.private_key))
            .with_finalizer(self.finalizer.clone());
        Ok(Some(plan))
    }
}

/// 只认 REALITY 的 Ed25519 证书：不校验证书链，HMAC 匹配才放行。
struct RealityVerifier {
    auth: Arc<RealityAuth>,
}

impl std::fmt::Debug for RealityVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityVerifier").finish()
    }
}

fn cert_ed25519_key(cert: &CertificateDer<'_>) -> Result<[u8; 32], TlsError> {
    let (_, parsed) = X509Certificate::from_der(cert.as_ref())
        .map_err(|e| TlsError::General(format!("REALITY: 证书解析失败: {}", e)))?;
    let spki = parsed.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    if oid != "1.3.101.112" {
        return Err(TlsError::General(format!(
            "REALITY: 服务端证书不是 Ed25519（OID {}）",
            oid
        )));
    }
    spki.subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| TlsError::General("REALITY: Ed25519 公钥长度异常".into()))
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let auth_key = self
            .auth
            .key()
            .ok_or_else(|| TlsError::General("REALITY: 缺少 AuthKey".into()))?;
        let key = cert_ed25519_key(end_entity)?;
        let tag = {
            let (_, parsed) = X509Certificate::from_der(end_entity.as_ref())
                .map_err(|e| TlsError::General(format!("REALITY: 证书解析失败: {}", e)))?;
            parsed.signature_value.data.as_ref().to_vec()
        };
        let verifier_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
        hmac::verify(&verifier_key, &key, &tag).map_err(|_| {
            TlsError::General("REALITY: 证书 HMAC 不匹配（收到的是伪装站点证书）".into())
        })?;
        self.auth.verified.store(true, Ordering::SeqCst);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("REALITY 只支持 TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::General(
                "REALITY: 服务端 CertificateVerify 不是 Ed25519".into(),
            ));
        }
        let key = cert_ed25519_key(cert)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(message, dss.signature())
            .map_err(|_| TlsError::General("REALITY: CertificateVerify 验证失败".into()))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // 这里只影响 ClientHello 的 signature_algorithms 广告与证书链
        // 算法选择；真正的 CertificateVerify 仍只在
        // verify_tls13_signature 中接受 REALITY 的 Ed25519。
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// REALITY TLS 流：shaped-rustls 的 ClientConnection + tokio 底层流。
struct RealityTlsStream {
    conn: ClientConnection,
    inner: BoxStream,
    net_buf: [u8; 4096],
    tls_out: Vec<u8>,
    tls_out_pos: usize,
}

impl RealityTlsStream {
    fn drain_tls(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn
                .write_tls(&mut self.tls_out)
                .map_err(|e| io_err(format!("REALITY: 读取 TLS 输出失败: {}", e)))?;
        }
        Ok(())
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.tls_out_pos >= self.tls_out.len() {
                self.tls_out.clear();
                self.tls_out_pos = 0;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.inner).poll_write(cx, &self.tls_out[self.tls_out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io_err("REALITY: 底层流写返回 0")));
                }
                Poll::Ready(Ok(n)) => {
                    self.tls_out_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match std::io::Read::read(&mut this.conn.reader(), buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut net = ReadBuf::new(&mut this.net_buf);
                    let n = match Pin::new(&mut this.inner).poll_read(cx, &mut net) {
                        Poll::Ready(Ok(())) => net.filled().len(),
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    };
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.conn
                        .read_tls(&mut &this.net_buf[..n])
                        .map_err(|e| io_err(format!("REALITY: 读取 TLS 记录失败: {}", e)))?;
                    this.conn
                        .process_new_packets()
                        .map_err(|e| io_err(format!("REALITY: TLS 解析失败: {}", e)))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for RealityTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_tls(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let n = match std::io::Write::write(&mut this.conn.writer(), buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Err(de) = this.drain_tls() {
                    return Poll::Ready(Err(de));
                }
                if let Poll::Ready(Err(fe)) = this.poll_flush_tls(cx) {
                    return Poll::Ready(Err(fe));
                }
                return Poll::Pending;
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        if let Err(e) = this.drain_tls() {
            return Poll::Ready(Err(e));
        }
        if let Poll::Ready(Err(e)) = this.poll_flush_tls(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.drain_tls() {
            return Poll::Ready(Err(e));
        }
        match this.poll_flush_tls(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.send_close_notify();
        if let Err(e) = this.drain_tls() {
            return Poll::Ready(Err(e));
        }
        match this.poll_flush_tls(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

fn decode_public_key(raw: &str) -> io::Result<[u8; 32]> {
    let s = raw.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .map_err(|_| io_err("REALITY: public key 不是合法的 base64url"))?;
    bytes
        .try_into()
        .map_err(|_| io_err("REALITY: public key 不是 32 字节"))
}

fn decode_short_id(raw: &str) -> io::Result<[u8; 8]> {
    let s = raw.trim();
    if s.len() > 16 || s.len() % 2 != 0 {
        return Err(io_err("REALITY: short_id 必须是 0-16 位十六进制"));
    }
    let mut out = [0u8; 8];
    for i in 0..s.len() / 2 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| io_err("REALITY: short_id 含非十六进制字符"))?;
    }
    Ok(out)
}

async fn handshake(
    mut conn: ClientConnection,
    mut inner: BoxStream,
    auth: Arc<RealityAuth>,
) -> io::Result<RealityTlsStream> {
    let started = std::time::Instant::now();
    let mut tls_out = Vec::new();
    loop {
        while conn.wants_write() {
            conn.write_tls(&mut tls_out)
                .map_err(|e| io_err(format!("REALITY: 生成 ClientHello 失败: {}", e)))?;
        }
        if !tls_out.is_empty() {
            inner.write_all(&tls_out).await?;
            inner.flush().await?;
            tls_out.clear();
        }
        if !conn.is_handshaking() {
            break;
        }
        let mut net = [0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(8), inner.read(&mut net))
            .await
            .map_err(|_| io_err("REALITY 握手超时"))??;
        if n == 0 {
            return Err(io_err("REALITY 握手时连接被关闭"));
        }
        conn.read_tls(&mut &net[..n])
            .map_err(|e| io_err(format!("REALITY: 读取握手数据失败: {}", e)))?;
        conn.process_new_packets()
            .map_err(|e| io_err(format!("REALITY 握手失败: {}", e)))?;
    }
    // Finished 等尾包可能还在 rustls 缓冲里。
    while conn.wants_write() {
        conn.write_tls(&mut tls_out)
            .map_err(|e| io_err(format!("REALITY: 发送 Finished 失败: {}", e)))?;
    }
    if !tls_out.is_empty() {
        inner.write_all(&tls_out).await?;
        inner.flush().await?;
    }
    if !auth.verified.load(Ordering::SeqCst) {
        return Err(io_err("REALITY 认证未完成"));
    }
    let elapsed = started.elapsed().as_millis() as u64;
    logging::info("reality", format!("REALITY 握手完成（{} ms）", elapsed));
    Ok(RealityTlsStream {
        conn,
        inner,
        net_buf: [0u8; 4096],
        tls_out: Vec::new(),
        tls_out_pos: 0,
    })
}

/// 用节点的 REALITY 参数建立 TLS。调用方负责后续 VLESS/Trojan 头。
pub async fn connect(node: &Node, sni_override: Option<&str>) -> io::Result<BoxStream> {
    let public_key_raw = node
        .reality_public_key
        .as_deref()
        .ok_or_else(|| io_err("REALITY: 节点缺少 public key"))?;
    let server_public_key = decode_public_key(public_key_raw)?;
    let short_id = decode_short_id(node.reality_short_id.as_deref().unwrap_or(""))?;
    let sni = sni_override
        .map(|s| s.to_string())
        .or_else(|| node.sni.clone())
        .unwrap_or_else(|| node.server.clone());
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| io_err(format!("REALITY: 非法 SNI {}", sni)))?;

    let mut private_key = [0u8; 32];
    OsRng.fill_bytes(&mut private_key);
    let auth = Arc::new(RealityAuth::new());
    let finalizer = Arc::new(RealityFinalizer {
        auth: auth.clone(),
        private_key,
        server_public_key,
        short_id,
        unix_time: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32,
    });

    let mut provider = shaped::crypto::ring::default_provider();
    provider
        .kx_groups
        .insert(0, shaped::crypto::mlkem::X25519MLKEM768);
    let provider = Arc::new(provider);
    let verifier = Arc::new(RealityVerifier { auth: auth.clone() });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&shaped::version::TLS13])
        .map_err(|e| io_err(format!("REALITY: TLS 版本配置失败: {}", e)))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.client_hello_customizer = Some(Arc::new(RealityHello {
        private_key,
        finalizer,
    }));

    let inner = tcp_connect(&node.server, node.port).await?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| io_err(format!("REALITY: ClientConnection 创建失败: {}", e)))?;
    let stream = handshake(conn, inner, auth).await?;
    logging::info(
        "reality",
        format!("已建立 REALITY: {}:{} ({})", node.server, node.port, sni),
    );
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_id_is_hex_and_zero_padded() {
        assert_eq!(decode_short_id("01ab").unwrap()[..3], [1, 0xab, 0]);
        assert!(decode_short_id("xyz").is_err());
    }

    #[test]
    fn public_key_must_be_32_bytes() {
        assert!(decode_public_key("AAAA").is_err());
    }
}
