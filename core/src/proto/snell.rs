//! Snell v1 / v2 / v3 出站（Surge 私有协议，Loon 兼容）。
//!
//! 协议结构（据 mihomo 的 `transport/snell` 与 shadowaead 参考实现）：
//! 1. TCP 建连后客户端先发 16 字节随机 salt，随后所有内容都是 AEAD 分块；
//! 2. 会话密钥不是 SS 的 HKDF-SHA1，而是 **argon2id(psk, salt, t=3, m=8KiB, p=1)**；
//!    v1 用 ChaCha20-Poly1305(32B key)，v2/v3 用 AES-128-GCM(16B key)；
//! 3. 首个分块是明文请求头：`[0x01][cmd][clientIDLen=0][hostLen][host][port BE]`，
//!    v2 的 cmd 是 5（ConnectV2），v1/v3 是 1；
//! 4. 服务端回一个分块，首字节 0 = 隧道建立，2 = 错误（后跟 code、长度、消息）。
//!
//! 分块格式与 SS AEAD 完全一致：`enc(len:2 BE)||enc(payload)`，两块各带 16 字节 tag，
//! nonce 从全零开始按小端递增。读、写方向的 nonce 各自独立。
//!
//! 未实现：v4/v6 的记录层（固定 1460 字节帧 + 填充）与 obfs 混淆层。
//! 这两种节点在导入阶段就会被拒，避免"能导入但连不上"。

use crate::config::{Node, Target};
use crate::outbound::{io_err, BoxStream};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 单块明文上限：长度字段只有 14 位有效（与 SS 相同的 0x3FFF）。
const MAX_CHUNK: usize = 0x3FFF;
/// salt 长度：Snell 固定 16。
const SALT_LEN: usize = 16;
/// argon2id 参数：m=8KiB、t=3、p=1，与参考实现一致，改一个字节都会连不上。
const ARGON_M_COST: u32 = 8;
const ARGON_T_COST: u32 = 3;
const ARGON_P_COST: u32 = 1;

const CMD_CONNECT: u8 = 1;
const CMD_CONNECT_V2: u8 = 5;
const CMD_TUNNEL: u8 = 0;
const CMD_ERROR: u8 = 2;

enum SnellAead {
    Aes128(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl SnellAead {
    fn new(key: &[u8], chacha: bool) -> io::Result<Self> {
        if chacha {
            ChaCha20Poly1305::new_from_slice(key)
                .map(SnellAead::ChaCha)
                .map_err(|_| io_err("Snell v1 密钥长度错误"))
        } else {
            Aes128Gcm::new_from_slice(key)
                .map(SnellAead::Aes128)
                .map_err(|_| io_err("Snell v2/v3 密钥长度错误"))
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Option<Vec<u8>> {
        let n = aes_gcm::Nonce::from_slice(nonce);
        match self {
            SnellAead::Aes128(c) => c.encrypt(n, plain).ok(),
            SnellAead::ChaCha(c) => c.encrypt(n, plain).ok(),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> Option<Vec<u8>> {
        let n = aes_gcm::Nonce::from_slice(nonce);
        match self {
            SnellAead::Aes128(c) => c.decrypt(n, ct).ok(),
            SnellAead::ChaCha(c) => c.decrypt(n, ct).ok(),
        }
    }
}

fn inc_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Snell 专用的 argon2id 派生；输出固定 32 字节，按版本截断使用。
fn derive_key(psk: &[u8], salt: &[u8]) -> io::Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(ARGON_M_COST, ARGON_T_COST, ARGON_P_COST, Some(32))
        .map_err(|_| io_err("Snell argon2 参数非法"))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    hasher
        .hash_password_into(psk, salt, &mut out)
        .map_err(|_| io_err("Snell 密钥派生失败"))?;
    Ok(out)
}

/// 版本号从 `method` 槽位读取（Snell 节点没有真实加密方法，这个字段天然空置）。
fn version_of(node: &Node) -> io::Result<u8> {
    let raw = node.method.as_deref().unwrap_or("1").trim();
    let v: u8 = raw
        .parse()
        .map_err(|_| io_err(format!("Snell 版本号非法: {}", raw)))?;
    match v {
        1..=3 => Ok(v),
        4 | 5 | 6 => Err(io_err(format!(
            "Snell v{} 使用固定帧记录层，本实现仅支持 v1/v2/v3",
            v
        ))),
        other => Err(io_err(format!("Snell 未知版本 {}", other))),
    }
}

async fn write_chunk<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    cipher: &SnellAead,
    nonce: &mut [u8; 12],
    data: &[u8],
) -> io::Result<()> {
    let mut len_plain = [0u8; 2];
    len_plain.copy_from_slice(&(data.len() as u16).to_be_bytes());
    let enc_len = cipher.encrypt_write(nonce, &len_plain)?;
    inc_nonce(nonce);
    let enc_data = cipher.encrypt_write(nonce, data)?;
    inc_nonce(nonce);
    w.write_all(&enc_len).await?;
    w.write_all(&enc_data).await?;
    Ok(())
}

async fn read_chunk<R: AsyncReadExt + Unpin>(
    r: &mut R,
    cipher: &SnellAead,
    nonce: &mut [u8; 12],
) -> io::Result<Option<Vec<u8>>> {
    let mut len_ct = [0u8; 2 + 16];
    match r.read_exact(&mut len_ct).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len_plain = cipher
        .open(nonce, &len_ct)
        .ok_or_else(|| io_err("Snell 长度解密失败（密码错误或版本不匹配）"))?;
    inc_nonce(nonce);
    if len_plain.len() != 2 {
        return Err(io_err("Snell 长度格式错误"));
    }
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if len == 0 {
        // 零长度块是 Snell 的半关闭信号，等价于 EOF。
        return Ok(None);
    }
    if len > MAX_CHUNK {
        return Err(io_err("Snell 分块过大"));
    }
    let mut data_ct = vec![0u8; len + 16];
    r.read_exact(&mut data_ct).await?;
    let data = cipher
        .open(nonce, &data_ct)
        .ok_or_else(|| io_err("Snell 数据解密失败"))?;
    inc_nonce(nonce);
    Ok(Some(data))
}

impl SnellAead {
    /// 与 `seal` 相同，但把「加密失败」转成 io 错误，写侧需要这个语义。
    fn encrypt_write(&self, nonce: &[u8; 12], plain: &[u8]) -> io::Result<Vec<u8>> {
        self.seal(nonce, plain)
            .ok_or_else(|| io_err("Snell 加密失败"))
    }
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let version = version_of(node)?;
    let psk = node
        .password
        .clone()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| io_err("Snell 节点缺少 psk"))?;
    let chacha = version == 1;

    let mut tcp = crate::outbound::tcp_connect(&node.server, node.port).await?;

    // ---- 写方向：先发 salt，再发加密的头 ----
    let mut w_salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut w_salt);
    let wkey = derive_key(psk.as_bytes(), &w_salt)?;
    let wcipher = SnellAead::new(if chacha { &wkey[..] } else { &wkey[..16] }, chacha)?;
    tcp.write_all(&w_salt).await?;

    let host = target
        .domain
        .clone()
        .unwrap_or_else(|| target.ip.to_string());
    if host.len() > 255 {
        return Err(io_err("Snell 目标域名超过 255 字节"));
    }
    let mut header = Vec::with_capacity(6 + host.len());
    header.push(1); // version 字节恒为 1（不是 Snell 版本号）
    header.push(if version == 2 {
        CMD_CONNECT_V2
    } else {
        CMD_CONNECT
    });
    header.push(0); // clientID 长度；不使用 client id
    header.push(host.len() as u8);
    header.extend_from_slice(host.as_bytes());
    header.extend_from_slice(&target.port.to_be_bytes());

    let mut wnonce = [0u8; 12];
    write_chunk(&mut tcp, &wcipher, &mut wnonce, &header).await?;

    // Snell 没有「连接状态块」：服务端只在第一次回包时在数据前加
    // 0x00(CommandTunnel)，拒绝时发 0x02 错误块。官方客户端发完请求头就直接
    // 读写；先等状态块会与官方服务端互相等死（mihomo 实测：服务端已拨通目标，
    // 客户端仍在等永远不会来的状态）。读方向 salt 也随首个出站块到达，懒初始化。
    // ---- 双向搬运 ----
    let (mut rd, mut wr) = tokio::io::split(tcp);
    // 一条 duplex 同时承载上下行：调用方拿 `app`，内部拿 `inner` 拆成读写两半。
    // 写成两条独立 duplex 会让下行数据流进没人读的管道（连得上但收不到回包）。
    let (app_side, inner) = tokio::io::duplex(128 * 1024);
    let (mut inner_r, mut inner_w) = tokio::io::split(inner);

    let writer_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            let n = match inner_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if write_chunk(&mut wr, &wcipher, &mut wnonce, &buf[..n])
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let psk_read = psk.clone();
    let reader_task = tokio::spawn(async move {
        let mut r_salt = [0u8; SALT_LEN];
        if let Err(e) = rd.read_exact(&mut r_salt).await {
            crate::logging::warn("snell", format!("未收到服务端 salt: {e}"));
            let _ = inner_w.shutdown().await;
            return;
        }
        let Ok(rkey) = derive_key(psk_read.as_bytes(), &r_salt) else {
            let _ = inner_w.shutdown().await;
            return;
        };
        let Ok(rcipher) = SnellAead::new(if chacha { &rkey[..] } else { &rkey[..16] }, chacha)
        else {
            let _ = inner_w.shutdown().await;
            return;
        };
        let mut rnonce = [0u8; 12];
        let mut reply_pending = true;
        loop {
            match read_chunk(&mut rd, &rcipher, &mut rnonce).await {
                Ok(Some(mut data)) => {
                    if reply_pending {
                        reply_pending = false;
                        match data.first().copied() {
                            Some(CMD_TUNNEL) => {
                                data.remove(0);
                            }
                            Some(CMD_ERROR) => {
                                let code = data.get(1).copied().unwrap_or(0);
                                let len = data.get(2).copied().unwrap_or(0) as usize;
                                let msg = data
                                    .get(3..3 + len)
                                    .map(|m| String::from_utf8_lossy(m).to_string())
                                    .unwrap_or_default();
                                crate::logging::warn(
                                    "snell",
                                    format!("服务端拒绝: code={code} {msg}"),
                                );
                                let _ = inner_w.shutdown().await;
                                return;
                            }
                            other => {
                                crate::logging::warn(
                                    "snell",
                                    format!("首个回包状态字节异常: {other:?}"),
                                );
                                let _ = inner_w.shutdown().await;
                                return;
                            }
                        }
                        if data.is_empty() {
                            continue;
                        }
                    }
                    if inner_w.write_all(&data).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    crate::logging::warn("snell", format!("下行解密失败: {}", e));
                    let _ = inner_w.shutdown().await;
                    return;
                }
            }
        }
        let _ = inner_w.shutdown().await;
    });

    crate::logging::info(
        "snell",
        format!("已连接 {}（v{}，{}）", node.label(), version, host),
    );
    struct SnellStream {
        inner: tokio::io::DuplexStream,
        reader: tokio::task::JoinHandle<()>,
        writer: tokio::task::JoinHandle<()>,
    }
    impl Drop for SnellStream {
        fn drop(&mut self) {
            self.reader.abort();
            self.writer.abort();
        }
    }
    impl tokio::io::AsyncRead for SnellStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for SnellStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }
    Ok(Box::new(SnellStream {
        inner: app_side,
        reader: reader_task,
        writer: writer_task,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_params_match_reference() {
        // 参考值由 argon2-cffi（libargon2）算出：
        //   hash_secret_raw(b"password", b"\x07"*16, time_cost=3, memory_cost=8,
        //                   parallelism=1, hash_len=32, type=ID)
        // 参数只要偏一位（m 单位是 KiB、t、p、输出长度）这里立刻不匹配。
        let k = derive_key(b"password", &[7u8; 16]).unwrap();
        let hex: String = k.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex, "8dfb1b2d65df89c27e48e7df6227434c90694924c3eb48383fe6df0cb25712ca",
            "Snell 的 argon2id 参数必须与参考实现一致"
        );
        let other = derive_key(b"password", &[8u8; 16]).unwrap();
        assert_ne!(k, other, "salt 变化必须改变派生结果");
    }

    #[test]
    fn version_gate_rejects_v4() {
        let mut n = Node::default();
        n.method = Some("4".into());
        assert!(version_of(&n).is_err(), "v4 的记录层不同，必须明确拒绝");
        n.method = Some("2".into());
        assert_eq!(version_of(&n).unwrap(), 2);
        n.method = None;
        assert_eq!(version_of(&n).unwrap(), 1, "缺省按 v1");
    }
    /// 端到端环回：本端起一个按协议实现的 Snell 服务端，验证
    /// salt 方向、请求头布局、分块加解密、状态字节四条链路都对得上。
    #[tokio::test]
    async fn server_side_handshake_roundtrip() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = "correct-horse".to_string();

        // ---- 模拟服务端 ----
        let psk_srv = psk.clone();
        let srv = tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut rsalt = [0u8; SALT_LEN];
            c.read_exact(&mut rsalt).await.unwrap();
            let rkey = derive_key(psk_srv.as_bytes(), &rsalt).unwrap();
            let rc = SnellAead::new(&rkey[..16], false).unwrap();
            let mut rn = [0u8; 12];
            let hdr = read_chunk(&mut c, &rc, &mut rn).await.unwrap().unwrap();
            assert_eq!(hdr[0], 1, "首字节恒为 1");
            assert_eq!(hdr[1], 1, "v1/v3 用 Connect，v2 才是 ConnectV2");
            assert_eq!(hdr[2], 0, "clientID 长度为 0");
            let host_len = hdr[3] as usize;
            let host = String::from_utf8_lossy(&hdr[4..4 + host_len]).to_string();
            let port = u16::from_be_bytes([hdr[4 + host_len], hdr[5 + host_len]]);
            assert_eq!(host, "example.com");
            assert_eq!(port, 443);

            // 回 salt + 状态 0（隧道建立）
            let mut wsalt = [0u8; SALT_LEN];
            wsalt.copy_from_slice(&[3u8; SALT_LEN]);
            let wkey = derive_key(psk_srv.as_bytes(), &wsalt).unwrap();
            let wc = SnellAead::new(&wkey[..16], false).unwrap();
            let mut wn = [0u8; 12];
            c.write_all(&wsalt).await.unwrap();
            write_chunk(&mut c, &wc, &mut wn, &[0u8]).await.unwrap();

            // 收到应用数据后回显
            let data = read_chunk(&mut c, &rc, &mut rn).await.unwrap();
            assert_eq!(data.as_deref(), Some(&b"hello"[..]));
            write_chunk(&mut c, &wc, &mut wn, b"world").await.unwrap();
        });

        // ---- 客户端 ----
        let mut node = Node::default();
        node.kind = "snell".into();
        node.server = "127.0.0.1".into();
        node.port = addr.port();
        node.password = Some(psk);
        node.method = Some("3".into());
        let target = Target {
            ip: "127.0.0.1".parse().unwrap(),
            port: 443,
            domain: Some("example.com".into()),
        };
        let mut stream = connect(&node, target).await.expect("握手应成功");
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_psk_surfaces_error_not_hang() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut rsalt = [0u8; SALT_LEN];
            let _ = c.read_exact(&mut rsalt).await;
            // 用另一个密码派生，客户端解密必然失败
            let rkey = derive_key(b"other", &rsalt).unwrap();
            let rc = SnellAead::new(&rkey[..16], false).unwrap();
            let mut rn = [0u8; 12];
            let _ = read_chunk(&mut c, &rc, &mut rn).await;
            // 直接关掉，模拟服务端拒绝
        });
        let mut node = Node::default();
        node.kind = "snell".into();
        node.server = "127.0.0.1".into();
        node.port = addr.port();
        node.password = Some("wrong".into());
        node.method = Some("3".into());
        let target = Target {
            ip: "127.0.0.1".parse().unwrap(),
            port: 443,
            domain: None,
        };
        // 与官方协议一致：Snell 没有连接状态块，connect 发完请求头即返回。
        // 密码错误会在首个下行块暴露；读侧必须立刻 EOF/报错，不能挂住。
        let mut stream = connect(&node, target).await.expect("请求头发送后即返回");
        let mut buf = Vec::new();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut buf),
        )
        .await;
        assert!(r.is_ok(), "对端拒绝后读侧必须收尾，不能挂住");
        assert!(buf.is_empty());
    }
}
