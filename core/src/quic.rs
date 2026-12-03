//! QUIC Initial 包的 SNI 嗅探。
//!
//! 背景：UDP 路径原本靠 DNS 反向映射「唯一」才敢丢 QUIC（怕共享 CDN IP 连坐）。
//! 实测 B 站 api/app 共用同一批 CDN IP，反查永远 ambiguous，迫降门从不打开，
//! App 走 HTTP/3 时整条连接绕过 MITM，改写间歇性失效。
//!
//! 从 QUIC v1／v2 的客户端 Initial 读取 TLS ClientHello 中的 SNI。
//! 只对「SNI 命中 MITM 清单」的 Initial 丢包，共享 IP 上的其他域名不受影响；
//! 客户端 Initial 收不到回应会按 Happy Eyeballs 回落 TCP，改写恢复。
//!
//! CRYPTO 片段按流与 Initial 目的连接 ID 有界拼接。只使用读到的完整域名。

use crate::sniff::{client_hello_len, client_hello_sni};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

const MAX_INITIAL_HELLO: usize = 8192;
const MAX_PENDING_HELLOS: usize = 128;
const MAX_KNOWN_HOSTS: usize = 4096;
const KNOWN_HOST_TTL: Duration = Duration::from_secs(120);
const PENDING_HELLO_TTL: Duration = Duration::from_secs(3);
const VERSION_2: u32 = 0x6b33_43cf;
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// RFC 9001 §5.2 规定的 QUIC v1 Initial salt。
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

// RFC 9001 §5.2：通过 TLS 1.3 的 HKDF-Expand-Label 先派生客户端 secret。
fn expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = Vec::with_capacity(10 + label.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // 空 context
    hkdf.expand(&info, out).ok()
}

fn initial_client_keys(version: u32, dcid: &[u8]) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        1 => (&SALT_V1, b"quic key", b"quic iv", b"quic hp"),
        VERSION_2 => (&SALT_V2, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        _ => return None,
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut secret = [0; 32];
    expand_label(&initial, b"client in", &mut secret)?;
    let client = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let (mut key, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
    expand_label(&client, key_label, &mut key)?;
    expand_label(&client, iv_label, &mut iv)?;
    expand_label(&client, hp_label, &mut hp)?;
    Some((key, iv, hp))
}

struct InitialPacket<'a> {
    version: u32,
    dcid: &'a [u8],
    consumed: usize,
    plain: Vec<u8>,
}

fn decrypt_initial(payload: &[u8]) -> Option<InitialPacket<'_>> {
    let b0 = *payload.first()?;
    let version = u32::from_be_bytes(payload.get(1..5)?.try_into().ok()?);
    let initial_type = match version {
        1 => 0xc0,
        VERSION_2 => 0xd0,
        _ => return None,
    };
    if b0 & 0xf0 != initial_type {
        return None;
    }
    let mut pos = 5usize;
    let dcid_len = *payload.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 {
        return None;
    }
    let dcid = payload.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = *payload.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 {
        return None;
    }
    let _scid = payload.get(pos..pos + scid_len)?;
    pos += scid_len;
    // Initial 有 token 长度字段（通常 0）。
    let token_len = usize::try_from(read_varint(payload, &mut pos)?).ok()?;
    let _token = payload.get(pos..pos.checked_add(token_len)?)?;
    pos += token_len;
    let length = usize::try_from(read_varint(payload, &mut pos)?).ok()?;
    let pn_offset = pos;

    // 头部保护采样必须落在当前 Initial 包内。
    let packet_end = pn_offset.checked_add(length)?;
    let packet = payload.get(..packet_end)?;
    let sample_off = pn_offset.checked_add(4)?;
    let sample = packet.get(sample_off..sample_off.checked_add(16)?)?;
    let (key, iv, hp) = initial_client_keys(version, dcid)?;

    let hp_cipher = aes::Aes128::new_from_slice(&hp).ok()?;
    let mut mask = aes::Block::clone_from_slice(sample);
    hp_cipher.encrypt_block(&mut mask);

    // 长包头第一字节只掩 0x0f；PN 长度在低 2 位。
    let first = b0 ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    if pn_len > 4 {
        return None;
    }
    let header_end = pn_offset + pn_len;
    let mut header = packet.get(..header_end)?.to_vec();
    header[0] = first;
    for i in 0..pn_len {
        header[pn_offset + i] = packet[pn_offset + i] ^ mask[1 + i];
    }
    let ct = packet.get(header_end..)?;

    let mut nonce = iv;
    for i in 0..pn_len {
        nonce[12 - pn_len + i] ^= header[pn_offset + i];
    }
    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct,
                aad: &header,
            },
        )
        .ok()?;
    Some(InitialPacket {
        version,
        dcid,
        consumed: packet_end,
        plain,
    })
}

fn skip_ack_frame(plain: &[u8], pos: &mut usize, ecn: bool) -> Option<()> {
    read_varint(plain, pos)?; // Largest Acknowledged
    read_varint(plain, pos)?; // ACK Delay
    let ranges = usize::try_from(read_varint(plain, pos)?).ok()?;
    read_varint(plain, pos)?; // First ACK Range
    if ranges > (plain.len() - *pos) / 2 {
        return None;
    }
    for _ in 0..ranges {
        read_varint(plain, pos)?; // Gap
        read_varint(plain, pos)?; // ACK Range
    }
    if ecn {
        for _ in 0..3 {
            read_varint(plain, pos)?;
        }
    }
    Some(())
}

fn crypto_fragments(plain: &[u8]) -> Vec<(usize, &[u8])> {
    let mut fragments = Vec::new();
    let mut pos = 0usize;
    while let Some(kind) = read_varint(plain, &mut pos) {
        match kind {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => {
                if skip_ack_frame(plain, &mut pos, kind == 0x03).is_none() {
                    break;
                }
            }
            0x06 => {
                let Some(offset) =
                    read_varint(plain, &mut pos).and_then(|n| usize::try_from(n).ok())
                else {
                    break;
                };
                let Some(len) = read_varint(plain, &mut pos).and_then(|n| usize::try_from(n).ok())
                else {
                    break;
                };
                let Some(bytes) = pos.checked_add(len).and_then(|end| plain.get(pos..end)) else {
                    break;
                };
                pos += len;
                if !bytes.is_empty() && offset < MAX_INITIAL_HELLO {
                    fragments.push((offset, &bytes[..len.min(MAX_INITIAL_HELLO - offset)]));
                }
            }
            _ => break,
        }
    }
    fragments
}

struct PendingHello {
    version: u32,
    dcid: Vec<u8>,
    expires: Instant,
    data: Vec<u8>,
    present: Vec<bool>,
}

impl PendingHello {
    fn add(&mut self, offset: usize, bytes: &[u8]) -> bool {
        let end = offset + bytes.len();
        if self.data.len() < end {
            self.data.resize(end, 0);
            self.present.resize(end, false);
        }
        for (idx, byte) in (offset..end).zip(bytes) {
            if self.present[idx] && self.data[idx] != *byte {
                return false;
            }
            self.data[idx] = *byte;
            self.present[idx] = true;
        }
        true
    }
}

struct KnownHost {
    version: u32,
    dcid: Vec<u8>,
    host: String,
    expires: Instant,
}

/// 只判协议、不要求解出 SNI：报文能否被解成 QUIC Initial。
/// 迫降 QUIC 前必须先过这一关，否则一条普通 UDP 报文只要目标 IP
/// 能反查到 MITM 域名就会被当成 HTTP/3 丢弃。
pub(crate) fn looks_like_quic_initial(payload: &[u8]) -> bool {
    decrypt_initial(payload).is_some()
}

pub(crate) struct SniffedHost<'a> {
    pub host: &'a str,
    pub fresh: bool,
}

pub(crate) struct InitialSniffer<K> {
    pending: HashMap<K, PendingHello>,
    known: HashMap<K, KnownHost>,
}

impl<K: Eq + Hash + Copy> InitialSniffer<K> {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
            known: HashMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.known.clear();
    }

    pub fn sniff(&mut self, flow: K, mut payload: &[u8]) -> Option<SniffedHost<'_>> {
        let now = Instant::now();
        let mut fresh = false;
        while let Some(packet) = decrypt_initial(payload) {
            if self
                .known
                .get(&flow)
                .is_some_and(|entry| entry.version != packet.version || entry.dcid != packet.dcid)
            {
                // 同一 UDP 四元组上的新 Initial 尚未读到 SNI 时，不继承上一条握手。
                self.known.remove(&flow);
            }
            if let Some(host) = self.sniff_packet(flow, &packet) {
                if self.known.len() >= MAX_KNOWN_HOSTS && !self.known.contains_key(&flow) {
                    self.known.retain(|_, entry| entry.expires > now);
                    if self.known.len() >= MAX_KNOWN_HOSTS {
                        let oldest = self
                            .known
                            .iter()
                            .min_by_key(|(_, entry)| entry.expires)
                            .map(|(key, _)| *key);
                        if let Some(oldest) = oldest {
                            self.known.remove(&oldest);
                        }
                    }
                }
                self.known.insert(
                    flow,
                    KnownHost {
                        version: packet.version,
                        dcid: packet.dcid.to_vec(),
                        host,
                        expires: now + KNOWN_HOST_TTL,
                    },
                );
                fresh = true;
                break;
            }
            payload = &payload[packet.consumed..];
        }
        self.known
            .get(&flow)
            .filter(|entry| entry.expires > now)
            .map(|entry| SniffedHost {
                host: &entry.host,
                fresh,
            })
    }

    fn sniff_packet(&mut self, flow: K, packet: &InitialPacket<'_>) -> Option<String> {
        let fragments = crypto_fragments(&packet.plain);
        for (offset, bytes) in &fragments {
            if *offset == 0 {
                if let Some(host) = client_hello_sni(bytes) {
                    self.pending.remove(&flow);
                    return Some(host);
                }
                if bytes.first() != Some(&1)
                    || client_hello_len(bytes).is_some_and(|len| bytes.len() >= len)
                {
                    self.pending.remove(&flow);
                    return None;
                }
            }
        }
        if fragments.is_empty() {
            return None;
        }

        let now = Instant::now();
        if self.pending.get(&flow).is_some_and(|entry| {
            entry.expires <= now || entry.version != packet.version || entry.dcid != packet.dcid
        }) {
            self.pending.remove(&flow);
        }
        if self.pending.len() >= MAX_PENDING_HELLOS && !self.pending.contains_key(&flow) {
            self.pending.retain(|_, entry| entry.expires > now);
            if self.pending.len() >= MAX_PENDING_HELLOS {
                return None;
            }
        }
        let entry = self.pending.entry(flow).or_insert_with(|| PendingHello {
            version: packet.version,
            dcid: packet.dcid.to_vec(),
            expires: now + PENDING_HELLO_TTL,
            data: Vec::new(),
            present: Vec::new(),
        });
        if !fragments
            .into_iter()
            .all(|(offset, bytes)| entry.add(offset, bytes))
        {
            self.pending.remove(&flow);
            return None;
        }
        let contiguous = entry
            .present
            .iter()
            .position(|present| !present)
            .unwrap_or(entry.data.len());
        let prefix = &entry.data[..contiguous];
        let host = client_hello_sni(prefix);
        if host.is_some() || client_hello_len(prefix).is_some_and(|len| contiguous >= len) {
            self.pending.remove(&flow);
        }
        host
    }
}

pub fn initial_sni(payload: &[u8]) -> Option<String> {
    InitialSniffer::new()
        .sniff((), payload)
        .map(|sniffed| sniffed.host.to_owned())
}

/// QUIC varint（RFC 9000 §4.1）：2 位长度前缀，支持 1/2/4/8 字节。
fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > b.len() {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | b[*pos + i] as u64;
    }
    *pos += len;
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: &str) -> Vec<u8> {
        // extensions: server_name(0x0000)
        let mut entry = Vec::new();
        entry.push(0u8); // host_name
        entry.extend((sni.len() as u16).to_be_bytes());
        entry.extend(sni.as_bytes());
        let mut name_list = Vec::new();
        name_list.extend((entry.len() as u16).to_be_bytes());
        name_list.extend(&entry);
        let mut ext = Vec::new();
        ext.extend(0u16.to_be_bytes());
        ext.extend((name_list.len() as u16).to_be_bytes());
        ext.extend(&name_list);

        let mut hello = Vec::new();
        hello.extend([0x03, 0x03]); // legacy version
        hello.extend([0u8; 32]); // random
        hello.push(0); // session id len
        hello.extend((2u16).to_be_bytes());
        hello.extend([0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hello.push(1);
        hello.push(0); // null compression
        hello.extend((ext.len() as u16).to_be_bytes());
        hello.extend(&ext);

        let mut hs = Vec::new();
        hs.push(0x01);
        hs.extend([
            ((hello.len() >> 16) & 0xff) as u8,
            ((hello.len() >> 8) & 0xff) as u8,
            (hello.len() & 0xff) as u8,
        ]);
        hs.extend(&hello);

        hs
    }

    fn put_varint(out: &mut Vec<u8>, v: usize) {
        if v < 0x40 {
            out.push(v as u8);
        } else if v < 0x4000 {
            out.push(0x40 | ((v >> 8) as u8));
            out.push((v & 0xff) as u8);
        } else {
            out.push(0x80 | ((v >> 24) as u8));
            out.push(((v >> 16) & 0xff) as u8);
            out.push(((v >> 8) & 0xff) as u8);
            out.push((v & 0xff) as u8);
        }
    }

    /// 构造测试用 Initial。另用 Quinn 和 RFC 密钥向量做独立验证。
    fn build_initial(sni: &str, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        let hello = build_client_hello(sni);
        build_initial_fragment(1, dcid, scid, 7, 0, &hello)
    }

    fn build_initial_fragment(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        packet_number: u16,
        offset: usize,
        fragment: &[u8],
    ) -> Vec<u8> {
        let mut frames = vec![0x06];
        put_varint(&mut frames, offset);
        put_varint(&mut frames, fragment.len());
        frames.extend_from_slice(fragment);

        let pn_len = 2usize;
        let pn = packet_number.to_be_bytes();
        let mut header = Vec::new();
        let tag = if version == VERSION_2 { 0xd0 } else { 0xc0 };
        header.push(tag | ((pn_len - 1) as u8));
        header.extend(version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.push(scid.len() as u8);
        header.extend(scid);
        put_varint(&mut header, 0); // token length
        put_varint(&mut header, pn_len + frames.len() + 16); // length = PN + 密文（含 16 字节 tag）
        header.extend(pn);
        let (key, iv, hp) = initial_client_keys(version, dcid).unwrap();
        let mut nonce = iv;
        nonce[12 - pn_len] ^= pn[0];
        nonce[12 - pn_len + 1] ^= pn[1];
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let mut ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &frames,
                    aad: &header,
                },
            )
            .unwrap();

        let mut packet = header;
        packet.append(&mut ct);
        let pn_offset = packet.len() - frames.len() - 16 - pn_len;
        let sample = &packet[pn_offset + 4..pn_offset + 20];
        let hp_cipher = aes::Aes128::new_from_slice(&hp).unwrap();
        let mut block = aes::Block::clone_from_slice(sample);
        hp_cipher.encrypt_block(&mut block);
        packet[0] ^= block[0] & 0x0f;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= block[1 + i];
        }
        packet
    }

    #[test]
    fn extracts_sni_from_client_hello() {
        let hello = build_client_hello("example.test");
        assert_eq!(client_hello_sni(&hello).as_deref(), Some("example.test"));
    }

    #[test]
    fn extracts_sni_from_quic_initial() {
        let dcid = [0x11u8; 8];
        let scid = [0x22u8; 4];
        let pkt = build_initial("app.bilibili.com", &dcid, &scid);
        assert_eq!(initial_sni(&pkt).as_deref(), Some("app.bilibili.com"));
    }

    #[test]
    fn reads_v2_initial_with_rfc_keys() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let (key, iv, hp) = initial_client_keys(VERSION_2, &dcid).unwrap();
        assert_eq!(
            key,
            [
                0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd,
                0x04, 0x5d
            ]
        );
        assert_eq!(
            iv,
            [0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f]
        );
        assert_eq!(
            hp,
            [
                0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29,
                0x4b, 0xa9
            ]
        );
        let hello = build_client_hello("example.test");
        let initial = build_initial_fragment(VERSION_2, &dcid, &[0x22; 4], 1, 0, &hello);
        assert_eq!(initial_sni(&initial).as_deref(), Some("example.test"));
    }

    #[test]
    fn reassembles_initial_crypto_only_within_the_same_flow_and_dcid() {
        let hello = build_client_hello("example.test");
        let dcid = [0x11; 8];
        let other_dcid = [0x33; 8];
        let scid = [0x22; 4];
        let cut = 30;
        let first = build_initial_fragment(1, &dcid, &scid, 0, 0, &hello[..cut]);
        let tail = build_initial_fragment(1, &dcid, &scid, 1, cut, &hello[cut..]);
        let other = build_initial_fragment(1, &other_dcid, &scid, 1, cut, &hello[cut..]);
        let mut sniff = InitialSniffer::new();
        assert!(sniff.sniff(1, &tail).is_none());
        assert!(sniff.sniff(2, &first).is_none());
        assert!(sniff.sniff(2, &other).is_none(), "不同 DCID 不能拼接");
        assert_eq!(
            sniff.sniff(1, &first).map(|value| value.host),
            Some("example.test")
        );
    }

    #[test]
    fn retains_host_for_one_initial_id_only() {
        let mut sniff = InitialSniffer::new();
        let old = build_initial("old.example.test", &[0x11; 8], &[0x22; 4]);
        let hello = build_client_hello("new.example.test");
        let dcid = [0x33; 8];
        let scid = [0x22; 4];
        let first = build_initial_fragment(1, &dcid, &scid, 0, 0, &hello[..30]);
        let tail = build_initial_fragment(1, &dcid, &scid, 1, 30, &hello[30..]);
        assert_eq!(
            sniff.sniff(1, &old).map(|entry| (entry.host, entry.fresh)),
            Some(("old.example.test", true))
        );
        assert_eq!(
            sniff
                .sniff(1, &[0x40])
                .map(|entry| (entry.host, entry.fresh)),
            Some(("old.example.test", false))
        );
        assert!(sniff.sniff(1, &first).is_none());
        assert_eq!(
            sniff.sniff(1, &tail).map(|entry| entry.host),
            Some("new.example.test")
        );
        sniff.clear();
        assert!(sniff.sniff(1, &[0x40]).is_none());
    }

    #[test]
    fn skips_ack_ranges_and_ecn_before_crypto() {
        let crypto = [0x06, 0, 3, b'a', b'b', b'c'];
        let mut packet = vec![0x02, 10, 0, 1, 3, 0, 2];
        packet.extend_from_slice(&crypto);
        assert_eq!(crypto_fragments(&packet), vec![(0, &b"abc"[..])]);

        let mut ecn = vec![0x03, 10, 0, 0, 3, 1, 2, 3];
        ecn.extend_from_slice(&crypto);
        assert_eq!(crypto_fragments(&ecn), vec![(0, &b"abc"[..])]);
        assert!(crypto_fragments(&[0x02, 10, 0, 0x3f, 0, 0x06]).is_empty());
    }

    #[test]
    fn reads_sni_across_tls_handshake_records() {
        let hello = build_client_hello("example.test");
        let (first, tail) = hello.split_at(37);
        let mut wire = Vec::new();
        for fragment in [first, tail] {
            wire.extend_from_slice(&[0x16, 3, 3]);
            wire.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
            wire.extend_from_slice(fragment);
        }
        assert!(crate::sniff::sniff_domain(&wire[..42]).is_none());
        assert_eq!(
            crate::sniff::sniff_domain(&wire).as_deref(),
            Some("example.test")
        );
    }

    #[tokio::test]
    async fn extracts_sni_from_quinn_client_initial() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(crypto)));
        let _connecting = endpoint
            .connect(peer.local_addr().unwrap(), "example.test")
            .unwrap();

        let mut packet = [0; 1500];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.recv_from(&mut packet),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(initial_sni(&packet[..len]).as_deref(), Some("example.test"));
    }

    #[test]
    fn ignores_non_initial_and_truncated() {
        assert!(initial_sni(&[]).is_none());
        // 短包头（1-RTT）不是长包头。
        assert!(initial_sni(&[0x40, 0, 0, 0]).is_none());
        // 截断包不能 panic。
        let dcid = [0x33u8; 8];
        let mut pkt = build_initial("a.test", &dcid, &[0x44u8; 4]);
        pkt.truncate(30);
        assert!(initial_sni(&pkt).is_none());
    }
}
