//! 五元组 → 归属 UID 映射。
//!
//! Android 的 VpnService 只拿到 TUN 里的 IP 包，内核看不到「这条连接属于哪个 App」。
//! 可靠来源有三个：
//! 1. 系统 socket 表：`/proc/net/tcp{,6}`、`/proc/net/udp{,6}` 的 uid 列（需要 root）；
//! 2. 活动 VPN 可调用的 `ConnectivityManager.getConnectionOwnerUid()`（无 root 也可）；
//! 3. 壳层按行/按包解析出的静态 UID（属于规则层，不进这里）。
//!
//! 设计取舍：
//! - **整表替换**而不是增量合并。socket 表本来就有消失的连接，增量合并会留下幽灵条目，
//!   误判比漏判更危险（会把 B 站流量当成微信放行）。
//! - **区分传输协议**。TCP 与 UDP 的源端口空间独立，同一个端口可能分属两个 App；
//!   只查一张 TCP 表会让 UDP 被别人的记录抢走归属。精确匹配失败、简化索引冲突
//!   一律返回 None（未知），绝不按顺序猜一个。
//! - **不缓存过期时间**。表的新鲜度由壳侧轮询间隔决定，内核只负责按现状匹配；
//!   未知 UID 一律返回 None，让规则层显式处理「不知道」而不是猜一个 0（0 是 root）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// 覆盖层结果的有效期。归属跟随连接生命周期：查表时按时间判断，
/// 不再依赖「下一次查询成功」才顺带清理。
pub const OVERLAY_TTL: Duration = Duration::from_secs(120);

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// IPv4 映射地址（`::ffff:a.b.c.d`）与普通 IPv4 必须视为同一个地址：
/// Android 的 socket 表与 TUN 包在不同路径上会给出两种写法，不归一化就会漏匹配。
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// (客户端地址, 客户端端口, 目标地址, 目标端口)
pub type FlowKey = (IpAddr, u16, IpAddr, u16);

/// 传输协议：socket 表与端口空间都按它分开。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UidProto {
    Tcp,
    Udp,
}

impl UidProto {
    pub fn as_str(self) -> &'static str {
        match self {
            UidProto::Tcp => "tcp",
            UidProto::Udp => "udp",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "tcp" | "6" => Some(UidProto::Tcp),
            "udp" | "17" => Some(UidProto::Udp),
            _ => None,
        }
    }
}

/// 条目上限。正常设备并发 socket 顶多几百条，8192 已远超；
/// 超出直接截断，避免异常数据把内存顶穿。
pub const MAX_FLOWS: usize = 8192;

/// 单协议索引。`None` 表示该键出现了互相冲突的归属，必须当未知处理。
#[derive(Default)]
struct ProtoIndex {
    /// 精确五元组索引。源地址对得上时优先用它，准确度最高。
    exact: HashMap<FlowKey, Option<u32>>,
    /// 退化索引：源端口 + 目标地址 + 目标端口。
    ///
    /// 为什么必须有它：TUN 里看到的源地址是 VPN 接口地址（如 10.10.10.1），
    /// 而 `/proc/net/*` 里 App socket 的 local 地址是物理网卡地址（蜂窝 10.x 或
    /// Wi-Fi 192.168.x）。两者天然不一致，只做精确匹配会一条都命中不了。
    /// 源端口由内核分配，同一时刻在同一目标上不会重复，配合目标地址足以定位。
    /// 不同 App 可能先后复用同一端口（TIME_WAIT），这条路径必须能表达「冲突 = 未知」。
    by_port: HashMap<(u16, IpAddr, u16), Option<u32>>,
}

impl ProtoIndex {
    fn clear(&mut self) {
        self.exact.clear();
        self.by_port.clear();
    }

    fn insert(&mut self, key: FlowKey, uid: u32) {
        merge(&mut self.exact, key, uid);
        merge(&mut self.by_port, (key.1, key.2, key.3), uid);
    }

    fn exact_uid(&self, key: &FlowKey) -> Option<Option<u32>> {
        self.exact.get(key).copied()
    }

    fn port_uid(&self, key: &(u16, IpAddr, u16)) -> Option<u32> {
        match self.by_port.get(key) {
            Some(Some(uid)) => Some(*uid),
            // 冲突或不存在都按未知处理。
            _ => None,
        }
    }
}

/// 同一键写入不同 UID 时记为冲突（None），不再由插入顺序决定归属。
fn merge<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Option<u32>>, key: K, uid: u32) {
    match map.get(&key) {
        Some(Some(old)) if *old != uid => {
            map.insert(key, None);
        }
        Some(None) => {}
        _ => {
            map.insert(key, Some(uid));
        }
    }
}

fn normalize_key(key: FlowKey) -> FlowKey {
    (normalize_ip(key.0), key.1, normalize_ip(key.2), key.3)
}

#[derive(Default)]
pub struct UidMap {
    tcp: ProtoIndex,
    udp: ProtoIndex,
    /// 无 root 时由 `getConnectionOwnerUid` 解析出的精确五元组，按协议分开。
    /// 与整表分开：整表替换不能把这份结果冲掉。
    /// 值：(uid, 本地到达时刻, 壳层实际采集时刻 epoch ms)。
    overlay_tcp: HashMap<FlowKey, (u32, Instant, u64)>,
    overlay_udp: HashMap<FlowKey, (u32, Instant, u64)>,
    /// 整表已纠正、但覆盖层还可能回写旧值的流：记录作废下限（epoch ms）。
    /// 键必须带传输协议：同一五元组 TCP 被纠正，不能顺带拒收另一条合法的 UDP 结果。
    /// 覆盖层条目的采集时间不晚于下限一律拒收，避免旧查询结果把整表纠正盖回去。
    overlay_floor: HashMap<(FlowKey, UidProto), u64>,
}

impl UidMap {
    pub fn replace(&mut self, entries: Vec<(FlowKey, UidProto, u32)>) {
        self.tcp.clear();
        self.udp.clear();
        for (key, proto, uid) in entries.into_iter().take(MAX_FLOWS) {
            let key = normalize_key(key);
            // 新整表与旧覆盖层冲突时以新表为准：先删掉旧覆盖项，
            // 让这条流重新按当前事实判定；下次查询会重新核实。
            let overlay = match proto {
                UidProto::Tcp => &mut self.overlay_tcp,
                UidProto::Udp => &mut self.overlay_udp,
            };
            if let Some((old, _, _)) = overlay.get(&key) {
                if *old != uid {
                    overlay.remove(&key);
                    // 旧覆盖层是整表之前采集的：从现在起只接受更晚的查询结果。
                    // 只作废同一协议，TCP 的纠正不能误伤稍后到达的 UDP 结果。
                    self.overlay_floor.insert((key, proto), epoch_ms());
                }
            }
            self.index_mut(proto).insert(key, uid);
        }
    }

    /// 覆盖层增量合并（无 root 时按连接查询的结果）。
    /// 壳层只提交本轮新增/更新的条目，不再每次全量重发；内核按采集时间
    /// 拒收整表已纠正的旧结果，旧记录不能借下一次推送复活。
    pub fn replace_overlay(&mut self, entries: Vec<(FlowKey, UidProto, u32, u64)>) {
        let now = Instant::now();
        let wall = epoch_ms();
        // 先真正删掉过期条目：查询路径只忽略它们，若不在这里清理，
        // 壳层每次只提交新增项时，过期记录会无限累积占内存。
        self.prune_overlays(wall);
        // 下限表只保留最近 5 分钟，避免长期积累；覆盖层本身 120s 过期。
        self.overlay_floor
            .retain(|_, at| wall.saturating_sub(*at) < 300_000);
        for (key, proto, uid, captured_ms) in entries.into_iter().take(MAX_FLOWS) {
            // 已是过期时间戳的条目直接丢弃，不能等下一次提交才清理。
            if !Self::overlay_fresh(captured_ms, now, wall) {
                continue;
            }
            let key = normalize_key(key);
            if let Some(floor) = self.overlay_floor.get(&(key, proto)).copied() {
                if captured_ms <= floor {
                    continue;
                }
                self.overlay_floor.remove(&(key, proto));
            }
            match proto {
                UidProto::Tcp => self.overlay_tcp.insert(key, (uid, now, captured_ms)),
                UidProto::Udp => self.overlay_udp.insert(key, (uid, now, captured_ms)),
            };
        }
        // 单次提交有上限，累计表也必须封顶：持续提交不同五元组不能把内存顶穿。
        self.trim_overlays();
    }

    /// 覆盖层条目是否仍在有效期内。captured_ms=0 是旧壳层，按本地到达时间算。
    fn overlay_fresh(captured_ms: u64, at: Instant, wall: u64) -> bool {
        if captured_ms > 0 {
            wall.saturating_sub(captured_ms) < OVERLAY_TTL.as_millis() as u64
        } else {
            at.elapsed() < OVERLAY_TTL
        }
    }

    fn prune_overlays(&mut self, wall: u64) {
        self.overlay_tcp
            .retain(|_, (_, at, captured)| Self::overlay_fresh(*captured, *at, wall));
        self.overlay_udp
            .retain(|_, (_, at, captured)| Self::overlay_fresh(*captured, *at, wall));
    }

    /// 累计覆盖层超过 MAX_FLOWS 时，按本地到达时间淘汰最旧条目。
    fn trim_overlays(&mut self) {
        let total = self.overlay_tcp.len() + self.overlay_udp.len();
        if total <= MAX_FLOWS {
            return;
        }
        let excess = total - MAX_FLOWS;
        let mut oldest: Vec<(Instant, bool, FlowKey)> =
            Vec::with_capacity(self.overlay_tcp.len() + self.overlay_udp.len());
        for (key, (_, at, _)) in &self.overlay_tcp {
            oldest.push((*at, true, *key));
        }
        for (key, (_, at, _)) in &self.overlay_udp {
            oldest.push((*at, false, *key));
        }
        oldest.sort_by_key(|(at, _, _)| *at);
        for (_, tcp, key) in oldest.into_iter().take(excess) {
            if tcp {
                self.overlay_tcp.remove(&key);
            } else {
                self.overlay_udp.remove(&key);
            }
        }
    }

    pub fn clear(&mut self) {
        self.tcp.clear();
        self.udp.clear();
        self.overlay_tcp.clear();
        self.overlay_udp.clear();
        self.overlay_floor.clear();
    }

    fn index_mut(&mut self, proto: UidProto) -> &mut ProtoIndex {
        match proto {
            UidProto::Tcp => &mut self.tcp,
            UidProto::Udp => &mut self.udp,
        }
    }

    fn index(&self, proto: UidProto) -> &ProtoIndex {
        match proto {
            UidProto::Tcp => &self.tcp,
            UidProto::Udp => &self.udp,
        }
    }

    fn overlay(&self, proto: UidProto) -> &HashMap<FlowKey, (u32, Instant, u64)> {
        match proto {
            UidProto::Tcp => &self.overlay_tcp,
            UidProto::Udp => &self.overlay_udp,
        }
    }

    /// 连接判定用的双级查找：覆盖层精确匹配 → 精确五元组 → 源端口+目标。
    /// 任一环节发现冲突都返回 None，不按插入顺序猜归属。
    pub fn lookup_flow(
        &self,
        proto: UidProto,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
    ) -> Option<u32> {
        let key = normalize_key((client_ip, client_port, server_ip, server_port));
        if let Some((uid, at, captured_ms)) = self.overlay(proto).get(&key) {
            // 有效期按壳层实际采集时间算：延迟下发/重放的旧结果不能靠「刚到达」续命。
            // captured_ms=0 是旧壳层，退回本地到达时间。
            let fresh = if *captured_ms > 0 {
                epoch_ms().saturating_sub(*captured_ms) < OVERLAY_TTL.as_millis() as u64
            } else {
                at.elapsed() < OVERLAY_TTL
            };
            if fresh {
                return Some(*uid);
            }
        }
        let index = self.index(proto);
        match index.exact_uid(&key) {
            Some(Some(uid)) => return Some(uid),
            // 精确命中但归属冲突：说明这条流本身不可区分，不能再退化去猜。
            Some(None) => return None,
            None => {}
        }
        // 端口退化索引必须用归一化后的目标地址：调用方可能传 `::ffff:1.2.3.4`，
        // 而建表时已归一成 IPv4；直接用 raw server_ip 会漏掉整张端口兜底。
        index.port_uid(&(client_port, key.2, server_port))
    }

    pub fn len(&self) -> usize {
        self.tcp.exact.len() + self.udp.exact.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tcp.exact.is_empty() && self.udp.exact.is_empty()
    }

    /// 解析壳侧下发的紧凑数组：
    /// `[["10.10.10.1",54321,"1.2.3.4",443,10200,"tcp"], ...]`
    ///
    /// 第 6 项是协议；缺省按 TCP 处理（兼容旧壳层）。
    /// 覆盖层可多带第 7 项采集时间（epoch ms），由 `parse_overlay_json` 读取。
    /// 单条格式错误只跳过该条并计入 `bad`，不整体失败——一张表里出现
    /// 个别坏行（比如 IPv6 文本不规范）不该让全部 App 规则失效。
    pub fn parse_json(text: &str) -> (Vec<(FlowKey, UidProto, u32)>, usize) {
        let mut out = Vec::new();
        let mut bad = 0usize;
        let arr: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return (out, 1),
        };
        let Some(items) = arr.as_array() else {
            return (out, 1);
        };
        for item in items {
            let Some(row) = item.as_array() else {
                bad += 1;
                continue;
            };
            if row.len() != 5 && row.len() != 6 {
                bad += 1;
                continue;
            }
            let lip = row[0]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(normalize_ip);
            let lp = row[1].as_u64().and_then(|n| u16::try_from(n).ok());
            let rip = row[2]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(normalize_ip);
            let rp = row[3].as_u64().and_then(|n| u16::try_from(n).ok());
            let uid = row[4].as_u64().and_then(|n| u32::try_from(n).ok());
            let proto = match row.get(5) {
                None => Some(UidProto::Tcp),
                Some(v) => v.as_str().and_then(UidProto::parse),
            };
            match (lip, lp, rip, rp, uid, proto) {
                (Some(lip), Some(lp), Some(rip), Some(rp), Some(uid), Some(proto)) => {
                    out.push(((lip, lp, rip, rp), proto, uid));
                }
                _ => bad += 1,
            }
        }
        (out, bad)
    }

    /// 覆盖层解析：在整表 6 列基础上多接受第 7 列「采集时间 epoch ms」。
    /// 没有第 7 列的旧壳层按 0 处理，内核退回本地到达时间判断 TTL。
    pub fn parse_overlay_json(text: &str) -> (Vec<(FlowKey, UidProto, u32, u64)>, usize) {
        let mut out = Vec::new();
        let mut bad = 0usize;
        let arr: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return (out, 1),
        };
        let Some(items) = arr.as_array() else {
            return (out, 1);
        };
        for item in items {
            let Some(row) = item.as_array() else {
                bad += 1;
                continue;
            };
            // 覆盖层允许 5 列（旧壳层）/6 列（带协议）/7 列（带采集时间）。
            if row.len() < 5 || row.len() > 7 {
                bad += 1;
                continue;
            }
            let lip = row[0]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(normalize_ip);
            let lp = row[1].as_u64().and_then(|n| u16::try_from(n).ok());
            let rip = row[2]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(normalize_ip);
            let rp = row[3].as_u64().and_then(|n| u16::try_from(n).ok());
            let uid = row[4].as_u64().and_then(|n| u32::try_from(n).ok());
            let proto = match row.get(5) {
                None => Some(UidProto::Tcp),
                Some(v) => v.as_str().and_then(UidProto::parse),
            };
            let captured = row.get(6).and_then(|v| v.as_u64()).unwrap_or(0);
            match (lip, lp, rip, rp, uid, proto) {
                (Some(lip), Some(lp), Some(rip), Some(rp), Some(uid), Some(proto)) => {
                    out.push(((lip, lp, rip, rp), proto, uid, captured));
                }
                _ => bad += 1,
            }
        }
        (out, bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(a: &str, ap: u16, b: &str, bp: u16) -> FlowKey {
        (
            IpAddr::V4(a.parse::<Ipv4Addr>().unwrap()),
            ap,
            IpAddr::V4(b.parse::<Ipv4Addr>().unwrap()),
            bp,
        )
    }

    #[test]
    fn replace_is_whole_table_not_incremental() {
        let mut m = UidMap::default();
        m.replace(vec![
            (
                key("10.10.10.1", 5001, "1.1.1.1", 443),
                UidProto::Tcp,
                10100,
            ),
            (
                key("10.10.10.1", 5002, "2.2.2.2", 443),
                UidProto::Tcp,
                10200,
            ),
        ]);
        assert_eq!(m.len(), 2);
        // 第二次只带一条：旧条目必须消失，否则关掉的连接会留下幽灵归属。
        m.replace(vec![(
            key("10.10.10.1", 5001, "1.1.1.1", 443),
            UidProto::Tcp,
            10300,
        )]);
        assert_eq!(m.len(), 1);
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                IpAddr::V4("10.10.10.1".parse().unwrap()),
                5001,
                IpAddr::V4("1.1.1.1".parse().unwrap()),
                443
            ),
            Some(10300)
        );
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                IpAddr::V4("10.10.10.1".parse().unwrap()),
                5002,
                IpAddr::V4("2.2.2.2".parse().unwrap()),
                443
            ),
            None
        );
    }

    #[test]
    fn unknown_flow_is_none_not_zero() {
        let m = UidMap::default();
        // 0 是 root 的 UID：把未知当成 0 会让「只拦某 App」的规则误伤 root 流量。
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                IpAddr::V4("10.10.10.1".parse().unwrap()),
                1,
                IpAddr::V4("1.1.1.1".parse().unwrap()),
                443
            ),
            None
        );
    }

    #[test]
    fn lookup_flow_falls_back_to_port_when_source_ip_differs() {
        let mut m = UidMap::default();
        // socket 表里源地址是物理网卡，TUN 里看到的是 VPN 地址。
        m.replace(vec![(
            key("192.168.1.20", 54321, "1.2.3.4", 443),
            UidProto::Tcp,
            10200,
        )]);
        // 精确命中
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "192.168.1.20".parse().unwrap(),
                54321,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            Some(10200)
        );
        // 源 IP 换成 VPN 地址，仍应命中
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                54321,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            Some(10200)
        );
        // 端口或目标不同则不得误命中
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                54322,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            None
        );
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                54321,
                "5.6.7.8".parse().unwrap(),
                443
            ),
            None
        );
    }

    #[test]
    fn udp_never_borrows_tcp_ownership() {
        let mut m = UidMap::default();
        // 同一个源端口 + 同一目标，TCP 属于 10100（例如某 App 的长连接）。
        m.replace(vec![(
            key("192.168.1.20", 5353, "1.2.3.4", 443),
            UidProto::Tcp,
            10100,
        )]);
        // 同一端口上的 UDP 没有记录：必须是未知，不能拿 TCP 的归属去拦。
        assert_eq!(
            m.lookup_flow(
                UidProto::Udp,
                "10.10.10.1".parse().unwrap(),
                5353,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            None
        );
        // UDP 自己的记录能命中
        m.replace(vec![(
            key("192.168.1.20", 5353, "1.2.3.4", 443),
            UidProto::Udp,
            10200,
        )]);
        assert_eq!(
            m.lookup_flow(
                UidProto::Udp,
                "10.10.10.1".parse().unwrap(),
                5353,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            Some(10200)
        );
        // TCP 表已被整表替换为空，UDP 的写入不能顺带把 TCP 带回来
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                5353,
                "1.2.3.4".parse().unwrap(),
                443
            ),
            None
        );
    }

    #[test]
    fn conflicting_simplified_index_is_unknown_not_order_dependent() {
        let mut a = UidMap::default();
        a.replace(vec![
            (key("10.0.0.1", 40000, "9.9.9.9", 443), UidProto::Udp, 10100),
            (key("10.0.0.2", 40000, "9.9.9.9", 443), UidProto::Udp, 10200),
        ]);
        let mut b = UidMap::default();
        b.replace(vec![
            (key("10.0.0.2", 40000, "9.9.9.9", 443), UidProto::Udp, 10200),
            (key("10.0.0.1", 40000, "9.9.9.9", 443), UidProto::Udp, 10100),
        ]);
        // 源地址对不上、简化索引冲突：两个顺序都必须返回未知，
        // 不能谁后写谁赢。
        for m in [a, b] {
            assert_eq!(
                m.lookup_flow(
                    UidProto::Udp,
                    "10.10.10.1".parse().unwrap(),
                    40000,
                    "9.9.9.9".parse().unwrap(),
                    443
                ),
                None
            );
        }
        // 精确命中不受简化索引冲突影响。
        let mut c = UidMap::default();
        c.replace(vec![
            (key("10.0.0.1", 40000, "9.9.9.9", 443), UidProto::Udp, 10100),
            (key("10.0.0.2", 40000, "9.9.9.9", 443), UidProto::Udp, 10200),
        ]);
        assert_eq!(
            c.lookup_flow(
                UidProto::Udp,
                "10.0.0.2".parse().unwrap(),
                40000,
                "9.9.9.9".parse().unwrap(),
                443
            ),
            Some(10200)
        );
    }

    #[test]
    fn overlay_wins_and_survives_table_replace() {
        let mut m = UidMap::default();
        m.replace_overlay(vec![(
            key("10.10.10.1", 5000, "1.1.1.1", 443),
            UidProto::Tcp,
            10086,
            0,
        )]);
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                5000,
                "1.1.1.1".parse().unwrap(),
                443
            ),
            Some(10086)
        );
        // 整表替换（root 轮询）不能冲掉无 root 的按连接解析结果
        m.replace(vec![]);
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "10.10.10.1".parse().unwrap(),
                5000,
                "1.1.1.1".parse().unwrap(),
                443
            ),
            Some(10086)
        );
    }

    #[test]
    fn parse_compact_array() {
        let text = r#"[
            ["10.10.10.1",54321,"1.2.3.4",443,10200,"tcp"],
            ["fd00:1::5",5000,"2606:4700::1111",443,10101,"udp"]
        ]"#;
        let (rows, bad) = UidMap::parse_json(text);
        assert_eq!(bad, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, UidProto::Tcp);
        assert_eq!(rows[0].2, 10200);
        assert_eq!(rows[1].1, UidProto::Udp);
        assert_eq!(rows[1].2, 10101);
    }

    #[test]
    fn parse_overlay_accepts_capture_timestamp() {
        let text = r#"[["10.10.10.1",54321,"1.2.3.4",443,10200,"tcp",1700000000123]]"#;
        let (rows, bad) = UidMap::parse_overlay_json(text);
        assert_eq!(bad, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, 10200);
        assert_eq!(rows[0].3, 1_700_000_000_123);
        // 旧壳层 6 列仍可解析，时间戳按 0 处理。
        let (old, bad) =
            UidMap::parse_overlay_json(r#"[["10.10.10.1",54321,"1.2.3.4",443,10200,"udp"]]"#);
        assert_eq!(bad, 0);
        assert_eq!(old[0].1, UidProto::Udp);
        assert_eq!(old[0].3, 0);
    }

    #[test]
    fn parse_defaults_missing_protocol_to_tcp() {
        let text = r#"[["10.10.10.1",54321,"1.2.3.4",443,10200]]"#;
        let (rows, bad) = UidMap::parse_json(text);
        assert_eq!(bad, 0);
        assert_eq!(rows[0].1, UidProto::Tcp);
    }

    #[test]
    fn parse_skips_bad_rows_but_keeps_good_ones() {
        let text = r#"[
            ["10.10.10.1",54321,"1.2.3.4",443,10200,"tcp"],
            ["nonsense",1,"1.2.3.4",443,1,"tcp"],
            ["10.10.10.1",70000,"1.2.3.4",443,1,"tcp"],
            ["10.10.10.1",5000,"1.2.3.4",443],
            ["10.10.10.1",5000,"1.2.3.4",443,1,"sctp"]
        ]"#;
        let (rows, bad) = UidMap::parse_json(text);
        assert_eq!(rows.len(), 1);
        assert_eq!(bad, 4);
    }

    #[test]
    fn parse_tolerates_malformed_json() {
        let (rows, bad) = UidMap::parse_json("not json");
        assert!(rows.is_empty());
        assert_eq!(bad, 1);
        let (rows2, bad2) = UidMap::parse_json(r#"{"flows":[]}"#);
        assert!(rows2.is_empty());
        assert_eq!(bad2, 1);
    }

    #[test]
    fn replace_caps_at_max_flows() {
        let mut m = UidMap::default();
        let entries: Vec<(FlowKey, UidProto, u32)> = (0..(MAX_FLOWS + 100))
            .map(|i| {
                (
                    key("10.10.10.1", (i % 60000) as u16, "1.1.1.1", 443),
                    UidProto::Tcp,
                    i as u32,
                )
            })
            .collect();
        m.replace(entries);
        assert!(m.len() <= MAX_FLOWS);
    }

    #[test]
    fn ipv4_mapped_matches_plain_ipv4() {
        assert_eq!(
            normalize_ip("::ffff:192.168.1.20".parse().unwrap()),
            IpAddr::V4("192.168.1.20".parse::<Ipv4Addr>().unwrap())
        );
        let mut m = UidMap::default();
        m.replace(vec![(
            key("192.168.1.20", 54321, "1.2.3.4", 443),
            UidProto::Tcp,
            10200,
        )]);
        assert_eq!(
            m.lookup_flow(
                UidProto::Tcp,
                "::ffff:192.168.1.20".parse().unwrap(),
                54321,
                "::ffff:1.2.3.4".parse().unwrap(),
                443
            ),
            Some(10200)
        );
    }

    #[test]
    fn old_overlay_cannot_overwrite_corrected_table() {
        let mut m = UidMap::default();
        let k = key("10.10.10.1", 5001, "1.1.1.1", 443);
        let old = epoch_ms().saturating_sub(10_000);
        m.replace_overlay(vec![(k, UidProto::Tcp, 10100, old)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10100)
        );
        // 整表纠正为 10200：旧覆盖层条目被作废并设下限。
        m.replace(vec![(k, UidProto::Tcp, 10200)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10200)
        );
        // 下一轮壳层如果又把旧查询结果推回来，采集时间早于下限必须拒收。
        m.replace_overlay(vec![(k, UidProto::Tcp, 10100, old)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10200)
        );
        // 更晚的真实查询结果可以重新覆盖。
        let newer = epoch_ms().saturating_add(1);
        m.replace_overlay(vec![(k, UidProto::Tcp, 10300, newer)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10300)
        );
    }

    #[test]
    fn overlay_floor_is_scoped_to_transport() {
        let mut m = UidMap::default();
        let k = key("10.10.10.1", 5001, "1.1.1.1", 443);
        let old = epoch_ms().saturating_sub(10_000);
        m.replace_overlay(vec![(k, UidProto::Tcp, 10100, old)]);
        // TCP 整表纠正，写入 TCP 作废下限。
        m.replace(vec![(k, UidProto::Tcp, 10200)]);
        // 同五元组的 UDP 结果更晚到达：不能被 TCP 的下限误拒。
        let newer = epoch_ms().saturating_add(1_000);
        m.replace_overlay(vec![(k, UidProto::Udp, 10300, newer)]);
        assert_eq!(
            m.lookup_flow(UidProto::Udp, k.0, k.1, k.2, k.3),
            Some(10300)
        );
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10200)
        );
    }

    #[test]
    fn port_fallback_normalizes_ipv4_mapped_target() {
        let mut m = UidMap::default();
        m.replace(vec![(
            key("192.168.1.20", 5000, "1.2.3.4", 443),
            UidProto::Udp,
            10200,
        )]);
        // 源地址故意不同（TUN 的 VPN 地址），只能走端口兜底；
        // 目标写成 IPv4-mapped 也必须与建表时的普通 IPv4 命中同一条。
        assert_eq!(
            m.lookup_flow(
                UidProto::Udp,
                "10.10.10.1".parse().unwrap(),
                5000,
                "::ffff:1.2.3.4".parse().unwrap(),
                443
            ),
            Some(10200)
        );
    }

    #[test]
    fn overlay_prunes_expired_before_append() {
        let mut m = UidMap::default();
        let expired: Vec<(FlowKey, UidProto, u32, u64)> = (0..4096)
            .map(|i| {
                (
                    key("10.10.10.1", 1000 + i as u16, "1.1.1.1", 443),
                    UidProto::Tcp,
                    i as u32,
                    1, // epoch 1ms：早已超过 120s
                )
            })
            .collect();
        m.replace_overlay(expired);
        assert_eq!(m.overlay_tcp.len(), 0, "过期条目必须实际删除");
        m.replace_overlay(vec![(
            key("10.10.10.1", 9000, "1.1.1.1", 443),
            UidProto::Tcp,
            999,
            epoch_ms(),
        )]);
        assert_eq!(m.overlay_tcp.len(), 1, "追加一条后不能把过期条目留着");
    }

    #[test]
    fn overlay_total_is_capped_across_batches() {
        let mut m = UidMap::default();
        for batch in 0..2u16 {
            let entries: Vec<(FlowKey, UidProto, u32, u64)> = (0..MAX_FLOWS)
                .map(|i| {
                    (
                        key(
                            "10.10.10.1",
                            batch * MAX_FLOWS as u16 + i as u16,
                            "1.1.1.1",
                            443,
                        ),
                        UidProto::Tcp,
                        i as u32,
                        epoch_ms(),
                    )
                })
                .collect();
            m.replace_overlay(entries);
        }
        assert!(
            m.overlay_tcp.len() <= MAX_FLOWS,
            "累计覆盖层必须封顶，实际 {}",
            m.overlay_tcp.len()
        );
    }

    #[test]
    fn new_table_wins_over_conflicting_overlay() {
        let mut m = UidMap::default();
        let k = key("10.10.10.1", 5001, "1.1.1.1", 443);
        m.replace_overlay(vec![(k, UidProto::Tcp, 10100, 0)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10100)
        );
        m.replace(vec![(k, UidProto::Tcp, 10200)]);
        assert_eq!(
            m.lookup_flow(UidProto::Tcp, k.0, k.1, k.2, k.3),
            Some(10200)
        );
    }
}
