use serde_json::json;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Default)]
pub struct Stats {
    /// D1–D3：per-source 命中、最近命中 ring 与小时历史。
    pub hits: crate::hits::HitStore,
    pub started_at: AtomicI64,
    /// 停止时点（0 = 仍在运行）：停止后 uptime 冻结，不再随墙钟增长。
    pub stopped_at: AtomicI64,
    /// 内核会话号：新会话从新统计基线开始，壳层不能拿上一会话的最终快照差分。
    pub session: AtomicU64,
    /// 当前快照是否来自仍在运行的内核。停止后的最终统计为 false。
    pub running: AtomicBool,
    pub up_bytes: AtomicU64,
    pub down_bytes: AtomicU64,
    pub dns_queries: AtomicU64,
    /// 被内核拒绝的 DoT/DoQ（853）连接数。
    pub dot_blocked: AtomicU64,
    /// CNAME 伪装拦截数（查询名正常、应答链里的目标命中广告规则）。
    pub dns_cname_blocked: AtomicU64,
    /// 后台缓存刷新查出的拦截数：没有客户端，单独计数，不并入 dns_blocked。
    pub dns_refresh_blocked: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub active_conns: AtomicI64,
    pub total_conns: AtomicU64,
    pub tcp_packets: AtomicU64,
    pub filter_rules: AtomicU64,
    /// 分流引擎实际编译后的规则数（含规则集展开与内置 CN 域名）。
    /// 不能再用配置 JSON 的 rules 数组长度代替：规则集直读后那只是引用行。
    pub route_rules: AtomicU64,
    pub filter_skipped: AtomicU64,
    /// 分流规则按来源实际加载条数（sourceId → count），壳层 UI 绑内核真实条数用。
    pub rule_sources: Mutex<std::collections::HashMap<String, u64>>,
    /// DNS 广告规则按文件实际加载条数（path → count）。
    pub ads_sources: Mutex<std::collections::HashMap<String, u64>>,
    pub dns_cached: AtomicU64,
    /// 进入缓存查询路径的次数（不含本地拦截/AAAA 过滤/DoT 阻断），
    /// 用于计算真实缓存命中率，避免被大量本地拦截拉低。
    pub dns_cache_lookups: AtomicU64,
    pub dns_stale: AtomicU64,
    pub dns_negative: AtomicU64,
    pub dns_coalesced: AtomicU64,
    pub dns_rebind: AtomicU64,
    pub dns_fallback: AtomicU64,
    /// 备用查询按原因拆分：主上游失败 / 熔断 / 竞速胜出 / 策略复核。
    pub dns_fallback_fail: AtomicU64,
    pub dns_fallback_breaker: AtomicU64,
    pub dns_fallback_race: AtomicU64,
    pub dns_fallback_review: AtomicU64,
    pub dns_aaaa_blocked: AtomicU64,
    pub dns_ms_sum: AtomicU64,
    pub dns_ms_count: AtomicU64,
    /// ANY 合并后的端到端耗时：不进入上游样本，避免父查询与 A/AAAA 子查询重复计时。
    pub dns_any_ms_sum: AtomicU64,
    pub dns_any_ms_count: AtomicU64,
    /// UDP 截断后转 TCP 的重试次数；必须归当前 Stats，断开重连后不能带上一会话的数。
    pub dns_tcp_retry: AtomicU64,
    /// TCP 首包嗅探：等待样本（微秒，最多 2048 个）及成功/超时计数。
    pub sniff_wait_us: Mutex<VecDeque<u64>>,
    pub sniff_success: AtomicU64,
    pub sniff_timeout: AtomicU64,
    /// ⑦ 嗅探验收：超时且客户端一个字节都没发（server-first 协议被白等）的次数。
    pub sniff_server_first: AtomicU64,
    /// ① UDP/QUIC 嗅探：解析出 Initial SNI 的包数 / 用嗅探域名参与分流的判定数。
    pub udp_sniff_hits: AtomicU64,
    pub udp_sniff_routed: AtomicU64,
    /// 本地拦截/缓存/过滤应答耗时，和上游往返分开统计。
    pub dns_local_ms_sum: AtomicU64,
    pub dns_local_ms_count: AtomicU64,
    /// 连接序号：失败日志用它和并发连接一一对应。
    pub conn_seq: AtomicU64,
    /// DNS 上游耗时分布：<10ms / <50 / <100 / <300 / <1000 / >=1000。
    pub dns_lat_lt10: AtomicU64,
    pub dns_lat_lt50: AtomicU64,
    pub dns_lat_lt100: AtomicU64,
    pub dns_lat_lt300: AtomicU64,
    pub dns_lat_lt1000: AtomicU64,
    pub dns_lat_ge1000: AtomicU64,
    /// MITM：成功解密的连接数 / 拒绝的广告请求 / 改写的响应 / 握手失败放行 / 拒绝的 QUIC。
    pub mitm_conns: AtomicU64,
    pub mitm_rejected: AtomicU64,
    pub mitm_rewritten: AtomicU64,
    pub mitm_failed: AtomicU64,
    pub mitm_quic_blocked: AtomicU64,
    /// 域名命中但 App 不在 MITM 允许范围（或属于跳过列表）而放行的连接数。
    pub mitm_app_skipped: AtomicU64,
    /// 金融保护放行的连接数（整包 UID / 金融域名硬排除 / 混合 App 关键字）。
    pub mitm_finance_skipped: AtomicU64,
    /// MITM 内解析到的请求总数 / 请求与响应两阶段都没有任何规则脚本命中的请求数。
    pub mitm_reqs: AtomicU64,
    pub mitm_no_rule: AtomicU64,
    /// 命中正文规则但按 Content-Type/大小提前直通的响应数。
    pub mitm_body_bypassed: AtomicU64,
    /// 客户端在本地 TLS 握手中途弃连（连接池预热），不计失败、不拉黑域名。
    pub mitm_tls_aborted: AtomicU64,
    /// 响应改写完成前客户端已取消该 h2 stream（RST/弃流），改写无法送达。
    pub mitm_canceled: AtomicU64,
    /// 因域名处于临时放行（fail-open）窗口而跳过 MITM 的次数。
    pub mitm_bypassed: AtomicU64,
    /// h2 连接级处理失败次数（服务端提前断开等，整条连接的请求都会失效）。
    pub mitm_h2_failed: AtomicU64,
    /// 出站拨号/握手：成功、失败、累计耗时；以及连接池命中/复用/淘汰。
    pub outbound_tcp_ok: AtomicU64,
    pub outbound_tcp_fail: AtomicU64,
    pub outbound_tcp_ms: AtomicU64,
    pub outbound_tls_ok: AtomicU64,
    pub outbound_tls_fail: AtomicU64,
    pub outbound_tls_ms: AtomicU64,
    pub mitm_pool_h1_hit: AtomicU64,
    pub mitm_pool_h1_miss: AtomicU64,
    /// miss 归因：该 key 从未建过连接（首连）。
    pub mitm_pool_h1_miss_new: AtomicU64,
    /// miss 归因：池里有连接但全部超过 idle 被淘汰。
    pub mitm_pool_h1_miss_idle: AtomicU64,
    /// miss 归因：key 存在但列表已被并发请求取空。
    pub mitm_pool_h1_miss_busy: AtomicU64,
    pub mitm_pool_h1_reuse: AtomicU64,
    pub mitm_pool_h1_evict: AtomicU64,
    /// 同一条下游 h2 连接复用已有上游的次数。
    pub mitm_pool_h2_local_hit: AtomicU64,
    pub mitm_pool_h2_hit: AtomicU64,
    pub mitm_pool_h2_miss: AtomicU64,
    pub mitm_pool_h2_reuse: AtomicU64,
    pub mitm_pool_h2_evict: AtomicU64,
    pub mitm_pool_h2_evict_idle: AtomicU64,
    /// 叶子证书缓存：命中/未命中、single-flight 等待、等待超时、等待打满、实际签发。
    pub mitm_leaf_hit: AtomicU64,
    pub mitm_leaf_miss: AtomicU64,
    pub mitm_leaf_wait: AtomicU64,
    pub mitm_leaf_wait_timeout: AtomicU64,
    pub mitm_leaf_pending_full: AtomicU64,
    pub mitm_leaf_sign: AtomicU64,
    /// TUN 出口诊断：TxToken 队列满静默丢包 / pending_out 硬上限丢弃 /
    /// 历史 backlog 峰值 / transmit() 因高水位返回 None 的背压次数 /
    /// write(2) 返回 WouldBlock 的次数 / 其他写错误。
    pub tun_tx_drop: AtomicU64,
    pub tun_pending_drop: AtomicU64,
    pub tun_pending_peak: AtomicU64,
    pub tun_tx_backpressure: AtomicU64,
    /// 吞吐时间线：每 500ms 记一次聚合下行速率（KB/s），保留最近 120 拍（约 60s）。
    /// 诊断里按时间顺序输出，用来一眼看出「掉速再恢复」是锯齿状（自己饿死 ACK）
    /// 还是随链路抖动（Wi-Fi/拨号侧），不必再靠单点平均速率猜。
    pub down_rate_hist: Mutex<VecDeque<u64>>,
    /// 上一拍的聚合下行字节，供速率差分使用。
    pub down_rate_prev: AtomicU64,
    pub tun_write_would_block: AtomicU64,
    pub tun_write_error: AtomicU64,
    /// TCP 回收：空闲兜底回收 / 达到并发上限时淘汰最久空闲连接。
    pub tcp_idle_reaped: AtomicU64,
    /// 判别仪表（单位毫秒，不是次数）：条件成立期间累计的时长。
    /// tcpRecvFull = 本地接收缓冲满且 relay 仍有余量积压（H1 实锤：上游有数据但我们收不下）；
    /// tcpSendStalled = 待发队列非空但对端通告窗口为 0（对端不收）。
    /// 主循环 wait 在 1ms/空闲之间切换，按轮计数会失真，所以一律按毫秒累计。
    pub tcp_recv_full: AtomicU64,
    pub tcp_send_stalled: AtomicU64,
    /// 当前占着 512K 大档的 socket 数（并发口径，关闭即释放，新连接可补位）。
    pub big_tier_in_use: AtomicI64,
    /// 存活 smoltcp TCP socket 总数（含 listener/降级档/关闭中），内存归因用。
    pub tcp_sockets: AtomicI64,
    /// QUIC 假活判为黑洞的目标累计数（与丢弃包数 quicFallback 区分）。
    pub quic_blackholed: AtomicU64,
    /// TCP 缓冲预算不足被拒绝的新连接数（水位守卫兜底）。
    pub tcp_buffer_denied: AtomicU64,
    /// 半开小档入场次数：含「超出半开大档预算 32」与「堆积≥128 且真实传输
    /// 占用≥64」两种触发。口径变更后计数上涨是预期（风暴半开被隔离到小档）。
    pub tcp_halfopen_downgrade: AtomicU64,
    /// 大档名额紧张（≥96/128）时快清的陈旧半开数（accept 后 5s 无首包）。
    pub tcp_halfopen_reaped: AtomicU64,
    /// 无进展告警次数（未确认队列不缩短且上行不增长 ≥20s，一个停滞期计一次）。
    pub tcp_unacked_stall: AtomicU64,
    /// 半开连接当前占用的大档名额数（仪表，500ms 刷新；大档全局上限 128）。
    pub tcp_halfopen_big_tier: AtomicU64,
    /// QUIC 假活回落：累计判为黑洞的目标数。
    pub quic_fallback: AtomicU64,
    pub tcp_limit_evicted: AtomicU64,
    /// 主循环处理耗时（select 返回到下一轮 select 前）：last / max，毫秒。
    pub loop_round_ms_last: AtomicU64,
    pub loop_round_ms_max: AtomicU64,
    /// 主循环单轮 CPU 微秒（区别于墙钟：差值大 = 轮内有阻塞等待）。
    pub loop_cpu_us_last: AtomicU64,
    pub loop_cpu_us_max: AtomicU64,
    /// 主循环所在 worker 线程 CPU 占比（每秒采样，含同 worker 其他任务）。
    pub loop_thread_cpu_pct: AtomicU64,
    /// 主循环累计轮数 / 其中「完全空闲」轮数：配合 uptime 可算出后台平均唤醒频率。
    pub loop_rounds: AtomicU64,
    pub loop_rounds_idle: AtomicU64,
    /// 直连拨号熔断：冷却期内被抑制拨号的连接数。
    pub dial_breaker_rejected: AtomicU64,
    /// IP 级熔断：同一地址多端口轮番超时后被整体抑制的拨号数。
    pub dial_breaker_ip_rejected: AtomicU64,
    /// 诊断：120s 窗口内有有效端口失败记账的 IP 数（不是抑制次数）。
    pub dial_breaker_ips_tracked: AtomicI64,
    /// 诊断：当前处于 IP 级冷却中的 IP 数。
    pub dial_breaker_ips_cooling: AtomicI64,
    /// App 归属解析：成功查到 UID 的 TCP 连接数 / 有 UID 规则但查不到归属的连接数。
    /// 后者持续增长通常意味着无 root 或壳层轮询没跟上。
    pub uid_resolved: AtomicU64,
    pub uid_unknown: AtomicU64,
    /// 等待 UID 超过预算仍未解析的次数（按连接/批次计，不是逐包）。
    pub uid_wait_timeout: AtomicU64,
    /// 待查队列满时被淘汰的连接数（优先淘汰已不再等首包的流）。
    pub uid_queue_dropped: AtomicU64,
    /// DNS ANY 本地拆分：拆成 A+AAAA 并行查询并合并应答的次数（不再转发上游）。
    pub dns_any_split: AtomicU64,
    /// DNS 上游无响应（超时/无回包）次数：进熔断与备用判定，不再是统计黑洞。
    pub dns_upstream_fail: AtomicU64,
    /// 上游内核 socket 收/发缓冲观测最大值（getsockopt 采样，看自动调窗天花板）。
    pub upstream_rcvbuf_max: AtomicI64,
    pub upstream_sndbuf_max: AtomicI64,
    /// per-socket BBR：设置成功 / 回退 cubic 的次数；探测结果 0=未探测/1=支持/2=不支持。
    pub tcp_bbr_ok: AtomicU64,
    pub tcp_bbr_fail: AtomicU64,
    pub tcp_bbr_support: AtomicU64,
    /// 本次运行 TUN 实际 MTU（壳 setMtu 与内核 iface 取同一配置值）。
    pub tun_mtu: AtomicI64,
    /// 动态 UDP 目标表：普通+DNS 合计数、预分配缓冲容量（字节，物理页懒提交）。
    pub udp_targets: AtomicU64,
    pub udp_target_buf_bytes: AtomicU64,
    /// 动态 DNS socket 被淘汰/复用后，旧异步回包按 generation 丢弃的次数。
    pub dns_stale_reply: AtomicU64,
    pub dns_overload_dropped: AtomicU64,
}

impl Stats {
    /// 记录一拍聚合下行速率（KB/s）。首拍没有基线直接跳过，避免开机瞬间的
    /// 累计字节被当成「一个 500ms 窗口内的流量」算成假的峰值。
    pub fn push_down_rate(&self, kbs: u64, has_baseline: bool) {
        if !has_baseline {
            return;
        }
        if let Ok(mut g) = self.down_rate_hist.lock() {
            if g.len() >= 120 {
                g.pop_front();
            }
            g.push_back(kbs);
        }
    }

    /// ANY 端到端耗时，仅用于独立的 ANY 指标，不能混进上游平均。
    pub fn record_dns_any_ms(&self, ms: u64) {
        self.dns_any_ms_sum.fetch_add(ms, Ordering::Relaxed);
        self.dns_any_ms_count.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录一次上游往返耗时，用于界面显示平均 DNS 延迟。
    pub fn record_dns_ms(&self, ms: u64) {
        self.dns_ms_sum.fetch_add(ms, Ordering::Relaxed);
        self.dns_ms_count.fetch_add(1, Ordering::Relaxed);
        let bucket = if ms < 10 {
            &self.dns_lat_lt10
        } else if ms < 50 {
            &self.dns_lat_lt50
        } else if ms < 100 {
            &self.dns_lat_lt100
        } else if ms < 300 {
            &self.dns_lat_lt300
        } else if ms < 1000 {
            &self.dns_lat_lt1000
        } else {
            &self.dns_lat_ge1000
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录一次本地路径（拦截/缓存/过滤）的应答耗时。
    pub fn record_local_ms(&self, ms: u64) {
        self.dns_local_ms_sum.fetch_add(ms, Ordering::Relaxed);
        self.dns_local_ms_count.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录一次「备用查询被采用」，并按原因拆分。
    pub fn record_fallback(&self, reason: FallbackReason) {
        self.dns_fallback.fetch_add(1, Ordering::Relaxed);
        match reason {
            FallbackReason::PrimaryFailure => {
                self.dns_fallback_fail.fetch_add(1, Ordering::Relaxed)
            }
            FallbackReason::Breaker => self.dns_fallback_breaker.fetch_add(1, Ordering::Relaxed),
            FallbackReason::Race => self.dns_fallback_race.fetch_add(1, Ordering::Relaxed),
            FallbackReason::Review => self.dns_fallback_review.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn new_conn_id(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn record_sniff(&self, wait_us: u64, success: bool, timed_out: bool) {
        if success {
            self.sniff_success.fetch_add(1, Ordering::Relaxed);
        }
        if timed_out {
            self.sniff_timeout.fetch_add(1, Ordering::Relaxed);
        }
        let mut samples = self.sniff_wait_us.lock().unwrap_or_else(|p| p.into_inner());
        if samples.len() >= 2048 {
            samples.pop_front();
        }
        samples.push_back(wait_us);
    }

    pub fn sniff_wait_p95_ms(&self) -> u64 {
        let mut samples = self
            .sniff_wait_us
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .copied()
            .collect::<Vec<_>>();
        if samples.is_empty() {
            return 0;
        }
        samples.sort_unstable();
        let index = ((samples.len() - 1) * 95) / 100;
        samples[index] / 1000
    }

    pub fn new() -> Self {
        let s = Self::default();
        s.started_at.store(now_ms() as i64, Ordering::Relaxed);
        s
    }
    pub fn to_json(&self) -> String {
        self.to_json_with("", "")
    }
    /// bypass_hosts：当前处于临时放行窗口的域名快照，供诊断直接看到「谁被停了解密」。
    /// bypass_history：最近 1h 被放行过的域名（含次数），窗口结束后仍可回溯。
    pub fn to_json_with(&self, bypass_hosts: &str, bypass_history: &str) -> String {
        self.to_json_full(bypass_hosts, bypass_history, &[])
    }

    /// 第三个参数是「已确认 pin 通道」（`host|ip`），壳层据此跨启动继承，
    /// 让冷启后第一条连接就不再尝试解密。
    pub fn to_json_full(
        &self,
        bypass_hosts: &str,
        bypass_history: &str,
        pinned: &[String],
    ) -> String {
        let start = self.started_at.load(Ordering::Relaxed);
        let stopped = self.stopped_at.load(Ordering::Relaxed);
        let end = if stopped > 0 {
            stopped
        } else {
            now_ms() as i64
        };
        let uptime = (end - start).max(0) as u64;
        let n = self.dns_ms_count.load(Ordering::Relaxed);
        let avg = if n == 0 {
            0
        } else {
            self.dns_ms_sum.load(Ordering::Relaxed) / n
        };
        let any_n = self.dns_any_ms_count.load(Ordering::Relaxed);
        let any_avg = if any_n == 0 {
            0
        } else {
            self.dns_any_ms_sum.load(Ordering::Relaxed) / any_n
        };
        let local_n = self.dns_local_ms_count.load(Ordering::Relaxed);
        let local_avg = if local_n == 0 {
            0
        } else {
            self.dns_local_ms_sum.load(Ordering::Relaxed) / local_n
        };
        let mut v = json!({
            "session": self.session.load(Ordering::Relaxed),
            "running": self.running.load(Ordering::Relaxed),
            "up": self.up_bytes.load(Ordering::Relaxed),
            "down": self.down_bytes.load(Ordering::Relaxed),
            "dnsQueries": self.dns_queries.load(Ordering::Relaxed),
            "dotBlocked": self.dot_blocked.load(Ordering::Relaxed),
            "dnsBlocked": self.dns_blocked.load(Ordering::Relaxed),
            "dnsCnameBlocked": self.dns_cname_blocked.load(Ordering::Relaxed),
            "dnsRefreshBlocked": self.dns_refresh_blocked.load(Ordering::Relaxed),
            "activeConns": self.active_conns.load(Ordering::Relaxed),
            "totalConns": self.total_conns.load(Ordering::Relaxed),
            "filterRules": self.filter_rules.load(Ordering::Relaxed),
            "routeRules": self.route_rules.load(Ordering::Relaxed),
            "filterSkipped": self.filter_skipped.load(Ordering::Relaxed),
            "ruleSources": self.rule_sources.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            "adsSources": self.ads_sources.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            "dnsCached": self.dns_cached.load(Ordering::Relaxed),
            "dnsCacheLookups": self.dns_cache_lookups.load(Ordering::Relaxed),
            "dnsStale": self.dns_stale.load(Ordering::Relaxed),
            "dnsNegative": self.dns_negative.load(Ordering::Relaxed),
            "dnsCoalesced": self.dns_coalesced.load(Ordering::Relaxed),
            "dnsRebind": self.dns_rebind.load(Ordering::Relaxed),
            "dnsFallback": self.dns_fallback.load(Ordering::Relaxed),
            "dnsFallbackFail": self.dns_fallback_fail.load(Ordering::Relaxed),
            "dnsFallbackBreaker": self.dns_fallback_breaker.load(Ordering::Relaxed),
            "dnsFallbackRace": self.dns_fallback_race.load(Ordering::Relaxed),
            "dnsFallbackReview": self.dns_fallback_review.load(Ordering::Relaxed),
            "dnsTcpRetry": self.dns_tcp_retry.load(Ordering::Relaxed),
            "dnsAaaaBlocked": self.dns_aaaa_blocked.load(Ordering::Relaxed),
            "dnsAvgMs": avg,
            "dnsAnyAvgMs": any_avg,
            "dnsLocalAvgMs": local_avg,
            "sniffSuccess": self.sniff_success.load(Ordering::Relaxed),
            "sniffTimeout": self.sniff_timeout.load(Ordering::Relaxed),
            "sniffWaitP95Ms": self.sniff_wait_p95_ms(),
            "sniffServerFirst": self.sniff_server_first.load(Ordering::Relaxed),
            "udpSniffHits": self.udp_sniff_hits.load(Ordering::Relaxed),
            "udpSniffRouted": self.udp_sniff_routed.load(Ordering::Relaxed),
            "dnsLatency": {
                "lt10": self.dns_lat_lt10.load(Ordering::Relaxed),
                "lt50": self.dns_lat_lt50.load(Ordering::Relaxed),
                "lt100": self.dns_lat_lt100.load(Ordering::Relaxed),
                "lt300": self.dns_lat_lt300.load(Ordering::Relaxed),
                "lt1000": self.dns_lat_lt1000.load(Ordering::Relaxed),
                "ge1000": self.dns_lat_ge1000.load(Ordering::Relaxed),
            },
            "mitmConns": self.mitm_conns.load(Ordering::Relaxed),
            "mitmRejected": self.mitm_rejected.load(Ordering::Relaxed),
            "mitmRewritten": self.mitm_rewritten.load(Ordering::Relaxed),
            "mitmFailed": self.mitm_failed.load(Ordering::Relaxed),
            "mitmQuicBlocked": self.mitm_quic_blocked.load(Ordering::Relaxed),
            "mitmAppSkipped": self.mitm_app_skipped.load(Ordering::Relaxed),
            "mitmFinanceSkipped": self.mitm_finance_skipped.load(Ordering::Relaxed),
            "mitmReqs": self.mitm_reqs.load(Ordering::Relaxed),
            "mitmNoRule": self.mitm_no_rule.load(Ordering::Relaxed),
            "mitmBodyBypassed": self.mitm_body_bypassed.load(Ordering::Relaxed),
            "mitmTlsAborted": self.mitm_tls_aborted.load(Ordering::Relaxed),
            "mitmCanceled": self.mitm_canceled.load(Ordering::Relaxed),
            "mitmBypassed": self.mitm_bypassed.load(Ordering::Relaxed),
            "mitmH2Failed": self.mitm_h2_failed.load(Ordering::Relaxed),
            "mitmLeafCacheHit": self.mitm_leaf_hit.load(Ordering::Relaxed),
            "mitmLeafCacheMiss": self.mitm_leaf_miss.load(Ordering::Relaxed),
            "mitmLeafWait": self.mitm_leaf_wait.load(Ordering::Relaxed),
            "mitmLeafWaitTimeout": self.mitm_leaf_wait_timeout.load(Ordering::Relaxed),
            "mitmLeafPendingFull": self.mitm_leaf_pending_full.load(Ordering::Relaxed),
            "mitmLeafSign": self.mitm_leaf_sign.load(Ordering::Relaxed),
            "outboundTcpOk": self.outbound_tcp_ok.load(Ordering::Relaxed),
            "outboundTcpFail": self.outbound_tcp_fail.load(Ordering::Relaxed),
            "outboundTcpMs": self.outbound_tcp_ms.load(Ordering::Relaxed),
            "outboundTlsOk": self.outbound_tls_ok.load(Ordering::Relaxed),
            "outboundTlsFail": self.outbound_tls_fail.load(Ordering::Relaxed),
            "outboundTlsMs": self.outbound_tls_ms.load(Ordering::Relaxed),
            "mitmPoolH1Hit": self.mitm_pool_h1_hit.load(Ordering::Relaxed),
            "mitmPoolH1Miss": self.mitm_pool_h1_miss.load(Ordering::Relaxed),
            "mitmPoolH1MissNew": self.mitm_pool_h1_miss_new.load(Ordering::Relaxed),
            "mitmPoolH1MissIdle": self.mitm_pool_h1_miss_idle.load(Ordering::Relaxed),
            "mitmPoolH1MissBusy": self.mitm_pool_h1_miss_busy.load(Ordering::Relaxed),
            "mitmPoolH1Reuse": self.mitm_pool_h1_reuse.load(Ordering::Relaxed),
            "mitmPoolH1Evict": self.mitm_pool_h1_evict.load(Ordering::Relaxed),
            "mitmPoolH2LocalHit": self.mitm_pool_h2_local_hit.load(Ordering::Relaxed),
            "mitmPoolH2Hit": self.mitm_pool_h2_hit.load(Ordering::Relaxed),
            "mitmPoolH2Miss": self.mitm_pool_h2_miss.load(Ordering::Relaxed),
            "mitmPoolH2Reuse": self.mitm_pool_h2_reuse.load(Ordering::Relaxed),
            "mitmPoolH2Evict": self.mitm_pool_h2_evict.load(Ordering::Relaxed),
            "mitmPoolH2EvictIdle": self.mitm_pool_h2_evict_idle.load(Ordering::Relaxed),
            "tunTxDrop": self.tun_tx_drop.load(Ordering::Relaxed),
            "tunPendingDrop": self.tun_pending_drop.load(Ordering::Relaxed),
            "tunPendingPeak": self.tun_pending_peak.load(Ordering::Relaxed),
            "tunTxBackpressure": self.tun_tx_backpressure.load(Ordering::Relaxed),
            "downKBs": self
                .down_rate_hist
                .lock()
                .map(|g| g.iter().copied().collect::<Vec<u64>>())
                .unwrap_or_default(),
            "tunWriteWouldBlock": self.tun_write_would_block.load(Ordering::Relaxed),
            "tunWriteError": self.tun_write_error.load(Ordering::Relaxed),
            "tcpIdleReaped": self.tcp_idle_reaped.load(Ordering::Relaxed),
            "tcpRecvFull": self.tcp_recv_full.load(Ordering::Relaxed),
            "tcpSendStalled": self.tcp_send_stalled.load(Ordering::Relaxed),
            "tcpBufferDenied": self.tcp_buffer_denied.load(Ordering::Relaxed),
            "tcpHalfOpenDowngrade": self.tcp_halfopen_downgrade.load(Ordering::Relaxed),
            "tcpHalfOpenReaped": self.tcp_halfopen_reaped.load(Ordering::Relaxed),
            "tcpUnackedStall": self.tcp_unacked_stall.load(Ordering::Relaxed),
            "tcpHalfOpenBigTier": self.tcp_halfopen_big_tier.load(Ordering::Relaxed),
            "tcpTopSlow": crate::netstack::top_slow_json(),
            "quicFallback": self.quic_fallback.load(Ordering::Relaxed),
            "quicBlackholed": self.quic_blackholed.load(Ordering::Relaxed),
            "bigTierInUse": self.big_tier_in_use.load(Ordering::Relaxed),
            "tcpSockets": self.tcp_sockets.load(Ordering::Relaxed),
            "tcpLimitEvicted": self.tcp_limit_evicted.load(Ordering::Relaxed),
            "dialBreakerRejected": self.dial_breaker_rejected.load(Ordering::Relaxed),
            "dialBreakerIpRejected": self.dial_breaker_ip_rejected.load(Ordering::Relaxed),
            "dialBreakerIpsTracked": self.dial_breaker_ips_tracked.load(Ordering::Relaxed),
            "dialBreakerIpsCooling": self.dial_breaker_ips_cooling.load(Ordering::Relaxed),
            "uidResolved": self.uid_resolved.load(Ordering::Relaxed),
            "uidUnknown": self.uid_unknown.load(Ordering::Relaxed),
            "uidWaitTimeout": self.uid_wait_timeout.load(Ordering::Relaxed),
            "uidQueueDropped": self.uid_queue_dropped.load(Ordering::Relaxed),
            "dnsAnySplit": self.dns_any_split.load(Ordering::Relaxed),
            "dnsUpstreamFail": self.dns_upstream_fail.load(Ordering::Relaxed),
            "upstreamRcvbufMax": self.upstream_rcvbuf_max.load(Ordering::Relaxed),
            "upstreamSndbufMax": self.upstream_sndbuf_max.load(Ordering::Relaxed),
            "tcpBbrOk": self.tcp_bbr_ok.load(Ordering::Relaxed),
            "tcpBbrFail": self.tcp_bbr_fail.load(Ordering::Relaxed),
            "tcpBbrSupport": self.tcp_bbr_support.load(Ordering::Relaxed),
            "tunMtu": self.tun_mtu.load(Ordering::Relaxed),
            "udpTargets": self.udp_targets.load(Ordering::Relaxed),
            "udpTargetBufKb": self.udp_target_buf_bytes.load(Ordering::Relaxed) / 1024,
            "dnsStaleReply": self.dns_stale_reply.load(Ordering::Relaxed),
            "dnsOverloadDropped": self.dns_overload_dropped.load(Ordering::Relaxed),
            "tunPoolMiss": crate::netstack::pool_misses().0,
            "tunPoolMissRx": crate::netstack::pool_misses().1,
            "tunPoolMissTx": crate::netstack::pool_misses().2,
            "loopRoundMsLast": self.loop_round_ms_last.load(Ordering::Relaxed),
            "loopRoundMsMax": self.loop_round_ms_max.load(Ordering::Relaxed),
            "loopCpuUsLast": self.loop_cpu_us_last.load(Ordering::Relaxed),
            "loopCpuUsMax": self.loop_cpu_us_max.load(Ordering::Relaxed),
            "loopThreadCpuPct": self.loop_thread_cpu_pct.load(Ordering::Relaxed),
            "loopRounds": self.loop_rounds.load(Ordering::Relaxed),
            "loopRoundsIdle": self.loop_rounds_idle.load(Ordering::Relaxed),
            "uptime": uptime,
        });
        v["mitmBypassHosts"] = json!(bypass_hosts);
        v["mitmBypassHistory"] = json!(bypass_history);
        v["mitmPinnedChannels"] = json!(pinned);
        v["mitmHosts"] = crate::mitm::host_stats::HOST_STATS.snapshot_json();
        // 规则驱动 MITM：被收敛剔除的域名（无任何规则可命中，故不解密）。
        v["mitmScopeDropped"] = crate::mitm::rewrite::scope_dropped_count().into();
        v["mitmScopeDroppedHosts"] = json!(crate::mitm::rewrite::scope_dropped_snapshot());
        v.to_string()
    }
}

#[derive(Clone, Copy)]
pub enum FallbackReason {
    PrimaryFailure,
    Breaker,
    Race,
    Review,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
