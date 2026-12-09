package com.namu.dns

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Debug
import com.namu.dns.core.repository.HitSnapshotParser
import com.namu.dns.core.repository.NativeLogSource
import com.namu.dns.ui.formatBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 诊断报告：把比较不同版本需要的上下文打包成一个 txt。
 * 只读统计，不改配置、不清日志。
 */
object Diagnostics {

    /**
     * 分享报告前统一脱敏：只保留协议、主机、端口和上游类型，
     * 路径、查询参数、userinfo 中的令牌/签名一律不导出。
     */
    internal fun redactEndpoint(raw: String?): String {
        if (raw.isNullOrBlank()) return "未设置"
        return raw.split(',', '\n')
            .mapNotNull { part ->
                val s = part.trim()
                if (s.isEmpty()) null else redactOneEndpoint(s)
            }
            .joinToString(", ")
    }

    private fun redactOneEndpoint(raw: String): String {
        if (raw.equals(SystemDns.FOLLOW, true)) return "系统默认"
        val scheme = raw.substringBefore("://", "").lowercase()
        if (scheme.isEmpty()) {
            // 裸地址按内核默认 UDP:53 解释；userinfo（令牌/账号）必须丢弃。
            val bare = raw.substringAfterLast('@')
            return "udp://$bare:53（UDP）"
        }
        val uri = runCatching { URI(raw) }.getOrNull()
        val host = uri?.host?.takeIf { it.isNotBlank() }
            ?: raw.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#')
        if (host.isBlank()) return "$scheme://（无效地址）"
        val defaultPort = when (scheme) {
            "https" -> 443
            "http" -> 80
            "tls", "dot" -> 853
            "udp" -> 53
            else -> -1
        }
        val port = uri?.port?.takeIf { it > 0 } ?: defaultPort
        val kind = when (scheme) {
            "https", "http" -> "DoH"
            "tls", "dot" -> "DoT"
            "udp" -> "UDP"
            else -> scheme.uppercase(Locale.US)
        }
        val shownScheme = if (scheme == "dot") "tls" else scheme
        val hostPort = if (port > 0) "$host:$port" else host
        return "$shownScheme://$hostPort（$kind）"
    }

    /** 规则源等普通 URL：同样只保留协议、主机、端口，不带路径与查询参数。 */
    internal fun redactUrl(raw: String?): String {
        if (raw.isNullOrBlank()) return "（未配置）"
        val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return "（无效地址）"
        val scheme = uri.scheme ?: return "（无效地址）"
        val host = uri.host ?: return "$scheme://（无效地址）"
        val port = uri.port.takeIf { it > 0 }
        return if (port != null) "$scheme://$host:$port" else "$scheme://$host"
    }

    suspend fun export(context: Context): String = withContext(Dispatchers.Default) {
        // JNI 统计、Debug.getMemoryInfo、几百条日志拼接都不能压主线程。
        val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        Actions.exportText(context, "namu_diag_$ts.txt", build(context))
    }

    @Suppress("DEPRECATION")
    fun build(context: Context): String {
        val sb = StringBuilder()
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val container = App.container
        val cfg = container.settings.current()
        val runtime = container.runtime.current()
        val snapshot = container.stats.current().stats
        // 日志轮询在后台已挂起：导出前同步补拉一次，保证报告包含缓冲区里
        // 仍保留的最新日志（更早的被内核环形覆盖，无法补回）。
        runCatching { container.logs.poll() }
        val logs = container.logs.current()
        // DNS 查询日志不能复用页面的增量游标：5 秒合并窗口内的查询还没落盘，
        // 增量读会拿到 0 条。导出单独取「含待合并记录」的只读快照，
        // 页面的游标和合并周期完全不动。
        val dnsLogs = runCatching {
            if (!NativeCore.available) return@runCatching emptyList<DnsLogEntry>()
            // 与日志页导出复用同一个解析入口和同一份只读快照。
            NativeLogSource.dnsSnapshot()
        }.getOrElse { logs.dns }

        sb.appendLine("南门DNS 诊断报告")
        sb.appendLine("生成时间：$now")
        sb.appendLine("应用版本：${BuildConfig.VERSION_NAME} (versionCode ${BuildConfig.VERSION_CODE})")
        sb.appendLine("内核版本：${runCatching { NativeCore.nativeVersion() }.getOrDefault("unknown")}")
        sb.appendLine("包名：${context.packageName}")
        sb.appendLine()

        sb.appendLine("===== 设备 =====")
        sb.appendLine("厂商/型号：${Build.MANUFACTURER} ${Build.MODEL}")
        sb.appendLine("系统：Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
        sb.appendLine("ABI：${Build.SUPPORTED_ABIS.joinToString(", ")}")
        sb.appendLine("设备名：${runCatching { Build.DEVICE }.getOrDefault("")}")
        sb.appendLine()

        sb.appendLine("===== 内核实际状态 =====")
        ApplyCoordinator.kernelStateSummary(context).forEach { sb.appendLine(it) }
        sb.appendLine()
        sb.appendLine("===== 运行状态 =====")
        sb.appendLine(
            when {
                runtime.stopping -> "正在关闭"
                runtime.connected -> "已连接"
                runtime.starting -> "正在连接"
                else -> "未连接"
            },
        )
        sb.appendLine("当前配置：${cfg.mode} / ${cfg.selected?.ifBlank { "未选择节点" } ?: "未选择节点"}")
        sb.appendLine("最近一次启动耗时：${runtime.lastStartupMs} ms（点击连接到内核就绪）")
        runtime.lastStartupTiming?.let { t ->
            val other = (t.totalMs - t.tunMs - t.buildNativeMs - t.nativeStartMs).coerceAtLeast(0L)
            sb.appendLine(
                "启动分段：TUN ${t.tunMs} ms · buildNative ${t.buildNativeMs} ms" +
                    "（含回滚快照）· nativeStart ${t.nativeStartMs} ms · 其他 $other ms" +
                    " · 配置 ${t.configKb} KB",
            )
            if (t.buildDetail.isNotBlank() || t.freezeMs > 0L) {
                sb.appendLine(
                    "buildNative 分项：" + t.buildDetail +
                        (if (t.freezeMs > 0L) " · 回滚快照 ${t.freezeMs} ms" else ""),
                )
            }
        }
        sb.appendLine(
            "规则：分流配置 ${cfg.rules.size} 条，手动拦截 ${cfg.customAds.size} 条；" +
                "内核广告规则 ${snapshot.filterRules} 条（跳过 ${snapshot.filterSkipped} 条）。" +
                "分流规则加载数见上方「内核实际状态」",
        )
        sb.appendLine("模式：${cfg.mode}，final=${cfg.finalPolicy}")
        val routing = if (tunnelSpec(cfg).fullRoute) "接管 DNS 和连接" else "仅接管系统 DNS"
        // 4.2.6：MITM 总开关的真实来源是 GlobalRuleStore.scope.enabled。
        // cfg.mitm.enabled 是方案导入/导出的字段，从不被总开关更新，读它会永远显示 false。
        val mitmScope = GlobalRuleStore.state.scope
        sb.appendLine(
            "隧道路由配置：$routing，MITM=${if (mitmScope.enabled) "on" else "off"}" +
                "（手动解密域名 ${mitmScope.hostnames.size} 个，跳过 ${mitmScope.skipHostnames.size} 个，" +
                "按 App=${mitmScope.appMode}）",
        )
        val upstreamText = if (SystemDns.usesSystem(cfg.dnsUpstream)) {
            SystemDns.display(cfg.dnsUpstream, context)
        } else {
            redactEndpoint(cfg.dnsUpstream)
        }
        val fallbackText = if (SystemDns.usesSystem(cfg.dnsFallback)) {
            SystemDns.display(cfg.dnsFallback, context)
        } else {
            redactEndpoint(cfg.dnsFallback)
        }
        sb.appendLine(
            "DNS：上游 $upstreamText，回落 $fallbackText，查询日志=" + cfg.dnsQueryLog,
        )
        sb.appendLine(
            "过滤：enable=true（3.9.8 起无总闸），mode=${cfg.blockMode}，cnDirect=${cfg.cnDirect}，" +
                "fakeIp=${cfg.fakeIp}",
        )
        sb.appendLine("规则源：${redactUrl(cfg.rulesUrl)}")
        sb.appendLine(
            "自动更新=${cfg.autoUpdateRules}，自动接管私人 DNS=${cfg.autoDisablePrivateDns}，上次更新=" +
                if (cfg.rulesUpdatedAt > 0) {
                    SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(cfg.rulesUpdatedAt))
                } else {
                    "从未"
                },
        )
        // rulesUrl 是已废弃的旧订阅入口；未配置时不要打印「文件不存在」，
        // 否则会被误读成规则集缓存丢失（实际生效的是 ads_files / RULE-SET 直读）。
        if (cfg.rulesUrl.isNotBlank()) {
            runCatching {
                val f = ConfigStore.rulesFile(context, cfg.rulesUrl)
                sb.appendLine(
                    "旧订阅规则文件：${f.name}，${if (f.exists()) formatBytes(f.length()) else "不存在"}，" +
                        "${if (f.exists()) countLines(f) else 0} 行",
                )
            }
        }
        runCatching {
            val f = ConfigStore.moduleBlockFile(context)
            sb.appendLine(
                "模块合并规则：${if (f.exists()) formatBytes(f.length()) else "不存在"}，" +
                    "${if (f.exists()) countLines(f) else 0} 行",
            )
        }
        runCatching {
            val resolver = context.contentResolver
            val mode = android.provider.Settings.Global.getString(resolver, "private_dns_mode")
            val host = android.provider.Settings.Global.getString(resolver, "private_dns_specifier")
            // mode=off 时 specifier 可能还留着上次的域名；这是系统残留快照，不再展示。
            sb.appendLine("系统 Private DNS：${mode ?: "未知"}${if (mode != "off") host?.let { " / $it" }.orEmpty() else ""}")
        }
        sb.appendLine()

        val statsRaw = runCatching {
            if (NativeCore.available) NativeCore.nativeStats() else "{}"
        }.getOrDefault("{}")
        val statsJson = runCatching { JSONObject(statsRaw) }.getOrNull()
        if (statsJson != null) {
            val queries = statsJson.optLong("dnsQueries")
            val cached = statsJson.optLong("dnsCached")
            val cacheLookups = statsJson.optLong("dnsCacheLookups")
            val hitRate = if (cacheLookups > 0) cached * 100.0 / cacheLookups else 0.0
            sb.appendLine("===== 核心统计 =====")
            sb.appendLine("运行时长：${formatUptime(statsJson.optLong("uptime"))}")
            sb.appendLine("DNS 查询：$queries，拦截：${statsJson.optLong("dnsBlocked")}")
            sb.appendLine(
                "缓存命中：$cached / $cacheLookups（${String.format(Locale.US, "%.1f", hitRate)}%，仅统计进入缓存路径的查询），" +
                    "stale：${statsJson.optLong("dnsStale")}，否定缓存：${statsJson.optLong("dnsNegative")}，" +
                    "并发合并：${statsJson.optLong("dnsCoalesced")}",
            )
            sb.appendLine(
                "备用查询：${statsJson.optLong("dnsFallback")}（主上游失败 ${statsJson.optLong("dnsFallbackFail")} / " +
                    "熔断 ${statsJson.optLong("dnsFallbackBreaker")} / 竞速胜出 ${statsJson.optLong("dnsFallbackRace")} / " +
                    "策略复核 ${statsJson.optLong("dnsFallbackReview")}），TCP 重试：${statsJson.optLong("dnsTcpRetry")}，" +
                    "rebind 拦截：${statsJson.optLong("dnsRebind")}，AAAA 拦截：${statsJson.optLong("dnsAaaaBlocked")}",
            )
            sb.appendLine(
                "连接：当前 ${statsJson.optLong("activeConns")} / 累计 ${statsJson.optLong("totalConns")}；" +
                    "上行 ${formatBytes(statsJson.optLong("up"))}，下行 ${formatBytes(statsJson.optLong("down"))}",
            )
            sb.appendLine(
                "上游查询平均耗时：${statsJson.optLong("dnsAvgMs")} ms；" +
                    "ANY 端到端平均：${statsJson.optLong("dnsAnyAvgMs")} ms；" +
                    "本地拦截/缓存平均：${statsJson.optLong("dnsLocalAvgMs")} ms",
            )
            sb.appendLine("DoT/DoQ 拦截：${statsJson.optLong("dotBlocked")} 次")
            sb.appendLine("直连熔断抑制拨号：${statsJson.optLong("dialBreakerRejected")} 次")
            sb.appendLine(
                "IP 级熔断：抑制 ${statsJson.optLong("dialBreakerIpRejected")} 次；" +
                    "${statsJson.optLong("dialBreakerIpsTracked")} 个 IP 有近期端口失败，" +
                    "${statsJson.optLong("dialBreakerIpsCooling")} 个 IP 冷却中",
            )
            sb.appendLine(
                "MITM：连接 ${statsJson.optLong("mitmConns")}，失败 ${statsJson.optLong("mitmFailed")}，" +
                    "改写 ${statsJson.optLong("mitmRewritten")}，请求 ${statsJson.optLong("mitmReqs")}，" +
                    "无规则 ${statsJson.optLong("mitmNoRule")}，h2 失败 ${statsJson.optLong("mitmH2Failed")}，" +
                    "QUIC 迫降 ${statsJson.optLong("mitmQuicBlocked")}",
            )
            val tcpMs = statsJson.optLong("outboundTcpMs")
            val tcpCount = statsJson.optLong("outboundTcpOk") + statsJson.optLong("outboundTcpFail")
            val tlsMs = statsJson.optLong("outboundTlsMs")
            val tlsCount = statsJson.optLong("outboundTlsOk") + statsJson.optLong("outboundTlsFail")
            sb.appendLine(
                "出站拨号：TCP OK ${statsJson.optLong("outboundTcpOk")} / 失败 ${statsJson.optLong("outboundTcpFail")}，" +
                    "平均 ${if (tcpCount > 0) tcpMs / tcpCount else 0} ms；TLS OK ${statsJson.optLong("outboundTlsOk")} / " +
                    "失败 ${statsJson.optLong("outboundTlsFail")}，平均 ${if (tlsCount > 0) tlsMs / tlsCount else 0} ms",
            )
            sb.appendLine(
                "MITM 上游池：h1 命中 ${statsJson.optLong("mitmPoolH1Hit")} / 未命中 ${statsJson.optLong("mitmPoolH1Miss")}，" +
                    "（首连 ${statsJson.optLong("mitmPoolH1MissNew")} / 过期 ${statsJson.optLong("mitmPoolH1MissIdle")} / 并发 ${statsJson.optLong("mitmPoolH1MissBusy")}），" +
                    "放回 ${statsJson.optLong("mitmPoolH1Reuse")} / 淘汰 ${statsJson.optLong("mitmPoolH1Evict")}",
            )
            sb.appendLine(
                "MITM h2 上游池 · 本地复用 ${statsJson.optLong("mitmPoolH2LocalHit")}，" +
                    "跨连接命中 ${statsJson.optLong("mitmPoolH2Hit")} / 未命中 ${statsJson.optLong("mitmPoolH2Miss")}，" +
                    "入池 ${statsJson.optLong("mitmPoolH2Reuse")} / 淘汰 ${statsJson.optLong("mitmPoolH2Evict")}" +
                    "（空闲过期 ${statsJson.optLong("mitmPoolH2EvictIdle")}）",
            )
            sb.appendLine(
                "MITM 证书缓存：命中 ${statsJson.optLong("mitmLeafCacheHit")} / 未命中 ${statsJson.optLong("mitmLeafCacheMiss")}，" +
                    "单飞等待 ${statsJson.optLong("mitmLeafWait")}，等待超时 ${statsJson.optLong("mitmLeafWaitTimeout")}，" +
                    "等待打满 ${statsJson.optLong("mitmLeafPendingFull")}，实际签发 ${statsJson.optLong("mitmLeafSign")}",
            )
            sb.appendLine("金融保护跳过 MITM：${statsJson.optLong("mitmFinanceSkipped")} 次")
            sb.appendLine(
                "MITM 未送达：客户端取消 ${statsJson.optLong("mitmCanceled")}，" +
                    "TLS 弃连 ${statsJson.optLong("mitmTlsAborted")}，" +
                    "临时放行跳过 ${statsJson.optLong("mitmBypassed")}，" +
                    "正文提前直通 ${statsJson.optLong("mitmBodyBypassed")}",
            )
            val bypassHosts = statsJson.optString("mitmBypassHosts")
            if (bypassHosts.isNotEmpty()) {
                sb.appendLine("MITM 临时放行通道（此间完全不解密）：$bypassHosts")
            } else {
                sb.appendLine("MITM 临时放行通道：无（当前无通道处于放行窗口）")
            }
            // 窗口结束后 bypass 表会整条删掉，只靠上面这行会变成空串；历史环补上最近 1h。
            val bypassHistory = statsJson.optString("mitmBypassHistory")
            if (bypassHistory.isNotEmpty()) {
                sb.appendLine("MITM 放行历史（最近 1h，含次数；@ip 表示只放行该通道）：$bypassHistory")
            }
            // 跨启动继承的通道：这些 host@ip 在本次运行里第一条连接就不再解密。
            val pinned = statsJson.optJSONArray("mitmPinnedChannels")
            if (pinned != null && pinned.length() > 0) {
                val list = (0 until pinned.length()).mapNotNull { pinned.optString(it).takeIf(String::isNotBlank) }
                sb.appendLine("MITM 证书绑定通道（冷启继承，始终不解密）：${list.joinToString("、")}")
            }
            val scopeDropped = statsJson.optString("mitmScopeDroppedHosts")
            if (scopeDropped.isNotEmpty()) {
                sb.appendLine("MITM 规则驱动剔除域名（无规则命中，走透明转发）：$scopeDropped")
            }
            sb.appendLine(
                "主循环耗时：上轮 ${statsJson.optLong("loopRoundMsLast")} ms，峰值 ${statsJson.optLong("loopRoundMsMax")} ms；" +
                    "缓冲池未命中 ${statsJson.optLong("tunPoolMiss")} 次（rx ${statsJson.optLong("tunPoolMissRx")} / tx ${statsJson.optLong("tunPoolMissTx")}）",
            )
            sb.appendLine(
                "主循环 CPU：上轮 ${statsJson.optLong("loopCpuUsLast")} µs，峰值 ${statsJson.optLong("loopCpuUsMax")} µs；" +
                    "worker 线程占用 ${statsJson.optLong("loopThreadCpuPct")}%（墙钟远大于 CPU = 轮内阻塞，持续高位 = 算力瓶颈）",
            )
            val rounds = statsJson.optLong("loopRounds")
            val roundsIdle = statsJson.optLong("loopRoundsIdle")
            // uptime 是毫秒；旧代码直接当秒用，14s 运行显示成 0.0 轮/秒。
            val upSec = (statsJson.optLong("uptime").coerceAtLeast(1) / 1000.0)
            sb.appendLine(
                "主循环轮数：累计 $rounds（空闲 $roundsIdle），平均 ${String.format(java.util.Locale.US, "%.1f", rounds.toDouble() / upSec)} 轮/秒；" +
                    "省电档：QUIC 保活 15s，cron 空闲 30s，池回收 15s，无连接兜底 1s",
            )
            sb.appendLine(
                "半开小档入场 ${statsJson.optLong("tcpHalfOpenDowngrade")} 次（超预算32或堆积降档，上涨为预期），" +
                    "半开占大档 ${statsJson.optLong("tcpHalfOpenBigTier")}/32 预算，" +
                    "紧张快清 ${statsJson.optLong("tcpHalfOpenReaped")} 次；" +
                    "疑似重传超时告警 ${statsJson.optLong("tcpUnackedStall")} 次",
            )
            val topSlow = statsJson.optJSONArray("tcpTopSlow")
            if (topSlow != null && topSlow.length() > 0) {
                val parts = mutableListOf<String>()
                for (i in 0 until topSlow.length()) {
                    val o = topSlow.optJSONObject(i) ?: continue
                    parts += "#${o.optLong("id")} 停滞${o.optLong("stallMs") / 1000}s " +
                        "积压${formatBytes(o.optLong("pendingBytes"))} 未确认${formatBytes(o.optLong("unackedBytes"))}"
                }
                if (parts.isNotEmpty()) {
                    sb.appendLine("慢连接 top${parts.size}：${parts.joinToString(" · ")}")
                }
            }
            sb.appendLine(
                "动态 UDP 目标：${statsJson.optLong("udpTargets")} 个（普通+DNS 合计数），" +
                    "预分配缓冲容量 ${formatBytes(statsJson.optLong("udpTargetBufKb") * 1024)}（物理页按实际流量提交）；" +
                    "DNS 旧回包按 generation 丢弃 ${statsJson.optLong("dnsStaleReply")} 次，" +
                    "UDP DNS 并发已满丢弃 ${statsJson.optLong("dnsOverloadDropped")} 次",
            )
            sb.appendLine(
                "TUN 发送：队列表满丢包 ${statsJson.optLong("tunTxDrop")}，backlog 溢出 ${statsJson.optLong("tunPendingDrop")}，" +
                    "背压 ${statsJson.optLong("tunTxBackpressure")}，写阻塞 ${statsJson.optLong("tunWriteWouldBlock")}，" +
                    "写错误 ${statsJson.optLong("tunWriteError")}，backlog 峰值 ${statsJson.optLong("tunPendingPeak")}",
            )
            val tunMtu = statsJson.optLong("tunMtu")
            val bbrOk = statsJson.optLong("tcpBbrOk")
            val bbrFail = statsJson.optLong("tcpBbrFail")
            val bbrSupport = when (statsJson.optLong("tcpBbrSupport")) {
                1L -> "支持"
                2L -> "不支持（已停止逐连接尝试）"
                else -> "未探测"
            }
            sb.appendLine(
                "TUN 实际 MTU：$tunMtu（壳 setMtu 与内核 iface 同值）；" +
                    "上游 socket 增益：SO_RCVBUF 峰值 ${formatBytes(statsJson.optLong("upstreamRcvbufMax"))}，" +
                    "SO_SNDBUF 峰值 ${formatBytes(statsJson.optLong("upstreamSndbufMax"))}",
            )
            sb.appendLine(
                "上游 BBR：本机$bbrSupport，生效 $bbrOk 条，失败 $bbrFail 条" +
                    if (bbrFail > 0) "（不支持时只记一次探测失败，自动回落 cubic，不影响连通）" else "",
            )
            val lat = statsJson.optJSONObject("dnsLatency")
            if (lat != null) {
                sb.appendLine(
                    "DNS 延迟分布：<10ms ${lat.optLong("lt10")}｜10-50ms ${lat.optLong("lt50")}｜" +
                        "50-100ms ${lat.optLong("lt100")}｜100-300ms ${lat.optLong("lt300")}｜" +
                        "300ms-1s ${lat.optLong("lt1000")}｜≥1s ${lat.optLong("ge1000")}",
                )
            }
            sb.appendLine()
            sb.appendLine("原始统计 JSON：")
            sb.appendLine(statsJson.toString(2))
        }

        sb.appendLine()
        sb.appendLine("===== 内存 =====")
        val rt = Runtime.getRuntime()
        val javaUsed = rt.totalMemory() - rt.freeMemory()
        sb.appendLine(
            "Java 堆：已用 ${formatBytes(javaUsed)} / 上限 ${formatBytes(rt.maxMemory())} " +
                "(total ${formatBytes(rt.totalMemory())}, free ${formatBytes(rt.freeMemory())})",
        )
        sb.appendLine("Native 堆已分配：${formatBytes(Debug.getNativeHeapAllocatedSize())}")
        runCatching {
            val nativeTotal = Debug.getNativeHeapSize()
            val nativeAlloc = Debug.getNativeHeapAllocatedSize()
            sb.appendLine(
                "Native 堆总量：${formatBytes(nativeTotal)}（活分配 ${formatBytes(nativeAlloc)}，" +
                    "分配器保留/碎片 ${formatBytes((nativeTotal - nativeAlloc).coerceAtLeast(0))}）",
            )
        }
        if (statsJson != null) {
            val sockets = statsJson.optLong("tcpSockets")
            val bigTier = statsJson.optLong("bigTierInUse")
            val downgraded = (sockets - bigTier).coerceAtLeast(0)
            // 大档 rx512K+tx512K≈1MB；降级档 rx128K+tx512K≈640K。仅估算，定位用。
            val sockBytes = bigTier * 1024 * 1024 + downgraded * 640 * 1024
            sb.appendLine(
                "内存归因（估算）：TCP socket $sockets 个（大档 $bigTier／降级 $downgraded）≈ ${formatBytes(sockBytes)}；" +
                    "改写预算上限 48 MB；规则 ${statsJson.optLong("filterRules")} 条",
            )
        }
        if (Actions.probeFailByReason.isNotEmpty()) {
            sb.appendLine(
                "测速失败分桶 probeFailByReason：" +
                    Actions.probeFailByReason.entries.joinToString("｜") { "${it.key} ${it.value}" },
            )
        }
        runCatching {
            val dbg = Debug.MemoryInfo()
            Debug.getMemoryInfo(dbg)
            sb.appendLine("进程 PSS：${dbg.totalPss} KB")
        }
        runCatching {
            val am = context.getSystemService(ActivityManager::class.java)
            val mi = ActivityManager.MemoryInfo()
            am?.getMemoryInfo(mi)
            if (mi.totalMem > 0) {
                sb.appendLine(
                    "系统内存：可用 ${formatBytes(mi.availMem)} / 总计 ${formatBytes(mi.totalMem)}" +
                        if (mi.lowMemory) "（低内存状态）" else "",
                )
            }
        }
        sb.appendLine()

        sb.appendLine("===== 网络 =====")
        runCatching {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val active = cm?.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            sb.appendLine("活动网络：${caps?.let(::describeCaps) ?: "无"}")
            val underlying = cm?.allNetworks?.mapNotNull { n ->
                val c = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
                describeCaps(c)
            }.orEmpty()
            if (underlying.isNotEmpty()) {
                sb.appendLine("可用底层网络：")
                underlying.forEach { sb.appendLine("  - $it") }
            }
        }
        sb.appendLine()

        sb.appendLine("===== 规则命中 =====")
        appendHits(sb)
        sb.appendLine()

        sb.appendLine("===== 运行日志（最近 ${logs.runtime.size} 条）=====")
        if (logs.runtime.isEmpty()) {
            sb.appendLine("（无）")
        } else {
            val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
            logs.runtime.forEach { e ->
                sb.appendLine("${fmt.format(Date(e.ts))} [${e.level}] ${e.tag}: ${e.msg}")
            }
        }
        sb.appendLine()

        sb.appendLine("===== DNS 查询日志（最近 ${dnsLogs.size} 条）=====")
        if (dnsLogs.isEmpty()) {
            sb.appendLine("（无）")
        } else {
            val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
            dnsLogs.forEach { e ->
                sb.appendLine(
                    "${fmt.format(Date(e.ts))} ${e.domain} ${e.qtype} ${e.action} ${e.detail} " +
                        "x${e.count} ${e.ms}ms" +
                        if (e.maxMs > e.ms) "（最大 ${e.maxMs}ms）" else "",
                )
            }
        }
        return sb.toString()
    }

    /**
     * 命中数据内核早已落盘（内存 200 / 落盘 50，含 ruleId/sourceName/hitsToday 与最近环），
     * 但报告此前只打印统计计数器，用户看到的永远是「命中 0」。这里直接读同一份快照。
     */
    private fun appendHits(sb: StringBuilder) {
        if (!NativeCore.available) {
            sb.appendLine("命中快照：native 库不可用")
            return
        }
        val snap = runCatching { HitSnapshotParser.parse(NativeCore.nativeHits(0)) }.getOrNull()
        if (snap == null) {
            sb.appendLine("命中快照读取失败（JNI 异常）")
            return
        }
        if (!snap.available) {
            sb.appendLine("命中快照不可用（内核未启动，或命中历史被关闭）")
            return
        }
        sb.appendLine(
            "今日命中：${snap.hitsToday} 次；累计命中 ${snap.hitsTotal} 次；归因源 ${snap.sources.size} 个；" +
                "最近环 ${snap.ring.size}/${snap.ringCapacity} 条（落盘 ${snap.ringPersisted}）",
        )
        if (snap.historyError) {
            sb.appendLine("命中历史文件异常：${snap.historyMessage.ifBlank { "文件损坏，已停止写入" }}")
        }
        if (snap.sources.isEmpty()) {
            sb.appendLine("命中来源：无")
        } else {
            sb.appendLine("命中来源（今日 / 累计）：")
            snap.sources.take(20).forEach { s ->
                // 来源是聚合计数，不再附首条规则的 ID；逐条规则见下方最近命中。
                sb.appendLine("  - ${s.sourceName}（${s.sourceType}）今日 ${s.hitsToday} / 累计 ${s.hitsTotal}")
            }
        }
        if (snap.ring.isEmpty()) {
            sb.appendLine("最近命中：无")
            return
        }
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
        sb.appendLine("最近命中（新→旧，最多 20 条）：")
        snap.ring.take(20).forEach { e ->
            val rule = e.ruleId.takeIf { it.isNotBlank() }?.let { "｜规则 $it" }.orEmpty()
            sb.appendLine("  ${fmt.format(Date(e.ts))} ${e.domain} → ${e.action}｜${e.sourceName}$rule")
        }
    }

    private fun describeCaps(c: NetworkCapabilities): String {
        val transports = buildList {
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("Wi-Fi")
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("蜂窝")
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("以太网")
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add("VPN")
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) add("蓝牙")
        }.ifEmpty { listOf("其他") }.joinToString("+")
        val validated = if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) "已验证" else "未验证"
        val metered = if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) "不计费" else "计费"
        return "$transports · $validated · $metered · 下行 ${c.linkDownstreamBandwidthKbps}kbps"
    }

    private fun countLines(file: java.io.File): Int {
        var lines = 0
        file.bufferedReader().use { r ->
            var line = r.readLine()
            while (line != null) {
                if (line.isNotBlank()) lines++
                line = r.readLine()
            }
        }
        return lines
    }

    private fun formatUptime(ms: Long): String {
        val sec = (ms / 1000).coerceAtLeast(0)
        val h = sec / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return if (h > 0) "${h}h ${m}m ${s}s" else "${m}m ${s}s"
    }
}
