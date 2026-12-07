package com.namu.dns

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

/**
 * 跟随手机底层网络的 DNS，不把阿里/腾讯/Cloudflare 等第三方解析器写死成默认值。
 *
 * 只从非 VPN 的底层网络读取 LinkProperties.dnsServers；如果系统没有下发 DNS，
 * 返回空值，由配置下发层留空（内核不会改回第三方默认）。
 */
object SystemDns {
    const val FOLLOW = "system"
    // 用毫秒时间作起点：配置里的序号会随快照落盘，纯进程内计数在重启后
    // 会从 0 重来，旧快照的大序号会让新观察被误判成“更旧”。
    private val observationSeq = AtomicLong(System.currentTimeMillis())
    /** 拿不到系统 DNS 时下发不可达的本地地址：宁可 fail-closed，也不回落到第三方。 */
    const val FAIL_CLOSED = "udp://127.0.0.1:9"

    data class Selection(
        val primary: String?,
        val secondary: String?,
        val networkLabel: String,
        /**
         * 实际承接这组系统 DNS 的 Android 网络身份。两台网络的 DNS 地址可能
         * 同为 192.168.1.1，只按地址做缓存作用域会把旧网络答案带到新网络。
         */
        val networkKey: String = "",
        /** 每次读取系统 DNS 的单调观察序号；配置与回调用它判断谁更新。 */
        val observationSeq: Long = 0L,
    ) {
        val available: Boolean get() = primary != null
        val primaryUpstream: String? get() = primary?.let(::udp)
        val secondaryUpstream: String? get() = secondary?.let(::udp)
    }

    /** 内核缓存作用域与「已应用」判定共用的签名：网络身份 + DNS 地址。 */
    fun signature(selection: Selection): String =
        "${selection.networkKey}|${selection.primary.orEmpty()},${selection.secondary.orEmpty()}"

    fun isFollow(value: String?): Boolean = value?.trim()?.equals(FOLLOW, true) == true

    /**
     * 混合上游里只要有一项是 system，就必须按「跟随系统 DNS」处理：
     * 网络变化监听、缓存作用域和回滚都要覆盖这一项。旧实现只比较整个字段，
     * `system,223.5.5.5` 会被当成普通自定义列表，切网时漏掉重载。
     */
    fun usesSystem(value: String?): Boolean =
        value?.split(',', '\n')?.any { it.trim().equals(FOLLOW, true) } == true

    /** 手动填写的 DNS 里是否包含局域网解析器（路由器/内网 IP/.local/单标签主机名）。 */
    fun usesLanResolver(vararg values: String?): Boolean =
        values.any { raw ->
            raw?.split(',', '\n')?.any { isLanResolver(it) } == true
        }

    internal fun isLanResolver(value: String): Boolean {
        val raw = value.trim()
        if (raw.isEmpty() || raw.equals(FOLLOW, true)) return false
        var host = raw.substringAfter("://", raw).substringBefore('/').substringBefore('?')
        host = if (host.startsWith("[")) {
            host.substringAfter('[').substringBefore(']')
        } else if (host.count { it == ':' } == 1) {
            host.substringBefore(':')
        } else {
            host
        }
        host = host.substringBefore('%').trim().lowercase()
        if (host.isEmpty()) return false
        if (host == "localhost" || host.endsWith(".local")) return true
        if (host.contains(':')) {
            return host == "::1" || host.startsWith("fe80:") ||
                host.startsWith("fc") || host.startsWith("fd")
        }
        val parts = host.split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size == 4 && parts.all { it in 0..255 }) {
            val a = parts[0]
            val b = parts[1]
            return a == 0 || a == 10 || a == 127 ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && b == 168)
        }
        // 单标签主机名通常是路由器/内网解析器；公网域名一定带点。
        return !host.contains('.')
    }

    @Suppress("DEPRECATION")
    fun selection(context: Context, preferredNetwork: android.net.Network? = null): Selection {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val active = cm?.activeNetwork
        val activeCaps = active?.let { cm?.getNetworkCapabilities(it) }
        // 重建时必须以本次确定的底层网络为准：activeNetwork 可能仍是 VPN，
        // 先读到的「系统 DNS」会属于上一张网络。
        val preferred = preferredNetwork?.let { network ->
            val caps = cm?.getNetworkCapabilities(network) ?: return@let null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@let null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@let null
            network
        }
        // VPN 正在运行时 activeNetwork 是 VPN 本身；此时才回退到所有非 VPN 底层网络。
        val networks = if (preferred != null) {
            listOf(preferred)
        } else if (active != null && activeCaps != null &&
            !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) {
            listOf(active)
        } else {
            cm?.allNetworks?.toList().orEmpty()
        }
        val candidates = networks.mapNotNull { network ->
            val caps = cm?.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
            val lp = cm.getLinkProperties(network) ?: return@mapNotNull null
            // IPv6 路由器可以合法下发 fe80::/10 链路本地解析器。旧实现把它们
            // 一并过滤掉，网络只下发这类 DNS 时会被误判成「没有系统 DNS」。
            // 链路本地地址必须带接口作用域（fe80::1%wlan0），查询只能从该接口发出。
            val dns = lp.dnsServers
                .filterNot { it.isLoopbackAddress || it.isAnyLocalAddress }
                .distinctBy { it.hostAddress }
            if (dns.isEmpty()) return@mapNotNull null
            network to (caps to dns)
        }.sortedWith(
            compareByDescending<Pair<android.net.Network, Pair<NetworkCapabilities, List<InetAddress>>>> {
                it.second.first.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            }.thenByDescending {
                when {
                    it.second.first.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 3
                    it.second.first.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
                    it.second.first.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
                    else -> 0
                }
            }
        )?.firstOrNull()

        val seq = observationSeq.incrementAndGet()
        if (candidates == null) return Selection(null, null, "未获取到系统 DNS", observationSeq = seq)
        val caps = candidates.second.first
        val all = candidates.second.second
        val selectedNetwork = candidates.first
        val lp = cm?.getLinkProperties(selectedNetwork)
        val v4 = all.filterIsInstance<Inet4Address>()
        val ordered = v4 + all.filterNot { it is Inet4Address }
        val primary = ordered.getOrNull(0)?.let { upstreamHost(it, lp?.interfaceName) }
        val secondary = ordered.getOrNull(1)?.let { upstreamHost(it, lp?.interfaceName) }
        val label = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi‑Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "移动数据"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "以太网"
            else -> "底层网络"
        }
        // networkHandle 在同一网络存活期内稳定、切网后变化；interfaceName
        // 用来降低重启后 handle 复用的碰撞概率。
        val netKey = "${selectedNetwork.networkHandle}/${lp?.interfaceName.orEmpty()}"
        return Selection(primary, secondary, "$label 系统 DNS", netKey, seq)
    }

    /**
     * 上游 host 文本：链路本地 IPv6 必须带 `%接口`，否则 fe80:: 没有路由域，
     * 发送时会直接 EINVAL/ENETUNREACH。全局 IPv6 与 IPv4 保持原样。
     */
    internal fun upstreamHost(addr: InetAddress, interfaceName: String?): String {
        val raw = addr.hostAddress ?: return ""
        if (addr !is Inet6Address || !addr.isLinkLocalAddress) {
            return raw.substringBefore('%')
        }
        val scope = addr.scopedInterface?.name ?: interfaceName
        val base = raw.substringBefore('%')
        return if (scope.isNullOrBlank()) base else "$base%$scope"
    }

    fun display(value: String?, context: Context? = null): String {
        if (!usesSystem(value)) return value?.ifBlank { "未设置" } ?: "未设置"
        val s = context?.let { selection(it) }
        val label = if (s == null) "系统默认" else if (s.available) "系统默认 · ${s.networkLabel}" else "系统默认（未获取到 DNS）"
        // 混合列表只替换 system 项，其余自定义上游原样显示。
        return value.orEmpty().split(',', '\n').joinToString(",") {
            if (isFollow(it)) label else it.trim()
        }
    }

    private fun udp(host: String): String =
        if (host.contains(':')) "udp://[$host]:53" else "udp://$host:53"
}
