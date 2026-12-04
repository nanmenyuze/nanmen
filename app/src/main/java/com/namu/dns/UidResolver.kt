package com.namu.dns

/**
 * Android 没有给 VpnService 暴露「这个包属于哪个 App」的接口：
 * TUN 里只能看到五元组，看不到 UID。要按 App 分流，只能拿五元组去
 * 系统 socket 表反查归属者。
 *
 * 两条来源：
 * 1. `/proc/net/{tcp,tcp6,udp,udp6}` 的 `uid` 列。普通应用进程读这些文件
 *    只能看到自己名下的 socket（SELinux 限制），拿不到别的 App，所以必须借
 *    root 读全表；没有 root 时退回「自己名下」的残缺表。
 * 2. `ConnectivityManager.getConnectionOwnerUid()`（API 29 起，项目 minSdk 31）。
 *    活动 VPN 可直接调用，无需 root；它按「协议 + 本地/远端地址」精确查一条，
 *    正好补上第 1 条在无 root 时的缺口。见 [ownerUid]。
 *
 * **TCP 与 UDP 必须分开**：两者的端口空间独立，同一个源端口可能同时属于
 * 两个 App。只读 TCP 表却拿去查 UDP，会让原本合法的 UDP 被别人的归属误拦。
 *
 * 解析格式（列以空白分隔）：
 *   sl  local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
 *    0: 0100007F:1F90 00000000:0000 0A ...                                      1000      0 12345
 * 索引 1 是本地地址、2 是远端地址、7 是 uid。
 * 地址是「4 字节十六进制小端」；IPv6 是 4 个 32 位小端字。
 */
internal object UidResolver {

    /** 一条 socket 归属记录。IP 已还原成标准文本形式。 */
    data class Entry(
        val localIp: String,
        val localPort: Int,
        val remoteIp: String,
        val remotePort: Int,
        val uid: Int,
        /** "tcp" 或 "udp"：内核按协议分索引，不能混用。 */
        val proto: String = "tcp",
    )

    /**
     * 解析 `/proc/net/tcp`（[ipv6] = false）或 `/proc/net/tcp6`（true）的文本。
     * [proto] 标记这张表属于 TCP 还是 UDP——同一份格式，语义完全不同。
     * 纯函数，便于单元测试；不负责读取。
     */
    fun parseProcNet(text: String, ipv6: Boolean, proto: String = "tcp"): List<Entry> {
        val out = ArrayList<Entry>()
        for (line in text.lineSequence()) {
            val t = line.trim()
            // 跳过表头（以 "sl" 开头）与空行。
            if (t.isEmpty() || t.startsWith("sl")) continue
            val f = t.split(WHITESPACE)
            if (f.size < 10) continue
            val local = splitAddrPort(f[1]) ?: continue
            val remote = splitAddrPort(f[2]) ?: continue
            // 无对端的 socket（LISTEN / 未连接）没有归属意义，跳过。
            if (remote.second == 0) continue
            val uid = f[7].toIntOrNull() ?: continue
            val lip = decodeIp(local.first, ipv6) ?: continue
            val rip = decodeIp(remote.first, ipv6) ?: continue
            out.add(Entry(lip, local.second, rip, remote.second, uid, proto))
        }
        return out
    }

    private val WHITESPACE = Regex("\\s+")

    private fun splitAddrPort(s: String): Pair<String, Int>? {
        val i = s.lastIndexOf(':')
        if (i <= 0 || i == s.length - 1) return null
        val port = s.substring(i + 1).toIntOrNull(16) ?: return null
        return s.substring(0, i) to port
    }

    /**
     * proc 表里的地址字段是主机字节序的十六进制：
     * IPv4 为 1 个小端 32 位字（"0100007F" = 127.0.0.1），
     * IPv6 为 4 个连续的小端 32 位字，拼成 16 字节。
     */
    fun decodeIp(hex: String, ipv6: Boolean): String? {
        if (!ipv6) {
            if (hex.length != 8) return null
            val v = hex.toLongOrNull(16) ?: return null
            val b = ByteArray(4)
            for (k in 0..3) b[k] = ((v shr (8 * k)) and 0xFF).toByte()
            return b.joinToString(".") { (it.toInt() and 0xFF).toString() }
        }
        if (hex.length != 32) return null
        val bytes = ByteArray(16)
        for (word in 0..3) {
            val chunk = hex.substring(word * 8, word * 8 + 8)
            val v = chunk.toLongOrNull(16) ?: return null
            for (k in 0..3) bytes[word * 4 + k] = ((v shr (8 * k)) and 0xFF).toByte()
        }
        // 压缩成标准 IPv6 文本（省略全零段，:: 只出现一次）。
        return formatIpv6(bytes)
    }

    private fun formatIpv6(bytes: ByteArray): String {
        val groups = (0 until 8).map { i ->
            ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        // 找最长全零段做 :: 压缩。
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for ((i, g) in groups.withIndex()) {
            if (g == 0) {
                if (curStart < 0) { curStart = i; curLen = 0 }
                curLen++
                if (curLen > bestLen) { bestLen = curLen; bestStart = curStart }
            } else {
                curStart = -1; curLen = 0
            }
        }
        if (bestLen < 2) return groups.joinToString(":") { it.toString(16) }
        val head = groups.take(bestStart).joinToString(":") { it.toString(16) }
        val tail = groups.drop(bestStart + bestLen).joinToString(":") { it.toString(16) }
        return "$head::$tail"
    }

    /**
     * 读一次全表（TCP + UDP、v4 + v6）。返回 null 表示连自己名下的表都读不到，
     * 调用方应把 UID 当作未知而不是当成 0（root 的 UID 是 0，混淆会误杀）。
     *
     * 顺序很关键：**必须先试 root**。普通进程读 `/proc/net/tcp` 虽然能成功，
     * 但 SELinux 只放行自己名下的 socket，拿到的是残缺表——如果先走普通读取，
     * 就会永远「读成功」而永远缺其他 App 的条目，UID 规则在大半场景静默失效。
     * 因此普通读取只作为无 root 时的兜底（至少能覆盖本 App 自己的连接）。
     */
    /** 探到 su 不可用后不再每次轮询都 fork 一次：只在新一轮 VPN 会话开始时重探。 */
    @Volatile
    var suUnavailable: Boolean = false
        private set

    fun resetRootProbe() {
        suUnavailable = false
    }

    fun readAll(): List<Entry>? {
        val root = readAsRoot()
        if (root != null) return root
        val t4 = readAsSelf("/proc/net/tcp") ?: return null
        val t6 = readAsSelf("/proc/net/tcp6") ?: ""
        // UDP 单独一套端口空间：不读它，UDP 的 UID 规则在无 root 时永远未知。
        val u4 = readAsSelf("/proc/net/udp") ?: ""
        val u6 = readAsSelf("/proc/net/udp6") ?: ""
        return parseProcNet(t4, ipv6 = false, proto = "tcp") +
            parseProcNet(t6, ipv6 = true, proto = "tcp") +
            parseProcNet(u4, ipv6 = false, proto = "udp") +
            parseProcNet(u6, ipv6 = true, proto = "udp")
    }

    /** 一次 su 调用读四张表，省掉多次 fork/exec——这张表是秒级轮询的。 */
    private fun readAsRoot(): List<Entry>? {
        if (suUnavailable) return null
        val cmd = "cat /proc/net/tcp; echo $SPLIT; cat /proc/net/tcp6; echo $SPLIT; " +
            "cat /proc/net/udp; echo $SPLIT; cat /proc/net/udp6"
        val r = ProcessRunner.run(listOf("su", "-c", cmd), 3000)
        // 127 = shell 找不到 su；spawnFailed = 连 exec 都没成功。两种都是「这台机器没有 root」，
        // 记下来避免后续每轮都白 fork 一次。
        if (r.spawnFailed || r.exitCode == 127) {
            suUnavailable = true
            return null
        }
        if (r.timedOut || r.exitCode != 0 || r.output.isBlank()) return null
        val parts = r.output.split(SPLIT)
        if (parts.size < 2) return null
        val out = ArrayList<Entry>()
        out += parseProcNet(parts[0], ipv6 = false, proto = "tcp")
        out += parseProcNet(parts[1], ipv6 = true, proto = "tcp")
        if (parts.size >= 4) {
            out += parseProcNet(parts[2], ipv6 = false, proto = "udp")
            out += parseProcNet(parts[3], ipv6 = true, proto = "udp")
        }
        return out
    }

    private fun readAsSelf(path: String): String? = runCatching {
        val f = java.io.File(path)
        if (f.canRead()) f.readText() else null
    }.getOrNull()

    private const val SPLIT = "__NAMU_UID_SPLIT__"

    /**
     * 无 root 时按单条连接反查归属：`ConnectivityManager.getConnectionOwnerUid()`。
     * 只能由活动 VPN 调用，内部走 binder 查 inet_diag，找不到返回 -1。
     *
     * [localIp] 是 TUN 里看到的源地址（VPN 接口地址），与 App socket 真实绑定的
     * 物理网卡地址往往不同。所以先按原样查一次，失败再用通配地址（0.0.0.0 / ::）
     * 配同一端口查一次——端口 + 目标已足以定位，两个都查不到就保持未知。
     */
    fun ownerUid(
        cm: android.net.ConnectivityManager,
        proto: String,
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int,
    ): Int? {
        if (android.os.Build.VERSION.SDK_INT < 29) return null
        if (localPort <= 0 || remotePort <= 0) return null
        val ipProto = if (proto.equals("udp", ignoreCase = true)) {
            android.system.OsConstants.IPPROTO_UDP
        } else {
            android.system.OsConstants.IPPROTO_TCP
        }
        val remote = runCatching {
            java.net.InetSocketAddress(java.net.InetAddress.getByName(remoteIp), remotePort)
        }.getOrNull() ?: return null
        val candidates = ArrayList<java.net.InetSocketAddress>(2)
        runCatching {
            java.net.InetSocketAddress(java.net.InetAddress.getByName(localIp), localPort)
        }.getOrNull()?.let(candidates::add)
        runCatching {
            val any = if (remoteIp.contains(':')) "::" else "0.0.0.0"
            java.net.InetSocketAddress(java.net.InetAddress.getByName(any), localPort)
        }.getOrNull()?.let(candidates::add)
        for (local in candidates) {
            val uid = runCatching { cm.getConnectionOwnerUid(ipProto, local, remote) }
                .getOrDefault(android.os.Process.INVALID_UID)
            if (uid >= 0) return uid
        }
        return null
    }

    /**
     * 序列化成内核认识的紧凑数组（6 项，第 6 项是协议）：
     * `[["10.10.10.1",54321,"1.2.3.4",443,10200,"tcp"], ...]`
     *
     * 不用 org.json：这份表每秒都在生成，手写拼接省掉一次完整对象树分配。
     * 地址都是本模块自己格式化出来的标准文本，不含需要转义的字符。
     */
    fun toJson(entries: List<Entry>): String {
        val sb = StringBuilder(entries.size * 56 + 4)
        sb.append('[')
        for ((i, e) in entries.withIndex()) {
            if (i > 0) sb.append(',')
            sb.append('[')
            sb.append('"').append(e.localIp).append("\",")
            sb.append(e.localPort).append(',')
            sb.append('"').append(e.remoteIp).append("\",")
            sb.append(e.remotePort).append(',')
            sb.append(e.uid).append(',')
            sb.append('"').append(e.proto).append('"')
            sb.append(']')
        }
        sb.append(']')
        return sb.toString()
    }

}
