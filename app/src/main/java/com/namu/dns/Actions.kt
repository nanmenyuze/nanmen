package com.namu.dns

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import com.namu.dns.core.config.MitmConfig
import com.namu.dns.core.config.ModuleOrder
import com.namu.dns.core.config.ConfigIssueLevel
import com.namu.dns.core.config.ConfigPlugin
import com.namu.dns.core.config.ConfigFormat
import com.namu.dns.core.config.ConfigSourceRegistry
import com.namu.dns.core.config.REMOTE_RULE_SOURCE
import com.namu.dns.ui.applyRouting
import com.namu.dns.core.config.RoutingValidation
import com.namu.dns.core.repository.NodeIdentity
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object Actions {
    /** DNS 拦截条数：内核口径优先，native 不可用时回退 Kotlin 手工计数。 */
    private fun countDnsUsable(text: String): Int {
        val k = KernelRuleCount.usable(text)
        return if (k >= 0) k else RuleContentGuard.dnsUsableCount(text)
    }

    /** 连接层可用条数：用于纯 IP/CIDR 表的整表 REJECT 分流。 */
    private fun countConnectionUsable(text: String, kind: String): Int {
        val domainSet = kind == "DOMAIN-SET"
        val native = KernelRuleCount.route(text, domainSet)
        return if (native >= 0) native else RuleContentGuard.count(text, kind)
    }

    private val settings get() = App.container.settings
    private val runtime get() = App.container.runtime
    private val messages get() = App.container.messages


    /** 把文本导出到「Download/NamuDNS」或应用外部目录，返回用户可见位置。 */
    suspend fun exportText(
        context: android.content.Context,
        fileName: String,
        content: String,
        mimeType: String = "text/plain",
    ): String = exportBytes(context, fileName, content.toByteArray(), mimeType)

    /** 二进制导出统一走公共下载目录；minSdk 31 使用 MediaStore，无需存储权限。 */
    suspend fun exportBytes(
        context: android.content.Context,
        fileName: String,
        bytes: ByteArray,
        mimeType: String = "application/octet-stream",
    ): String =
        withContext(Dispatchers.IO) {
            val resolver = context.contentResolver
            val collection = android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI
            // 先以 pending 状态写入新条目；旧文件在新文件真正写完并发布前绝不动。
            val values = android.content.ContentValues().apply {
                put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, fileName)
                put(android.provider.MediaStore.MediaColumns.MIME_TYPE, mimeType)
                put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH, "Download/NamuDNS")
                put(android.provider.MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(collection, values)
                ?: throw RuntimeException("无法创建导出文件")
            try {
                val out = resolver.openOutputStream(uri)
                    ?: throw RuntimeException("写入导出文件失败")
                out.use { it.write(bytes) }
                val publish = android.content.ContentValues().apply {
                    put(android.provider.MediaStore.MediaColumns.IS_PENDING, 0)
                }
                if (resolver.update(uri, publish, null, null) <= 0) {
                    throw RuntimeException("发布导出文件失败")
                }
            } catch (t: Throwable) {
                // 新条目失败就清掉；旧文件此时仍在，不会出现两份都保不住。
                runCatching { resolver.delete(uri, null, null) }
                throw t
            }
            val newId = runCatching { android.content.ContentUris.parseId(uri) }.getOrNull()
            // 发布成功后再删同名旧条目；删除失败最多留下重复文件，不会丢数据。
            if (newId != null) runCatching { deleteOtherDownloads(context, fileName, newId) }
            // 系统可能因同名冲突给文件改名；尽量改回原文件名并回报实际名称。
            if (downloadDisplayName(context, uri) != fileName) {
                runCatching {
                    resolver.update(
                        uri,
                        android.content.ContentValues().apply {
                            put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, fileName)
                        },
                        null,
                        null,
                    )
                }
            }
            val actual = downloadDisplayName(context, uri) ?: fileName
            "下载/NamuDNS/$actual"
        }

    /** MITM 的 PEM/DER 也落公共下载目录，和模块 zip 使用同一出口径。 */
    suspend fun exportCertificateFiles(
        context: android.content.Context,
        exported: MitmManager.ExportResult,
    ): String = withContext(Dispatchers.IO) {
        runCatching {
            val pem = File(exported.pemPath).readText()
            val der = File(exported.derPath).readBytes()
            val p1 = exportBytes(context, "namu-ca.pem", pem.toByteArray(), "application/x-pem-file")
            val p2 = exportBytes(context, "namu-ca.crt", der, "application/x-x509-ca-cert")
            "$p1；$p2"
        }.getOrDefault("")
    }

    private fun deleteOtherDownloads(context: android.content.Context, fileName: String, keepId: Long) {
        runCatching {
            val collection = android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI
            val projection = arrayOf(android.provider.MediaStore.MediaColumns._ID)
            context.contentResolver.query(
                collection,
                projection,
                "${android.provider.MediaStore.MediaColumns.DISPLAY_NAME}=? AND ${android.provider.MediaStore.MediaColumns._ID}!=?",
                arrayOf(fileName, keepId.toString()),
                null,
            )?.use { c ->
                val idCol = c.getColumnIndexOrThrow(android.provider.MediaStore.MediaColumns._ID)
                while (c.moveToNext()) {
                    val id = c.getLong(idCol)
                    if (id != keepId) {
                        context.contentResolver.delete(
                            android.content.ContentUris.withAppendedId(collection, id),
                            null,
                            null,
                        )
                    }
                }
            }
        }
    }

    private fun downloadDisplayName(context: android.content.Context, uri: android.net.Uri): String? =
        runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(android.provider.MediaStore.MediaColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()

    data class NodeDiagnostic(
        val line: Int,
        val scheme: String,
        val category: String,
        val reason: String,
        /** 已由内核脱敏，可直接展示，不会包含密码/token/uuid。 */
        val raw: String,
    )

    data class ImportResult(
        val nodes: Int,
        val rules: Int,
        val warnings: List<String>,
        val finalPolicy: String?,
        val routing: Boolean,
        val subscriptionInfo: SubscriptionInfo? = null,
        val diagnostics: List<NodeDiagnostic> = emptyList(),
        val diagnosticCounts: Map<String, Int> = emptyMap(),
        val totalLines: Int = nodes,
        val skipped: Int = 0,
        val groups: Int = 0,
        /** Clash rule-providers 的逐项状态（fresh/cached/pending/...）。 */
        val providerStatuses: List<ClashRuleSets.ProviderStatus> = emptyList(),
        /** 收到的原文形态：clash-yaml / base64 / uri-list / json。 */
        val payloadFormat: String = "",
        /** 协议分布摘要，如 `vmess 27 / hysteria2 4`。 */
        val nodeTypes: String = "",
        /** 本次生效的抓取通道：UA 字符串或 `flag=clash`。 */
        val fetchHint: String = "",
        /** 有结构损坏条目但仍提交了可用节点；后台刷新不会接受这种部分结果。 */
        val partial: Boolean = false,
    )

    /** 解析 `subscription-userinfo: upload=...; download=...; total=...; expire=...`。 */
    internal fun parseSubscriptionUserInfo(raw: String?, now: Long = System.currentTimeMillis()): SubscriptionInfo? {
        if (raw.isNullOrBlank()) return null
        val values = raw.split(';')
            .mapNotNull { part ->
                val i = part.indexOf('=')
                if (i <= 0) null else part.substring(0, i).trim().lowercase() to part.substring(i + 1).trim()
            }
            .toMap()
        fun long(key: String): Long = runCatching { values[key]?.toLongOrNull() ?: 0L }.getOrDefault(0L)
        val upload = long("upload")
        val download = long("download")
        val total = long("total")
        val expireRaw = long("expire")
        // 少数服务端返回毫秒；标准值是秒。用阈值兼容两种。
        val expireAt = when {
            expireRaw <= 0 -> 0L
            expireRaw > 10_000_000_000L -> expireRaw
            else -> expireRaw * 1000L
        }
        if (upload == 0L && download == 0L && total == 0L && expireAt == 0L) return null
        return SubscriptionInfo(
            upload = upload,
            download = download,
            total = total,
            expireAt = expireAt,
            updatedAt = now,
        )
    }

    data class FetchResult(val text: String, val headers: Map<String, String>, val status: Int = 200)

    /**
     * 订阅抓取用的 UA。与 Clash Verge / FlClash 一致：用 clash-verge 标识，
     * 面板认得出才给完整 Clash YAML。单条订阅可在来源设置里覆盖。
     */
    internal const val UA_SUBSCRIPTION = "clash-verge/v2.4.2"
    /** 规则/模块等非订阅抓取沿用自身 UA，避免规则源把自己当成 Clash 客户端做特殊处理。 */
    internal const val UA_DEFAULT = "NamuDNS/1.0"

    /** 判定订阅原文形态，用于把「到底收到了什么」写进导入结果，别再靠猜。 */
    internal fun detectPayloadFormat(text: String): String {
        val trimmed = text.trimStart()
        return when {
            trimmed.startsWith("{") -> "json"
            trimmed.lineSequence().take(40).any { it.trim() == "proxies:" } -> "clash-yaml"
            trimmed.contains("://") -> "uri-list"
            else -> "base64"
        }
    }

    /** 协议分布摘要，形如 `vmess 27 / hysteria2 4`；用于导入结果与诊断。 */
    internal fun typeSummary(parseJson: String): String = runCatching {
        val arr = JSONObject(parseJson).optJSONArray("nodes") ?: return@runCatching ""
        val counts = linkedMapOf<String, Int>()
        for (i in 0 until arr.length()) {
            val t = arr.optJSONObject(i)?.optString("type")?.ifBlank { "?" } ?: "?"
            counts[t] = (counts[t] ?: 0) + 1
        }
        counts.entries.sortedByDescending { it.value }.joinToString(" / ") { "${it.key} ${it.value}" }
    }.getOrDefault("")

    suspend fun fetchText(
        url: String,
        maxBytes: Int = 16 * 1024 * 1024,
        headers: Map<String, String> = emptyMap(),
        userAgent: String = UA_DEFAULT,
        strictUtf8: Boolean = false,
    ): String = fetchTextResult(url, maxBytes, headers, userAgent, strictUtf8).text

    suspend fun fetchTextResult(
        url: String,
        maxBytes: Int = 16 * 1024 * 1024,
        headers: Map<String, String> = emptyMap(),
        userAgent: String = UA_DEFAULT,
        strictUtf8: Boolean = false,
    ): FetchResult = withContext(Dispatchers.IO) {
        var current = url.trim()
        var redirects = 0
        while (true) {
            validatePublicRemoteHost(current)
            val conn = URL(current).openConnection() as HttpURLConnection
            conn.connectTimeout = 8000
            conn.readTimeout = 20000
            // 手动处理重定向，确保自定义鉴权 Header 不会被 HttpURLConnection
            // 自动带到另一个域名。
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            // 调用方显式传了 User-Agent 就尊重它（订阅抓取会传 Clash UA）。
            if (headers.keys.none { it.equals("User-Agent", true) }) {
                conn.setRequestProperty("User-Agent", userAgent)
            }
            headers.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) conn.setRequestProperty(k, v)
            }
            try {
                val code = conn.responseCode
                if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                    val responseHeaders = conn.headerFields
                        .filterKeys { it != null }
                        .mapKeys { (key, _) -> key.lowercase() }
                        .mapValues { (_, values) -> values.firstOrNull().orEmpty() }
                    return@withContext FetchResult("", responseHeaders, 304)
                }
                if (code in 300..399) {
                    val location = conn.getHeaderField("Location")
                        ?: throw RuntimeException("HTTP $code 没有 Location")
                    val next = URL(URL(current), location).toString()
                    if (!next.startsWith("http://") && !next.startsWith("https://")) {
                        throw RuntimeException("拒绝跳转到非 HTTP(S) 地址")
                    }
                    // 订阅/规则内容可被中间人篡改节点列表：禁止 HTTPS 降级到明文 HTTP。
                    if (current.startsWith("https://") && next.startsWith("http://")) {
                        throw RuntimeException("拒绝 HTTPS→HTTP 降级跳转")
                    }
                    if (headers.isNotEmpty() && !sameHeaderOrigin(current, next)) {
                        throw RuntimeException("重定向到其他域名，已拒绝携带鉴权头")
                    }
                    redirects++
                    if (redirects > 3) throw RuntimeException("重定向次数过多")
                    current = next
                    continue
                }
                if (code !in 200..299) throw RuntimeException("HTTP $code")
                val declared = conn.contentLengthLong
                if (declared > maxBytes) throw RuntimeException("内容过大（${declared} 字节）")
                val out = ByteArrayOutputStream()
                conn.inputStream.use { input ->
                    val buf = ByteArray(8192)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > maxBytes) {
                            throw RuntimeException("内容超过 ${maxBytes / 1024 / 1024}MB 限制")
                        }
                        out.write(buf, 0, n)
                    }
                }
                val responseHeaders = conn.headerFields
                    .filterKeys { it != null }
                    .mapKeys { (key, _) -> key.lowercase() }
                    .mapValues { (_, values) -> values.firstOrNull().orEmpty() }
                return@withContext FetchResult(
                    text = decodeUtf8(out.toByteArray(), strictUtf8),
                    headers = responseHeaders,
                    status = code,
                )
            } finally {
                conn.disconnect()
            }
        }
        @Suppress("UNREACHABLE_CODE")
        throw RuntimeException("下载失败")
    }

    /** 规则内容必须严格 UTF-8：Java 默认解码会把坏字节替换成 U+FFFD，
     *  坏文件于是能通过「非空/行数」预检，写进缓存后内核只装入 0 条。 */
    internal fun decodeUtf8(bytes: ByteArray, strict: Boolean): String {
        if (!strict) return String(bytes, Charsets.UTF_8)
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw RuntimeException("规则内容不是有效 UTF-8（文件可能已损坏）")
        }
    }

    private fun validatePublicRemoteHost(urlStr: String) {
        val host = runCatching { URL(urlStr).host }.getOrNull()?.trim().orEmpty()
        if (host.isEmpty()) throw RuntimeException("远程地址缺少主机名")
        val lower = host.lowercase()
        // 回环只放行本机测试/本地订阅服务；RFC1918、链路本地、CGNAT、ULA 仍然拒绝。
        if (lower == "localhost" || lower.endsWith(".localhost")) return
        val addrs = runCatching { java.net.InetAddress.getAllByName(host) }.getOrNull() ?: return
        for (addr in addrs) {
            if (addr.isLoopbackAddress) continue
            if (isDisallowedRemoteIp(addr)) {
                throw RuntimeException("禁止访问内网或保留地址: $host")
            }
        }
    }

    private fun isDisallowedRemoteIp(addr: java.net.InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return true
        val b = addr.address
        if (b.size == 4) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            if (b0 == 0 || (b0 == 100 && (b1 and 0xC0) == 64)) return true
        } else if (b.size == 16) {
            val b0 = b[0].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return true
        }
        return false
    }

    private fun sameHeaderOrigin(from: String, to: String): Boolean {
        val a = runCatching { java.net.URI(from) }.getOrNull() ?: return false
        val b = runCatching { java.net.URI(to) }.getOrNull() ?: return false
        // 鉴权头只允许跟随「同源」跳转：协议、主机、有效端口三者都必须一致。
        // 只比 host 会让 https://sub.example.com:8443 或 http://same.host 也带走令牌。
        fun effectivePort(u: java.net.URI): Int = if (u.port > 0) u.port else if (u.scheme == "https") 443 else 80
        return a.scheme.equals(b.scheme, ignoreCase = true) &&
            a.scheme.equals("https", ignoreCase = true) &&
            a.host.equals(b.host, ignoreCase = true) &&
            effectivePort(a) == effectivePort(b)
    }

    private fun validateRules(text: String) {
        if (text.isBlank()) throw RuntimeException("规则内容为空")
        if (text.length > 8 * 1024 * 1024) throw RuntimeException("规则超过 8MB 限制")
        if (text.any { it.code < 0x09 || (it.code in 0x0E..0x1F) }) {
            throw RuntimeException("规则包含异常控制字符")
        }
    }

    /** 解析订阅里的策略组；Clash 的 load-balance 类型与 strategy 必须保留。 */
    internal fun importedProxyGroup(g: JSONObject): ProxyGroup? {
        val name = g.optString("name", "").trim()
        val members = mutableListOf<String>()
        g.optJSONArray("members")?.let { ms ->
            for (j in 0 until ms.length()) {
                ms.optString(j, "").trim().takeIf { it.isNotBlank() }?.let { members.add(it) }
            }
        }
        if (name.isBlank() || members.isEmpty()) return null
        val type = g.optString("type", "select").trim().lowercase().let {
            when (it) {
                "url-test", "urltest" -> "url-test"
                "fallback" -> "fallback"
                "load-balance", "loadbalance", "balance" -> "load-balance"
                else -> "select"
            }
        }
        val lb = g.optString("lb_mode", "")
            .ifBlank { g.optString("lbMode", "") }
            .ifBlank { g.optString("strategy", "") }
            .trim().lowercase()
        val lbMode = when (lb) {
            "consistent-hash", "consistenthash", "ch" -> "consistent-hash"
            // Clash 的 load-balance 默认 strategy 是 round-robin；缺失时不能反选成 hash。
            else -> "round-robin"
        }
        return ProxyGroup(
            name = name,
            type = type,
            members = members,
            testUrl = g.optString("test_url", g.optString("testUrl", "http://www.gstatic.com/generate_204")),
            interval = g.optInt("interval", 600),
            timeout = g.optInt("timeout", 5000),
            tolerance = g.optInt("tolerance", 50),
            failureThreshold = g.optInt("failure_threshold", g.optInt("failureThreshold", 3)),
            recoveryThreshold = g.optInt("recovery_threshold", g.optInt("recoveryThreshold", 2)),
            noNodeAction = g.optString("no_node_action", g.optString("noNodeAction", "global")),
            lbMode = lbMode,
            switchInterval = g.optInt("switch_interval", g.optInt("switchInterval", 30)),
        )
    }

    private val builtInRoutingActions = setOf("direct", "dir", "proxy", "proxies", "block", "reject", "deny")

    internal fun subscriptionGroupAliases(
        groups: List<ProxyGroup>,
        existingNames: Set<String> = emptySet(),
    ): Map<String, String> {
        val names = groups.mapTo(existingNames.toHashSet()) { it.name }
        return buildMap {
            for (group in groups) {
                val needsAlias = group.name.lowercase() in builtInRoutingActions || group.name in existingNames
                if (!needsAlias || containsKey(group.name)) continue
                var alias = "${group.name}（策略组）"
                var suffix = 2
                while (!names.add(alias)) alias = "${group.name}（策略组 $suffix）".also { suffix++ }
                put(group.name, alias)
            }
        }
    }

    internal fun subscriptionRuleTarget(
        action: String,
        groupAliases: Map<String, String>,
        nodeAliases: Map<String, String>,
    ): String {
        if (action.startsWith("node:")) {
            val name = action.removePrefix("node:")
            return nodeAliases[name]?.let { "node:$it" } ?: action
        }
        return groupAliases[action] ?: action
    }

    internal fun nameSubscriptionNodes(nodes: List<NodeInfo>, existingNames: Set<String> = emptySet()): List<NodeInfo> {
        val reserved = nodes.mapTo(existingNames.toHashSet()) { it.name }
        val seen = existingNames.toHashSet()
        val nextSuffix = HashMap<String, Int>()
        return nodes.map { node ->
            if (seen.add(node.name)) {
                node
            } else {
                var suffix = nextSuffix.getOrDefault(node.name, 2)
                var candidate: String
                do {
                    candidate = "${node.name} ($suffix)"
                    suffix++
                } while (!reserved.add(candidate))
                nextSuffix[node.name] = suffix
                node.copy(name = candidate)
            }
        }
    }

    internal fun structuralDiagnostics(diagnostics: List<NodeDiagnostic>): List<NodeDiagnostic> =
        diagnostics.filter { it.category == "invalid" }

    internal fun requireProvidersReady(expansion: ClashRuleSets.Expansion) {
        val pending = expansion.pending.distinctBy { it.name }
        if (pending.isEmpty()) return
        throw IllegalStateException(
            "规则集依赖未就绪，已保留上一版订阅和规则：" +
                pending.joinToString("、") { "${it.name}（${it.message}）" }.take(900),
        )
    }

    suspend fun importSubscription(
        rawInput: String,
        append: Boolean = false,
        refresh: Boolean = false,
        /** 指定来源刷新时传入其 id；普通导入为 null（当前订阅/剪贴板）。 */
        expectedSourceId: String? = null,
        /** 调用方已持有该来源的刷新锁（refreshSubscription 内部使用）。 */
        lockHeld: Boolean = false,
    ): ImportResult = withContext(Dispatchers.IO) {
        val input = rawInput.trim()
        val isUrl = input.startsWith("http://") || input.startsWith("https://")
        if (isUrl && !lockHeld) {
            // 导入框的 URL 导入和手动/后台刷新必须共用同一来源锁，覆盖
            // 下载到提交的全过程；否则先发出的慢请求可能后落库，覆盖新结果。
            val key = expectedSourceId ?: subscriptionSourceId(input)
            return@withContext subscriptionRefreshLocks.computeIfAbsent(key) { Mutex() }.withLock {
                importSubscription(input, append, refresh, expectedSourceId, lockHeld = true)
            }
        }
        val profile = settings.activeConfigName()
        // 下载期间别的来源可能已提交新配置；回滚快照必须在提交锁内取，
        // 不能拿下载前的整份配置回滚，否则会把无关修改一起退掉。
        // 与 FlClash / Clash Verge 一致：一次导入只发一次请求，URL 原样使用，
        // 不自动追加 flag，也不因为「解析出的协议少」而换 UA 重试——那样会把
        // 与 Clash Verge / FlClash 一致：一次请求、URL 原样、单一 UA。
        // 面板返回什么就解析什么，不做多 UA 轮询、不擅自追加 flag 参数。
        val fetched = if (isUrl) fetchTextResult(input, userAgent = UA_SUBSCRIPTION) else null
        var raw = fetched?.text ?: rawInput
        var json = NativeCore.nativeParseSubscription(raw)
        var info = parseSubscriptionUserInfo(fetched?.headers?.get("subscription-userinfo"))
        val payloadFormat = detectPayloadFormat(raw)
        val fetchHint = if (isUrl) UA_SUBSCRIPTION else ""
        val obj = JSONObject(json)
        val nodesArr = obj.optJSONArray("nodes") ?: throw RuntimeException("没有解析到节点")
        val nodes = mutableListOf<NodeInfo>()
        for (i in 0 until nodesArr.length()) {
            nodes.add(NodeInfo.fromJson(nodesArr.getJSONObject(i)))
        }
        // 记录来源分组：订阅取域名，剪贴板内容记为手动导入。
        val groupName = if (rawInput.trim().startsWith("http")) {
            runCatching { java.net.URI(rawInput.trim()).host }.getOrNull()?.ifBlank { "订阅" } ?: "订阅"
        } else {
            "手动导入"
        }
        val source = if (isUrl) subscriptionSourceId(input) else "local://manual"
        // 该来源上一次保存的筛选/重命名只作用于本来源节点，不污染其他订阅与手动节点。
        val sourceRules = settings.current().subscriptionSources.firstOrNull { it.id == source }
        val filteredNodes = SubscriptionNodeRules.filter(
            nodes,
            sourceRules?.nodeFilter.orEmpty(),
        )
        // 先算「被筛掉」再改名：旧实现拿原始名和加前缀后的名字做差集，
        // 只要用户配了重命名，所有原节点都会被当成已删除，单成员策略组被清空、
        // 关联规则改 DIRECT。筛选与改名必须分两步，保持原始名映射。
        val droppedNames = nodes.mapTo(HashSet()) { it.name } - filteredNodes.mapTo(HashSet()) { it.name }
        val userRenamed = SubscriptionNodeRules.rename(
            filteredNodes,
            sourceRules?.nodeRename.orEmpty(),
        )
        val imported = userRenamed.map { it.copy(group = groupName, source = source) }
        val importedCount = imported.size
        val rulesArr = obj.optJSONArray("rules")
        val rules = mutableListOf<RuleItem>()
        if (rulesArr != null) {
            for (i in 0 until rulesArr.length()) {
                rules.add(RuleItem.fromJson(rulesArr.getJSONObject(i)))
            }
        }
        val groups = mutableListOf<ProxyGroup>()
        obj.optJSONArray("proxy_groups")?.let { arr ->
            for (i in 0 until arr.length()) {
                val g = arr.optJSONObject(i) ?: continue
                importedProxyGroup(g)?.let { groups.add(it) }
            }
        }
        val warnings = mutableListOf<String>()
        // 信息行被默认剔除时把名称写进诊断，误杀用户自起的节点名也有处可查。
        val infoDropped = droppedNames.filter { SubscriptionNodeRules.isInfoLine(it) }
        if (infoDropped.isNotEmpty()) {
            warnings += "订阅信息行 ${infoDropped.size} 个已跳过：" + infoDropped.joinToString("、")
        }
        // 筛选排除的节点若仍被策略组/规则引用，会把整次刷新卡在校验错误上；
        // 这里先把成员与 node: 动作改到安全值，并在结果里明确告知。
        val emptiedGroups = mutableSetOf<String>()
        if (droppedNames.isNotEmpty() && groups.isNotEmpty()) {
            groups.replaceAll { g -> g.copy(members = g.members.filterNot { it in droppedNames }) }
            val empty = groups.filter { it.members.isEmpty() }.mapTo(mutableSetOf()) { it.name }
            emptiedGroups.addAll(empty)
            groups.removeAll { it.name in empty }
            warnings += "筛选排除了 ${droppedNames.size} 个节点"
            if (empty.isNotEmpty()) warnings += "策略组 ${empty.joinToString("、")} 因成员被筛掉而移除"
        }
        obj.optJSONArray("warnings")?.let { arr ->
            for (i in 0 until arr.length()) warnings.add(arr.optString(i))
        }
        val diagnostics = mutableListOf<NodeDiagnostic>()
        obj.optJSONArray("diagnostics")?.let { arr ->
            for (i in 0 until arr.length()) {
                val d = arr.optJSONObject(i) ?: continue
                diagnostics.add(
                    NodeDiagnostic(
                        line = d.optInt("line", 0),
                        scheme = d.optString("scheme", "?"),
                        category = d.optString("category", "invalid"),
                        reason = d.optString("reason", "已跳过"),
                        raw = d.optString("raw", ""),
                    )
                )
            }
        }
        val counts = linkedMapOf<String, Int>()
        obj.optJSONObject("diagnostic_counts")?.let { c ->
            listOf("unknown_scheme", "unsupported_protocol", "unsupported_param", "invalid").forEach { k ->
                val n = c.optInt(k, 0)
                if (n > 0) counts[k] = n
            }
        }
        val totalLines = obj.optInt("total_lines", nodes.size + diagnostics.size)
        val routing = obj.optBoolean("routing", false)
        val finalPolicy = if (obj.isNull("final")) null else obj.optString("final").ifBlank { null }
        if (nodes.isEmpty()) {
            if (diagnostics.isEmpty()) throw RuntimeException("没有解析到节点")
            // 全部条目都被跳过时也返回诊断，UI 能显示逐项原因；不触碰现有节点。
            return@withContext ImportResult(
                nodes = 0,
                rules = 0,
                warnings = warnings,
                finalPolicy = null,
                routing = false,
                subscriptionInfo = info,
                diagnostics = diagnostics,
                diagnosticCounts = counts,
                totalLines = totalLines,
                skipped = obj.optInt("unsupported", diagnostics.size),
                payloadFormat = payloadFormat,
                nodeTypes = typeSummary(json),
                fetchHint = fetchHint,
            )
        }
        val structural = structuralDiagnostics(diagnostics)
        if (structural.isNotEmpty() && refresh) {
            throw IllegalStateException(
                "订阅包含 ${structural.size} 条结构损坏节点，后台刷新已保留上一版：" +
                    structural.take(3).joinToString("；") { "第${it.line}行 ${it.reason}" }.take(900),
            )
        }
        // Clash rule-providers：内核已把声明和 RULE-SET 引用带回来，这里下载/命中缓存后展开。
        val groupNames = groups.mapTo(HashSet()) { it.name }
        // 内核的 groups 是"声明过的组名"，包含成员只有 DIRECT/REJECT/空而被内核跳过的组；
        // 一致性校验只针对内核真正保留的组（proxy_groups），否则一个只写了 DIRECT 的组
        // 会把整次导入判成"组丢了"直接中止。被筛掉成员的组是壳层自己移除的，同样豁免。
        val kernelGroups = mutableSetOf<String>()
        obj.optJSONArray("proxy_groups")?.let { arr ->
            for (i in 0 until arr.length()) {
                val name = arr.optJSONObject(i)?.optString("name")?.trim()
                if (!name.isNullOrEmpty()) kernelGroups.add(name)
            }
        }
        val skipped = (kernelGroups - groupNames) - emptiedGroups
        require(skipped.isEmpty()) {
            "策略组没有有效成员，已保留原配置：${skipped.joinToString("、").take(600)}"
        }
        warnings.firstOrNull { it.startsWith("重复策略组名 ") }?.let {
            throw IllegalArgumentException("订阅包含同名策略组，已保留原配置：${it.take(600)}")
        }
        val providers = ClashRuleSets.parseProviderDefs(obj.optJSONArray("rule_providers"))
        val expansion = if (rules.any { it.type == "RULE-SET" || it.type == "DOMAIN-SET" }) {
            ClashRuleSets.expand(
                rules = rules,
                defs = providers,
                cache = ClashRuleSets.FileCache(App.context),
            ) { url, headers ->
                fetchTextResult(url, maxBytes = 8 * 1024 * 1024, headers = headers)
            }
        } else {
            ClashRuleSets.Expansion(rules, emptyList(), emptyList())
        }
        // 依赖没拿到（换址、断网、无缓存）时不能拿空展开覆盖上一版规则。
        requireProvidersReady(expansion)
        // 无 RULE-SET / DOMAIN-SET 时 ClashRuleSets 会把原列表原样返回。
        // 不能直接 rules.clear() 再 addAll(expansion.rules)：两者可能是同一个对象，
        // 会先把普通规则清空，再往空列表里加空列表。
        val expandedRules = ArrayList(expansion.rules)
        rules.clear()
        rules.addAll(expandedRules)
        if (droppedNames.isNotEmpty() || emptiedGroups.isNotEmpty()) {
            var rewritten = 0
            rules.forEachIndexed { index, rule ->
                val target = rule.action.trim()
                val nodeName = target.removePrefix("node:").trim()
                val dead = (target.startsWith("node:") && nodeName in droppedNames) ||
                    (!target.startsWith("node:") && target in emptiedGroups)
                if (dead) {
                    rules[index] = rule.copy(action = "direct")
                    rewritten++
                }
            }
            if (rewritten > 0) warnings += "$rewritten 条规则引用了被筛掉的节点/空组，已改为 DIRECT"
        }
        warnings.addAll(expansion.warnings)
        // GEOIP 已内置国家/ASN 段表（IPv4）；只提示值写错的规则，避免静默落空。
        val badGeo = rules.count {
            it.type.equals("GEOIP", true) &&
                !Regex("^(?:[A-Za-z0-9]{2}|AS\\d{1,10})$").matches(it.value.trim())
        }
        if (badGeo > 0) {
            warnings += "GEOIP：$badGeo 条值非法（应为两位国家码或 AS+数字），不会命中"
        }

        // 筛选后一个都不剩时绝不能提交：nodesRetainedOnRefresh 会先删掉该来源旧节点，
        // 随后没有新节点落库，等于用空结果覆盖上一份可用订阅。
        if ((refresh || isUrl) && importedCount == 0) {
            throw IllegalStateException(
                "筛选后没有可用节点，已保留上一版配置；请检查来源的节点筛选规则",
            )
        }
        var committed: AppConfig? = null
        var commitBase: AppConfig? = null
        withContext(Dispatchers.Main) {
            committed = settings.update { current ->
                commitBase = current
                if (settings.activeConfigName() != profile) {
                    throw IllegalStateException("配置已切换，请重新导入订阅")
                }
                if (refresh && expectedSourceId == null && current.subscription.trim() != input) {
                    throw IllegalStateException("订阅地址已变更，请重新刷新")
                }
                if (refresh && expectedSourceId != null &&
                    current.subscriptionSources.none { it.id == expectedSourceId && it.url == input }
                ) {
                    throw IllegalStateException("订阅来源已被移除，请重新导入")
                }
                val kept = when {
                    refresh || isUrl -> nodesRetainedOnRefresh(current.nodes, source)
                    append -> current.nodes
                    else -> emptyList()
                }
                val keptClean = dropSidDuplicates(kept)
                val retained = nameSubscriptionNodes(keptClean)
                // 同一条线路（SID 相同）已经存在时不再追加副本：以前「追加」导入留下的
                // `X (2)`、`X (3)` 就是这样叠出来的。刷新时也顺带把历史副本并回一条。
                val retainedSids = retained.mapTo(HashSet()) { NodeIdentity.sid(it) }
                val incoming = dropSidDuplicates(imported)
                    .filterNot { NodeIdentity.sid(it) in retainedSids }
                val renamed = nameSubscriptionNodes(incoming, retained.mapTo(HashSet()) { it.name })
                val merged = assembledNodes(retained, renamed)
                // 订阅里的策略组/规则/FINAL 仍引用原始节点名；必须映射到这次真正
                // 落库的名字（用户重命名 + 自动 (2) 后缀 + 去重保留下来的那条）。
                // 旧实现把已改名的 imported 和 renamed 对齐，原始名根本不在键里。
                val memberNames = SubscriptionNodeRules.aliasesAfterMerge(filteredNodes, merged)
                val replaceRouting = isUrl || routing
                val routingMerged = mergeSubscriptionRouting(
                    current, source, memberNames, groups, rules, finalPolicy,
                    replaceRouting = replaceRouting,
                )
                // 策略组校验接在写入之前：空组、循环引用、失效成员、规则/FINAL 指向
                // 已删除的组都会让本次刷新失败，DataStore/磁盘/运行内核继续用上一版。
                if (replaceRouting) {
                    val issues = RoutingValidation.validate(
                        groups = routingMerged.proxyGroups,
                        nodeNames = merged.map { it.name },
                        rules = routingMerged.rules,
                        finalPolicy = routingMerged.finalPolicy,
                        finalPolicySource = routingMerged.finalPolicySource,
                        selections = routingMerged.groupSelections,
                    )
                    if (issues.any { it.level == ConfigIssueLevel.ERROR }) {
                        throw IllegalStateException(
                            "订阅路由校验未通过，已保留上一版可用配置：\n" +
                                RoutingValidation.errorText(issues).take(1200),
                        )
                    }
                }
                val currentSourceId = current.subscription.trim()
                    .takeIf { it.startsWith("http://") || it.startsWith("https://") }
                    ?.let { subscriptionSourceId(it) }
                val becomesActive = isUrl && (
                    expectedSourceId == null || current.subscription.isBlank() || currentSourceId == source
                )
                val now = System.currentTimeMillis()
                // 复制当前来源，只更新下载状态与计数：筛选/重命名字段若被重建为空值，
                // 下一次自动刷新会把筛掉的节点带回来、重命名也会失效。
                val prevSource = current.subscriptionSources.firstOrNull { it.id == source }
                val sourceMeta = if (isUrl) {
                    (prevSource ?: SubscriptionSource(id = source, url = input)).copy(
                        url = input,
                        name = groupName,
                        enabled = prevSource?.enabled ?: true,
                        lastAttemptAt = now,
                        lastSuccessAt = now,
                        lastError = "",
                        nodeCount = importedCount,
                        stale = false,
                        payloadFormat = payloadFormat,
                        nodeTypes = typeSummary(json),
                        fetchHint = fetchHint,
                    )
                } else null
                routingMerged.copy(
                    nodes = merged,
                    selected = current.selected?.takeIf { selected -> merged.any { it.name == selected } }
                        ?: merged.firstOrNull()?.name,
                    subscription = if (becomesActive) input else current.subscription,
                    subscriptionInfo = if (becomesActive) {
                        if (input != current.subscription) info else info ?: current.subscriptionInfo
                    } else {
                        current.subscriptionInfo
                    },
                    subscriptionSources = if (sourceMeta == null) {
                        current.subscriptionSources
                    } else {
                        current.subscriptionSources.filterNot { it.id == source } + sourceMeta
                    },
                )
            }
        }
        // 节点/策略同一次 nodes.json 提交；再等 DataStore 与活动 .conf 镜像
        // 真正落盘。任一步失败都回滚内存并保留上一版，不请求内核应用。
        try {
            settings.flush()
        } catch (t: Throwable) {
            val applied = committed
            val base = commitBase
            if (applied != null && base != null && settings.current() == applied) {
                withContext(Dispatchers.Main) { settings.set(base) }
                runCatching { settings.flush() }
            }
            throw t
        }
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "订阅更新")
        ImportResult(
            nodes = importedCount,
            rules = rules.size,
            warnings = warnings,
            finalPolicy = finalPolicy,
            routing = routing,
            subscriptionInfo = info,
            diagnostics = diagnostics,
            diagnosticCounts = counts,
            totalLines = totalLines,
            skipped = obj.optInt("unsupported", diagnostics.size),
            groups = groups.size,
            providerStatuses = expansion.statuses,
            payloadFormat = payloadFormat,
            nodeTypes = typeSummary(json),
            fetchHint = fetchHint,
            partial = structural.isNotEmpty(),
        )
    }

    internal fun mergeSubscriptionRouting(
        current: AppConfig,
        source: String,
        nodeAliases: Map<String, String>,
        groups: List<ProxyGroup>,
        rules: List<RuleItem>,
        finalPolicy: String?,
        replaceRouting: Boolean,
    ): AppConfig {
        if (!replaceRouting) return current
        val keptGroups = current.proxyGroups.filterNot { it.subscriptionSource == source }
        val groupAliases = subscriptionGroupAliases(groups, keptGroups.mapTo(HashSet()) { it.name })
        val mergedGroups = keptGroups + groups.map { group ->
            group.copy(
                name = groupAliases[group.name] ?: group.name,
                members = group.members.map { groupAliases[it] ?: nodeAliases[it] ?: it },
                subscriptionSource = source,
            )
        }
        val mergedRules = current.rules.filterNot { it.subscriptionSource == source } + rules.map { rule ->
            rule.copy(
                action = subscriptionRuleTarget(rule.action, groupAliases, nodeAliases),
                subscriptionSource = source,
            )
        }
        val replacesFinal = current.finalPolicySource == source
        // 只迁移本次订阅拥有的组。手动组/其他订阅组里的同名 A 不能被本订阅的
        // A→B 别名改写，否则用户手动选中的出口会被另一份订阅悄悄换掉。
        val ownedGroups = current.proxyGroups.filter { it.subscriptionSource == source }
        val ownedGroupNames = ownedGroups.mapTo(HashSet()) { it.name }
        val oldGroupToNew = ownedGroups.associate { it.name to (groupAliases[it.name] ?: it.name) }
        val mappedSelections = buildMap {
            current.groupSelections.forEach { (group, member) ->
                if (group in ownedGroupNames) {
                    val newGroup = oldGroupToNew[group] ?: group
                    put(newGroup, nodeAliases[member] ?: member)
                } else {
                    put(group, member)
                }
            }
        }
        return current.copy(
            proxyGroups = mergedGroups,
            rules = mergedRules,
            finalPolicy = finalPolicy?.let { subscriptionRuleTarget(it, groupAliases, nodeAliases) }
                ?: if (replacesFinal) AppConfig().finalPolicy else current.finalPolicy,
            finalPolicySource = when {
                finalPolicy != null -> source
                replacesFinal -> ""
                else -> current.finalPolicySource
            },
            groupSelections = mappedSelections.filter { (group, member) ->
                mergedGroups.any { it.name == group && member in it.members }
            },
        )
    }

    /** 我们自动加的 `X (2)` 后缀；用户自己起的名字里带括号不会被当成副本。 */
    internal fun isAutoSuffixName(name: String): Boolean =
        Regex(""" \(\d+\)$""").containsMatchIn(name.trim())

    /**
     * 同一个来源里 SID 相同的节点只留一条，优先留没有自动后缀的那条。
     * 历史多次「追加」导入留下的 `X (2)` 副本靠它收敛。
     */
    internal fun dropSidDuplicates(nodes: List<NodeInfo>): List<NodeInfo> {
        val chosen = HashMap<Pair<String, String>, Int>()
        val drop = BooleanArray(nodes.size)
        nodes.forEachIndexed { index, node ->
            val key = node.source to NodeIdentity.sid(node)
            val prev = chosen[key]
            when {
                prev == null -> chosen[key] = index
                // 已有代表是自动后缀、当前这条是原名：换成当前这条。
                isAutoSuffixName(nodes[prev].name) && !isAutoSuffixName(node.name) -> {
                    drop[prev] = true
                    chosen[key] = index
                }
                else -> drop[index] = true
            }
        }
        return nodes.filterIndexed { index, _ -> !drop[index] }
    }

    /** 合并两段节点：同 SID 的以新导入的为准（旧副本丢弃），顺序保持旧在前、新在后。 */
    internal fun assembledNodes(retained: List<NodeInfo>, incoming: List<NodeInfo>): List<NodeInfo> {
        val incomingSids = incoming.mapTo(HashSet()) { NodeIdentity.sid(it) }
        val keptOld = retained.filterNot { NodeIdentity.sid(it) in incomingSids }
        return keptOld + incoming
    }

    internal fun nodesRetainedOnRefresh(nodes: List<NodeInfo>, source: String): List<NodeInfo> =
        nodes.filterNot { it.source == source }

    /**
     * 按来源刷新；sourceId 为空时刷新「当前订阅」。
     * 失败只更新该来源的失败状态，节点/规则/策略组保持上一份可用数据。
     */
    suspend fun refreshSubscription(sourceId: String? = null): ImportResult = withContext(Dispatchers.IO) {
        val profile = settings.activeConfigName()
        val current = settings.current()
        val meta = sourceId?.let { id -> subscriptionSourceRows(current).firstOrNull { it.id == id } }
        if (sourceId != null && meta == null) throw RuntimeException("订阅来源已移除")
        val url = meta?.url?.trim().orEmpty().ifBlank { current.subscription.trim() }
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw RuntimeException("当前配置没有订阅链接")
        }
        val expectedId = meta?.id?.takeIf { id -> current.subscriptionSources.any { it.id == id } }
        // 手动刷新和后台 Worker 都走这里：同一来源必须串行，否则先发出的慢请求
        // 可能在第二笔提交之后才回来，用旧正文覆盖刚刷新的结果。按来源加锁，
        // 不同来源仍可并发；锁内重新读取设置，后面的请求拿到的是最新配置。
        val lockKey = expectedId ?: sourceId ?: subscriptionSourceId(url)
        return@withContext subscriptionRefreshLocks
            .computeIfAbsent(lockKey) { Mutex() }
            .withLock {
                try {
                    val result = importSubscription(
                        url,
                        refresh = true,
                        expectedSourceId = expectedId,
                        lockHeld = true,
                    )
                    if (result.nodes == 0 && settings.activeConfigName() == profile) {
                        recordSourceFailure(meta?.id ?: subscriptionSourceId(url), subscriptionRefreshMessage(result))
                    }
                    result
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    if (settings.activeConfigName() == profile) {
                        recordSourceFailure(meta?.id ?: subscriptionSourceId(url), e.message ?: "刷新失败")
                    }
                    throw e
                }
            }
    }

    private fun recordSourceFailure(sourceId: String, reason: String) {
        settings.update { current ->
            val now = System.currentTimeMillis()
            val currentUrl = current.subscription.trim()
            val existing = current.subscriptionSources
            val meta = existing.firstOrNull { it.id == sourceId }
            val next = if (meta == null && currentUrl.isNotBlank() && subscriptionSourceId(currentUrl) == sourceId) {
                // 旧数据没有来源元数据：失败也要在「订阅来源」里留下状态，而不是静默失败。
                existing + SubscriptionSource(
                    id = sourceId,
                    url = currentUrl,
                    name = runCatching { java.net.URI(currentUrl).host }.getOrNull().orEmpty(),
                    lastAttemptAt = now,
                    lastError = reason.take(300),
                    stale = current.nodes.any { it.source == sourceId },
                )
            } else if (meta != null) {
                existing.map { source ->
                    if (source.id != sourceId) source else source.copy(
                        lastAttemptAt = now,
                        lastError = reason.take(300),
                        // 有节点/规则留在设备上就是「仍在使用上一份」；没有数据才算彻底失败。
                        stale = current.nodes.any { it.source == sourceId } ||
                            current.rules.any { it.subscriptionSource == sourceId } ||
                            current.proxyGroups.any { it.subscriptionSource == sourceId },
                    )
                }
            } else existing
            current.copy(subscriptionSources = next)
        }
    }

    data class SourceRefreshOutcome(
        val sourceId: String,
        val name: String,
        val ok: Boolean,
        val message: String,
        val nodes: Int = 0,
        /** 只有超时/断网/5xx 等可恢复失败才允许 WorkManager 退避重试。 */
        val retryable: Boolean = false,
    )

    /** 区分临时网络故障与“订阅内容本身不合法”，后者反复退避重试也不会变好。 */
    internal fun subscriptionFailureRetryable(t: Throwable?, message: String): Boolean {
        if (t is java.net.SocketTimeoutException ||
            t is java.net.UnknownHostException ||
            t is java.net.ConnectException ||
            t is java.io.InterruptedIOException
        ) return true
        val text = message.lowercase()
        val code = Regex("""\b(?:http\s*)?([45]\d{2})\b""").find(text)
            ?.groupValues?.getOrNull(1)?.toIntOrNull()
        if (code != null) {
            return code == 408 || code == 425 || code == 429 || code >= 500
        }
        return listOf(
            "timeout", "timed out", "超时", "连接失败", "connection refused",
            "unable to resolve host", "network is unreachable",
            "temporarily unavailable", "econnreset", "unexpected eof",
        ).any { text.contains(it) }
    }

    /** 后台任务/「全部刷新」入口：逐条来源刷新，单个失败不影响其他来源。 */
    suspend fun refreshAllSubscriptions(): List<SourceRefreshOutcome> = withContext(Dispatchers.IO) {
        val profile = settings.activeConfigName()
        val sources = subscriptionSourceRows().filter { it.enabled && it.url.isNotBlank() }
        sources.map { source ->
            try {
                check(settings.activeConfigName() == profile) { "配置已切换" }
                val result = refreshSubscription(source.id)
                val message = subscriptionRefreshMessage(result)
                val ok = result.nodes > 0
                SourceRefreshOutcome(
                    source.id,
                    source.displayName,
                    ok,
                    message,
                    result.nodes,
                    retryable = !ok && subscriptionFailureRetryable(null, message),
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val message = e.message ?: "刷新失败"
                SourceRefreshOutcome(
                    source.id,
                    source.displayName,
                    false,
                    message,
                    retryable = subscriptionFailureRetryable(e, message),
                )
            }
        }
    }

    fun setSubscriptionSourceEnabled(sourceId: String, enabled: Boolean) {
        settings.update { current ->
            current.copy(
                subscriptionSources = subscriptionSourceRows(current).map {
                    if (it.id == sourceId) it.copy(enabled = enabled) else it
                },
            )
        }
    }

    /** 保存单个来源的节点筛选/重命名；下一次刷新该来源时生效。 */
    fun setSubscriptionSourceRules(sourceId: String, nodeFilter: String, nodeRename: String) {
        settings.update { current ->
            current.copy(
                subscriptionSources = subscriptionSourceRows(current).map {
                    if (it.id == sourceId) {
                        it.copy(nodeFilter = nodeFilter.trim(), nodeRename = nodeRename.trim())
                    } else {
                        it
                    }
                },
            )
        }
    }

    /** 移除一个来源的节点/规则/策略组与 FINAL 归属；其他来源与手动组不受影响。 */
    fun removeSubscriptionSource(sourceId: String): Int {
        var removedNodes = 0
        var removedRules = 0
        var removedGroups = 0
        settings.update { current ->
            val nodes = current.nodes.filterNot { it.source == sourceId }.also {
                removedNodes = current.nodes.size - it.size
            }
            val rules = current.rules.filterNot { it.subscriptionSource == sourceId }.also {
                removedRules = current.rules.size - it.size
            }
            val groups = current.proxyGroups.filterNot { it.subscriptionSource == sourceId }.also {
                removedGroups = current.proxyGroups.size - it.size
            }
            val ownsFinal = current.finalPolicySource == sourceId
            val activeRemoved = current.subscription.trim()
                .takeIf { it.startsWith("http://") || it.startsWith("https://") }
                ?.let { subscriptionSourceId(it) } == sourceId
            val proposed = current.copy(
                nodes = nodes,
                selected = current.selected?.takeIf { name -> nodes.any { it.name == name } }
                    ?: nodes.firstOrNull()?.name,
                rules = rules,
                proxyGroups = groups,
                finalPolicy = if (ownsFinal) "proxy" else current.finalPolicy,
                finalPolicySource = if (ownsFinal) "" else current.finalPolicySource,
                groupSelections = current.groupSelections.filter { (group, member) ->
                    groups.any { it.name == group && member in it.members }
                },
                subscription = if (activeRemoved) "" else current.subscription,
                subscriptionInfo = if (activeRemoved) null else current.subscriptionInfo,
                subscriptionSources = current.subscriptionSources.filterNot { it.id == sourceId },
            )
            fun routeErrors(config: AppConfig) = RoutingValidation.validate(
                groups = config.proxyGroups,
                nodeNames = config.nodes.map { it.name },
                rules = config.rules,
                finalPolicy = config.finalPolicy,
                finalPolicySource = config.finalPolicySource,
                selections = config.groupSelections,
            ).filter { it.level == ConfigIssueLevel.ERROR }
            val existing = routeErrors(current).mapTo(HashSet()) { it.message }
            val broken = routeErrors(proposed).filterNot { it.message in existing }
            check(broken.isEmpty()) {
                "仍有配置引用这个订阅，请先调整对应规则或策略组。\n" +
                    RoutingValidation.errorText(broken).take(1000)
            }
            proposed
        }
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "移除订阅来源")
        return removedNodes + removedRules + removedGroups
    }

    fun subscriptionSourceRows(cfg: AppConfig = settings.current()): List<SubscriptionSource> {
        val sources = cfg.subscriptionSources.toMutableList()
        val currentUrl = cfg.subscription.trim()
        if (currentUrl.startsWith("http") && sources.none { it.url == currentUrl }) {
            sources += SubscriptionSource(
                id = subscriptionSourceId(currentUrl),
                url = currentUrl,
                name = runCatching { java.net.URI(currentUrl).host }.getOrNull().orEmpty(),
                nodeCount = cfg.nodes.count { it.source == subscriptionSourceId(currentUrl) },
                lastSuccessAt = cfg.subscriptionInfo?.updatedAt ?: 0L,
            )
        }
        return sources
    }

    /** 刷新结果必须带回 UI/后台：零节点不能再说「已刷新」。 */
    internal fun subscriptionRefreshMessage(result: ImportResult): String {
        if (result.nodes == 0) {
            val reason = result.diagnostics.firstOrNull()?.reason?.takeIf { it.isNotBlank() }
            return "订阅未解析到可用节点，已保留上次节点" +
                (reason?.let { "：$it" } ?: "")
        }
        val skipped = if (result.skipped > 0) "，跳过 ${result.skipped} 个" else ""
        val providers = if (result.providerStatuses.isNotEmpty()) {
            val fresh = result.providerStatuses.count { it.state == "fresh" }
            val cached = result.providerStatuses.count { it.state == "cached" }
            val pending = result.providerStatuses.count { it.state == "pending" || it.state == "missing" || it.state == "unsupported" }
            buildString {
                append("；规则集 ")
                append("${fresh} 个已更新")
                if (cached > 0) append("，${cached} 个用缓存")
                if (pending > 0) append("，${pending} 个待下载/不可用")
            }
        } else ""
        return "订阅已刷新：可用 ${result.nodes} 个$skipped$providers"
    }

    /** 导入/刷新后的逐项规则集状态，给预览弹窗展开。 */
    internal fun providerDiagnosticText(result: ImportResult): String {
        if (result.providerStatuses.isEmpty()) return ""
        return result.providerStatuses.joinToString("\n") { status ->
            val tag = when (status.state) {
                "fresh" -> "已更新"
                "cached" -> "缓存可用"
                "pending" -> "待下载"
                "missing" -> "未声明"
                else -> "不支持"
            }
            "· ${status.name}：$tag，${status.rules} 条规则；${status.message}"
        }
    }

    data class RuleSyncResult(
        val updated: Int,
        val lines: Int,
        val errors: List<String>,
    )

    data class RemoteConfigResult(
        val name: String,
        val sources: Int,
        val lines: Int,
        val errors: List<String>,
    )

    /**
     * 自定义 DNS Header 只发给与 DoH 上游同主机的 HTTPS URL。
     * 远端配置和规则集可能放在别的 CDN/域名，绝不能把鉴权头带过去。
     */
    private fun headerMapFor(cfg: AppConfig, url: String): Map<String, String> {
        if (cfg.dnsHeaderName.isBlank() || cfg.dnsHeaderValue.isBlank()) return emptyMap()
        val dnsHost = runCatching { java.net.URI(cfg.dnsUpstream).host }.getOrNull() ?: return emptyMap()
        val target = runCatching { java.net.URI(url) }.getOrNull() ?: return emptyMap()
        if (target.scheme != "https" || target.host != dnsHost) return emptyMap()
        return mapOf(cfg.dnsHeaderName.trim() to cfg.dnsHeaderValue)
    }

    /** 304/失败回退时按缓存内容重算有效条数，口径与下载分支一致。 */
    private fun cachedEffectiveLines(file: File, src: RuleSource): Int {
        // 304 复用时必须从 .orig 原文重新展开 UID；直接读缓存会拿到上次
        // 生成的 UID 副本，应用重装后无法按新 UID 更新。
        val text = AppRuleSetRewriter.prepareFile(App.context, file).orEmpty()
        if (text.isEmpty()) return 0
        val fmt = detectRuleSourceFormat(text, src.format)
        return if (src.routingOnly) {
            val kind = if (fmt == "domain") "DOMAIN-SET" else "RULE-SET"
            RuleSetExpander.expandDetailed(
                kind,
                text,
                "direct",
                src.name,
                RuleSetExpandCache.directory(App.context),
            ).items.size
        } else {
            text.lineSequence().count {
                it.isNotBlank() && !it.trimStart().startsWith("#") && !it.trimStart().startsWith("!")
            }
        }
    }

    private fun detectRuleSourceFormat(text: String, fallback: String): String {
        val heads = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("!") }
            .take(30)
            .toList()
        return when {
            heads.any { it.startsWith("proxies:") || it.startsWith("rules:") || it.startsWith("proxy-groups:") } -> "clash-yaml"
            heads.any { it.startsWith("DOMAIN") || it.startsWith("IP-CIDR") || it.startsWith("GEOIP") } -> "clash-rules"
            heads.any { it.startsWith("||") || it.startsWith("@@") || it.contains("$") } -> "adblock"
            heads.any { it.matches(Regex("^[A-Za-z0-9*._-]+$")) } -> "domain"
            else -> fallback
        }
    }

    /** 规则源正文先写临时文件，等元数据确认可提交后再换入正式缓存。 */
    private fun stageRuleText(target: File, text: String): File {
        target.parentFile?.mkdirs()
        val temp = File.createTempFile(".${target.name}-", ".tmp", target.parentFile)
        temp.writeText(text)
        check(temp.readText() == text) { "规则缓存临时写入失败" }
        return temp
    }

    /** 下载并原子替换所有规则源；单个源失败时保留它的上一份文件。 */
    @Suppress("UNUSED_PARAMETER")
    suspend fun syncRuleSources(
        sources: List<RuleSource>? = null,
        profileName: String = App.container.config.activeName(),
    ): RuleSyncResult = withContext(Dispatchers.IO) { ruleSyncLock.withLock { syncSelectedRuleSources(sources) } }

    private val ruleSyncLock = Mutex()
    /** 导入、换源、后台同步共用：规则缓存换入与清单提交必须串行。 */
    private val ruleSetCommitLock = Mutex()

    private suspend fun syncSelectedRuleSources(sources: List<RuleSource>?): RuleSyncResult {
        val selected = sources ?: GlobalRuleStore.state.ruleSets
        val currentRoutingSources = GlobalRuleStore.state.ruleSets.filter { it.routingOnly }.associateBy { it.id }
        // 同步开始时的来源快照：提交时用它区分「更新已有源」和「注册新源」。
        // 已存在但同步期间被删除的 ID 不能再从 results 里复活。
        val startedById = GlobalRuleStore.state.ruleSets.associateBy { it.id }
        val selectedIds = selected.mapTo(HashSet()) { it.id }
        // 版本基线取同步开始时的全局记录，不能取传入的新清单（其 updatedAt=0），
        // 否则远端配置里的同 ID 源会被误判成「同步期间被改过」而全部丢弃。
        val baseUpdatedAt = startedById.mapValues { it.value.updatedAt }
        var updated = 0
        var totalLines = 0
        val errors = mutableListOf<String>()
        val results = mutableMapOf<String, RuleSource>()
        // 4.7.1：同步先落临时文件，提交阶段再和元数据一起换入。
        // 慢请求即使晚到，也不能先覆盖同 URL 的新缓存、再被元数据拒绝。
        val staged = mutableMapOf<String, File>()
        val targets = mutableMapOf<String, File>()
        // 只有真正写进 GlobalRuleStore 的来源才算同步成功；下载完成但被
        // 版本/URL 校验拒绝的不能进计数和页面元数据。
        val committedIds = mutableSetOf<String>()
        try {
        selected.mapNotNull { source ->
            if (source.routingOnly) currentRoutingSources[source.id]?.takeIf { it.url == source.url } else source
        }.filter { it.enabled }.forEach { src ->
            val file = ConfigStore.globalRuleSetFile(App.context, src.url)
            targets[src.id] = file
            val now = System.currentTimeMillis()
            var stagedFile: File? = null
            try {
                val conditional = buildMap {
                    if (file.length() > 0L && src.etag.isNotBlank()) put("If-None-Match", src.etag)
                    if (file.length() > 0L && src.lastModified.isNotBlank()) put("If-Modified-Since", src.lastModified)
                }
                val headers = headerMapFor(settings.current(), src.url) + conditional
                val fetched = fetchTextResult(
                    src.url,
                    maxBytes = 8 * 1024 * 1024,
                    headers = headers,
                    strictUtf8 = true,
                )
                if (fetched.status == 304) {
                    check(file.length() > 0L) { "304 但没有本地规则缓存" }
                    val cachedLines = cachedEffectiveLines(file, src)
                    results[src.id] = src.copy(
                        name = RuleSetImport.resolvedName(
                            runCatching { file.readText() }.getOrDefault(""),
                            src.name,
                            src.url,
                        ),
                        // 304 只刷新校验元数据，内容版本保持不变；否则已应用
                        // 快照的 updated_at 会永远对不上，加载条数被误判成待应用。
                        updatedAt = src.updatedAt,
                        lastAttemptAt = now,
                        lines = cachedLines,
                        error = "",
                        stale = false,
                        notModified = true,
                        etag = fetched.headers["etag"] ?: src.etag,
                        lastModified = fetched.headers["last-modified"] ?: src.lastModified,
                        cacheBytes = if (file.exists()) file.length() else 0,
                    )
                    return@forEach
                }
                val prepared = AppRuleSetRewriter.rewrite(App.context, fetched.text)
                if (prepared.unresolved.isNotEmpty()) {
                    android.util.Log.w(
                        "NamuRules",
                        "${src.displayName} 有 ${prepared.unresolved.size} 条包名规则无法解析：" +
                            prepared.unresolved.take(4).joinToString(","),
                    )
                }
                val text = prepared.text
                val fmt = detectRuleSourceFormat(text, src.format)
                // 条数绑实际展开数：分流源=expander 有效条数（与 apply 同一路径），
                // 广告源先给非注释行数 provisional，运行期再由内核 per-file 计数覆盖。
                val lines = if (src.routingOnly) {
                    val kind = if (fmt == "domain") "DOMAIN-SET" else "RULE-SET"
                    // 分流源：先按内核口径判真伪，再展开（错误页/坏 JSON 连 1 条都认不出）。
                    val guarded = RuleContentGuard.count(text, kind)
                    check(guarded > 0) { "规则集解析不出任何分流规则（可能是错误页或不受支持的格式）" }
                    val parsed = RuleSetExpander.expandDetailed(
                        kind,
                        text,
                        "direct",
                        src.name,
                        RuleSetExpandCache.directory(App.context),
                    )
                    // 以内核真实编译结果为准：PROTOCOL,QUIC 这类条目在 Kotlin
                    // 展开器里算「有效」，内核却会整条拒收，最后只剩 FINAL。
                    val native = KernelRuleCount.route(text, kind == "DOMAIN-SET")
                    val usable = if (native >= 0) native else parsed.items.size
                    check(usable > 0) {
                        val why = parsed.note?.takeIf { it.isNotBlank() }
                            ?: firstRejectedRule(text, kind == "DOMAIN-SET")
                        "规则集内核可用 0 条，已保留旧缓存（$why）"
                    }
                    usable
                } else {
                    // 广告/DNS 过滤源同样按内核口径解析后再替换缓存：内核 load_file 只认
                    // 纯文本规则或 sing-box source JSON，服务器回 HTTP 200 的错误 JSON
                    // （只有 error 字段）能过「非空 + 行数」校验却一条规则都读不出来，
                    // 会把当前有效的 DNS 规则整表覆盖掉。解析不出规则就保留旧缓存。
                    // 广告/DNS 过滤源必须按**内核 DNS 过滤器**的解析结果判定，不能用分流
                    // 展开器：`0.0.0.0 ads.example` 这类纯 hosts 规则集能过下载校验，
                    // 却被分流解析器跳过、报零条，导致本来可用的 DNS 规则同步失败。
                    validateRules(text)
                    // 日常同步也以内核解析结果为准：sing-box JSON 与 `$` 条件
                    // 规则在 Kotlin 手工计数里会误判（合法 JSON 被判 0 条）。
                    val dnsLines = KernelRuleCount.usable(text).let {
                        if (it >= 0) it else DnsRuleContent.count(text)
                    }
                    check(dnsLines > 0) { "规则集解析不出任何 DNS 规则（可能是错误页或不受支持的格式）" }
                    dnsLines
                }
                stagedFile = stageRuleText(file, fetched.text)
                staged[src.id] = stagedFile
                results[src.id] = src.copy(
                    name = RuleSetImport.resolvedName(text, src.name, src.url),
                    updatedAt = now,
                    lastAttemptAt = now,
                    lines = lines,
                    error = "",
                    stale = false,
                    notModified = false,
                    etag = fetched.headers["etag"] ?: "",
                    lastModified = fetched.headers["last-modified"] ?: "",
                    cacheBytes = stagedFile.length(),
                    format = fmt,
                    // 正文换入后旧的内核计数不再属于这个版本。
                    loadedLines = -1,
                )
            } catch (e: CancellationException) {
                stagedFile?.delete()
                throw e
            } catch (e: Exception) {
                stagedFile?.delete()
                val msg = "${src.displayName}: ${e.message ?: "下载失败"}"
                errors.add(msg)
                val cached = file.exists() && file.length() > 0
                results[src.id] = src.copy(
                    lastAttemptAt = now,
                    error = e.message ?: "下载失败",
                    stale = cached,
                    cacheBytes = if (cached) file.length() else 0,
                    lines = if (cached) cachedEffectiveLines(file, src) else src.lines,
                )
            }
        }
        withContext(Dispatchers.IO) {
            // 临时文件只在元数据确认可提交时换入；换入失败保留旧缓存。
            // updateOk=false 时把已换入的目标恢复成提交前备份，避免「缓存新、元数据旧」。
            val committed = mutableListOf<Pair<File, File?>>()
            fun applyCache(r: RuleSource): Boolean {
                val target = targets[r.id] ?: return false
                val temp = staged.remove(r.id) ?: return true
                val backup = try {
                    if (target.exists()) {
                        val b = File.createTempFile(".${target.name}-", ".bak", target.parentFile)
                        target.copyTo(b, overwrite = true)
                        b
                    } else null
                } catch (e: Exception) {
                    temp.delete()
                    errors.add("${r.displayName}: 规则缓存备份失败（${e.message ?: "IO 错误"}）")
                    results[r.id] = r.copy(error = "规则缓存备份失败", stale = true)
                    return false
                }
                if (!ConfigStore.commitTempPublic(temp, target)) {
                    temp.delete()
                    // moveReplace 可能已换入新文件后才在长度校验处失败；此时
                    // 必须把备份还原并校验，还原成功才能删备份。失败则保留副本。
                    val restored = if (backup != null) {
                        runCatching {
                            backup.copyTo(target, overwrite = true)
                            target.isFile && target.readBytes().contentEquals(backup.readBytes())
                        }.getOrDefault(false)
                    } else {
                        !target.exists() || target.delete()
                    }
                    val detail = if (restored) {
                        backup?.delete()
                        "规则缓存提交失败，已保留旧缓存"
                    } else {
                        "规则缓存提交失败，且回滚未完成，已保留备份"
                    }
                    errors.add("${r.displayName}: $detail")
                    results[r.id] = r.copy(
                        error = detail,
                        stale = target.exists() && target.length() > 0,
                        cacheBytes = if (target.exists()) target.length() else 0,
                    )
                    return false
                }
                committed.add(target to backup)
                return true
            }
            val updateOk = runCatching {
            GlobalRuleStore.update(App.context) { st ->
                val currentById = st.ruleSets.associateBy { it.id }
                // 只更新提交时仍存在、且 ID/URL/版本都没变的来源：
                // 同步期间被删除的源不复活，换过地址的源不吃旧请求结果。
                val merged = st.ruleSets.mapNotNull { source ->
                    val r = results[source.id] ?: return@mapNotNull source
                    val base = baseUpdatedAt[source.id] ?: source.updatedAt
                    val started = startedById[source.id]
                    val urlChanged = r.url != source.url
                    val startedUrl = started?.url
                    val metadataChanged = started != null &&
                        (source.etag != started.etag || source.lastModified != started.lastModified)
                    // 下载开始时记录来源版本；提交时统一复核。正文更新、依赖更新
                    // 和只刷新 ETag 的 304 都必须过这道检查：手动导入/换源/改校验字段
                    // 后，晚到的旧请求不能把新版本的状态写回去。
                    if (source.updatedAt != base || source.url != startedUrl || metadataChanged) {
                        staged.remove(source.id)?.delete()
                        return@mapNotNull source
                    }
                    // 同 ID 换址只允许在同步开始时记录的旧 URL 上提交；若同步
                    // 期间又被用户改过（startedUrl != 当前 URL），本次结果作废。
                    if (urlChanged && startedUrl != source.url) {
                        staged.remove(source.id)?.delete()
                        return@mapNotNull source
                    }
                    // 新地址下载/校验失败：保留旧 URL 和旧缓存，不能先切地址。
                    if (urlChanged && r.error.isNotBlank()) {
                        staged.remove(source.id)?.delete()
                        return@mapNotNull source
                    }
                    if (!applyCache(r)) return@mapNotNull source
                    committedIds.add(source.id)
                    r.copy(
                        enabled = source.enabled,
                        origin = source.origin,
                        order = source.order,
                        routingOnly = source.routingOnly,
                    )
                }
                // 新来源只允许「同步开始时不存在、仍在本次选中集合里、提交时也没被加回」
                // 的 ID；已删除的旧 ID 即使结果成功也不能重新注册。
                val additions = results.values.filter {
                    it.id !in startedById &&
                        it.id in selectedIds &&
                        it.id !in currentById &&
                        (it.error.isBlank() || it.cacheBytes > 0L)
                }.mapNotNull { r ->
                    if (!applyCache(r)) return@mapNotNull null
                    committedIds.add(r.id)
                    r
                }
                st.copy(ruleSets = merged + additions)
            }
            }.getOrElse { e ->
                errors.add("规则源元数据提交异常：${e.message ?: "未知错误"}")
                false
            }
            if (!updateOk) {
                // 元数据落盘失败：把本次已换入的缓存恢复成旧版，保持「缓存+元数据」同一代。
                var rollbackFailures = 0
                for ((target, backup) in committed.asReversed()) {
                    try {
                        if (backup != null && backup.exists()) {
                            val ok = runCatching {
                                backup.copyTo(target, overwrite = true)
                                target.isFile && target.readBytes().contentEquals(backup.readBytes())
                            }.getOrDefault(false)
                            if (!ok) {
                                rollbackFailures++
                                continue
                            }
                            backup.delete()
                        } else if (backup == null) {
                            if (target.exists() && !target.delete()) rollbackFailures++
                        }
                    } catch (_: Exception) {
                        rollbackFailures++
                    }
                }
                if (rollbackFailures > 0) {
                    errors.add("规则源元数据提交失败，$rollbackFailures 个缓存回滚失败，备份已保留")
                } else {
                    errors.add("规则源元数据提交失败，已回滚本次缓存")
                }
            } else {
                // 成功提交后删除本次及历史遗留的 .bak；失败回滚路径才保留 backup。
                fun pruneBackups(target: File) {
                    target.parentFile
                        ?.listFiles { f ->
                            f.isFile && f.name.startsWith(".${target.name}-") && f.name.endsWith(".bak")
                        }
                        ?.forEach { it.delete() }
                }
                committed.forEach { (target, _) -> pruneBackups(target) }
            }
            // 未提交的临时文件在 finally 统一清掉；成功条目已从 staged 移除
            // （applyCache 的 staged.remove），不会误删正式缓存。
            if (!updateOk) return@withContext
            // 只统计真正写入 GlobalRuleStore 的源；下载成功但被 URL/版本校验
            // 拒绝的结果不能出现在同步成功数和页面元数据里。
            val committedResults = results.values.filter {
                it.id in committedIds && it.error.isBlank()
            }
            updated = committedResults.size
            totalLines = committedResults.sumOf { it.lines }
            // 分流页（P2）读 cfg.ruleSources：同步结果元数据一并回写，避免页面停留在导入期旧值。
            settings.update { cur ->
                var cfgChanged = false
                val rs = cur.ruleSources.map { s ->
                    val r = results[s.id]?.takeIf { it.id in committedIds && it.url == s.url }
                        ?: return@map s
                    val n = s.copy(
                        lines = r.lines,
                        error = r.error,
                        stale = r.stale,
                        notModified = r.notModified,
                        updatedAt = r.updatedAt,
                        lastAttemptAt = r.lastAttemptAt,
                        cacheBytes = r.cacheBytes,
                        format = r.format,
                        etag = r.etag,
                        lastModified = r.lastModified,
                    )
                    if (n != s) cfgChanged = true
                    n
                }
                if (cfgChanged) cur.copy(ruleSources = rs) else cur
            }
            // 规则内容真的变了（200 且校验通过）就要热重载：分流规则集影响路由，
            // DNS 过滤源影响拦截，只认分流会让「同步成功但内核还用旧规则」。
            val contentUpdates = results.values.filter {
                it.id in committedIds && it.error.isBlank() && !it.notModified
            }
            if (contentUpdates.isEmpty()) return@withContext
            val routingUpdates = contentUpdates.filter { it.routingOnly }.flatMap { listOf(it.url, it.id) }
            val adsUpdates = contentUpdates.filterNot { it.routingOnly }.map { it.url }
            val cfg = settings.current()
            val referencedRouting = cfg.rules.any {
                it.source == REMOTE_RULE_SOURCE && it.value in routingUpdates
            }
            // DNS 过滤源的文件路径就是 ads_files 列表项，内容变了同样要重载。
            val liveAds = GlobalRuleStore.state.ruleSets
                .filterNot { it.routingOnly }
                .any { it.url in adsUpdates }
            if (runtime.current().connected && (referencedRouting || (adsUpdates.isNotEmpty() && liveAds))) {
                ApplyCoordinator.requestApply(App.context, "规则集已更新")
            }
        }
        } finally {
            // 取消/异常/早退都要清掉本次尚未提交的临时文件；成功提交的条目
            // 已从 staged 移除，不会误删正式缓存。
            staged.values.forEach { it.delete() }
            staged.clear()
        }
        return RuleSyncResult(updated, totalLines, errors)
    }

    data class ModuleResult(
        val name: String,
        val app: String,
        val blockRules: Int,
        val routeRules: Int,
        val mitmRules: Int,
        val ignored: Int,
        val allowRules: Int = 0,
    )

    /** 模块至少要产出一种能力：DNS 阻断/分流，或 MITM/URL/Header 重写。 */
    private fun hasUsableRules(parsed: ParsedModule): Boolean =
        parsed.blockLines.isNotEmpty() || parsed.routeRules.isNotEmpty() || parsed.ruleSets.isNotEmpty() ||
            parsed.mitmHostnames.isNotEmpty() || parsed.urlRewrites.isNotEmpty() ||
            parsed.headerRewrites.isNotEmpty() || parsed.loonRewrites.isNotEmpty() ||
            parsed.scripts.isNotEmpty() || parsed.scriptLines.isNotEmpty() ||
            // 纯白名单（@@）/ 纯 Host 映射 / 纯 Body Rewrite / WS Rewrite 模块同样有实际作用，
            // 只按阻断类规则判断会把它们整包拒掉。
            parsed.allowLines.isNotEmpty() || parsed.hostMappings.isNotEmpty() ||
            parsed.bodyRewrites.isNotEmpty() || parsed.wsRewrites.isNotEmpty()

    private fun mitmRuleCount(parsed: ParsedModule): Int =
        parsed.mitmHostnames.size + parsed.urlRewrites.size + parsed.headerRewrites.size +
            parsed.loonRewrites.size + parsed.scripts.size

    /**
     * 下载 [Script] 的 script-path 正文并缓存。缓存按 URL 哈希落盘，
     * 模块重建时直接读本地文件，不联网；syncModules 会强制刷新。
     */
    private suspend fun hydrateScripts(
        parsed: ParsedModule,
        refresh: Boolean,
        tx: ModuleWriteTx? = null,
    ): ParsedModule =
        withContext(Dispatchers.IO) {
            if (parsed.scripts.isEmpty()) return@withContext parsed
            val rules = mutableListOf<com.namu.dns.core.config.ScriptConfig>()
            val issues = parsed.scriptIssues.toMutableList()
            parsed.scripts.take(64).forEach { rule ->
                var source = ""
                val cache = ConfigStore.scriptCacheFile(App.context, rule.scriptPath)
                // 旧正文先读出来当兜底：刷新失败时继续用上一份 good 脚本，
                // 不能因为一次网络抖动把模块里的脚本整条丢掉。
                val cached = if (cache.exists() && cache.length() > 0) {
                    runCatching { cache.readText() }.getOrDefault("")
                } else ""
                if (!refresh) source = cached
                if (source.isBlank()) {
                    try {
                        ModuleFetchPolicy.urlError(rule.scriptPath)?.let { throw RuntimeException(it) }
                        val fetched = fetchTextResult(
                            rule.scriptPath,
                            maxBytes = 4 * 1024 * 1024,
                            headers = headerMapFor(settings.current(), rule.scriptPath),
                            strictUtf8 = true,
                        )
                        if (fetched.status == 304) {
                            // 304 没有正文：沿用原缓存，绝不能把空串写进缓存。
                            if (cached.isBlank()) throw RuntimeException("304 但没有本地脚本缓存")
                            source = cached
                        } else {
                            val text = fetched.text
                            if (text.isBlank()) throw RuntimeException("脚本正文为空")
                            if (text.any { it.code < 0x09 || (it.code in 0x0E..0x1F) }) {
                                throw RuntimeException("脚本包含异常控制字符")
                            }
                            // 落盘前先做语法编译：半截下载或语法错误的新正文一旦覆盖缓存，
                            // 下次离线加载会直接拿坏脚本，去广告整段失效。
                            NativeCore.nativeValidateScript(text)?.let { error ->
                                throw RuntimeException("脚本语法校验失败: $error")
                            }
                            if (tx != null) {
                                tx.stage(cache, text)
                            } else {
                                ConfigStore.withModuleBuildLock {
                                    ConfigStore.writeAtomicPublic(cache, text)
                                    check(cache.exists() && cache.readText() == text) {
                                        "脚本缓存写入失败"
                                    }
                                }
                            }
                            source = text
                        }
                    } catch (e: Exception) {
                        if (cached.isNotBlank()) {
                            source = cached
                            issues.add("${rule.name}: 脚本更新失败，沿用旧正文 ${e.message ?: ""}".trim())
                        } else {
                            issues.add("${rule.name}: 脚本下载失败 ${e.message ?: ""}".trim())
                        }
                    }
                }
                if (source.isNotBlank()) {
                    rules.add(rule.copy(source = source))
                }
            }
            val deps = parsed.dependencies.toMutableList()
            if (rules.isNotEmpty()) deps.add("脚本正文已缓存 ${rules.size} 条（内核 QuickJS 执行）")
            if (issues.isNotEmpty()) deps.add("脚本缺口 ${issues.size} 条，见导入预览")
            parsed.copy(scripts = rules, scriptIssues = issues.distinct(), dependencies = deps.distinct())
        }

    /** 模块正文哈希；文件不存在用固定标记，保证“开始/提交”两侧可比。 */
    private fun moduleBodyHash(file: File): String {
        if (!file.isFile || file.length() == 0L) return "-"
        return runCatching {
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(file.readBytes())
                .joinToString("") { "%02x".format(it) }
        }.getOrDefault("-")
    }

    private fun moduleId(url: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(url.toByteArray())
            .joinToString("") { "%02x".format(it) }
        return "mod_${digest.take(10)}"
    }

    /** 上一版模块引用的规则集 URL；解析失败时按“没有旧依赖”处理，宁可保守保留旧版。 */
    internal fun oldModuleRuleSetUrls(file: File): Set<String> =
        if (file.exists() && file.length() > 0L) {
            runCatching { ModuleParser.parse(file.readText()).ruleSets.map { it.url }.toSet() }
                .getOrNull() ?: emptySet()
        } else {
            emptySet()
        }

    /** 只拦截本次新出现、且下载失败又没有缓存的规则集；旧依赖缺失不算新变更。 */
    internal fun missingNewRuleSets(moduleFile: File, missing: List<String>): List<String> {
        if (missing.isEmpty()) return emptyList()
        val old = oldModuleRuleSetUrls(moduleFile)
        return missing.filterNot { it in old }
    }

    /**
     * 新版正文声明了、但 hydrateScripts 没拿到正文的新脚本。
     * 旧模块里原本就缺正文的脚本不算新变更，避免把历史坏模块永久卡死；
     * 新出现的 script-path 没有正文时必须保留上一版，不能只因为还有其他规则就提交。
     */
    internal fun missingNewScripts(moduleFile: File, text: String, parsed: ParsedModule): List<String> {
        val declared = runCatching { ModuleParser.parse(text).scripts }
            .getOrDefault(emptyList())
            .filter { it.scriptPath.isNotBlank() }
            .take(64)
        if (declared.isEmpty()) return emptyList()
        val hydrated = parsed.scripts.asSequence()
            .filter { it.source.isNotBlank() }
            .map { it.scriptPath }
            .toHashSet()
        val old = if (moduleFile.exists() && moduleFile.length() > 0L) {
            runCatching { ModuleParser.parse(moduleFile.readText()).scripts.map { it.scriptPath }.toHashSet() }
                .getOrDefault(emptySet())
        } else {
            emptySet()
        }
        return declared.asSequence()
            .filter { it.scriptPath !in hydrated && it.scriptPath !in old }
            .map { it.name.ifBlank { it.scriptPath } }
            .distinct()
            .toList()
    }

    /**
     * 模块发布事务：正文、脚本缓存、规则集缓存全部先写同目录暂存文件，
     * 只有主线程确认模块仍有效后才一起原子换入。下载中途取消/失败只会
     * 删除 .pending 文件，不会留下“正文还是旧的、依赖已经是新的”半套状态。
     *
     * commit 后仍保留旧文件副本，聚合重建失败时 rollback 可把全部依赖一起还原；
     * 聚合成功必须 seal，否则 close 会清掉副本但不会回滚已提交内容。
     */
    internal class ModuleWriteTx : AutoCloseable {
        private data class Entry(val target: File, val staged: File)

        private val entries = LinkedHashMap<String, Entry>()
        private val backups = LinkedHashMap<String, File?>()
        private var committed = false
        private var sealed = false

        fun stage(target: File, text: String): File {
            check(!committed) { "事务已提交，不能再暂存" }
            val key = target.absolutePath
            val existing = entries[key]
            val staged = existing?.staged ?: run {
                target.parentFile?.mkdirs()
                File.createTempFile(".${target.name}-tx-", ".pending", target.parentFile)
            }
            staged.writeText(text)
            check(staged.isFile && staged.readText() == text) { "暂存写入校验失败: ${target.name}" }
            entries[key] = Entry(target, staged)
            return staged
        }

        fun stagedText(target: File): String? {
            val entry = entries[target.absolutePath] ?: return null
            return runCatching { entry.staged.readText() }.getOrNull()
        }

        /** 所有文件在同一把构建锁内换入；任何一个失败就还原已换入的文件。 */
        fun commit(): Boolean = ConfigStore.withModuleBuildLock {
            check(!committed) { "事务只能提交一次" }
            if (entries.isEmpty()) {
                committed = true
                return@withModuleBuildLock true
            }
            val prepared = mutableListOf<Pair<Entry, File?>>()
            try {
                entries.values.forEach { entry ->
                    val backup = if (entry.target.isFile) {
                        File.createTempFile(".${entry.target.name}-bak-", ".tmp", entry.target.parentFile).also {
                            entry.target.copyTo(it, overwrite = true)
                        }
                    } else {
                        null
                    }
                    prepared.add(entry to backup)
                }
            } catch (_: Exception) {
                prepared.forEach { (_, backup) -> backup?.delete() }
                return@withModuleBuildLock false
            }
            val done = mutableListOf<Pair<Entry, File?>>()
            for ((entry, backup) in prepared) {
                if (!ConfigStore.commitTempPublic(entry.staged, entry.target)) {
                    // moveReplace 可能已经换入再在长度校验处返回 false，失败项也要还原。
                    val restored = restore((done + (entry to backup)).asReversed())
                    // 还原失败时保留备份文件，不能再把它们删掉，否则原始内容无处可找回。
                    if (restored) prepared.forEach { (_, b) -> b?.delete() }
                    return@withModuleBuildLock false
                }
                backups[entry.target.absolutePath] = backup
                done.add(entry to backup)
            }
            committed = true
            true
        }

        /** 按提交逆序还原；两个事务先后写同一缓存时，逆序才能回到同步前的内容。 */
        fun rollback(): Boolean = ConfigStore.withModuleBuildLock {
            if (!committed) {
                cleanupStaged()
                return@withModuleBuildLock true
            }
            val restored = restore(backups.mapNotNull { (key, backup) ->
                entries[key]?.let { it to backup }
            }.asReversed())
            if (restored) {
                backups.values.filterNotNull().forEach { runCatching { it.delete() } }
                backups.clear()
                sealed = true
            } else {
                // 还原失败：保留备份和未封口状态，close() 不会删掉仅存的原始副本。
                sealed = false
            }
            committed = false
            restored
        }

        /** 聚合与元数据均已发布，删除回滚副本。 */
        fun seal() = ConfigStore.withModuleBuildLock {
            backups.values.filterNotNull().forEach { runCatching { it.delete() } }
            backups.clear()
            sealed = true
        }

        /** 还原并校验结果；任一文件没有回到备份内容就返回 false，不能静默当成功。 */
        private fun restore(done: List<Pair<Entry, File?>>): Boolean {
            var ok = true
            done.forEach { (entry, backup) ->
                val restored = runCatching {
                    if (backup != null && backup.isFile) {
                        backup.copyTo(entry.target, overwrite = true)
                        entry.target.isFile &&
                            entry.target.readBytes().contentEquals(backup.readBytes())
                    } else {
                        !entry.target.exists() || entry.target.delete()
                    }
                }.getOrDefault(false)
                if (!restored) ok = false
            }
            return ok
        }

        private fun cleanupStaged() {
            entries.values.forEach { runCatching { it.staged.delete() } }
            entries.clear()
        }

        override fun close() {
            // 已提交但调用方还没 seal 就被取消/异常：不能把新文件留在正式路径上，
            // 否则会出现「正文已换、清单/ETag 没换」的半套版本。此时 close 主动回滚。
            if (committed && !sealed) {
                val restored = rollback()
                if (!restored) {
                    cleanupStaged()
                    return
                }
            }
            cleanupStaged()
            if (sealed) {
                backups.values.filterNotNull().forEach { runCatching { it.delete() } }
                backups.clear()
            } else if (backups.isNotEmpty()) {
                // 回滚失败：保留原始副本，供人工/下次启动恢复，不能删。
                return
            }
            backups.clear()
        }
    }

    /**
     * 重建三份模块聚合；失败时把内存状态回滚到调用前，并返回 false。
     * 所有调用方都必须在 false 时放弃热重载、成功提示和后续文件删除。
     */
    private fun rebuildModulesOrRestore(
        rulesBefore: GlobalRuleStore.State?,
        cfgBefore: AppConfig?,
        failure: String,
    ): Boolean {
        val ok = ConfigStore.rebuildModules(App.context, settings.current())
        if (!ok) {
            rulesBefore?.let { snapshot -> GlobalRuleStore.update(App.context) { snapshot } }
            cfgBefore?.let { snapshot -> settings.set(snapshot) }
            messages.show(failure)
        }
        return ok
    }

    private data class RuleSetFetchResult(
        val updated: Int = 0,
        val errors: List<String> = emptyList(),
        /** 下载失败且本地没有任何可用缓存；模块更新不能带这种依赖发布。 */
        val missing: List<String> = emptyList(),
    )

    /** 模块依赖文件（规则集 + 脚本缓存）的内容指纹，用于判断 304 后依赖是否真的变化。 */
    private fun dependencyFingerprint(parsed: ParsedModule, tx: ModuleWriteTx? = null): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        fun feed(label: String, bytes: ByteArray) {
            md.update(label.toByteArray())
            md.update(bytes)
        }
        fun feedFile(label: String, file: File) {
            val staged = tx?.stagedText(file)
            if (staged != null) feed(label, staged.toByteArray())
            else if (file.exists() && file.length() > 0L) feed(label, file.readBytes())
            else feed(label, byteArrayOf(0))
        }
        parsed.ruleSets.forEach { feedFile("rs:${it.url}", ConfigStore.ruleSetFile(App.context, it.url)) }
        parsed.scripts.forEach {
            val source = it.source
            if (source.isNotBlank()) feed("sc:${it.scriptPath}", source.toByteArray())
            else feedFile("sc:${it.scriptPath}", ConfigStore.scriptCacheFile(App.context, it.scriptPath))
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * 拉取模块引用的远程规则集并原子替换缓存。
     * 单个规则集失败时保留旧缓存，并把失败原因交给「同步全部」汇总；
     * 不能因为一个依赖失败就丢掉整份模块。
     */
    private suspend fun fetchRuleSets(
        parsed: ParsedModule,
        sourceName: String = "",
        tx: ModuleWriteTx? = null,
    ): RuleSetFetchResult {
        var updated = 0
        val errors = mutableListOf<String>()
        val missing = mutableListOf<String>()
        parsed.ruleSets.forEach { rs ->
            val label = rs.url.substringAfterLast('/').ifBlank { rs.url }.take(48)
            val file = ConfigStore.ruleSetFile(App.context, rs.url)
            val cached = file.exists() && file.length() > 0
            try {
                ModuleFetchPolicy.urlError(rs.url)?.let { throw RuntimeException(it) }
                val fetchedText = fetchText(
                    rs.url,
                    maxBytes = 8 * 1024 * 1024,
                    headers = headerMapFor(settings.current(), rs.url),
                ).removePrefix("\uFEFF")
                if (fetchedText.isBlank()) throw RuntimeException("内容为空")
                val prepared = AppRuleSetRewriter.rewrite(App.context, fetchedText)
                if (prepared.unresolved.isNotEmpty()) {
                    android.util.Log.w(
                        "NamuRules",
                        "模块规则集 $label 有 ${prepared.unresolved.size} 条包名规则无法解析：" +
                            prepared.unresolved.take(4).joinToString(","),
                    )
                }
                val text = prepared.text
                // 正文非空不代表可用：只含错误注释/错误页的响应也能过 isBlank。
                // 先按内核同款展开器解析，解析不出规则就保留上一份有效缓存。
                val expanded = RuleSetExpander.expandDetailed(
                    rs.kind,
                    text,
                    rs.action,
                    label,
                    RuleSetExpandCache.directory(App.context),
                )
                if (expanded.items.isEmpty()) {
                    throw RuntimeException(expanded.note ?: "解析不出任何规则")
                }
                // 单行 HTML 错误页会被宽松的域名分支算成一条规则，不能只用非空判断。
                if (RuleContentGuard.validRuleCount(expanded.items) == 0) {
                    throw RuntimeException("没有通过校验的域名/CIDR 规则")
                }
                if (tx != null) {
                    tx.stage(file, fetchedText)
                } else {
                    ConfigStore.withModuleBuildLock {
                        ConfigStore.writeAtomicPublic(file, text)
                        if (!file.exists() || file.readText() != text) error("缓存写入失败")
                    }
                }
                updated++
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!cached) missing.add(rs.url)
                errors.add(
                    "${sourceName.ifBlank { "模块" }}｜规则集 $label：${e.message ?: "下载失败"}，" +
                        if (cached) "继续用旧缓存" else "无旧缓存"
                )
            }
        }
        return RuleSetFetchResult(updated, errors, missing)
    }

    /** 从 URL 导入一个小火箭式模块；同一个 URL 再次导入会更新原模块。 */
    suspend fun importModule(url: String, displayName: String = ""): ModuleResult = withContext(Dispatchers.IO) {
        val target = url.trim()
        ModuleFetchPolicy.urlError(target, allowLocal = true)?.let { throw RuntimeException(it) }
        val text = fetchText(
            target,
            maxBytes = ModuleFetchPolicy.MAX_BYTES,
            headers = headerMapFor(settings.current(), target),
        )
        ModuleFetchPolicy.controlCharError(text)?.let { throw RuntimeException(it) }
        ModuleWriteTx().use { tx ->
            val parsed = hydrateScripts(ModuleParser.parse(text), refresh = true, tx = tx)
            if (!hasUsableRules(parsed)) {
                throw RuntimeException("模块里没有可用的 DNS/分流或 MITM/重写规则")
            }
            val sets = fetchRuleSets(parsed, tx = tx)
            saveParsedModule(
                target,
                displayName,
                text,
                parsed,
                tx = tx,
                depsFetched = true,
                dependencyErrors = sets.errors,
                dependencyMissing = sets.missing,
            )
        }
    }

    data class ModulePreview(
        val url: String,
        val name: String,
        val text: String,
        val parsed: ParsedModule,
        val duplicateBlock: Int,
        val duplicateRoute: Int,
        /** 3.0.18：模块附带 DNS 参数摘要；导入预览提示，经确认才合并。 */
        val dnsNotes: List<String> = emptyList(),
    )

    /** 导入前预览：只下载和解析，不落盘；同时统计与现有模块重复的规则条数。 */
    suspend fun previewModule(url: String, displayName: String = ""): ModulePreview = withContext(Dispatchers.IO) {
        val target = url.trim()
        ModuleFetchPolicy.urlError(target, allowLocal = true)?.let { throw RuntimeException(it) }
        val text = fetchText(target, maxBytes = ModuleFetchPolicy.MAX_BYTES, headers = headerMapFor(settings.current(), target))
        previewModuleText(target, text, displayName)
    }

    /**
     * 本地文件导入预览：source 使用 `local://文件名`，syncModules 会跳过它，
     * 不会把本地模块误当成远端地址重新下载。
     */
    suspend fun previewModuleText(
        source: String,
        rawText: String,
        displayName: String = "",
    ): ModulePreview = withContext(Dispatchers.IO) {
        val target = source.trim()
        if (target.isBlank()) throw RuntimeException("模块来源为空")
        val text = rawText.removePrefix("\uFEFF")
        ModuleFetchPolicy.sizeError(text.toByteArray().size.toLong())?.let { throw RuntimeException(it) }
        ModuleFetchPolicy.controlCharError(text)?.let { throw RuntimeException(it) }
        val parsed = ModuleWriteTx().use { tx ->
            // 预览只是候选版本：脚本可以下载到内存参与解析，但绝不能提前写正式缓存。
            hydrateScripts(ModuleParser.parse(text), refresh = false, tx = tx)
        }
        if (!hasUsableRules(parsed)) {
            throw RuntimeException("模块里没有可用的 DNS/分流或 MITM/重写规则")
        }
        val existingBlocks = HashSet<String>()
        val existingRoutes = HashSet<String>()
        GlobalRuleStore.state.modules.filter { it.url != target }.forEach { src ->
            val f = ConfigStore.moduleFile(App.context, src.id)
            if (f.exists() && f.length() > 0) {
                runCatching { ModuleParser.parse(f.readText()) }.getOrNull()?.let { old ->
                    existingBlocks.addAll(old.blockLines)
                    old.routeRules.forEach { existingRoutes.add("${it.type}|${it.value}|${it.action}") }
                }
            }
        }
        ModulePreview(
            url = target,
            name = displayName.trim().ifBlank {
                parsed.name.ifBlank {
                    target.removePrefix("local://").substringAfter("://").substringBefore('/').ifBlank { "模块" }
                }
            },
            text = text,
            parsed = parsed,
            duplicateBlock = parsed.blockLines.count { it in existingBlocks },
            duplicateRoute = parsed.routeRules.count { "${it.type}|${it.value}|${it.action}" in existingRoutes },
            dnsNotes = buildList {
                if (parsed.dnsPolicies.isNotEmpty()) add("按域名 DNS 策略 ${parsed.dnsPolicies.size} 条")
                parsed.generalOptions["always-real-ip"]?.let { add("always-real-ip：$it") }
                listOf("ipv6" to "IPv6 开关", "prefer-ipv6" to "IPv6 优先", "hijack-dns" to "DNS 接管开关").forEach { (k, label) ->
                    parsed.generalOptions[k]?.let { add("$label：$it") }
                }
            },
        )
    }

    /** 预览确认后落盘导入；正文复用，脚本正文在确认时补下载。 */
    suspend fun importPreview(preview: ModulePreview, approveDns: Boolean = false): ModuleResult {
        ModuleWriteTx().use { tx ->
            // 预览阶段为了不写缓存只读取已有脚本；确认导入时补下载缺失正文，
            // 否则替换已有模块时会把新脚本静默丢掉。
            val parsed = hydrateScripts(ModuleParser.parse(preview.text), refresh = true, tx = tx)
            val sets = fetchRuleSets(parsed, tx = tx)
            saveParsedModule(
                preview.url,
                preview.name,
                preview.text,
                parsed,
                dnsApproved = approveDns,
                tx = tx,
                depsFetched = true,
                dependencyErrors = sets.errors,
                dependencyMissing = sets.missing,
            )
        }
        return ModuleResult(
            preview.name,
            preview.parsed.app,
            preview.parsed.blockLines.size,
            preview.parsed.routeRules.size,
            mitmRuleCount(preview.parsed),
            preview.parsed.ignored,
            preview.parsed.allowLines.size,
        )
    }

    private suspend fun saveParsedModule(
        target: String,
        displayName: String,
        text: String,
        parsed: ParsedModule,
        dnsApproved: Boolean? = null,
        tx: ModuleWriteTx,
        depsFetched: Boolean = false,
        dependencyErrors: List<String> = emptyList(),
        dependencyMissing: List<String> = emptyList(),
    ): ModuleResult {
        val existing = GlobalRuleStore.state.modules.firstOrNull { it.url == target }
        val id = existing?.id ?: moduleId(target)
        val moduleFile = ConfigStore.moduleFile(App.context, id)
        if (existing != null) {
            val missingNew = missingNewRuleSets(moduleFile, dependencyMissing)
            if (missingNew.isNotEmpty()) {
                throw RuntimeException(
                    "新规则集无可用正文，保留上一版模块：" +
                        missingNew.take(3).joinToString("、") +
                        if (missingNew.size > 3) " 等 ${missingNew.size} 个" else "",
                )
            }
            val missingScripts = missingNewScripts(moduleFile, text, parsed)
            if (missingScripts.isNotEmpty()) {
                throw RuntimeException(
                    "新脚本无可用正文，保留上一版模块：" +
                        missingScripts.take(3).joinToString("、") +
                        if (missingScripts.size > 3) " 等 ${missingScripts.size} 个" else "",
                )
            }
        }
        val transaction = tx
        // 手动导入没有服务器响应校验字段：正文一变就必须清空 ETag/Last-Modified，
        // 否则下一次后台同步会拿旧校验字段发条件请求，304 后继续用旧正文。
        val bodyChanged = !moduleFile.isFile ||
            runCatching { moduleFile.readText() != text }.getOrDefault(true)
        transaction.stage(moduleFile, text)
        if (!depsFetched) {
            parsed.scripts.forEach { rule ->
                if (rule.source.isNotBlank()) {
                    transaction.stage(ConfigStore.scriptCacheFile(App.context, rule.scriptPath), rule.source)
                }
            }
            fetchRuleSets(parsed, tx = transaction)
        }
        val source = ModuleSource(
            id = id,
            name = displayName.trim().ifBlank { parsed.name.ifBlank { target.removePrefix("local://").substringAfter("://").substringBefore('/').ifBlank { "模块" } } },
            url = target,
            app = parsed.app,
            iconUrl = parsed.iconUrl,
            enabled = existing?.enabled ?: true,
            updatedAt = System.currentTimeMillis(),
            blockRules = parsed.blockLines.size,
            routeRules = parsed.routeRules.size,
            mitmRules = mitmRuleCount(parsed),
            allowRules = parsed.allowLines.size,
            ignored = parsed.ignored,
            error = dependencyErrors.firstOrNull().orEmpty(),
            intervalSeconds = existing?.intervalSeconds ?: 21600L,
            lastAttemptAt = System.currentTimeMillis(),
            etag = if (bodyChanged) "" else existing?.etag ?: "",
            lastModified = if (bodyChanged) "" else existing?.lastModified ?: "",
            stale = dependencyErrors.isNotEmpty(),
            cacheBytes = text.toByteArray().size.toLong(),
            dnsApproved = dnsApproved ?: existing?.dnsApproved ?: false,
            order = existing?.order ?: -1,
        )
        withContext(Dispatchers.Main) {
          ConfigStore.withModulePublish {
            check(transaction.commit()) { "模块正文或依赖提交失败，本次导入未生效" }
            val rulesBefore = GlobalRuleStore.state
            // 正文/依赖已换入，但全局模块清单写失败时不能继续重建聚合：
            // 否则文件是新版、清单还是旧版，留下两个版本。清单失败必须回滚文件。
            val manifestWritten = GlobalRuleStore.update(App.context) { st ->
                st.copy(modules = st.modules.filterNot { it.url == target } + source)
            }
            if (!manifestWritten) {
                val restored = transaction.rollback()
                throw IllegalStateException(
                    if (restored) "模块清单写入失败，本次导入未生效"
                    else "模块清单写入失败，且回滚未完成，已保留备份",
                )
            }
            if (!rebuildModulesOrRestore(rulesBefore, null, "模块规则写入失败，本次导入未生效")) {
                GlobalRuleStore.update(App.context) { rulesBefore }
                val restored = transaction.rollback()
                throw IllegalStateException(
                    if (restored) "模块规则写入失败，本次导入未生效"
                    else "模块规则写入失败，且回滚未完成，已保留备份",
                )
            }
            transaction.seal()
          }
        }
        return ModuleResult(
            source.name,
            source.app,
            source.blockRules,
            source.routeRules,
            source.mitmRules,
            source.ignored,
            source.allowRules,
        )
    }

    data class ModuleSyncResult(val updated: Int, val errors: List<String>)

    private data class StagedModule(
        val url: String,
        val etag: String,
        val lastModified: String,
        /** 下载开始时的本地正文哈希；提交前必须仍一致，防止慢同步覆盖手动导入。 */
        val baseBodyHash: String,
        val tx: ModuleWriteTx,
        /** true=含模块正文；false=仅依赖（304/本地模块刷新脚本或规则集）。 */
        val hasBody: Boolean,
    )

    private val moduleSyncLock = Mutex()

    /** 同一订阅来源的刷新串行；不同来源互不阻塞。 */
    private val subscriptionRefreshLocks = java.util.concurrent.ConcurrentHashMap<String, Mutex>()

    private fun pluginName(url: String): String =
        url.substringBefore('?').substringBefore('#').substringAfterLast('/').removeSuffix(".lpx")

    internal data class ConfigAssets(val moduleIds: List<String>, val ruleSets: List<RuleSource>)

    internal fun registerConfigAssets(
        context: android.content.Context,
        plugins: List<ConfigPlugin>,
        ruleSets: List<RuleSource>,
    ): ConfigAssets? {
        var resultAssets: ConfigAssets? = null
        val ok = GlobalRuleStore.update(context) { state ->
            val existingUrls = state.modules.mapTo(HashSet()) { it.url }
            val added = plugins.filter { existingUrls.add(it.url) }.map { plugin ->
                ModuleSource(
                    id = moduleId(plugin.url),
                    name = plugin.name.ifBlank { pluginName(plugin.url) },
                    url = plugin.url,
                    enabled = plugin.enabled,
                )
            }
            val existingRoutingUrls = state.ruleSets.filter { it.routingOnly }.mapTo(HashSet()) { it.url }
            val addedRuleSets = ruleSets.filter { existingRoutingUrls.add(it.url) }
            resultAssets = ConfigAssets(added.filter { it.enabled }.map { it.id }, addedRuleSets.filter { it.enabled })
            if (added.isEmpty() && addedRuleSets.isEmpty()) state
            else state.copy(modules = state.modules + added, ruleSets = state.ruleSets + addedRuleSets)
        }
        return if (ok) resultAssets else null
    }

    internal suspend fun syncConfigPlugins(moduleIds: List<String>): ModuleSyncResult {
        val ids = moduleIds.toSet()
        return syncMatchingModules { it.enabled && it.id in ids }
    }

    /**
     * 同步结果写回时以「当前模块对象」为准，只合并下载/解析产出的字段。
     * 同步是慢操作：用户可能在下载期间手动关闭模块、改周期或改 URL。若直接
     * 用入队时的整条 [synced] 覆盖，会把 enabled=true 的旧状态复活，或把新
     * URL 的模块写回旧地址。enabled/intervalSeconds/url 等用户字段一律保留。
     */
    internal fun mergeModuleSyncState(current: ModuleSource, synced: ModuleSource): ModuleSource =
        current.copy(
            name = synced.name,
            app = synced.app,
            iconUrl = synced.iconUrl,
            updatedAt = synced.updatedAt,
            blockRules = synced.blockRules,
            routeRules = synced.routeRules,
            mitmRules = synced.mitmRules,
            allowRules = synced.allowRules,
            ignored = synced.ignored,
            error = synced.error,
            lastAttemptAt = synced.lastAttemptAt,
            etag = synced.etag,
            lastModified = synced.lastModified,
            stale = synced.stale,
            cacheBytes = synced.cacheBytes,
            notModified = synced.notModified,
        )

    /** 同一 id 但 URL 已在同步期间被用户改掉时，旧下载结果必须丢弃。 */
    internal fun mergeModuleSyncResults(
        current: List<ModuleSource>,
        results: Map<String, ModuleSource>,
    ): List<ModuleSource> = current.map { cur ->
        val synced = results[cur.id]
        if (synced == null || synced.url != cur.url) cur
        else mergeModuleSyncState(cur, synced)
    }

    /**
     * 拉取模块：未传 moduleId 时只处理全部启用模块；传入时只同步指定模块（含停用模块）。
     * HTTPS → 条件请求 → 校验 → 原子落盘；失败时保留上一份 good 文件，只标 stale，不清空。
     */
    suspend fun syncModules(moduleId: String? = null): ModuleSyncResult =
        syncMatchingModules { if (moduleId == null) it.enabled else it.id == moduleId }

    private suspend fun syncMatchingModules(matches: (ModuleSource) -> Boolean): ModuleSyncResult =
        withContext(Dispatchers.IO) { moduleSyncLock.withLock { syncSelectedModules(matches) } }

    private suspend fun syncSelectedModules(matches: (ModuleSource) -> Boolean): ModuleSyncResult {
        var updated = 0
        val errors = mutableListOf<String>()
        val results = mutableMapOf<String, ModuleSource>()
        // 下载结果先写 <module>.pending，脚本与规则集也暂存在同一事务里；
        // 主线程核对模块 ID/URL 仍有效后才一起原子提交。取消/删除/换址只清理
        // 暂存文件，不会把旧请求的正文或依赖写回正式缓存。
        val stagedModules = mutableMapOf<String, StagedModule>()
        // 正文或依赖实际变化的模块；304 且依赖没变时不应重建/热重载。
        val contentChanged = mutableSetOf<String>()
        var effectiveChanged = emptySet<String>()
        // 整个下载循环都放进 try：取消发生在下载下一份模块时，也必须清掉
        // stagedModules 里前面已暂存的模块，不能等进入提交阶段的 finally。
        try {
        GlobalRuleStore.state.modules.filter(matches).forEach { src ->
            val now = System.currentTimeMillis()
            val file = ConfigStore.moduleFile(App.context, src.id)
            val baseBodyHash = moduleBodyHash(file)
            // 本地模块不重新下载自身：读取已落盘的模块正文，只刷新其中引用的远程 RULE-SET。
            // 依赖失败时保留旧缓存，不把 local:// 当成非 HTTPS 远程源报错。
            if (src.url.startsWith("local://")) {
                val tx = ModuleWriteTx()
                var keep = false
                try {
                    if (!file.exists() || file.length() == 0L) throw RuntimeException("本地模块文件不存在")
                    val text = file.readText()
                    val parsedBase = ModuleParser.parse(text)
                    val before = dependencyFingerprint(parsedBase)
                    // 与远程路径同口径：模块正文不变，脚本仍按各自 script-path 刷新，
                    // 否则本地模块里「只改了脚本」永远拉不到新版正文。
                    val parsed = hydrateScripts(parsedBase, refresh = true, tx = tx)
                    // 脚本地址失效时不能拿「其他规则还有效」当整包可用：
                    // 保留上一版聚合，避免原改写规则被新模块悄悄顶掉。
                    if (parsed.scriptIssues.isNotEmpty()) {
                        throw RuntimeException(parsed.scriptIssues.joinToString("；"))
                    }
                    if (!hasUsableRules(parsed)) throw RuntimeException("没有可用的 DNS/分流或 MITM/重写规则")
                    val sets = fetchRuleSets(parsed, src.name, tx = tx)
                    errors.addAll(sets.errors)
                    val changed = parsed.scriptIssues.isEmpty() && dependencyFingerprint(parsed, tx) != before
                    if (changed) {
                        contentChanged.add(src.id)
                        stagedModules[src.id] = StagedModule(src.url, src.etag, src.lastModified, baseBodyHash, tx, hasBody = false)
                        keep = true
                    }
                    results[src.id] = src.copy(
                        lastAttemptAt = now,
                        error = sets.errors.firstOrNull().orEmpty(),
                        stale = sets.errors.isNotEmpty(),
                        cacheBytes = file.length(),
                        blockRules = parsed.blockLines.size,
                        routeRules = parsed.routeRules.size,
                        mitmRules = mitmRuleCount(parsed),
                        allowRules = parsed.allowLines.size,
                        ignored = parsed.ignored,
                    )
                    updated++
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    errors.add("${src.name}: ${e.message ?: "本地模块读取失败"}")
                    results[src.id] = src.copy(
                        lastAttemptAt = now,
                        error = e.message ?: "本地模块读取失败",
                        stale = file.exists() && file.length() > 0,
                        cacheBytes = if (file.exists()) file.length() else 0,
                    )
                } finally {
                    if (!keep) tx.close()
                }
                return@forEach
            }
            if (!src.url.startsWith("https://")) {
                results[src.id] = src.copy(
                    error = "远程模块只允许 HTTPS，已保留旧缓存",
                    stale = file.exists() && file.length() > 0,
                    lastAttemptAt = now,
                )
                errors.add("${src.name}: 非 HTTPS 源未更新")
                return@forEach
            }
            val tx = ModuleWriteTx()
            var keep = false
            try {
                val conditional = buildMap {
                    if (file.length() > 0L) {
                        if (src.etag.isNotBlank()) put("If-None-Match", src.etag)
                        if (src.lastModified.isNotBlank()) put("If-Modified-Since", src.lastModified)
                    }
                }
                val fetched = fetchTextResult(
                    src.url,
                    maxBytes = 4 * 1024 * 1024,
                    headers = headerMapFor(settings.current(), src.url) + conditional,
                )
                if (fetched.status == 304) {
                    if (!file.exists() || file.length() == 0L) throw RuntimeException("304 但没有本地缓存")
                    // 模块正文没变，但它引用的远程规则集与脚本仍可能单独更新：
                    // 规则集按各自 URL 刷新；脚本也必须按各自 script-path 刷新，
                    // 否则「只改了脚本」的模块永远拉不到新正文（脚本缓存一直是旧的）。
                    val parsedBase = ModuleParser.parse(file.readText())
                    val before = dependencyFingerprint(parsedBase)
                    val parsed = hydrateScripts(parsedBase, refresh = true, tx = tx)
                    val sets = fetchRuleSets(parsed, src.name, tx = tx)
                    // 依赖确实变了才重建；脚本刷新失败时不能把「缺口」当成
                    // 新版本发布，否则会拿旧正文配不完整脚本重建聚合。
                    val changed = parsed.scriptIssues.isEmpty() && dependencyFingerprint(parsed, tx) != before
                    errors.addAll(sets.errors)
                    errors.addAll(parsed.scriptIssues)
                    if (changed) {
                        contentChanged.add(src.id)
                        updated++
                        stagedModules[src.id] = StagedModule(src.url, src.etag, src.lastModified, baseBodyHash, tx, hasBody = false)
                        keep = true
                    }
                    results[src.id] = src.copy(
                        lastAttemptAt = now,
                        error = (sets.errors + parsed.scriptIssues).firstOrNull().orEmpty(),
                        stale = sets.errors.isNotEmpty() || parsed.scriptIssues.isNotEmpty(),
                        notModified = true,
                        cacheBytes = file.length(),
                        etag = fetched.headers["etag"] ?: src.etag,
                        lastModified = fetched.headers["last-modified"] ?: src.lastModified,
                    )
                    return@forEach
                }
                ModuleFetchPolicy.contentTypeError(fetched.headers["content-type"])
                    ?.let { throw RuntimeException(it) }
                val text = fetched.text
                ModuleFetchPolicy.sizeError(text.toByteArray().size.toLong())?.let { throw RuntimeException(it) }
                ModuleFetchPolicy.controlCharError(text)?.let { throw RuntimeException(it) }
                val parsed = hydrateScripts(ModuleParser.parse(text), refresh = true, tx = tx)
                if (parsed.scriptIssues.isNotEmpty()) {
                    // 新脚本地址下载/校验失败：整包保留上一版，不发布半套模块。
                    throw RuntimeException(parsed.scriptIssues.joinToString("；"))
                }
                if (!hasUsableRules(parsed)) throw RuntimeException("没有可用的 DNS/分流或 MITM/重写规则")
                // 新版模块可能把规则集换到一个从未缓存过的新地址。下载失败且无缓存时，
                // 聚合会静默跳过这条 RULE-SET，旧版已有的拦截/分流随之失效；因此先和
                // 上一版模块的依赖集合对比，新依赖没有可用正文就整包保留上一版。
                tx.stage(file, text)
                val sets = fetchRuleSets(parsed, src.name, tx = tx)
                errors.addAll(sets.errors)
                val missingNew = missingNewRuleSets(file, sets.missing)
                if (missingNew.isNotEmpty()) {
                    throw RuntimeException(
                        "新规则集无可用正文，保留上一版模块：" +
                            missingNew.take(3).joinToString("、") +
                            if (missingNew.size > 3) " 等 ${missingNew.size} 个" else "",
                    )
                }
                stagedModules[src.id] = StagedModule(
                    src.url,
                    src.etag,
                    src.lastModified,
                    baseBodyHash,
                    tx,
                    hasBody = true,
                )
                contentChanged.add(src.id)
                keep = true
                results[src.id] = src.copy(
                    name = if (src.name.isBlank() || (src.updatedAt == 0L && src.name == pluginName(src.url))) {
                        parsed.name.ifBlank { src.name }
                    } else src.name,
                    app = parsed.app.ifBlank { src.app },
                    iconUrl = parsed.iconUrl,
                    updatedAt = now,
                    lastAttemptAt = now,
                    blockRules = parsed.blockLines.size,
                    routeRules = parsed.routeRules.size,
                    mitmRules = mitmRuleCount(parsed),
                    allowRules = parsed.allowLines.size,
                    ignored = parsed.ignored,
                    error = sets.errors.firstOrNull().orEmpty(),
                    stale = sets.errors.isNotEmpty(),
                    notModified = false,
                    cacheBytes = text.toByteArray().size.toLong(),
                    etag = fetched.headers["etag"] ?: "",
                    lastModified = fetched.headers["last-modified"] ?: "",
                )
                updated++
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val msg = "${src.name}: ${e.message ?: "下载失败"}"
                errors.add(msg)
                val cached = file.exists() && file.length() > 0
                results[src.id] = src.copy(
                    lastAttemptAt = now,
                    error = e.message ?: "下载失败",
                    stale = cached,
                    cacheBytes = if (cached) file.length() else 0,
                )
            } finally {
                if (!keep) tx.close()
            }
        }
        ruleSetCommitLock.withLock {
        withContext(Dispatchers.Main) {
          ConfigStore.withModulePublish {
            // 提交前以主线程当前状态为准：下载期间删除模块或改 URL 的，
            // 旧请求只能清掉自己的暂存文件。
                val currentModules = GlobalRuleStore.state.modules
                val failedCommit = mutableSetOf<String>()
                val abortedCommit = mutableSetOf<String>()
                val committed = mutableSetOf<String>()
                val pendingIds = stagedModules.filterValues { it.hasBody }.keys.toSet()
                val committedTxs = mutableListOf<ModuleWriteTx>()
                stagedModules.forEach { (id, staged) ->
                    val current = currentModules.firstOrNull { it.id == id }
                    val currentBodyHash = moduleBodyHash(ConfigStore.moduleFile(App.context, id))
                    if (current == null ||
                        current.url != staged.url ||
                        current.etag != staged.etag ||
                        current.lastModified != staged.lastModified ||
                        // 手动导入可能沿用旧 ETag/Last-Modified 但已换正文；
                        // 只比校验字段会让慢到的后台结果覆盖新正文，必须比正文哈希。
                        currentBodyHash != staged.baseBodyHash
                    ) {
                        // 下载期间模块被删除/换址，或已有更新版本：本笔不能提交，
                        // 也不能让 results 里的新 ETag 覆盖当前状态。
                        abortedCommit.add(id)
                        staged.tx.close()
                    } else if (!staged.tx.commit()) {
                        failedCommit.add(id)
                        staged.tx.close()
                        errors.add("${current.name.ifBlank { id }}: 模块${if (staged.hasBody) "正文与依赖" else "依赖"}提交失败，本次未生效")
                    } else {
                        // 304 等没有新正文的依赖变更保留在 contentChanged；
                        // 正文/依赖一起提交成功后才算本次实际变更。
                        committed.add(id)
                        committedTxs.add(staged.tx)
                    }
                }
                // 有暂存正文的模块必须提交成功；没有暂存的 304 依赖变更直接算。
                val changed = contentChanged
                    .filter { it !in pendingIds || it in committed }
                    .toSet() - failedCommit - abortedCommit
                effectiveChanged = changed
                (failedCommit + abortedCommit).forEach { id ->
                    // 提交失败/被更新的模块状态取代时，结果里还带着本次下载的新
                    // ETag/lastModified。若同批其他模块成功，合并会把这份新校验字段
                    // 写回；下次 304 就会用旧正文冒充新版本。恢复当前旧值或移除。
                    if (id in abortedCommit) {
                        results.remove(id)
                    } else {
                        val current = currentModules.firstOrNull { it.id == id }
                        if (current != null) {
                            results[id] = current.copy(
                                lastAttemptAt = System.currentTimeMillis(),
                                error = "模块提交失败",
                                stale = true,
                            )
                        } else {
                            results.remove(id)
                        }
                    }
                    updated = (updated - 1).coerceAtLeast(0)
                }
                // 只合并同步字段，不在写回时复活用户刚关闭的模块。
                if (changed.isNotEmpty()) {
                    val rulesBefore = GlobalRuleStore.state
                    val manifestWritten = GlobalRuleStore.update(App.context) { st ->
                        st.copy(modules = mergeModuleSyncResults(st.modules, results))
                    }
                    if (!manifestWritten) {
                        // 正文/依赖已提交但全局清单没写进去：按提交逆序回滚文件，
                        // 不能留下“文件新版、清单旧版”的两套版本。
                        val restored = committedTxs.asReversed()
                            .map { tx -> runCatching { tx.rollback() }.getOrDefault(false) }
                            .all { it }
                        errors.add(
                            if (restored) "模块清单写入失败，本次同步未生效"
                            else "模块清单写入失败，且回滚未完成，已保留备份",
                        )
                        updated = 0
                        effectiveChanged = emptySet()
                    } else if (!rebuildModulesOrRestore(rulesBefore, null, "模块规则写入失败，本次同步未生效")) {
                        // 正文、脚本、规则集属于同一事务，聚合失败时按提交逆序一起回滚；
                        // 两个事务先后写同一缓存时，正序回滚会把第一个事务的新内容留下。
                        val restored = committedTxs.asReversed()
                            .map { tx -> runCatching { tx.rollback() }.getOrDefault(false) }
                            .all { it }
                        errors.add(
                            if (restored) "模块规则写入失败，本次同步未生效"
                            else "模块规则写入失败，且回滚未完成，已保留备份",
                        )
                        updated = 0
                        effectiveChanged = emptySet()
                    } else {
                        // 聚合成功后才删回滚副本；失败时它还要用于还原。
                        committedTxs.forEach { it.seal() }
                    }
                } else {
                    // 内容没变也要合并同步元数据（etag/时间），但不重建聚合。
                    val manifestWritten = GlobalRuleStore.update(App.context) { st ->
                        st.copy(modules = mergeModuleSyncResults(st.modules, results))
                    }
                    if (!manifestWritten) {
                        errors.add("模块清单写入失败，本次同步状态未写回")
                    }
                }
            }
          }
        }
        } finally {
            // 取消/异常：未提交的暂存文件全部清理，正式模块文件不动。
            stagedModules.values.forEach { runCatching { it.tx.close() } }
            stagedModules.clear()
        }
        if (effectiveChanged.isNotEmpty() && runtime.current().connected) {
            withContext(Dispatchers.Main) { ApplyCoordinator.requestApply(App.context, "配置变更") }
        }
        return ModuleSyncResult(updated, errors)
    }

    suspend fun setModuleEnabled(id: String, enabled: Boolean) = withContext(Dispatchers.Main) {
        GlobalRuleStore.update(App.context) { st ->
            st.copy(modules = st.modules.map { if (it.id == id) it.copy(enabled = enabled) else it })
        }
        // 三份聚合没全部落盘成功时不能提交：把开关回滚到原值，
        // 既不请求热重载，也不让界面显示成「已应用」。
        if (!ConfigStore.rebuildModules(App.context, settings.current())) {
            GlobalRuleStore.update(App.context) { st ->
                st.copy(modules = st.modules.map { if (it.id == id) it.copy(enabled = !enabled) else it })
            }
            messages.show("模块规则写入失败，开关已保持原状态")
            return@withContext
        }
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
        if (enabled && GlobalRuleStore.state.modules.any { it.id == id && it.url.startsWith("https://") && it.updatedAt == 0L }) {
            val result = syncConfigPlugins(listOf(id))
            result.errors.firstOrNull()?.let { messages.show(it) }
        }
    }

    /** U2：只改 Profile 内模块顺序，重建规则后热重载，identity 不变。 */
    suspend fun moveModule(from: Int, to: Int) = withContext(Dispatchers.Main) {
        val moved = ModuleOrder.move(GlobalRuleStore.orderedModules(), from, to)
        val rulesBefore = GlobalRuleStore.state
        GlobalRuleStore.update(App.context) { st -> st.copy(modules = moved) }
        if (!rebuildModulesOrRestore(rulesBefore, null, "模块顺序写入失败，已保持原顺序")) return@withContext
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
    }

    /** 长按拖拽松手后一次落盘，避免拖动过程中反复重建规则。 */
    suspend fun reorderModule(id: String, to: Int) = withContext(Dispatchers.Main) {
        val ordered = GlobalRuleStore.orderedModules()
        val from = ordered.indexOfFirst { it.id == id }
        if (from >= 0) {
            val moved = ModuleOrder.move(ordered, from, to)
            val rulesBefore = GlobalRuleStore.state
            GlobalRuleStore.update(App.context) { st -> st.copy(modules = moved) }
            if (!rebuildModulesOrRestore(rulesBefore, null, "模块顺序写入失败，已保持原顺序")) return@withContext
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
        }
    }

    /** 编辑模块的 #!app 分组元数据；这不是系统级 UID 隔离开关。 */
    suspend fun setModuleApp(id: String, app: String) = withContext(Dispatchers.Main) {
        GlobalRuleStore.update(App.context) { st ->
            st.copy(modules = st.modules.map { if (it.id == id) it.copy(app = app.trim()) else it })
        }
    }

    suspend fun deleteModule(id: String) = withContext(Dispatchers.Main) {
        // 删除和导入/后台同步共用发布事务：导出若在「清单已删、正文文件还在」
        // 或「正文已删、清单还没写完」的窗口读到半套版本，会生成缺正文的备份。
        ConfigStore.withModulePublish {
            val rulesBefore = GlobalRuleStore.state
            GlobalRuleStore.update(App.context) { st -> st.copy(modules = st.modules.filterNot { it.id == id }) }
            if (!rebuildModulesOrRestore(rulesBefore, null, "模块规则写入失败，删除已取消")) return@withModulePublish
            runCatching { ConfigStore.moduleFile(App.context, id).delete() }
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
        }
    }

    private suspend fun applyRemoteConfig(o: JSONObject, url: String, profileName: String): Pair<AppConfig, List<RuleSource>> = withContext(Dispatchers.Main) {
        val version = o.optInt("version", 1)
        if (version !in 1..2) throw RuntimeException("不支持的配置版本：$version")
        val dns = o.optJSONObject("dns")
        val routing = o.optJSONObject("routing")
        val explicitFallback = dns?.takeIf { it.has("fallback") && !it.isNull("fallback") }?.optString("fallback")?.trim()
        var headerName = dns?.optString("header_name", "")?.trim().orEmpty()
        var headerValue = dns?.optString("header_value", "")?.trim().orEmpty()
        dns?.optJSONObject("headers")?.let { h ->
            val key = h.keys().asSequence().firstOrNull()
            if (!key.isNullOrBlank()) {
                headerName = key
                headerValue = h.optString(key, "")
            }
        }
        val sources = mutableListOf<RuleSource>()
        o.optJSONArray("rule_sources")?.let { arr ->
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val id = item.optString("id", "source_$i").trim()
                val ruleUrl = item.optString("url", "").trim()
                if (ruleUrl.isBlank()) continue
                sources.add(
                    RuleSource(
                        id = id.ifBlank { "source_$i" },
                        url = ruleUrl,
                        format = item.optString("format", "adblock"),
                        enabled = item.optBoolean("enabled", true),
                    ),
                )
            }
        }
        val legacyRuleUrl = o.optString("rules_url", "").trim()
        if (sources.isEmpty() && legacyRuleUrl.isNotBlank()) {
            sources.add(RuleSource("ads", legacyRuleUrl, "adblock", true))
        }
        if (sources.map { it.id }.distinct().size != sources.size) {
            throw RuntimeException("rule_sources 中存在重复 id")
        }

        val next = App.container.config.saveCurrent { current ->
            current.copy(
                mode = o.optString("mode", current.mode),
                remoteConfigUrl = url,
                remoteConfigName = o.optString("name", current.remoteConfigName),
                remoteConfigUpdatedAt = System.currentTimeMillis(),
                remoteConfigFormat = ConfigFormat.MANIFEST.name,
                remoteConfigInterval = (o.optLong("update_interval", 21600L) * 1000L).coerceIn(300_000L, 7L * 24 * 3600_000L),
                dnsUpstream = dns?.optString("upstream", current.dnsUpstream) ?: current.dnsUpstream,
                dnsFallback = explicitFallback ?: current.dnsFallback,
                dnsBootstrap = dns?.optString("bootstrap", current.dnsBootstrap) ?: current.dnsBootstrap,
                dnsHeaderName = headerName,
                dnsHeaderValue = headerValue,
                dnsCacheTtl = (dns?.optInt("cache_ttl", current.dnsCacheTtl) ?: current.dnsCacheTtl).coerceIn(30, 86400),
                dnsQueryLog = dns?.optBoolean("query_log", current.dnsQueryLog) ?: current.dnsQueryLog,
                dnsPolicies = dns?.optJSONArray("policies")?.let { arr ->
                    (0 until arr.length()).mapNotNull { i ->
                        val o = arr.optJSONObject(i) ?: return@mapNotNull null
                        val p = o.optString("pattern").trim()
                        val sv = o.optString("servers").trim()
                        if (p.isBlank() || sv.isBlank()) null else com.namu.dns.core.config.DnsPolicyRule(p, sv)
                    }
                } ?: current.dnsPolicies,
                dnsHijack = if (dns?.has("hijack") == true) dns.optBoolean("hijack") else current.dnsHijack,
                allowDnsFallback = when {
                    dns?.has("fail_closed") == true -> !dns.optBoolean("fail_closed")
                    explicitFallback != null -> explicitFallback.isNotBlank()
                    else -> current.allowDnsFallback
                },
                cnDirect = routing?.optBoolean("cn_direct", current.cnDirect) ?: current.cnDirect,
                finalPolicy = routing?.optString("final_policy", current.finalPolicy) ?: current.finalPolicy,
                finalPolicySource = if (routing?.has("final_policy") == true) "" else current.finalPolicySource,
                ruleSources = if (sources.isEmpty()) current.ruleSources else sources,
            )
        } ?: throw RuntimeException("远端配置保存失败")
        next to next.ruleSources
    }

    /** 拉取远端配置：旧 manifest 走原有字段合并，其余格式复用首次导入的解析器。 */
    suspend fun importRemoteConfig(
        url: String,
        profileName: String = App.container.config.activeName(),
    ): RemoteConfigResult = withContext(Dispatchers.IO) {
        val profile = withContext(Dispatchers.Main) { App.container.config.current() }
        val raw = fetchText(
            url,
            maxBytes = 2 * 1024 * 1024,
            headers = headerMapFor(profile, url),
        )
        // 单配置始终可读；地址被清空或改成别的 URL 都视为已改变，避免把旧源覆盖到新源上。
        val currentUrl = withContext(Dispatchers.Main) { App.container.config.current().remoteConfigUrl }
        if (currentUrl != profile.remoteConfigUrl && currentUrl != url.trim()) {
            throw RuntimeException("远端配置地址已改变")
        }
        val savedFormat = profile.remoteConfigFormat.trim().takeIf { it.isNotEmpty() }
            ?.let { name -> ConfigFormat.entries.firstOrNull { it.name == name } }
        val manifest = savedFormat == ConfigFormat.MANIFEST ||
            (savedFormat == null && ConfigSourceRegistry.looksLikeLegacyManifest(raw))
        if (manifest) {
            val o = try {
                JSONObject(raw)
            } catch (e: Exception) {
                throw RuntimeException("配置不是有效 JSON：${e.message}")
            }
            val (cfg, sources) = applyRemoteConfig(o, url.trim(), profileName)
            // 先同步再提交 URL：同 ID 换址时，新地址下载/校验失败必须继续用旧
            // URL 和旧缓存，不能提前把全局来源切到新地址后让旧规则失去引用。
            val sync = if (sources.any { it.enabled }) syncRuleSources(sources, profileName)
                else RuleSyncResult(0, 0, emptyList())
            RemoteConfigResult(
                name = cfg.remoteConfigName.ifBlank { "远端配置" },
                sources = sources.size,
                lines = sync.lines,
                errors = sync.errors,
            )
        } else {
            val parsed = ConfigSourceRegistry.parseAs(savedFormat, raw, profile)
            if (!parsed.preview.canImport) {
                val detail = parsed.preview.errors.firstOrNull()?.message
                    ?: parsed.preview.reason.ifBlank { "格式无法识别" }
                throw RuntimeException("远端配置解析失败：$detail")
            }
            val applied = withContext(Dispatchers.Main) {
                App.container.config.importIntoCurrent(
                    raw,
                    url.trim(),
                    savedFormat ?: parsed.preview.format,
                )
            }
            if (!applied) throw RuntimeException("远端配置校验、资产注册或原子应用失败")
            val cfg = withContext(Dispatchers.Main) { App.container.config.current() }
            RemoteConfigResult(
                name = cfg.remoteConfigName.ifBlank { profileName },
                sources = cfg.ruleSources.size,
                lines = 0,
                errors = emptyList(),
            )
        }
    }

    suspend fun updateAdsRules(
        url: String,
        profileName: String = App.container.config.activeName(),
    ): Int = withContext(Dispatchers.IO) {
        val text = fetchText(url, maxBytes = 8 * 1024 * 1024, headers = headerMapFor(settings.current(), url))
        validateRules(text)
        val file = ConfigStore.globalRuleSetFile(App.context, url)
        ConfigStore.writeAtomicPublic(file, text)
        check(file.readText() == text) { "规则缓存写入失败" }
        withContext(Dispatchers.Main) {
            val rulesBefore = GlobalRuleStore.state
            GlobalRuleStore.update(App.context) { st ->
                val exist = st.ruleSets.firstOrNull { it.url == url && !it.routingOnly }
                val src = (exist ?: RuleSource(id = "legacy-ads-url", url = url)).copy(
                    updatedAt = System.currentTimeMillis(),
                    lines = text.lines().size,
                    error = "",
                    stale = false,
                    cacheBytes = file.length(),
                    format = detectRuleSourceFormat(text, exist?.format ?: "adblock"),
                )
                st.copy(ruleSets = st.ruleSets.filterNot { it.url == url && !it.routingOnly } + src)
            }
            if (!rebuildModulesOrRestore(rulesBefore, null, "模块规则写入失败，本次广告规则更新未生效")) {
                throw IllegalStateException("模块规则写入失败，本次广告规则更新未生效")
            }
        }
        text.lines().size
    }

    /** 启动时按需拉取广告规则；成功后返回 true。 */
    suspend fun autoUpdateRulesIfDue(): Boolean = withContext(Dispatchers.IO) {
        val (profileName, cfg) = withContext(Dispatchers.Main) {
            App.container.config.activeName() to settings.current()
        }
        if (!cfg.autoUpdateRules) return@withContext false
        val failures = mutableListOf<String>()
        var updated = false
        val now = System.currentTimeMillis()
        // 远端配置到期才拉；没到期不能挡住下面独立规则集的到期判断。
        if (cfg.remoteConfigUrl.isNotBlank()) {
            val age = now - cfg.remoteConfigUpdatedAt
            val due = cfg.remoteConfigUpdatedAt <= 0L || age >= cfg.remoteConfigInterval
            if (due) {
                try {
                    importRemoteConfig(cfg.remoteConfigUrl, profileName)
                    updated = true
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failures.add("远端配置：${e.message ?: "拉取失败"}")
                }
            }
        }
        // 独立规则集按各自 lastAttemptAt 判断：即使保留远端配置 URL，也要继续更新。
        val dueSets = GlobalRuleStore.state.ruleSets.filter {
            it.enabled && now - it.lastAttemptAt >= 12L * 60 * 60 * 1000
        }
        if (dueSets.isNotEmpty()) {
            val sync = syncRuleSources(dueSets, profileName)
            if (sync.updated > 0) updated = true
            failures.addAll(sync.errors)
        }
        // 临时失败交给 WorkManager 退避重试；成功的来源 lastAttemptAt 已刷新，
        // 重试时只会再碰失败的条目。
        if (failures.isNotEmpty()) {
            throw IllegalStateException(failures.first().take(300))
        }
        updated
    }

    suspend fun updateCnIp(url: String): Int = withContext(Dispatchers.IO) {
        val text = fetchText(url, maxBytes = 16 * 1024 * 1024)
        if (text.isBlank()) throw RuntimeException("IP 库内容为空")
        val file = File(App.context.filesDir, "cnip.txt")
        val tmp = File(App.context.filesDir, "cnip.txt.tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(file)) {
            tmp.copyTo(file, overwrite = true)
            tmp.delete()
        }
        text.lines().size
    }

    suspend fun ping(host: String, port: Int, method: String = "tcp"): Long? = withContext(Dispatchers.IO) {
        if (method == "tls") pingTls(host, port) else pingTcp(host, port)
    }

    private fun pingTcp(host: String, port: Int): Long? {
        val start = System.currentTimeMillis()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 3000)
            }
            System.currentTimeMillis() - start
        } catch (_: Exception) {
            null
        }
    }

    /** TLS 握手测速：适合 TLS 节点，能覆盖 TCP 端口通但证书握手被墙的情况。 */
    private fun pingTls(host: String, port: Int): Long? {
        val start = System.currentTimeMillis()
        return try {
            val raw = SSLSocketFactory.getDefault().createSocket()
            raw.connect(InetSocketAddress(host, port), 3000)
            raw.soTimeout = 3000
            (raw as SSLSocket).use { socket -> socket.startHandshake() }
            System.currentTimeMillis() - start
        } catch (_: Exception) {
            null
        }
    }

    /** 端到端测速：内核经真实代理协议转发 GET，返回 name→延迟ms（失败 null）。
     *  并发与超时都在内核侧控制；内核不可用时返回空表，调用方按未测速处理。 */
    /** 最近一次测速：节点名→失败桶（timeout/connect/tls/http4xx/proxy/parse），UI 据此显示归类。 */
    var probeFailReason: Map<String, String> = emptyMap()
        private set

    /** 最近一次测速：失败桶→条数，诊断 probeFailByReason 用。 */
    var probeFailByReason: Map<String, Int> = emptyMap()
        private set

    fun probeFailLabel(reason: String?): String = when (reason) {
        "timeout" -> "超时"
        "connect" -> "拒连"
        "tls" -> "TLS"
        "http4xx" -> "4xx"
        "proxy" -> "节点"
        "parse" -> "响应"
        else -> "失败"
    }

    suspend fun probeNodes(nodes: List<NodeInfo>, url: String = ""): List<Pair<String, Long?>> =
        withContext(Dispatchers.IO) {
            if (nodes.isEmpty()) return@withContext emptyList()
            val payload = JSONObject().apply {
                put("nodes", JSONArray().apply { nodes.forEach { put(it.toJson(includeSource = false)) } })
                put("url", url.ifBlank { "http://www.gstatic.com/generate_204" })
                put("timeoutMs", 5000)
            }
            val obj = runCatching { JSONObject(NativeCore.nativeProbeNodes(payload.toString())) }
                .getOrNull() ?: return@withContext emptyList()
            val arr = obj.optJSONArray("results") ?: return@withContext emptyList()
            val map = HashMap<String, Long?>()
            val reasons = HashMap<String, String>()
            for (i in 0 until arr.length()) {
                val r = arr.optJSONObject(i) ?: continue
                val name = r.optString("name")
                val ok = r.optBoolean("ok")
                map[name] = if (ok) r.optLong("ms") else null
                if (!ok) reasons[name] = r.optString("reason", "connect")
            }
            probeFailReason = reasons
            val byReason = HashMap<String, Int>()
            obj.optJSONObject("failByReason")?.let { fo ->
                fo.keys().forEach { k -> byReason[k] = fo.optInt(k) }
            }
            probeFailByReason = byReason
            nodes.mapNotNull { node ->
                if (node.name in map) node.name to map[node.name] else null
            }
        }

    internal fun applyNodeLatencies(
        current: List<NodeInfo>,
        tested: Map<String, NodeInfo>,
        results: Map<String, Long?>,
    ): List<NodeInfo> = current.map { node ->
        if (node.name in results && tested[node.name]?.testIdentity() == node.testIdentity()) {
            node.copy(latency = results[node.name])
        } else node
    }

    /** 手动测试全部节点，仅更新测得的延迟。 */
    suspend fun testAllNodes(): Int = withContext(Dispatchers.IO) {
        val profile = settings.activeConfigName()
        val snapshot = settings.current().nodes
        val results = probeNodes(snapshot).toMap()
        if (results.isEmpty()) return@withContext 0
        val tested = snapshot.associateBy { it.name }
        withContext(Dispatchers.Main) {
            if (settings.activeConfigName() == profile) {
                settings.update { it.copy(nodes = applyNodeLatencies(it.nodes, tested, results)) }
            }
        }
        results.count { it.value != null }
    }

    /** MITM 总开关（设备级）：写全局 → 重建合并 → 运行中热重载。 */
    suspend fun setMitmEnabled(enabled: Boolean) = updateScope { it.copy(enabled = enabled) }

    /** 手动 MITM 域名（支持 *.example.com 通配）。 */
    suspend fun setMitmHostnames(hostnames: List<String>) = updateScope { it.copy(hostnames = hostnames) }

    /** 永不 MITM 的跳过域名（银行/支付等）。 */
    suspend fun setMitmSkip(hostnames: List<String>) = updateScope { it.copy(skipHostnames = hostnames) }

    /** 灰度：MITM 上游连接池；默认关闭，只影响新连接。 */
    suspend fun setMitmPoolEnabled(on: Boolean) =
        updateScope { it.copy(poolEnabled = on, poolIdleSecs = it.poolIdleSecs) }

    /**
     * 按 App MITM：mode = all / allow / deny，apps 是包名列表。
     * 写配置后重建模块并热重载；包名到 UID 的展开在下发内核时完成。
     */
    suspend fun setMitmApps(mode: String, apps: List<String>) =
        updateScope { it.copy(appMode = mode, apps = apps) }

    /**
     * 脚本参数当前值：写配置后只把新值推给运行中的内核，不重建 MITM/不重编译脚本。
     * 下一次启动会通过 buildNative 下发同一份覆盖值。
     */
    suspend fun setMitmScriptArguments(script: com.namu.dns.core.config.ScriptConfig, values: Map<String, String>) =
        withContext(Dispatchers.IO) {
            val key = ConfigStore.scriptArgumentKey(script)
            GlobalRuleStore.update(App.context) { st ->
                st.copy(scriptArguments = st.scriptArguments + (key to values))
            }
            val next = settings.current()
            if (runtime.current().connected) {
                val payload = JSONObject().apply {
                    put("key", key)
                    put("values", JSONObject(values as Map<*, *>))
                }
                NativeCore.nativeSetScriptArguments(payload.toString())
            }
            next
        }

    private suspend fun updateScope(transform: (GlobalRuleStore.MitmScope) -> GlobalRuleStore.MitmScope) =
        withContext(Dispatchers.Main) {
            val rulesBefore = GlobalRuleStore.state
            GlobalRuleStore.update(App.context) { st -> st.copy(scope = transform(st.scope)) }
            if (!rebuildModulesOrRestore(rulesBefore, null, "MITM 配置写入失败，已保持原设置")) return@withContext
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
        }

    // ---------- 3.0.18 全局规则/模块操作 ----------

    private suspend fun applyGlobal(transform: (GlobalRuleStore.State) -> GlobalRuleStore.State) =
        withContext(Dispatchers.Main) {
            val rulesBefore = GlobalRuleStore.state
            GlobalRuleStore.update(App.context, transform)
            if (!rebuildModulesOrRestore(rulesBefore, null, "规则写入失败，已保持原配置")) return@withContext
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
        }

    /** 3.8.6：规则集 id 为 url 哈希；导入后按此定位补开关。 */
    fun ruleSetIdForUrl(url: String): String = moduleId(url.trim())

    /**
     * 3.8.8：规则/规则集导入统一入口（本地规则对话框的类型+策略选择）。
     * REJECT → 非 routingOnly 源，进 DNS 过滤；DIRECT/PROXY/策略组 → routingOnly 源
     * + cfg.rules 引用行（插在 FINAL 前），源本身归规则集页管理。
     */
    suspend fun importRuleSetTyped(
        kind: String,
        url: String,
        action: String,
    ): RuleSetImport.ImportSummary = withContext(Dispatchers.IO) {
        val target = url.trim()
        if (target.isBlank()) throw RuntimeException("规则集来源为空")
        val text = fetchText(target, maxBytes = 8 * 1024 * 1024, headers = headerMapFor(settings.current(), target), strictUtf8 = true)
        validateRules(text)
        // 导入同样要过「真伪」判定：HTTP 200 的错误正文能过 validateRules，
        // 写进缓存后内核一条规则都读不出来，等于把这条源清空了。
        val guardKind = if (detectRuleSourceFormat(text, "adblock") == "domain") "DOMAIN-SET" else "RULE-SET"
        check(RuleContentGuard.count(text, guardKind) > 0) { "规则集解析不出任何规则（可能是错误页或不受支持的格式）" }
        // 拦截源还要过 DNS 可用性校验：纯 IP-CIDR 列表能过 count，但内核整条跳过，
        // 结果是「导入成功、实际 0 条」，原本拦住的广告域名被静默放行。
        val actionLower = action.trim().lowercase()
        val isBlock = actionLower == "block" || actionLower == "deny" || actionLower.startsWith("reject")
        val dnsUsable = countDnsUsable(text)
        val connectionUsable = countConnectionUsable(text, guardKind)
        check(dnsUsable > 0 || connectionUsable > 0) {
            "规则集在 DNS 过滤和连接层都没有可用规则（可能是错误页或不受支持的格式）"
        }
        // 纯 IP/CIDR 表在 DNS 层天然没有条目，但连接层可以整表 REJECT；
        // 只要有一层可用就允许导入，纯连接层时改为分流源。
        val connectionOnly = isBlock && dnsUsable == 0 && connectionUsable > 0
        if (isBlock && !connectionOnly) {
            check(dnsUsable > 0) {
                "该列表只含 IP-CIDR/GEOIP/端口等分流规则，DNS 拦截层无法使用；请改用分流规则集导入"
            }
        }
        ruleSetCommitLock.withLock {
        val file = ConfigStore.globalRuleSetFile(App.context, target)
        val hadPrev = file.exists()
        val prevBackup = if (hadPrev) {
            val backup = java.io.File(file.parentFile, "${file.name}.txbak")
            check(runCatching { file.copyTo(backup, overwrite = true); true }.getOrDefault(false)) {
                "原规则缓存备份失败，本次规则集导入已取消"
            }
            backup
        } else null
        val cacheWritten = ConfigStore.writeAtomicPublic(file, text) &&
            runCatching { file.readText() == text }.getOrDefault(false)
        if (!cacheWritten) {
            val restored = restoreRuleSetCache(file, hadPrev, prevBackup)
            throw IllegalStateException(
                if (restored) "规则缓存写入失败" else "规则缓存写入失败，且回滚未完成，已保留备份",
            )
        }
        val routing = !isBlockAction(action) || connectionOnly
        withContext(Dispatchers.Main) {
            // 3.8.9：一个 URL 只保留一条源（id 是 URL 哈希，同 URL 异策略复用并切换 routingOnly）。
            val rulesBefore = GlobalRuleStore.state
            val cfgBefore = settings.current()
            val manifestWritten = GlobalRuleStore.update(App.context) { st ->
                st.copy(
                    ruleSets = RuleSetImport.mergeSource(
                        st.ruleSets,
                        RuleSetImport.SourceUpdate(
                            url = target,
                            routingOnly = routing,
                            updatedAt = System.currentTimeMillis(),
                            lines = text.lines().size,
                            cacheBytes = file.length(),
                            format = detectRuleSourceFormat(text, st.ruleSets.firstOrNull { it.url == target }?.format ?: "adblock"),
                            declaredName = RuleSetImport.declaredName(text),
                        ),
                        ::moduleId,
                    ),
                )
            }
            if (!manifestWritten) {
                val restored = withContext(Dispatchers.IO) { restoreRuleSetCache(file, hadPrev, prevBackup) }
                throw IllegalStateException(
                    if (restored) "规则清单写入失败，本次规则集导入未生效"
                    else "规则清单写入失败，且回滚未完成，已保留备份",
                )
            }
            val sourceId = GlobalRuleStore.state.ruleSets
                .firstOrNull { it.url == target }?.id
                ?: moduleId(target)
            settings.update { cfg ->
                cfg.copy(
                    rules = RuleSetImport.syncReference(
                        cfg.rules,
                        kind,
                        target,
                        action,
                        routingOnly = routing,
                        sourceId = sourceId,
                        // 整表 REJECT 也要保留分流引用：IP-CIDR/GEOIP 等
                        // DNS 层表达不了的条目由连接层统一按 REJECT 执行。
                        keepReference = true,
                    ),
                )
            }
            if (!rebuildModulesOrRestore(rulesBefore, cfgBefore, "模块规则写入失败，本次规则集导入未生效")) {
                val restored = withContext(Dispatchers.IO) { restoreRuleSetCache(file, hadPrev, prevBackup) }
                throw IllegalStateException(
                    if (restored) "模块规则写入失败，本次规则集导入未生效"
                    else "模块规则写入失败，且回滚未完成，已保留备份",
                )
            }
            withContext(Dispatchers.IO) { runCatching { prevBackup?.delete() } }
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "规则集导入")
        }
        val preview = RuleContentGuard.dnsPreview(text)
        RuleSetImport.ImportSummary(
            lines = text.lines().size,
            dnsUsable = preview.usable,
            exceptions = preview.exceptions,
            skippedAddress = preview.skippedAddress,
            block = isBlock,
            connectionUsable = connectionUsable,
            dnsOnlyInapplicable = connectionOnly,
        )
        }
    }

    /**
     * 3.8.8：规则集页换源——保留引用行策略。
     *
     * 3.9.3：先下载并校验新源，成功后才一起提交「缓存 + 规则源 + 引用行」，
     * 失败时原样保留上一版。旧实现在下载前就把引用改到新 URL，新地址超时/404
     * 时旧源还在列表里但引用已指向没有缓存的新地址，下次重载这条分流规则直接失效。
     */
    private fun isBlockAction(action: String): Boolean {
        val a = action.trim().lowercase()
        return a == "block" || a == "deny" || a.startsWith("reject")
    }

    /**
     * 规则集缓存回滚：有旧文件必须还原并逐字节校验，成功后才删除回滚副本。
     * 返回 false 时保留副本，调用方必须中止并明确报错，不能把「还原失败」
     * 当成「已回滚」继续删备份。
     */
    private fun restoreRuleSetCache(file: File, hadPrev: Boolean, backup: File?): Boolean {
        if (hadPrev) {
            if (backup == null || !backup.isFile) return false
            val restored = runCatching {
                backup.copyTo(file, overwrite = true)
                file.isFile && file.readBytes().contentEquals(backup.readBytes())
            }.getOrDefault(false)
            if (!restored) return false
            runCatching { backup.delete() }
            return !backup.exists()
        }
        val removed = runCatching { !file.exists() || file.delete() }.getOrDefault(false)
        if (!removed) return false
        runCatching { backup?.delete() }
        return true
    }

    suspend fun replaceRuleSetUrl(id: String, newUrl: String): RuleSetImport.ImportSummary = withContext(Dispatchers.IO) {
        val old = GlobalRuleStore.state.ruleSets.firstOrNull { it.id == id }
            ?: throw RuntimeException("规则集不存在")
        val target = newUrl.trim()
        if (target.isBlank()) throw RuntimeException("规则集来源为空")
        val ref = settings.current().rules.firstOrNull {
            it.source == REMOTE_RULE_SOURCE && (it.value == old.url || it.value == old.id)
        }
        if (target == old.url) {
            // 同一个 URL：按导入路径刷新缓存与元数据即可。
            // 引用行可能已被用户删掉：此时必须沿用该源自身记录的口径，
            // 不能默认 block——那会把分流源静默改成 DNS 过滤源。
            val fallbackType = if (old.format == "domain") "DOMAIN-SET" else "RULE-SET"
            val fallbackAction = if (old.routingOnly) "proxy" else "block"
            return@withContext importRuleSetTyped(ref?.type ?: fallbackType, target, ref?.action ?: fallbackAction)
        }
        val text = fetchText(target, maxBytes = 8 * 1024 * 1024, headers = headerMapFor(settings.current(), target), strictUtf8 = true)
        validateRules(text)
        val guardKind = if (detectRuleSourceFormat(text, old.format) == "domain") "DOMAIN-SET" else "RULE-SET"
        check(RuleContentGuard.count(text, guardKind) > 0) { "规则集解析不出任何规则（可能是错误页或不受支持的格式）" }
        val dnsUsable = countDnsUsable(text)
        val connectionUsable = countConnectionUsable(text, guardKind)
        check(dnsUsable > 0 || connectionUsable > 0) {
            "新来源在 DNS 过滤和连接层都没有可用规则（可能是错误页或不受支持的格式）"
        }
        // 换到 DNS 过滤源时通常要求有可用域名规则；纯 IP/CIDR 表是例外，
        // 它没有 DNS 条目，但可以整表 REJECT 接入分流。
        val willBeDns = if (ref != null) isBlockAction(ref.action) else !old.routingOnly
        val connectionOnly = willBeDns && dnsUsable == 0 && connectionUsable > 0
        if (willBeDns && !connectionOnly) {
            check(dnsUsable > 0) {
                "新来源只含 IP-CIDR/GEOIP/端口等分流规则，DNS 拦截层用不了；换源已取消，原来源保持不变"
            }
        }
        ruleSetCommitLock.withLock {
        val file = ConfigStore.globalRuleSetFile(App.context, target)
        val hadPrev = file.exists()
        val prevBackup = if (hadPrev) {
            val backup = java.io.File(file.parentFile, "${file.name}.txbak")
            check(runCatching { file.copyTo(backup, overwrite = true); true }.getOrDefault(false)) {
                "原规则缓存备份失败，本次规则集导入已取消"
            }
            backup
        } else null
        val cacheWritten = ConfigStore.writeAtomicPublic(file, text) &&
            runCatching { file.readText() == text }.getOrDefault(false)
        if (!cacheWritten) {
            val restored = restoreRuleSetCache(file, hadPrev, prevBackup)
            throw IllegalStateException(
                if (restored) "规则缓存写入失败" else "规则缓存写入失败，且回滚未完成，已保留备份",
            )
        }
        val routing = (if (ref != null) !isBlockAction(ref.action) else old.routingOnly) || connectionOnly
        // 新地址若已存在另一条源，换源后要合并掉重复项，引用统一迁到稳定 ID。
        val duplicate = GlobalRuleStore.state.ruleSets.firstOrNull { it.id != old.id && it.url == target }
        withContext(Dispatchers.Main) {
            val rulesBefore = GlobalRuleStore.state
            val cfgBefore = settings.current()
            val stableId = old.id
            val oldValues: Set<String> = setOfNotNull(old.url, old.id, duplicate?.url, duplicate?.id)
            val now = System.currentTimeMillis()
            val newSource = old.copy(
                url = target,
                format = detectRuleSourceFormat(text, old.format),
                updatedAt = now,
                lastAttemptAt = now,
                lines = text.lines().size,
                cacheBytes = file.length(),
                error = "",
                stale = false,
                notModified = false,
                loadedLines = -1,
                etag = "",
                lastModified = "",
                name = RuleSetImport.resolvedName(text, old.name, target),
                routingOnly = routing,
            )
            // 先确认清单写盘成功，再迁移引用：清单失败时不能留下「引用已指向新
            // URL、来源记录仍是旧的」这种半提交状态。
            val manifestWritten = GlobalRuleStore.update(App.context) { st ->
                st.copy(
                    ruleSets = st.ruleSets.mapNotNull {
                        when {
                            it.id == stableId -> newSource
                            it.id == duplicate?.id || it.url == target -> null
                            else -> it
                        }
                    },
                )
            }
            if (!manifestWritten) {
                val restored = withContext(Dispatchers.IO) { restoreRuleSetCache(file, hadPrev, prevBackup) }
                throw IllegalStateException(
                    if (restored) "规则清单写入失败，本次换源未生效"
                    else "规则清单写入失败，且回滚未完成，已保留备份",
                )
            }
            // 稳定 ID 引用：URL 只作为来源属性原位更新，引用行不再跟着地址漂移。
            settings.update { cfg ->
                cfg.copy(rules = RuleSetImport.rewireReferences(cfg.rules, oldValues, stableId))
            }
            if (!rebuildModulesOrRestore(rulesBefore, cfgBefore, "模块规则写入失败，本次换源未生效")) {
                val restored = withContext(Dispatchers.IO) { restoreRuleSetCache(file, hadPrev, prevBackup) }
                throw IllegalStateException(
                    if (restored) "模块规则写入失败，本次换源未生效"
                    else "模块规则写入失败，且回滚未完成，已保留备份",
                )
            }
            withContext(Dispatchers.IO) { runCatching { prevBackup?.delete() } }
            // 所有配置方案一起迁移：只改当前方案会让切回旧方案时引用悬空。
            rewireAllConfigReferences(oldValues, stableId)
            if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "规则集换源")
        }
        val preview = RuleContentGuard.dnsPreview(text)
        RuleSetImport.ImportSummary(
            lines = text.lines().size,
            dnsUsable = preview.usable,
            exceptions = preview.exceptions,
            skippedAddress = preview.skippedAddress,
            block = if (ref != null) isBlockAction(ref.action) else !old.routingOnly,
            connectionUsable = connectionUsable,
            dnsOnlyInapplicable = connectionOnly,
        )
        }
    }

    /** 把 configs 目录下各 .conf 中指向旧 URL/旧 ID 的规则引用统一迁到稳定来源 ID。 */
    private fun rewireAllConfigReferences(oldValues: Set<String>, stableId: String) {
        ConfigFileStore.list(App.context).forEach { info ->
            val text = ConfigFileStore.exportText(App.context, info.name) ?: return@forEach
            val updated = RuleSetImport.rewireConfigText(text, oldValues, stableId) ?: return@forEach
            ConfigFileStore.writeRaw(App.context, info.name, updated)
        }
    }

    suspend fun setRuleSetEnabled(id: String, on: Boolean) {
        applyGlobal { st ->
            st.copy(ruleSets = st.ruleSets.map {
                // 启停都会改变内核实际加载集合；旧计数先清空，等新快照确认。
                if (it.id == id) it.copy(enabled = on, loadedLines = -1) else it
            })
        }
        val source = GlobalRuleStore.state.ruleSets.firstOrNull { it.id == id && it.routingOnly && it.enabled }
        if (on && source != null && ConfigStore.globalRuleSetFile(App.context, source.url).length() == 0L) {
            syncRuleSources(listOf(source)).errors.firstOrNull()?.let { messages.show(it) }
        }
    }
    suspend fun setLocalRulesEnabled(on: Boolean) = applyGlobal { it.copy(localRulesEnabled = on) }
    suspend fun setLocalMitmEnabled(on: Boolean) = applyGlobal { it.copy(localMitmEnabled = on) }
    suspend fun setExtraMitmEnabled(id: String, on: Boolean) =
        applyGlobal { st -> st.copy(extraMitm = st.extraMitm.map { if (it.id == id) it.copy(enabled = on) else it }) }
    suspend fun updateLocalRules(transform: (List<RuleItem>) -> List<RuleItem>) =
        applyGlobal { it.copy(localRules = transform(it.localRules)) }
    suspend fun updateLocalAds(transform: (List<String>) -> List<String>) =
        applyGlobal { it.copy(localAds = transform(it.localAds)) }
    suspend fun updateLocalMitm(transform: (GlobalRuleStore.MitmContent) -> GlobalRuleStore.MitmContent) =
        applyGlobal { it.copy(localMitm = transform(it.localMitm)) }
    suspend fun updateExtraMitm(id: String, transform: (GlobalRuleStore.MitmContent) -> GlobalRuleStore.MitmContent) =
        applyGlobal { st -> st.copy(extraMitm = st.extraMitm.map { if (it.id == id) it.copy(content = transform(it.content)) else it }) }
    suspend fun deleteRuleSet(id: String) = applyGlobal { it.copy(ruleSets = it.ruleSets.filterNot { s -> s.id == id }) }
    suspend fun deleteExtraMitm(id: String) = applyGlobal { it.copy(extraMitm = it.extraMitm.filterNot { e -> e.id == id }) }
    suspend fun setModuleDnsApproved(id: String, approved: Boolean) =
        applyGlobal { st -> st.copy(modules = st.modules.map { if (it.id == id) it.copy(dnsApproved = approved) else it }) }

    /** 长按拖拽：模块/规则集/来源重写统一排序；本地伪模块置顶不参与。 */
    /**
     * ⑨ 规则方案（3.9.0）：保存当前「分流模式 / FINAL / 广告过滤 / 本地规则开关」
     * 与模块/规则集/额外 MITM 的启用+顺序快照。顺手清掉旧方案里已删除条目的悬空 id。
     */
    suspend fun saveStatePreset(name: String) = withContext(Dispatchers.Main) {
        val trimmed = name.trim()
        check(trimmed.isNotEmpty()) { "方案名称不能为空" }
        val cfg = settings.current()
        val items = PresetStore.snapshot()
        val preset = PresetStore.Preset(
            id = java.util.UUID.randomUUID().toString(),
            name = trimmed,
            createdAt = System.currentTimeMillis(),
            items = items,
            routing = PresetStore.Routing(
                mode = cfg.mode,
                fullRoute = cfg.dnsOnlyFullRoute,
                finalPolicy = cfg.finalPolicy,
                localRulesEnabled = GlobalRuleStore.state.localRulesEnabled,
            ),
        )
        val valid = items.map { it.id }.toSet()
        PresetStore.update(App.context) { PresetStore.prune(it, valid) + preset }
        PresetStore.setActive(App.context, preset.id)
        messages.show("已保存方案「$trimmed」（${preset.items.size} 项）")
    }

    /**
     * ⑨ 应用方案：恢复分流四项与启用状态/合并顺序；方案里没有的新条目保持现状排末尾，
     * 旧方案（无分流段）只恢复开关与顺序。返回分流模式是否变化（调用方据此重启 VPN）。
     */
    suspend fun applyStatePreset(id: String): Boolean = withContext(Dispatchers.Main) {
        val preset = PresetStore.state.firstOrNull { it.id == id } ?: return@withContext false
        val token = PresetApplyGate.begin()
        val rulesBefore = GlobalRuleStore.state
        val cfgBefore = settings.current()
        val orderOf = preset.items.withIndex().associate { (i, item) -> item.id to i }
        val enabledOf = preset.items.associate { it.id to it.enabled }
        val tailBase = preset.items.size
        var mi = 0
        var ri = 0
        var ei = 0
        GlobalRuleStore.update(App.context) { st ->
            st.copy(
                modules = st.modules.map { m ->
                    m.copy(order = orderOf[m.id] ?: (tailBase + mi++), enabled = enabledOf[m.id] ?: m.enabled)
                },
                ruleSets = st.ruleSets.map { r ->
                    val key = GlobalRuleStore.ID_RULESET_PREFIX + r.id
                    r.copy(order = orderOf[key] ?: (tailBase + ri++), enabled = enabledOf[key] ?: r.enabled)
                },
                extraMitm = st.extraMitm.map { e ->
                    e.copy(order = orderOf[e.id] ?: (tailBase + ei++), enabled = enabledOf[e.id] ?: e.enabled)
                },
                localRulesEnabled = preset.routing?.localRulesEnabled ?: st.localRulesEnabled,
            )
        }
        var restart = false
        preset.routing?.let { r ->
            restart = settings.applyRouting(r.mode, r.fullRoute)
            settings.update {
                it.copy(finalPolicy = r.finalPolicy, finalPolicySource = "")
            }
        }
        // 方案只改了规则源的 order，内核实际读取的是 cfg.rules 里 RULE-SET/DOMAIN-SET
        // 引用行的先后顺序。这里用同一份已排序结果同时更新 ruleSources 与 rules，
        // 且只提交一次 —— 分两次写、第二次拿未排序列表重排会把顺序覆盖回旧值。
        val orderedSets = GlobalRuleStore.state.ruleSets.sortedWith(
            compareBy({ if (it.order >= 0) it.order else Int.MAX_VALUE / 2 }, { it.id }),
        )
        settings.update { cur ->
            val rs = orderedSets.mapNotNull { s ->
                cur.ruleSources.firstOrNull { it.id == s.id }?.copy(order = s.order, enabled = s.enabled)
            } + cur.ruleSources.filter { c -> orderedSets.none { it.id == c.id } }
            cur.copy(
                ruleSources = rs,
                rules = ConfigStore.reorderRuleSetReferences(cur.rules, orderedSets),
            )
        }
        if (!ConfigStore.rebuildModules(App.context, settings.current())) {
            GlobalRuleStore.update(App.context) { rulesBefore }
            settings.set(cfgBefore)
            messages.show("方案规则写入失败，已保持原方案")
            return@withContext false
        }
        if (!PresetApplyGate.isCurrent(token)) return@withContext false
        if (!restart && runtime.current().connected) ApplyCoordinator.requestApply(App.context, "规则方案")
        val need = GlobalRuleStore.state.ruleSets.filter {
            it.enabled && it.routingOnly && ConfigStore.globalRuleSetFile(App.context, it.url).length() == 0L
        }
        if (need.isNotEmpty()) syncRuleSources(need).errors.firstOrNull()?.let { messages.show(it) }
        // 补下载是异步的：A 下载期间用户应用了 B，A 完成后不得覆盖 B 的徽标/提示/重启。
        if (!PresetApplyGate.isCurrent(token)) return@withContext false
        PresetStore.setActive(App.context, id)
        messages.show("已应用方案「${preset.name}」")
        restart
    }

    suspend fun deleteStatePreset(id: String) = withContext(Dispatchers.Main) {
        PresetStore.update(App.context) { list -> list.filterNot { it.id == id } }
        if (PresetStore.activeId == id) PresetStore.setActive(App.context, null)
    }

    suspend fun renameStatePreset(id: String, name: String) = withContext(Dispatchers.Main) {
        val trimmed = name.trim()
        check(trimmed.isNotEmpty()) { "方案名称不能为空" }
        PresetStore.update(App.context) { list -> list.map { if (it.id == id) it.copy(name = trimmed) else it } }
    }

    suspend fun reorderEntry(id: String, to: Int) = withContext(Dispatchers.Main) {
        // 3.9.1：与模块页可见列表保持一致；规则集在分流页排序，不参与这里的下标计算。
        val rest = GlobalRuleStore.displayEntries()
            .filter {
                it.id != GlobalRuleStore.ID_LOCAL_RULES && it.id != GlobalRuleStore.ID_LOCAL_MITM &&
                    it !is GlobalRuleStore.Entry.RuleSet
            }
        val from = rest.indexOfFirst { it.id == id }
        if (from < 0 || rest.isEmpty()) return@withContext
        val ids = rest.map { it.id }.toMutableList()
        val item = ids.removeAt(from.coerceIn(0, ids.lastIndex))
        ids.add(to.coerceIn(0, ids.size), item)
        val orderOf = ids.withIndex().associate { (i, k) -> k to i }
        val rulesBefore = GlobalRuleStore.state
        GlobalRuleStore.update(App.context) { st ->
            st.copy(
                modules = st.modules.map { m -> orderOf[m.id]?.let { m.copy(order = it) } ?: m },
                ruleSets = st.ruleSets.map { r -> orderOf[GlobalRuleStore.ID_RULESET_PREFIX + r.id]?.let { r.copy(order = it) } ?: r },
                extraMitm = st.extraMitm.map { e -> orderOf[e.id]?.let { e.copy(order = it) } ?: e },
            )
        }
        if (!rebuildModulesOrRestore(rulesBefore, null, "规则顺序写入失败，已保持原顺序")) return@withContext
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "配置变更")
    }

    /**
     * 3.8.4 分流页规则源上移/下移：GlobalRuleStore 单一事实源落盘 +
     * cfg.rules 里 RULE-SET/DOMAIN-SET 引用行同步重排，匹配优先级真生效。
     */
    suspend fun moveRuleSource(id: String, delta: Int) = withContext(Dispatchers.Main) {
        val sets = GlobalRuleStore.state.ruleSets
        val from = sets.indexOfFirst { it.id == id }
        val to = from + delta
        if (from < 0 || to !in sets.indices) return@withContext
        val moved = sets.toMutableList().apply { add(to, removeAt(from)) }
        // 统一显示序：只在规则源之间交换位置，模块/重写相对顺序不变。
        val ids = GlobalRuleStore.displayEntries()
            .filter { it.id != GlobalRuleStore.ID_LOCAL_RULES && it.id != GlobalRuleStore.ID_LOCAL_MITM }
            .map { it.id }.toMutableList()
        val key = GlobalRuleStore.ID_RULESET_PREFIX + id
        val neighbor = GlobalRuleStore.ID_RULESET_PREFIX + sets[to].id
        val f = ids.indexOf(key)
        val t = ids.indexOf(neighbor)
        if (f >= 0 && t >= 0) {
            ids.removeAt(f)
            ids.add(t, key)
        }
        val orderOf = ids.withIndex().associate { (i, k) -> k to i }
        val rulesBefore = GlobalRuleStore.state
        val cfgBefore = settings.current()
        GlobalRuleStore.update(App.context) { st ->
            st.copy(
                ruleSets = moved.map { s ->
                    orderOf[GlobalRuleStore.ID_RULESET_PREFIX + s.id]?.let { s.copy(order = it) } ?: s
                },
                modules = st.modules.map { m -> orderOf[m.id]?.let { m.copy(order = it) } ?: m },
                extraMitm = st.extraMitm.map { e -> orderOf[e.id]?.let { e.copy(order = it) } ?: e },
            )
        }
        settings.update { cur ->
            val rs = moved.mapNotNull { s ->
                cur.ruleSources.firstOrNull { it.id == s.id }?.copy(order = s.order, enabled = s.enabled)
            } + cur.ruleSources.filter { c -> moved.none { it.id == c.id } }
            cur.copy(ruleSources = rs, rules = ConfigStore.reorderRuleSetReferences(cur.rules, moved))
        }
        if (!rebuildModulesOrRestore(rulesBefore, cfgBefore, "规则顺序写入失败，已保持原顺序")) return@withContext
        if (runtime.current().connected) ApplyCoordinator.requestApply(App.context, "规则源顺序变更")
    }
}

/** 订阅覆盖失败时给出首条被内核口径拒绝的规则，便于定位 QUIC/GEOIP 等非法值。 */
private fun firstRejectedRule(text: String, domainSet: Boolean): String {
    for (raw in text.lineSequence()) {
        var line = raw.trim()
        if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") || line.startsWith("//")) continue
        if (line.startsWith("- ")) line = line.removePrefix("- ").trim()
        if (line.startsWith("[") && line.endsWith("]")) line = line.trim('[', ']').trim()
        if (domainSet) {
            val host = line.trimStart('.', '*')
            if (!RuleContentGuard.validRuleValue("DOMAIN", host)) {
                return "首条拒收：${line.take(80)}"
            }
            continue
        }
        val parts = line.split(',')
        if (parts.size < 2 || !RuleContentGuard.validRuleValue(parts[0], parts[1])) {
            return "首条拒收：${line.take(80)}"
        }
    }
    return "没有可识别的规则行"
}
