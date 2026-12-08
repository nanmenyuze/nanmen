package com.namu.dns

import org.json.JSONObject

/**
 * 规则集内容展开器（纯逻辑，可单测）。
 *
 * 端上拉到的规则集不止 Surge 文本一种载体，常见还有 Clash 的 `payload:` YAML
 * 与 sing-box 的 source JSON。三种都按同一套语义展开，集合策略覆盖行内策略；
 * 逐条无法表达的（IP/端口/进程等）统计进 [ExpandResult.skipped] 并给出原因，
 * 让上层能提示「这个规则集一条都没生效」，而不是静默产出空列表。
 *
 * 支持：
 * - Surge/Loon 文本：每行 `TYPE,value[,policy][,no-resolve]`，值可含逗号（正则量词）。
 * - Clash `payload:`：`- 'DOMAIN-SUFFIX,x'`、`+.x`（后缀）、`*.x`（通配）、裸域名。
 * - sing-box source JSON：`{"rules":[{"domain":[],"domain_suffix":[],...}]}`；
 *   含 ip_cidr / port / invert 等非域名条件时整条跳过（AND 语义，绝不只留域名条件误杀）。
 * - DOMAIN-SET：域名列表。
 *
 * 二进制 `.srs` 端上不解析，直接返回明确原因。
 */
object RuleSetExpander {
    private val LIST_TYPES = setOf(
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
        "IP-CIDR", "IP-CIDR6", "GEOIP", "PORT", "DST-PORT", "DEST-PORT", "SRC-PORT", "PROTOCOL",
        // 外部规则集里的包名规则由 AppRuleSetRewriter 先转成 UID；UID 数值
        // 规则内核可直接执行，必须和直接配置里的 UID 规则同口径参与计数。
        "UID",
    )
    private val SINGBOX_KEYS = listOf("domain", "domain_suffix", "domain_keyword", "domain_regex")

    /** 服务器正文可能带 UTF-8 BOM：不去掉会让首行 `# NAME` 与首条规则都识别不到。 */
    internal fun stripBom(text: String): String =
        if (text.startsWith("\uFEFF")) text.removePrefix("\uFEFF") else text

    data class ExpandResult(
        val items: List<RuleItem>,
        /** text / clash-yaml / sing-box-json / domain-set / binary / empty */
        val format: String,
        val skipped: Int,
        val note: String? = null,
    )

    fun expand(
        kind: String,
        content: String,
        action: String,
        source: String,
        cacheDir: java.io.File? = null,
    ): List<RuleItem> = expandDetailed(kind, content, action, source, cacheDir).items

    /**
     * ⑩ 规则源里的 URL-REGEX / USER-AGENT（REJECT 族）提取：连接级无法判定，
     * 与模块/本地规则同口径下沉 MITM 重写。只提 HTTP 两类，其余仍走 [expandDetailed]。
     */
    fun expandHttpSinks(
        kind: String,
        content: String,
        source: String,
        cacheDir: java.io.File? = null,
    ): List<RuleItem> {
        val content = stripBom(content)
        if (kind == "DOMAIN-SET" || content.isBlank() || looksBinary(content)) return emptyList()
        if (content.trimStart().startsWith("{")) return emptyList()
        // 绝大多数分流规则集里没有 HTTP 两类；先做一次便宜的正文预筛，
        // 命中才值得逐行解析（十万行正文扫一遍字符串比构建对象便宜两个数量级）。
        if (!content.contains("URL-REGEX", ignoreCase = true) &&
            !content.contains("USER-AGENT", ignoreCase = true)
        ) {
            return emptyList()
        }
        RuleSetExpandCache.lookup(cacheDir, "sinks", kind, "", content)?.let {
            // 缓存必须保留每条的 REJECT 动作：丢掉后下次读到缓存，内核会因为
            // 「规则缺有效动作」跳过它 —— 表现就是首次导入生效、重启后失效。
            return it.items.map { item -> item.copy(source = source) }
        }
        val out = mutableListOf<RuleItem>()
        for (raw in content.lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.equals("payload:", ignoreCase = true)) continue
            if (line.startsWith("- ")) line = line.removePrefix("- ").trim()
            if (line.startsWith("[") || line.endsWith("]")) {
                line = line.removePrefix("[").removeSuffix("]").trim()
            }
            for (entry in splitInlineList(line)) {
                val e = entry.trim().trim('"').trim('\'').trim()
                val parsed = RuleLineParser.split(e) ?: continue
                if (parsed.type != "URL-REGEX" && parsed.type != "USER-AGENT") continue
                val a = parsed.action.trim().lowercase()
                if (a != "reject" && !a.startsWith("reject-") && a != "block") continue
                if (parsed.type == "URL-REGEX" && runCatching { Regex(parsed.value) }.isFailure) continue
                out.add(RuleItem(parsed.type, parsed.value, parsed.action, source))
            }
        }
        RuleSetExpandCache.store(
            cacheDir,
            "sinks",
            kind,
            "",
            content,
            ExpandResult(out.map { it.copy(source = "") }, "http-sinks", 0, null),
        )
        return out
    }

    fun expandDetailed(
        kind: String,
        content: String,
        action: String,
        source: String,
        cacheDir: java.io.File? = null,
    ): ExpandResult {
        val content = stripBom(content)
        if (content.isBlank()) return ExpandResult(emptyList(), "empty", 1, "内容为空")
        // 正文没变就直接复用上次的展开结果（按正文哈希落盘，换内容自然换 key）。
        RuleSetExpandCache.lookup(cacheDir, "rules", kind, action, content)?.let { cached ->
            return cached.copy(items = cached.items.map { it.copy(action = action, source = source) })
        }
        return computeDetailed(kind, content, action, source, cacheDir)
    }

    private fun computeDetailed(
        kind: String,
        content: String,
        action: String,
        source: String,
        cacheDir: java.io.File?,
    ): ExpandResult {
        val result = parseDetailed(kind, content, action, source)
        RuleSetExpandCache.store(
            cacheDir,
            "rules",
            kind,
            action,
            content,
            result.copy(items = result.items.map { it.copy(source = "", action = "") }),
        )
        return result
    }

    private fun parseDetailed(kind: String, content: String, action: String, source: String): ExpandResult {
        if (looksBinary(content)) {
            return ExpandResult(
                emptyList(),
                "binary",
                1,
                "二进制规则集（.srs）端上不解析，请改用 source JSON 或 Clash YAML 版本",
            )
        }
        val trimmed = content.trimStart()
        if (trimmed.startsWith("{")) {
            parseSingBoxJson(content, action, source)?.let { return it }
        }
        if (kind == "DOMAIN-SET") return parseDomainList(content, action, source)
        return parseTextRules(content, action, source)
    }

    // ---- sing-box source JSON ----

    private fun parseSingBoxJson(content: String, action: String, source: String): ExpandResult? {
        val root = runCatching { JSONObject(content) }.getOrNull() ?: return null
        val rules = root.optJSONArray("rules") ?: return null
        val out = mutableListOf<RuleItem>()
        var skipped = 0
        val skippedKeys = linkedSetOf<String>()
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i)
            if (rule == null) {
                skipped++
                continue
            }
            val extra = rule.keys().asSequence().filter { it !in SINGBOX_KEYS }.toList()
            if (extra.isNotEmpty()) {
                // sing-box 条件之间是 AND：有非域名条件就整条跳过，避免误杀。
                skipped++
                extra.take(2).forEach { skippedKeys.add(it) }
                continue
            }
            var added = 0
            for (key in SINGBOX_KEYS) {
                val arr = rule.optJSONArray(key) ?: continue
                val type = when (key) {
                    "domain" -> "DOMAIN"
                    "domain_suffix" -> "DOMAIN-SUFFIX"
                    "domain_keyword" -> "DOMAIN-KEYWORD"
                    else -> "DOMAIN-REGEX"
                }
                for (j in 0 until arr.length()) {
                    val v = arr.optString(j, "").trim()
                    if (v.isEmpty()) continue
                    if (type == "DOMAIN-REGEX" && runCatching { Regex(v) }.isFailure) continue
                    out.add(RuleItem(type, v, action, source))
                    added++
                }
            }
            if (added == 0) skipped++
        }
        val note = buildNote(skipped, skippedKeys, "条规则")
        return ExpandResult(out, "sing-box-json", skipped, note)
    }

    // ---- DOMAIN-SET 纯域名列表 ----

    private fun parseDomainList(content: String, action: String, source: String): ExpandResult {
        val out = mutableListOf<RuleItem>()
        var skipped = 0
        for (raw in content.lineSequence()) {
            val line = raw.trim().trim('"').trim('\'')
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.any { it.isWhitespace() }) {
                skipped++
                continue
            }
            when {
                line.startsWith("*.") -> out.add(RuleItem("DOMAIN-WILDCARD", line, action, source))
                line.startsWith(".") -> out.add(RuleItem("DOMAIN-SUFFIX", line.removePrefix("."), action, source))
                else -> out.add(RuleItem("DOMAIN", line, action, source))
            }
        }
        return ExpandResult(out, "domain-set", skipped, buildNote(skipped, emptySet(), "行"))
    }

    // ---- Surge 文本 / Clash payload ----

    private fun parseTextRules(content: String, action: String, source: String): ExpandResult {
        val out = mutableListOf<RuleItem>()
        var skipped = 0
        val skippedTypes = linkedSetOf<String>()
        var clash = false
        for (raw in content.lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) continue
            if (line.equals("payload:", ignoreCase = true)) {
                clash = true
                continue
            }
            if (line.startsWith("- ")) {
                clash = true
                line = line.removePrefix("- ").trim()
            }
            if (line.startsWith("[") || line.endsWith("]")) {
                // Clash 行内写法 payload: ['DOMAIN,a', 'DOMAIN,b']
                clash = true
                line = line.removePrefix("[").removeSuffix("]").trim()
            }
            for (entry in splitInlineList(line)) {
                val added = parseTextEntry(entry, action, source, out, skippedTypes)
                if (!added) skipped++
            }
        }
        val note = buildNote(skipped, skippedTypes, "行")
        return ExpandResult(out, if (clash) "clash-yaml" else "text", skipped, note)
    }

    private fun splitInlineList(line: String): List<String> {
        if (!line.contains("', '") && !line.contains("\", \"")) return listOf(line)
        return line.split("', '", "\", \"")
            .map { it.trim(',', ' ', '\'', '"') }
            .filter { it.isNotEmpty() }
    }

    private fun parseTextEntry(
        entry: String,
        action: String,
        source: String,
        out: MutableList<RuleItem>,
        skippedTypes: MutableSet<String>,
    ): Boolean {
        val e = entry.trim().trim('"').trim('\'').trim()
        if (e.isEmpty()) return false
        if (e.startsWith("+.")) {
            val v = e.removePrefix("+.")
            if (v.isEmpty() || v.any { it.isWhitespace() }) return false
            out.add(RuleItem("DOMAIN-SUFFIX", v, action, source))
            return true
        }
        if (e.startsWith("*.")) {
            if (e.any { it.isWhitespace() }) return false
            out.add(RuleItem("DOMAIN-WILDCARD", e, action, source))
            return true
        }
        if (',' !in e) {
            // Clash 允许裸域名，按精确匹配处理。
            if (e.any { it.isWhitespace() }) return false
            out.add(RuleItem("DOMAIN", e, action, source))
            return true
        }
        val line = RuleLineParser.split(e, requireAction = false) ?: return false
        if (line.type !in LIST_TYPES) {
            skippedTypes.add(line.type)
            return false
        }
        if (line.type == "DOMAIN-REGEX" && runCatching { Regex(line.value) }.isFailure) return false
        out.add(
            RuleItem(
                line.type,
                line.value,
                action,
                source,
                noResolve = line.trailing.any { it.equals("no-resolve", ignoreCase = true) },
            ),
        )
        return true
    }

    // ---- 工具 ----

    private fun buildNote(skipped: Int, types: Set<String>, unit: String): String? {
        if (skipped <= 0) return null
        val typesText = if (types.isEmpty()) "" else "（${types.joinToString("/")} 等类型端上不支持）"
        return "跳过 $skipped $unit$typesText"
    }

    /** .srs 是二进制格式；用控制字符占比判断，避免把中文注释误判成二进制。 */
    private fun looksBinary(s: String): Boolean {
        if (s.startsWith("SRS")) return true
        val sample = s.take(2048)
        if (sample.isEmpty()) return false
        var bad = 0
        for (c in sample) {
            if (c.code < 0x20 && c != '\n' && c != '\r' && c != '\t') bad++
            if (c.code == 0x7f) bad++
        }
        return bad > 8 && bad * 10 > sample.length
    }
}

/**
 * 规则集「真伪」守卫：判断下载到的正文是否真的能读成规则。
 *
 * 存在意义：`{"error":"upstream 500"}` 这类 HTTP 200 错误正文能通过「非空 + 行数」
 * 校验，`RuleSetExpander` 还会把它回落到文本解析、当成一条 `DOMAIN {"error":...}`
 * 塞进 items，于是 `items.isNotEmpty()` 为真、旧缓存被整表覆盖。这里按内核
 * `FilterEngine::add_line` / `ruleset` 同一套口径重新判定：只认域名类/规则行，
 * 认不出来就是 0 条，调用方据此拒绝替换。
 */
/**
 * Rust `regex` crate 与 JVM 正则能力差：前瞻/后顾、反向引用、Python 式
 * `(?P=name)`、条件组 `(?{`、注释组 `(?#` 这些 JVM 全都接受，内核
 * `Regex::new` 一律拒绝并 skip。所有入口（导入、换源、日常同步、sing-box
 * JSON）必须用同一套判定，否则会出现「校验通过、替换成功后内核装入 0 条」。
 */
internal object RustRegexCompat {
    // `\Q…\E` 字面量引用、`\h/\H/\G/\R/\X` 这些 Perl 类，JVM 接受但 Rust regex 拒绝。
    private val UNSUPPORTED = Regex("""\(\?(?:=|!|<=|<!|P=|\{|#)|\\[1-9]|\\[QEhHGRX]""")

    /** JVM 编得过且 Rust 内核也认。 */
    fun accepts(pattern: String): Boolean =
        runCatching { Regex(pattern) }.isSuccess && !UNSUPPORTED.containsMatchIn(pattern)
}

/**
 * 内核口径的「能装进 DNS 拦截表的条数」。
 *
 * 壳层以前各自手工计数，正则语义（`\Q…\E`）和 `$` 条件（`$third-party`）
 * 与 Rust 内核不可能完全一致，于是出现「校验通过、替换成功后内核装入 0 条」。
 * 这里直接让内核解析：`{...}` 走 sing-box source 分支，其余按 add_line 逐行。
 * 返回 -1 表示 native 不可用，调用方回退 Kotlin 手工计数。
 */
internal object KernelRuleCount {
    fun usable(text: String): Int {
        if (text.isBlank()) return 0
        if (!NativeCore.available) return -1
        return runCatching { NativeCore.nativeCountDnsRules(text) }.getOrDefault(-1)
    }

    /** 分流规则按内核真实编译路径计数（PROTOCOL,QUIC 等会被拒）。 */
    fun route(text: String, domainSet: Boolean): Int {
        if (text.isBlank()) return 0
        if (!NativeCore.available) return -1
        return runCatching { NativeCore.nativeCountRouteRules(text, domainSet) }.getOrDefault(-1)
    }
}

internal object RuleContentGuard {
    /** 合法域名：字母数字开头、允许 _ - 与点分层级，允许前导点与前缀通配。 */
    private val DOMAIN_RE = Regex("""^[.*+]?[a-z0-9_-]+(\.[a-z0-9_-]+)+$""", RegexOption.IGNORE_CASE)
    private val RULE_TYPES = setOf(
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
        "IP-CIDR", "IP-CIDR6", "GEOIP", "PORT", "DST-PORT", "DEST-PORT", "SRC-PORT",
        "PROTOCOL", "IP-ASN", "PROCESS-NAME", "USER-AGENT", "URL-REGEX", "UID",
        "RULE-SET", "DOMAIN-SET", "SCRIPT", "AND", "OR", "NOT", "FINAL", "MATCH",
    )
    private val COSMETIC_MARKERS = listOf("##", "#@#", "#$#", "#%#", "#?#")

    /** 规则值是否真的可被内核接受；HTTP 200 错误页/坏字段不能只靠「非空」过关。 */
    fun validRuleValue(type: String, value: String): Boolean = when (type.trim().uppercase()) {
        "DOMAIN", "DOMAIN-SUFFIX" -> isDomainForDns(
            value.trim().removePrefix("*.").removePrefix("+.").trimStart('.'),
        )
        "DOMAIN-KEYWORD" -> value.isNotBlank() && value.none { it.isWhitespace() }
        "DOMAIN-REGEX" -> value.isNotBlank() && RustRegexCompat.accepts(value)
        "DOMAIN-WILDCARD" -> value.isNotBlank() && value.any { it.isLetterOrDigit() } &&
            value.none { it.isWhitespace() }
        "IP-CIDR" -> validCidr(value, v6 = false)
        "IP-CIDR6" -> validCidr(value, v6 = true)
        "GEOIP" -> Regex("^(?:[A-Za-z]{2}|lan|AS\\d{1,10})$", RegexOption.IGNORE_CASE)
            .matches(value.trim())
        "PORT", "DST-PORT", "DEST-PORT", "SRC-PORT" -> validPort(value)
        "PROTOCOL" -> value.trim().equals("TCP", true) || value.trim().equals("UDP", true)
        "UID" -> value.trim().toUIntOrNull() != null
        else -> value.isNotBlank()
    }

    fun validRuleCount(items: List<RuleItem>): Int =
        items.count { validRuleValue(it.type, it.value) }

    private fun validCidr(value: String, v6: Boolean): Boolean {
        val text = value.trim()
        val slash = text.indexOf('/')
        if (slash <= 0 || slash == text.lastIndex) return false
        val host = text.substring(0, slash)
        val prefix = text.substring(slash + 1).toIntOrNull() ?: return false
        if (v6) {
            if (!host.contains(':') || host.any { it != ':' && it != '.' && it !in '0'..'9' && it.lowercaseChar() !in 'a'..'f' }) {
                return false
            }
            val address = runCatching { java.net.InetAddress.getByName(host) }.getOrNull()
            return address is java.net.Inet6Address && prefix in 0..128
        }
        val octets = host.split('.')
        if (octets.size != 4) return false
        if (octets.any { part -> part.isEmpty() || part.length > 3 || part.any { !it.isDigit() } }) return false
        return octets.all { it.toInt() in 0..255 } && prefix in 0..32
    }

    private fun validPort(value: String): Boolean = RuleLineParser.validPortExpression(value)

    /** 返回可识别规则条数；0 表示不是可用规则集（错误页/坏 JSON/未知格式）。 */
    fun count(text: String, kind: String = "RULE-SET"): Int {
        val body = text.removePrefix("\uFEFF").trim()
        if (body.isEmpty()) return 0
        // JSON 只接受内核认的 sing-box source 格式；解析失败绝不回落到文本模式，
        // 否则错误 JSON 会被当成一行域名。
        if (body.startsWith("{")) return singBoxCount(body)
        if (looksBinaryLike(body)) return 0
        return textCount(body, domainSet = kind == "DOMAIN-SET")
    }

    data class DnsPreview(
        val usable: Int,
        val exceptions: Int,
        val skippedAddress: Int,
    )

    /**
     * 预览 DNS 过滤口径：整表 REJECT 时表内 DIRECT/PROXY/组名和 `@@`
     * 不再作为白名单，IP/PORT 等地址类规则跳过（由分流引用执行）。
     * 输出数量用于导入提示，避免“界面写全拦、实际被例外放行”。
     */
    fun dnsPreview(text: String): DnsPreview {
        if (text.isBlank()) return DnsPreview(0, 0, 0)
        val addressKinds = setOf(
            "IP-CIDR", "IP-CIDR6", "GEOIP", "ASN", "PORT", "DST-PORT", "DEST-PORT",
            "SRC-PORT", "UID", "PROCESS-NAME", "PROCESS-PATH", "PROTOCOL", "SCRIPT",
        )
        var exceptions = 0
        var skippedAddress = 0
        for (raw in text.removePrefix("\uFEFF").lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") ||
                line.startsWith(";") || line.startsWith("//") || line.startsWith("[")
            ) continue
            if (line.equals("payload:", ignoreCase = true)) continue
            if (line.startsWith("- ")) line = line.removePrefix("- ").trim()
            line = line.trim().trim('"', '\'')
            if (line.isEmpty()) continue
            if (line.startsWith("@@")) {
                exceptions++
                continue
            }
            val comma = line.indexOf(',')
            if (comma > 0) {
                val head = line.substring(0, comma).trim().uppercase()
                if (head in addressKinds) {
                    skippedAddress++
                    continue
                }
                if (head == "DOMAIN" || head == "DOMAIN-SUFFIX" ||
                    head == "DOMAIN-KEYWORD" || head == "DOMAIN-REGEX" ||
                    head == "DOMAIN-WILDCARD"
                ) {
                    val parts = line.split(',')
                    val action = parts.last().trim().lowercase()
                    val block = action.isEmpty() || action.startsWith("reject") ||
                        action == "block" || action == "deny"
                    if (!block) exceptions++
                }
            }
        }
        return DnsPreview(dnsUsableCount(text), exceptions, skippedAddress)
    }

    /**
     * 统计 DNS 过滤层真正能装进去的条数。
     *
     * [count] 会把 IP-CIDR / GEOIP / PORT 这类分流规则也算进去（它们确实是合法规则），
     * 但 DNS 内核遇到这些类型是整条跳过的。换源若只用 count 校验，
     * 一份纯 IP-CIDR 列表会「显示成功、装入 0 条」，把原来拦广告域名静默放行。
     */
    fun dnsUsableCount(text: String): Int {
        val body = text.removePrefix("\uFEFF").trim()
        if (body.isEmpty()) return 0
        if (body.startsWith("{")) return singBoxCount(body)
        if (looksBinaryLike(body)) return 0
        var n = 0
        for (raw in body.lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#") || line.startsWith("!") || line.startsWith(";") ||
                line.startsWith("//") || line.startsWith("[")
            ) continue
            if (line.equals("payload:", ignoreCase = true)) continue
            if (line.startsWith("- ")) line = line.removePrefix("- ").trim()

            // hosts 行必须先判：内核 add_line 认 `0.0.0.0 ads.example`，
            // 先进 TYPE 分支会把它当成类型 "0.0.0.0" 丢掉，换源被误拒。
            // hosts 行按内核口径统计：一行 `0.0.0.0 a b # note` 的每个域名
            // 都会被内核加载，不能只看第二个字段。
            val hostLine = line.substringBefore('#').trim()
            val fields = hostLine.split(Regex("[ \\t]+")).filter { it.isNotEmpty() }
            if (fields.size >= 2 && fields[0] in HOSTS_SINKS) {
                n += countHostDomains(fields)
                continue
            }

            // TYPE,value：只有域名家族且值真能被内核收下才计入。
            // 这里必须走 RuleLineParser（与内核 split_line 同一套切分），
            // 正则里的 `{1,3}` 逗号不能当分隔符，否则 `^ad{1,3}s` 会被截成 `^ad{1`。
            val comma = line.indexOf(',')
            if (comma > 0) {
                val head = line.substring(0, comma).trim()
                val typed = head.isNotEmpty() && head[0].isUpperCase() &&
                    head.all { it.isUpperCase() || it.isDigit() || it == '-' }
                if (typed) {
                    val parsed = RuleLineParser.split(line, requireAction = false)
                    val value = parsed?.value?.trim().orEmpty()
                    val kind = (parsed?.type?.trim()?.uppercase()) ?: head.uppercase()
                    if (kind in DNS_USABLE_TYPES && dnsValueUsable(kind, value)) n++
                    continue
                }
            }

            // 纯域名 / adblock：与内核同口径（@@ 例外、|| 前缀、$ 条件、^ 分隔符）。
            // 内核只认 `@@`（放行）与 `$important`；`$third-party` 这类条件 DNS
            // 判断不了，整条 skip —— 这里必须同样不计，否则
            // `||ads.example^$third-party` 会「校验通过、实际装入 0 条」。
            val dollar = line.indexOf('$')
            if (dollar >= 0) {
                val mods = line.substring(dollar + 1)
                // $important 只提升优先级：若同一行还有 third-party/document 等
                // DNS 无法判断的条件，内核会整条跳过，这里必须同样不计。
                val parts = mods.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                val importantOnly = parts.isNotEmpty() && parts.all { it == "important" }
                if (!importantOnly && !line.startsWith("@@")) continue
                if (line.startsWith("@@") && !importantOnly) continue
            }
            var probe = line.substringBefore('$')
            probe = probe.removePrefix("@@").trimStart('|').trimEnd('|')
            probe = probe.substringBefore('^').substringBefore('/').trim()
                .removePrefix("*.").removePrefix("+.").removePrefix(".")
            if (probe.isNotEmpty() && probe.none { it.isWhitespace() } && isDomainForDns(probe)) n++
        }
        return n
    }

    /**
     * 单个值的可用性判定，对齐内核 `add_line` 的 `valid_host`：
     * `DOMAIN,invalid` 这类不含点的值内核会 skip_invalid，这里也必须算 0 条，
     * 否则会出现「换源成功、实际装入 0 条」。
     */
    private fun dnsValueUsable(head: String, value: String): Boolean = when (head) {
        "DOMAIN", "DOMAIN-SUFFIX" -> isDomainForDns(
            value.trim().removePrefix("*.").removePrefix("+.").trimStart('.'),
        )
        // 关键词只要求非空（内核 keywords 直接收下）
        "DOMAIN-KEYWORD" -> value.isNotBlank()
        // 正则必须「JVM 编得过」且「Rust regex 认」：两边能力集不同，
        // `(?=ads)` 前瞻 JVM 接受、内核 regex crate 直接拒绝，
        // 只看 JVM 会放行一份内核装 0 条的列表。
        "DOMAIN-REGEX" -> value.isNotBlank() && RustRegexCompat.accepts(value)
        "DOMAIN-WILDCARD" -> value.isNotBlank() && value.any { it.isLetterOrDigit() }
        else -> false
    }

    /** 内核 `valid_host`：含点、长度合规、字符集只允许字母数字 - _ . */
    private fun isDomainForDns(s: String): Boolean {
        val v = s.trim().trim('.')
        if (v.isEmpty() || !v.contains('.') || v.length > 253) return false
        if (v.any { it == '/' || it == '?' || it == '*' || it == ':' || it.isWhitespace() }) return false
        return v.all { it.isLetterOrDigit() || it == '-' || it == '_' || it == '.' }
    }

    /** DNS 层能表达的规则类型（与内核 engine.rs 的 add_line 分支一致）。 */
    private val DNS_USABLE_TYPES = setOf(
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
    )

    private fun looksBinaryLike(body: String): Boolean {
        if (body.startsWith("SRS")) return true
        val sample = body.take(2048)
        var bad = 0
        for (c in sample) if (c.code < 0x20 && c != '\n' && c != '\r' && c != '\t') bad++
        return bad > 8 && bad * 10 > sample.length
    }

    private fun singBoxCount(body: String): Int {
        val root = runCatching { JSONObject(body) }.getOrNull() ?: return 0
        val rules = root.optJSONArray("rules") ?: return 0
        var n = 0
        for (i in 0 until rules.length()) {
            val o = rules.optJSONObject(i) ?: continue
            // 有非域名条件（ip_cidr/port/invert 等）时内核整条跳过，这里也不计数。
            if (o.keys().asSequence().any { it !in SINGBOX_DOMAIN_KEYS }) continue
            for (key in SINGBOX_DOMAIN_KEYS) {
                val arr = o.optJSONArray(key) ?: continue
                for (j in 0 until arr.length()) {
                    val v = arr.optString(j, "").trim()
                    if (v.isEmpty()) continue
                    if (key == "domain_regex") {
                        // 只做 JVM 编译检查会放过 `(?=ads)` 这类前瞻：
                        // sing-box JSON 同样要过内核 regex crate 这一关。
                        if (RustRegexCompat.accepts(v)) n++
                    } else if (v.none { it.isWhitespace() }) {
                        n++
                    }
                }
            }
        }
        return n
    }

    /** hosts 行中第二个字段起的有效域名数；遇到 `#`/`!` 注释停止。 */
    private fun countHostDomains(fields: List<String>): Int {
        var n = 0
        for (i in 1 until fields.size) {
            val token = fields[i]
            if (token.startsWith("#") || token.startsWith("!") || token.startsWith(";") ||
                token.startsWith("//")
            ) break
            val host = token.trim('"').trim('\'').trimStart('.')
            if (isDomainForDns(host)) n++
        }
        return n
    }

    private val SINGBOX_DOMAIN_KEYS = setOf("domain", "domain_suffix", "domain_keyword", "domain_regex")

    private fun textCount(body: String, domainSet: Boolean): Int {
        var n = 0
        for (raw in body.lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#") || line.startsWith("!") || line.startsWith(";") ||
                line.startsWith("//") || line.startsWith("[")
            ) {
                continue
            }
            // Clash payload 前缀
            if (line.equals("payload:", ignoreCase = true)) continue
            if (line.startsWith("- ")) line = line.removePrefix("- ").trim()
            if (line.startsWith("[") && line.endsWith("]")) {
                line = line.removePrefix("[").removeSuffix("]").trim()
            }
            for (entry in line.split(",").let { parts ->
                // 只有形如 TYPE,value 时才按逗号切（URL-REGEX 等值里可含逗号）。
                if (parts.size >= 2 && parts[0].trim().uppercase() in RULE_TYPES) {
                    listOf(line)
                } else {
                    splitTopLevel(line)
                }
            }) {
                val e = entry.trim().trim('"').trim('\'')
                if (e.isEmpty()) continue
                if (COSMETIC_MARKERS.any { e.contains(it) }) continue
                if (domainSet) {
                    if (e.none { it.isWhitespace() } && DOMAIN_RE.matches(e.removePrefix("."))) n++
                    continue
                }
                // hosts 行：`0.0.0.0 example.com`（内核 add_line 认这三个黑洞地址）。
                // 只按空格/制表符切，不能把 hosts 当成「含空白的非法域名」丢掉。
                val hostFields = e.substringBefore('#').trim().split(Regex("\\s+"))
                if (hostFields.size >= 2 && hostFields[0] in HOSTS_SINKS) {
                    n += countHostDomains(hostFields)
                    continue
                }
                if (RULE_TYPES.any { e.startsWith(it, ignoreCase = true) } && ',' in e) {
                    val kind = e.substringBefore(',').trim().uppercase()
                    val value = e.substringAfter(',').substringBefore(',').trim()
                    if (value.isEmpty()) continue
                    // 域名类的值必须是有效域名：内核 valid_host 会 skip_invalid，
                    // 这里照收就成了「校验通过、实际装入 0 条」。
                    if (kind == "DOMAIN" || kind == "DOMAIN-SUFFIX") {
                        if (isDomainForDns(value.trimStart('.'))) n++
                    } else if (validRuleValue(kind, value)) {
                        n++
                    }
                    continue
                }
                // AdGuard：@@ 例外、||/| 锚点、$ 条件、^ 分隔符
                var probe = e
                if (probe.startsWith("@@")) probe = probe.removePrefix("@@")
                probe = probe.substringBefore('$')
                probe = probe.trimStart('|')
                if (probe.isEmpty()) continue
                probe = probe.substringBefore('^').substringBefore('/').trim().removePrefix(".")
                if (probe.isNotEmpty() && probe.none { it.isWhitespace() } && DOMAIN_RE.matches(probe)) n++
            }
        }
        return n
    }

    /** hosts 行：`0.0.0.0 example.com`，内核 add_line 认这三个黑洞地址。 */
    private val HOSTS_SINKS = setOf("0.0.0.0", "127.0.0.1", "::1")

    /** Clash 行内写法 `['DOMAIN,a', 'DOMAIN,b']` 的简化切分。 */
    private fun splitTopLevel(line: String): List<String> {
        if (',' !in line) return listOf(line)
        val out = mutableListOf<String>()
        var depth = 0
        val cur = StringBuilder()
        for (c in line) {
            when (c) {
                '[', '(' -> { depth++; cur.append(c) }
                ']', ')' -> { depth--; cur.append(c) }
                ',' -> if (depth == 0) { out.add(cur.toString()); cur.clear() } else cur.append(c)
                else -> cur.append(c)
            }
        }
        if (cur.isNotEmpty()) out.add(cur.toString())
        return out.map { it.trim().trim('[', ']').trim() }.filter { it.isNotEmpty() }
    }
}

/**
 * DNS/广告规则集的可用性判定：与内核 DNS 过滤器 `add_line` 同一口径，
 * 只数「内核真能装进拦截表」的行。
 *
 * 为什么不能复用分流展开器：`0.0.0.0 ads.example` 这类 hosts 行分流解析器会跳过，
 * 于是「能通过下载校验」的纯 hosts 规则集在下一步被判零条、同步失败。
 */
internal object DnsRuleContent {
    private val HOSTS_SINKS = setOf("0.0.0.0", "127.0.0.1", "::1")
    private val COSMETIC = listOf("##", "#@#", "#$#", "#%#", "#?#")

    fun count(text: String): Int {
        val body = text.removePrefix("\uFEFF")
        if (body.isBlank()) return 0
        // sing-box source 是内核认的格式：日常同步以前按纯文本数成 0 条，
        // 于是一份能正常加载的 JSON 被当成「没有可用 DNS 规则」拒绝。
        if (body.trimStart().startsWith("{")) return RuleContentGuard.count(body)
        var n = 0
        for (raw in body.lineSequence()) {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith('!') || line.startsWith('[') ||
                line.startsWith("# ")
            ) {
                continue
            }
            if (line.equals("payload:", ignoreCase = true)) continue
            if (line.startsWith("- ")) line = line.removePrefix("- ").trim()
            line = line.trim().trim('"', '\'')
            if (line.isEmpty()) continue
            if (COSMETIC.any { line.contains(it) }) continue
            // Loon/Surge 规则行：与内核 add_line 完全同口径（4.0.7 对齐）。
            // 复用与内核 split_line 一致的取值：策略优先取末段、正则量词里的逗号
            // 不被切开、no-resolve 等尾随单独剥；DIRECT/PROXY/组名是白名单，
            // 仍然计入「可识别规则数」（它们是有意义的放行规则，不是垃圾）。
            val comma = line.indexOf(',')
            if (comma > 0) {
                val kind = line.substring(0, comma).trim()
                if (kind.isNotEmpty() && kind[0].isUpperCase() &&
                    kind.all { it.isUpperCase() || it.isDigit() || it == '-' }
                ) {
                    val parts = line.split(',')
                    val policyIdx = when {
                        parts.size >= 3 && isPolicy(parts.last()) -> parts.size - 1
                        parts.size >= 3 && isPolicy(parts[2]) -> 2
                        else -> -1
                    }
                    val value = if (policyIdx > 0) {
                        parts.subList(1, policyIdx).joinToString(",")
                    } else {
                        var endIdx = parts.size
                        while (endIdx > 2 && isTrailing(parts[endIdx - 1])) endIdx--
                        parts.subList(1, endIdx).joinToString(",")
                    }.trim().trim('"', '\'').trim()
                    val action = if (policyIdx > 0) parts[policyIdx].trim().lowercase() else ""
                    val isBlock = action.isEmpty() || action.startsWith("reject") ||
                        action == "block" || action == "deny"
                    when (kind.uppercase()) {
                        "DOMAIN" -> if (validHost(strip(value))) n++
                        "DOMAIN-SUFFIX" -> if (validHost(value.trimStart('.').lowercase())) n++
                        // 白名单 keyword/regex 内核不进拦截集（等于放行），不计入拦截条数。
                        "DOMAIN-KEYWORD" -> if (isBlock && value.isNotEmpty()) n++
                        // 日常同步走这里（不是 RuleContentGuard）：正则同样要过
                        // Rust 内核这一关，否则只含 `(?=ads)` 的源会把旧规则整表换掉。
                        "DOMAIN-REGEX" ->
                            if (isBlock && value.isNotEmpty() && RustRegexCompat.accepts(value)) n++
                        "DOMAIN-WILDCARD" ->
                            if (isBlock && value.any { it.isLetterOrDigit() }) n++
                    }
                    continue
                }
            }
            // Loon 行必须先于 $ 修饰符判定：正则里的 $ 是行尾锚，不是修饰符。
            if (!line.startsWith('/')) {
                val dollar = line.indexOf('$')
                if (dollar >= 0) {
                    // @@ 例外与「仅 $important」内核认；带其它 $ 条件 DNS 层无法判断，
                    // 内核整条跳过，这里也必须不计。
                    val mods = line.substring(dollar + 1)
                    val parts = mods.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    val importantOnly = parts.isNotEmpty() && parts.all { it == "important" }
                    if (importantOnly || (line.startsWith("@@") && !parts.any { it != "important" })) {
                        if (strip(line.substring(0, dollar)).isNotEmpty()) n++
                    }
                    continue
                }
            }
            val bare = line.substringBefore('#').trim()
            if (bare.isEmpty()) continue
            if (bare.startsWith("@@")) {
                if (strip(bare.removePrefix("@@")).isNotEmpty()) n++
                continue
            }
            val fields = bare.split(Regex("\\s+"))
            if (fields.size >= 2 && fields[0] in HOSTS_SINKS) {
                n += fields.drop(1).takeWhile { !it.startsWith("#") && !it.startsWith("!") }
                    .count { validHost(strip(it)) }
                continue
            }
            if (bare.length > 2 && bare.startsWith('/') && bare.endsWith('/')) continue
            if (bare.startsWith("||")) {
                val host = strip(bare.removePrefix("||"))
                if (validHost(host)) n++
                continue
            }
            if (bare.startsWith('|')) {
                if (validHost(strip(bare))) n++
                continue
            }
            val host = strip(bare)
            if (validHost(host)) n++
        }
        return n
    }

    private val POLICIES = setOf(
        "reject", "reject-drop", "reject-tinygif", "reject-no-drop",
        "block", "direct", "proxy",
    )

    private val TRAILING = setOf(
        "no-resolve", "no-drop", "pre-matching", "force-remote-dns",
        "dns-failed", "extended-matching",
    )

    private fun isPolicy(token: String): Boolean {
        val t = token.trim().lowercase()
        return t in POLICIES || t.startsWith("reject-")
    }

    private fun isTrailing(token: String): Boolean = token.trim().lowercase() in TRAILING

    private fun strip(s: String): String =
        s.trim().trimEnd('^').trimEnd('|').trimStart('|').lowercase()
            .removePrefix("*.").removePrefix("+.").trim('.')

    private fun validHost(s: String): Boolean {
        val h = s.trim().trim('.')
        if (h.isEmpty() || !h.contains('.') || h.length > 253) return false
        if (h.any { it == '/' || it == '?' || it == '*' || it == ':' || it.isWhitespace() }) return false
        return h.all {
            it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' ||
                it == '-' || it == '_' || it == '.'
        }
    }
}
