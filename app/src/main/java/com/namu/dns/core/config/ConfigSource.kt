package com.namu.dns.core.config

import com.namu.dns.AppConfig
import com.namu.dns.ModuleFetchPolicy
import com.namu.dns.NodeInfo
import com.namu.dns.ProxyGroup
import com.namu.dns.RuleItem
import com.namu.dns.RuleSource
import com.namu.dns.subscriptionSourceId
import com.namu.dns.ruleLogicValueOk
import com.namu.dns.ruleLogicKinds
import com.namu.dns.splitLogicTopLevel
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.json.JSONObject

/**
 * M2 配置来源抽象：识别 -> 诊断 -> 预览 -> 可选导入。
 *
 * 各格式先提供兼容性预览，再将可导入部分转换为 ConfigFile。
 */
enum class ConfigFormat(val label: String) {
    NATIVE("南门DNS 原生 JSON"),
    CLASH("Clash YAML"),
    LOON("Loon .conf"),
    SHADOWROCKET("小火箭 .conf"),
    /** 旧版远端 JSON manifest；只用于刷新分流，不是可导入的配置文件格式。 */
    MANIFEST("远端 JSON manifest"),
    UNKNOWN("无法识别"),
}

enum class ConfigIssueLevel { INFO, WARNING, ERROR }

data class ConfigIssue(
    val level: ConfigIssueLevel,
    /** 可定位的 JSON 路径或段落行，如 `ruleSources[1].id`、`[Rule] line 12`。 */
    val path: String,
    val message: String,
)

data class ConfigSourcePreview(
    val format: ConfigFormat,
    val displayName: String,
    val modelVersion: Int = 0,
    val canImport: Boolean = false,
    val supported: List<String> = emptyList(),
    val partial: List<String> = emptyList(),
    val skipped: List<String> = emptyList(),
    val unknown: List<String> = emptyList(),
    val issues: List<ConfigIssue> = emptyList(),
    val nodes: Int = 0,
    val groups: Int = 0,
    val rules: Int = 0,
    val modules: Int = 0,
    val mitmRules: Int = 0,
    val rawBytes: Int = 0,
    val reason: String = "",
    val routingRuleSets: Int = 0,
) {
    val errors: List<ConfigIssue> get() = issues.filter { it.level == ConfigIssueLevel.ERROR }
    val warnings: List<ConfigIssue> get() = issues.filter { it.level == ConfigIssueLevel.WARNING }
}

data class ConfigSourceResult(
    val preview: ConfigSourcePreview,
    /** 可导入配置；Loon/小火箭/Clash 解析成功时也有值。 */
    val config: ConfigFile? = null,
    /** 配置内联节点；M4 起 Loon/小火箭会把节点导入设备节点列表。 */
    val nodes: List<NodeInfo> = emptyList(),
    val plugins: List<ConfigPlugin> = emptyList(),
)

data class ConfigPlugin(val url: String, val name: String, val enabled: Boolean)

internal const val REMOTE_RULE_SOURCE = "[Remote Rule]"

interface ConfigSourceParser {
    val format: ConfigFormat
    fun score(text: String): Int
    fun parse(text: String, fallback: AppConfig): ConfigSourceResult
}

object ConfigSourceRegistry {
    private val parsers = listOf(
        NativeJsonParser,
        ClashConfigParser,
        LoonConfigParser,
        ShadowrocketConfigParser,
    )

    fun preview(text: String, fallback: AppConfig = AppConfig()): ConfigSourcePreview =
        parse(text, fallback).preview

    fun parse(text: String, fallback: AppConfig = AppConfig()): ConfigSourceResult {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            return ConfigSourceResult(
                ConfigSourcePreview(
                    format = ConfigFormat.UNKNOWN,
                    displayName = "空内容",
                    canImport = false,
                    issues = listOf(ConfigIssue(ConfigIssueLevel.ERROR, "$", "配置内容为空")),
                ),
            )
        }
        val chosen = parsers.maxByOrNull { it.score(trimmed) }
        val result = chosen?.parse(trimmed, fallback)
        if (result != null && chosen.score(trimmed) > 0) return result
        return ConfigSourceResult(
            ConfigSourcePreview(
                format = ConfigFormat.UNKNOWN,
                displayName = "未知配置格式",
                canImport = false,
                rawBytes = trimmed.length,
                issues = listOf(
                    ConfigIssue(ConfigIssueLevel.ERROR, "$", "不是原生 JSON、Clash YAML、Loon 或小火箭配置"),
                ),
            ),
        )
    }

    /**
     * 按已保存的来源类型复用首次导入的解析器。
     *
     * 后台刷新不能再用 `maxByOrNull(score)` 猜格式：用户第一次导入 Loon 后，
     * 服务端某次返回的正文如果恰好更像 Clash，静默换解析器会把配置改坏。
     * 来源类型为空时保留旧行为，兼容升级前没有记录格式的配置。
     */
    fun parseAs(
        format: ConfigFormat?,
        text: String,
        fallback: AppConfig = AppConfig(),
    ): ConfigSourceResult {
        if (format == null || format == ConfigFormat.UNKNOWN || format == ConfigFormat.MANIFEST) {
            return parse(text, fallback)
        }
        val parser = parsers.firstOrNull { it.format == format } ?: return parse(text, fallback)
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            return ConfigSourceResult(
                ConfigSourcePreview(
                    format = format,
                    displayName = "空内容",
                    canImport = false,
                    issues = listOf(ConfigIssue(ConfigIssueLevel.ERROR, "$", "配置内容为空")),
                ),
            )
        }
        return parser.parse(trimmed, fallback)
    }

    /** 旧版远端 manifest：只用于 `/config.json` 这类 JSON，不与原生 v4 配置混淆。 */
    fun looksLikeLegacyManifest(text: String): Boolean {
        val root = runCatching { JSONObject(text.trim()) }.getOrNull() ?: return false
        if (root.has("general")) return false
        val version = root.optInt("version", 0)
        return version in 1..2 && (
            root.has("dns") || root.has("routing") || root.has("rule_sources") ||
                root.has("rules_url") || root.has("update_interval") || root.has("name")
            )
    }
}

private object NativeJsonParser : ConfigSourceParser {
    override val format = ConfigFormat.NATIVE

    override fun score(text: String): Int {
        if (!text.startsWith("{")) return 0
        return try {
            val root = JSONObject(text)
            when {
                root.has("general") -> 100
                root.has("dnsUpstream") || root.has("mode") || root.has("rules") -> 90
                else -> 10
            }
        } catch (_: Exception) {
            5
        }
    }

    override fun parse(text: String, fallback: AppConfig): ConfigSourceResult {
        val cfg = ConfigFile.fromExternal(text, fallback)
        if (cfg == null) {
            return ConfigSourceResult(
                ConfigSourcePreview(
                    format = format,
                    displayName = "原生 JSON（解析失败）",
                    canImport = false,
                    rawBytes = text.length,
                    issues = listOf(ConfigIssue(ConfigIssueLevel.ERROR, "$", "JSON 结构或字段无效")),
                ),
            )
        }
        val issues = mutableListOf<ConfigIssue>()
        val supported = mutableListOf<String>()
        val partial = mutableListOf<String>()
        val unknown = cfg.unknownRoot.keys.toList().sorted()
        if (cfg.modelVersion < ConfigFile.CURRENT_VERSION) {
            issues += ConfigIssue(
                ConfigIssueLevel.WARNING,
                "version",
                "旧模型 v${cfg.modelVersion}，保存时迁移到 v${ConfigFile.CURRENT_VERSION}",
            )
        }
        supported += "general"
        if (cfg.rules.isNotEmpty()) supported += "rules(${cfg.rules.size})"
        if (cfg.proxyGroups.isNotEmpty()) {
            supported += "proxyGroups(${cfg.proxyGroups.size})"
            val groupIssues = ProxyGroupValidation.validate(
                cfg.proxyGroups,
                fallback.nodes.map { it.name },
                emptyMap(),
            )
            issues += groupIssues
        }
        if (cfg.ruleSources.isNotEmpty()) supported += "ruleSources(${cfg.ruleSources.size})"
        if (cfg.modules.isNotEmpty()) supported += "modules(${cfg.modules.size})"
        if (cfg.customAds.isNotEmpty()) supported += "customAds(${cfg.customAds.size})"
        if (cfg.mitm.hostnames.isNotEmpty() || cfg.mitm.urlRewrites.isNotEmpty() || cfg.mitm.headerRewrites.isNotEmpty()) {
            supported += "mitm"
        } else {
            partial += "mitm(空)"
        }
        if (unknown.isNotEmpty()) {
            partial += "未知根字段 ${unknown.size} 个（原文保留）"
        }
        // 重复名称/引用定位
        cfg.ruleSources.forEachIndexed { i, src ->
            if (src.id.isBlank()) issues += ConfigIssue(ConfigIssueLevel.ERROR, "ruleSources[$i].id", "规则源 id 为空")
            if (src.url.isBlank()) issues += ConfigIssue(ConfigIssueLevel.ERROR, "ruleSources[$i].url", "规则源 URL 为空")
            if (src.routingOnly && (ModuleFetchPolicy.urlError(src.url) != null ||
                    runCatching { java.net.URI(src.url).host }.getOrNull().isNullOrBlank())) {
                issues += ConfigIssue(ConfigIssueLevel.ERROR, "ruleSources[$i].url", "分流规则集需要有效的 HTTPS 地址")
            }
        }
        duplicates(cfg.ruleSources.map { it.id }).forEach {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "ruleSources", "重复规则源 id：$it")
        }
        cfg.modules.forEachIndexed { i, m ->
            if (m.id.isBlank()) issues += ConfigIssue(ConfigIssueLevel.ERROR, "modules[$i].id", "模块 id 为空")
            if (m.url.isBlank()) issues += ConfigIssue(ConfigIssueLevel.ERROR, "modules[$i].url", "模块 URL 为空")
        }
        duplicates(cfg.modules.map { it.id }).forEach {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "modules", "重复模块 id：$it")
        }
        duplicates(cfg.customAds).forEach {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "customAds", "重复自定义域名：$it")
        }
        duplicates(cfg.rules.map { "${it.type}|${it.value}|${it.action}" }).forEach {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "rules", "重复规则：$it")
        }
        return ConfigSourceResult(
            preview = ConfigSourcePreview(
                format = format,
                displayName = "南门DNS 原生配置 v${cfg.modelVersion}",
                modelVersion = cfg.modelVersion,
                canImport = issues.none { it.level == ConfigIssueLevel.ERROR },
                supported = supported,
                partial = partial,
                unknown = unknown,
                issues = issues,
                rules = cfg.rules.size,
                modules = cfg.modules.size,
                routingRuleSets = cfg.ruleSources.count { it.routingOnly },
                mitmRules = cfg.mitm.hostnames.size + cfg.mitm.urlRewrites.size + cfg.mitm.headerRewrites.size,
                rawBytes = text.length,
                reason = "可导入；未知根字段会随配置保存",
            ),
            config = cfg,
        )
    }

    private fun duplicates(values: List<String>): List<String> =
        values.filter { it.isNotBlank() }.groupingBy { it }.eachCount().filter { it.value > 1 }.keys.toList()
}

private object ClashConfigParser : ConfigSourceParser {
    override val format = ConfigFormat.CLASH

    override fun score(text: String): Int {
        var score = 0
        if (Regex("(?m)^\\s*proxies:").containsMatchIn(text)) score += 40
        if (Regex("(?m)^\\s*proxy-groups:").containsMatchIn(text)) score += 30
        if (Regex("(?m)^\\s*rules:").containsMatchIn(text)) score += 20
        if (Regex("(?m)^\\s*mixed-port:").containsMatchIn(text)) score += 10
        return score
    }

    override fun parse(text: String, fallback: AppConfig): ConfigSourceResult {
        val sectionLines = text.lineSequence().toList()
        val sections = mutableMapOf<String, Int>()
        val proxies = mutableListOf<String>()
        val groups = mutableListOf<String>()
        val groupTypes = mutableMapOf<String, String>()
        val groupMembers = linkedMapOf<String, MutableList<String>>()
        val groupFields = linkedMapOf<String, MutableMap<String, String>>()
        val groupUnsupported = linkedMapOf<String, MutableSet<String>>()
        val rules = mutableListOf<String>()
        var section = ""
        var group = ""
        sectionLines.forEach { raw ->
            val line = raw.trimEnd()
            val top = Regex("^([A-Za-z0-9_-]+):\\s*$").find(line)?.groupValues?.get(1)
            if (top != null) {
                section = top
                sections[top] = (sections[top] ?: 0) + 1
                group = ""
                return@forEach
            }
            if (section == "proxies" && line.trimStart().startsWith("- ")) {
                val name = Regex("name\\s*:\\s*[\"']?([^\"',}]+)").find(line)?.groupValues?.get(1)?.trim()
                if (!name.isNullOrBlank()) proxies += name
            } else if (section == "proxy-groups") {
                val item = Regex("^\\s*-\\s*name\\s*:\\s*[\"']?([^\"',}]+)").find(line)?.groupValues?.get(1)?.trim()
                if (!item.isNullOrBlank()) {
                    groups += item
                    group = item
                    groupMembers.getOrPut(item) { mutableListOf() }
                } else if (group.isNotBlank()) {
                    val trimmed = line.trim()
                    val field = Regex("^([A-Za-z0-9_-]+)\\s*:\\s*(.*)$").find(trimmed)
                    if (field != null) {
                        val key = field.groupValues[1].lowercase()
                        val value = field.groupValues[2].trim().trim('"', '\'')
                        when (key) {
                            "type" -> groupTypes[group] = value.lowercase()
                            "proxies" -> Unit
                            "url", "interval", "timeout", "tolerance", "strategy",
                            "max-failed-times" -> groupFields.getOrPut(group) { linkedMapOf() }[key] = value
                            else -> groupUnsupported.getOrPut(group) { linkedSetOf() } += key
                        }
                    } else if (trimmed.startsWith("- ")) {
                        val member = trimmed.removePrefix("- ").trim().trim('"', '\'')
                        if (member.isNotBlank()) groupMembers.getOrPut(group) { mutableListOf() } += member
                    }
                }
            } else if (section == "rules" && line.trimStart().startsWith("- ")) {
                rules += line.trim().removePrefix("- ").trim()
            }
        }
        val issues = mutableListOf<ConfigIssue>()
        duplicates(proxies).forEach { issues += ConfigIssue(ConfigIssueLevel.ERROR, "proxies", "重复节点名：$it") }
        duplicates(groups).forEach { issues += ConfigIssue(ConfigIssueLevel.ERROR, "proxy-groups", "重复策略组名：$it") }
        val names = (proxies + groups).toSet()
        groupMembers.forEach { (g, members) ->
            val builtins = members.filter { it.equals("DIRECT", true) || it.equals("REJECT", true) || it.equals("PROXY", true) }
            if (builtins.isNotEmpty()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "proxy-groups[$g]", "组内内置策略 ${builtins.joinToString()} 未作为成员导入")
            }
            members.forEachIndexed { index, member ->
                if (member !in names && member !in builtins) {
                    issues += ConfigIssue(ConfigIssueLevel.ERROR, "proxy-groups[$g].proxies[$index]", "引用不存在的节点/策略组：$member")
                }
            }
        }
        val groupDefs = groups.mapNotNull { name ->
            val members = groupMembers[name].orEmpty()
                .filterNot { it.equals("DIRECT", true) || it.equals("REJECT", true) || it.equals("PROXY", true) }
                .distinct()
            if (members.isEmpty()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "proxy-groups[$name]", "空策略组已跳过")
                null
            } else {
                val rawType = groupTypes[name].orEmpty()
                val type = when (rawType) {
                    "url-test", "urltest" -> "url-test"
                    "fallback" -> "fallback"
                    "load-balance", "loadbalance", "balance" -> "load-balance"
                    else -> "select"
                }
                val fields = groupFields[name].orEmpty()
                fun intField(key: String, default: Int, range: IntRange): Int =
                    fields[key]?.toIntOrNull()?.coerceIn(range) ?: default
                val lbMode = when (fields["strategy"].orEmpty().trim().lowercase()) {
                    "consistent-hash", "consistenthash", "ch" -> "consistent-hash"
                    "round-robin", "roundrobin", "rr" -> "round-robin"
                    // Clash 的 load-balance 未写 strategy 时默认轮询；其它类型该字段无意义。
                    "" -> if (type == "load-balance") "round-robin" else "consistent-hash"
                    else -> {
                        issues += ConfigIssue(
                            ConfigIssueLevel.WARNING,
                            "proxy-groups[$name].strategy",
                            "未知负载策略：${fields["strategy"]}，按轮询导入",
                        )
                        "round-robin"
                    }
                }
                val unsupported = groupUnsupported[name].orEmpty()
                if (unsupported.isNotEmpty()) {
                    issues += ConfigIssue(
                        ConfigIssueLevel.WARNING,
                        "proxy-groups[$name]",
                        "以下参数当前无法应用，已保留组与探测字段：${unsupported.joinToString("、")}",
                    )
                }
                ProxyGroup(
                    name = name,
                    type = type,
                    members = members,
                    testUrl = fields["url"]?.takeIf { it.isNotBlank() }
                        ?: "http://www.gstatic.com/generate_204",
                    interval = intField("interval", 600, 5..86_400),
                    timeout = intField("timeout", 5000, 500..30_000),
                    tolerance = intField("tolerance", 50, 0..30_000),
                    failureThreshold = intField("max-failed-times", 3, 1..20),
                    lbMode = lbMode,
                )
            }
        }
        val known = setOf(
            "port", "socks-port", "mixed-port", "allow-lan", "mode", "log-level",
            "external-controller", "dns", "proxies", "proxy-groups", "rules", "tun",
        )
        val unknown = sections.keys.filter { it !in known }.sorted()
        // Clash 已实现子集：把规则/策略组/DNS 模式和 final 目标转成原生配置；
        // proxies 仍属于设备节点列表，不写进 .conf，节点走订阅导入。
        val mode = Regex("(?m)^mode\\s*:\\s*([A-Za-z]+)").find(text)
            ?.groupValues?.get(1)?.lowercase()
            ?.let { if (it == "global" || it == "direct" || it == "rule") it else "rule" }
            ?: "rule"
        var finalPolicy = "proxy"
        val nativeRules = mutableListOf<RuleItem>()
        var unsupportedRuleCount = 0
        val ruleProviderNames = mutableListOf<String>()
        var inProviders = false
        for (line in text.lineSequence()) {
            if (line.isNotBlank() && !line.first().isWhitespace() && !line.trimStart().startsWith("#")) {
                inProviders = line.trim() == "rule-providers:"
            } else if (inProviders && line.startsWith("  ") && !line.startsWith("    ")) {
                val name = line.trim().removeSuffix(":")
                if (name.isNotBlank() && !name.startsWith("#")) ruleProviderNames += name
            }
        }
        fun actionOf(raw: String, path: String): String {
            return when {
                // 组名优先，兼容名为 Proxy 的默认策略组。
                raw in groups -> raw
                raw in proxies -> "node:$raw"
                raw.equals("DIRECT", true) -> "direct"
                raw.equals("REJECT", true) || raw.equals("REJECT-DROP", true) -> "block"
                raw.equals("PROXY", true) -> "proxy"
                else -> {
                    issues += ConfigIssue(ConfigIssueLevel.WARNING, path, "目标策略未定义：$raw，按 proxy 导入")
                    "proxy"
                }
            }
        }
        rules.forEachIndexed { index, line ->
            // YAML 允许整条规则加引号：先剥掉最外层引号，再按顶层逗号切。
            // 逻辑规则 AND/OR/NOT 的表达式内部也有逗号，必须尊重括号；固定
            // parts[2] 会把表达式片段当成目标策略。
            val unquoted = line.trim().let {
                if (it.length >= 2 && ((it.first() == '"' && it.last() == '"') ||
                        (it.first() == '\'' && it.last() == '\''))
                ) it.substring(1, it.length - 1) else it
            }
            val partsRaw = splitLogicTopLevel(unquoted).toMutableList()
            val modifiers = linkedSetOf<String>()
            while (partsRaw.size > 2 && partsRaw.last().trim().lowercase() in setOf(
                    "no-resolve", "src", "extended-matching", "pre-matching",
                )
            ) {
                modifiers += partsRaw.last().trim().lowercase()
                partsRaw.removeAt(partsRaw.lastIndex)
            }
            val parts = partsRaw
            if (parts.size < 2) {
                issues += ConfigIssue(ConfigIssueLevel.ERROR, "rules[$index]", "规则格式无效：$line")
                return@forEachIndexed
            }
            val kind = parts[0].trim().uppercase()
            if (kind == "MATCH" || kind == "FINAL") {
                finalPolicy = actionOf(parts.last().trim(), "rules[$index]")
                return@forEachIndexed
            }
            if (kind == "RULE-SET" || kind == "DOMAIN-SET") {
                unsupportedRuleCount++
                issues += ConfigIssue(
                    ConfigIssueLevel.WARNING,
                    "rules[$index]",
                    "$kind ${parts.getOrNull(1)?.trim().orEmpty()} 需要规则集下载/展开，请通过订阅导入；" +
                        "当前按未实现跳过，策略 ${parts.last().trim()} 不会生效",
                )
                return@forEachIndexed
            }
            val value = if (kind in ruleLogicKinds) {
                parts.drop(1).dropLast(1).joinToString(",").trim()
            } else {
                parts.getOrNull(1)?.trim().orEmpty()
            }
            val type = when (kind) {
                "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
                "IP-CIDR", "IP-CIDR6", "GEOIP", "PORT", "DST-PORT", "DEST-PORT", "SRC-PORT", "PROTOCOL", "AND", "OR", "NOT", "SCRIPT" -> kind
                else -> null
            }
            if (type == null || value.isBlank() || (type in ruleLogicKinds && !ruleLogicValueOk(type, value)) || (type == "SCRIPT" && value.any { it.isWhitespace() })) {
                unsupportedRuleCount++
            } else {
                if ("src" in modifiers) {
                    issues += ConfigIssue(
                        ConfigIssueLevel.WARNING,
                        "rules[$index]",
                        "Clash src 修饰符当前无法应用，规则仍按目标地址匹配",
                    )
                }
                nativeRules += RuleItem(
                    type = type,
                    value = value,
                    action = actionOf(parts.last().trim(), "rules[$index]"),
                    source = "Clash 导入",
                    noResolve = "no-resolve" in modifiers,
                    extendedMatch = "extended-matching" in modifiers,
                    preMatch = "pre-matching" in modifiers,
                )
            }
        }
        if (nativeRules.isEmpty() && groupDefs.isEmpty()) {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "rules", "没有可导入的受支持规则或策略组")
        }
        if (unsupportedRuleCount > 0) {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "rules", "跳过 $unsupportedRuleCount 条未实现或需下载展开的规则")
        }
        if (ruleProviderNames.isNotEmpty()) {
            issues += ConfigIssue(
                ConfigIssueLevel.WARNING,
                "rule-providers",
                "发现 ${ruleProviderNames.size} 个规则集：${ruleProviderNames.take(6).joinToString("、")}；" +
                    "规则集下载/缓存/展开只在订阅导入路径执行，配置文件导入不写缓存",
            )
        }
        val unsupportedGroupFields = groupUnsupported.values.flatten().distinct().sorted()
        val canImport = issues.none { it.level == ConfigIssueLevel.ERROR }
        val config = if (canImport) {
            ConfigFile(
                modelVersion = ConfigFile.CURRENT_VERSION,
                general = GeneralConfig(mode = mode, finalPolicy = finalPolicy),
                rules = nativeRules.distinct(),
                proxyGroups = groupDefs,
                sourceFormat = ConfigFile.SOURCE_CLASH,
            )
        } else null
        return ConfigSourceResult(
            preview = ConfigSourcePreview(
                format = format,
                displayName = "Clash 配置（规则/策略组可导入）",
                modelVersion = ConfigFile.CURRENT_VERSION,
                canImport = canImport,
                supported = listOf(
                    "proxies(${proxies.size})",
                    "proxy-groups(${groupDefs.size})",
                    "rules(${nativeRules.size})",
                ) + if (ruleProviderNames.isNotEmpty()) listOf("rule-providers(${ruleProviderNames.size})") else emptyList(),
                partial = listOf("dns", "tun", "节点仍走订阅导入；组目标已保留为策略组名") +
                    if (unsupportedGroupFields.isNotEmpty()) {
                        listOf("proxy-groups 无法应用参数：${unsupportedGroupFields.joinToString("、")}")
                    } else emptyList(),
                skipped = listOf("script", "rule-providers 展开（订阅导入路径支持）", "listeners", "experimental"),
                unknown = unknown,
                issues = issues,
                nodes = proxies.size,
                groups = groupDefs.size,
                rules = nativeRules.size,
                mitmRules = 0,
                rawBytes = text.length,
                reason = if (canImport) {
                    "已导入规则/策略组；proxies 节点不写入配置文件，请用订阅导入节点"
                } else {
                    "存在错误引用/重复名称/无可用规则或策略组，修正后才能导入"
                },
            ),
            config = config,
        )
    }
}

private object LoonConfigParser : ConfigSourceParser {
    override val format = ConfigFormat.LOON

    override fun score(text: String): Int {
        if (Regex("(?m)^\\[URL Rewrite\\]").containsMatchIn(text)) return 55
        return if (Regex("(?m)^\\[(General|Proxy|Rule|MITM)\\]").containsMatchIn(text)) 80 else 0
    }

    override fun parse(text: String, fallback: AppConfig): ConfigSourceResult =
        parseSectionConfig(text, format, "Loon 配置（节点/组/规则/DNS 导入）", loon = true)
}

private object ShadowrocketConfigParser : ConfigSourceParser {
    override val format = ConfigFormat.SHADOWROCKET

    override fun score(text: String): Int {
        if (Regex("(?m)^\\[URL Rewrite\\]").containsMatchIn(text)) return 90
        return if (Regex("(?m)^\\[(General|Proxy|Rule|MITM)\\]").containsMatchIn(text)) 75 else 0
    }

    override fun parse(text: String, fallback: AppConfig): ConfigSourceResult =
        parseSectionConfig(text, format, "小火箭配置（节点/组/规则/DNS 导入）", loon = false)
}

private fun parseSectionConfig(
    text: String,
    format: ConfigFormat,
    displayName: String,
    loon: Boolean,
): ConfigSourceResult {
    val issues = mutableListOf<ConfigIssue>()
    val sections = mutableListOf<String>()
    val unknownSections = mutableListOf<String>()
    val nodes = mutableListOf<NodeInfo>()
    val groupBuilders = linkedMapOf<String, ProxyGroupBuilder>()
    val rawRules = mutableListOf<Pair<Int, String>>()
    val rawRemoteRules = mutableListOf<Pair<Int, String>>()
    val plugins = linkedMapOf<String, ConfigPlugin>()
    val hostMappings = linkedMapOf<String, String>()
    var section = ""
    var lineNo = 0
    var dnsUpstream = ""
    var hasDnsServer = false
    var dnsServerLine = 0
    var dnsFallback = ""
    var dnsFallbackLine = 0
    var blockAaaa = false
    var dnsHijack: Boolean? = null
    var ipv6: Boolean? = null
    var preferIpv6: Boolean? = null
    val alwaysRealIp = mutableListOf<String>()
    val dnsPolicies = mutableListOf<DnsPolicyRule>()
    var finalPolicy = "proxy"

    fun options(parts: List<String>): Map<String, String> =
        parts.mapNotNull { token ->
            val i = token.indexOf('=')
            if (i <= 0) null else token.substring(0, i).trim().lowercase() to token.substring(i + 1).trim().trim('"', '\'')
        }.toMap()

    text.lineSequence().forEach { raw ->
        lineNo++
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) return@forEach
        if (line.startsWith("[") && line.endsWith("]")) {
            section = line.substring(1, line.length - 1).trim()
            sections += section
            return@forEach
        }
        val lower = section.lowercase()
        if (lower == "general") {
            val i = line.indexOf('=')
            if (i <= 0) return@forEach
            val key = line.substring(0, i).trim().lowercase()
            val value = line.substring(i + 1).trim().trim('"', '\'')
            when (key) {
                "dns-server", "doh-server", "dns-over-https" -> {
                    if (!hasDnsServer && value.isNotBlank()) {
                        dnsUpstream = normalizeDnsUpstream(value.substringBefore(',').trim())
                        dnsServerLine = lineNo
                        hasDnsServer = true
                    }
                    if (value.contains(',')) {
                        issues += ConfigIssue(ConfigIssueLevel.INFO, "[General] line $lineNo", "仅使用第一个 DNS 上游；后备请用 dns-fallback")
                    }
                }
                "dns-fallback" -> if (dnsFallback.isBlank()) {
                    dnsFallback = value.substringBefore(',').trim()
                    dnsFallbackLine = lineNo
                }
                "ipv6" -> {
                    ipv6 = !(value.equals("false", true) || value == "0")
                    if (ipv6 == false) blockAaaa = true
                }
                "prefer-ipv6" -> preferIpv6 = value.equals("true", true) || value == "1"
                "always-real-ip", "fake-ip-filter" -> value.split(',', ';', ' ')
                    .map { it.trim().trim('"').lowercase() }
                    .filter { it.isNotBlank() && it != "*" }
                    .forEach { if (!alwaysRealIp.contains(it)) alwaysRealIp += it }
                "hijack-dns" -> dnsHijack = parseHijackDns(value)
            }
            return@forEach
        }
        if (lower == "proxy") {
            val i = line.indexOf('=')
            if (i <= 0) return@forEach
            val name = line.substring(0, i).trim()
            val parts = splitCsv(line.substring(i + 1))
            val parsed = parseLoonNode(name, parts, lineNo, issues)
            if (parsed != null) nodes += parsed
            return@forEach
        }
        if (lower == "proxy group") {
            val i = line.indexOf('=')
            if (i <= 0) return@forEach
            val name = line.substring(0, i).trim()
            val parts = splitCsv(line.substring(i + 1))
            if (parts.isEmpty()) return@forEach
            val type = parts[0].trim().lowercase()
            if (type !in setOf("select", "url-test", "fallback", "load-balance")) {
                issues += ConfigIssue(ConfigIssueLevel.ERROR, "[Proxy Group] line $lineNo", "未知策略组类型：${parts[0]}")
                return@forEach
            }
            val rawMembers = parts.drop(1).map { it.trim() }.filter { it.isNotBlank() && !it.contains('=') }
            val members = rawMembers.filterNot {
                it.equals("DIRECT", true) || it.equals("REJECT", true) || it.equals("PROXY", true)
            }
            val opt = options(parts.drop(1))
            groupBuilders[name] = ProxyGroupBuilder(
                name = name,
                type = type,
                members = members,
                testUrl = opt["url"] ?: opt["test-url"] ?: "http://www.gstatic.com/generate_204",
                interval = opt["interval"]?.toIntOrNull() ?: 600,
                timeout = opt["timeout"]?.toIntOrNull() ?: 5000,
                tolerance = opt["tolerance"]?.toIntOrNull() ?: 50,
                failureThreshold = opt["failure-threshold"]?.toIntOrNull() ?: 3,
                recoveryThreshold = opt["recovery-threshold"]?.toIntOrNull() ?: 2,
                noNodeAction = opt["no-node-action"] ?: "global",
                lbMode = opt["strategy"] ?: opt["lb-mode"] ?: opt["lbmode"] ?: "consistent-hash",
                switchInterval = opt["switch-interval"]?.toIntOrNull() ?: 30,
            )
            return@forEach
        }
        if (lower == "host") {
            val i = line.indexOf('=')
            if (i > 0) {
                val key = line.substring(0, i).trim().lowercase().trim('.')
                val value = line.substring(i + 1).trim()
                if (key.isNotBlank() && value.isNotBlank()) hostMappings[key] = value
            }
            return@forEach
        }
        if (lower == "dns") {
            val i = line.indexOf('=')
            if (i > 0) {
                val pattern = line.substring(0, i).trim()
                val servers = line.substring(i + 1).trim()
                if (pattern.isNotBlank() && servers.isNotBlank()) dnsPolicies += DnsPolicyRule(pattern, servers)
            }
            return@forEach
        }
        if (lower == "rule") {
            rawRules += lineNo to line
        }
        if (loon && lower == "remote rule") {
            rawRemoteRules += lineNo to line
        }
        if (loon && lower == "plugin") {
            val parts = splitCsv(line)
            val url = parts.first()
            val uri = runCatching { java.net.URI(url) }.getOrNull()
            val params = options(parts.drop(1))
            val enabled = when (params["enabled"]?.lowercase()) {
                null, "true", "1" -> true
                "false", "0" -> false
                else -> null
            }
            val path = "[Plugin] line $lineNo"
            when {
                ModuleFetchPolicy.urlError(url) != null || uri?.host.isNullOrBlank() ->
                    issues += ConfigIssue(ConfigIssueLevel.WARNING, path, "插件需要有效的 HTTPS 地址")
                enabled == null -> issues += ConfigIssue(ConfigIssueLevel.WARNING, path, "插件 enabled 值无效")
                plugins.containsKey(url) -> issues += ConfigIssue(ConfigIssueLevel.WARNING, path, "重复插件已跳过")
                else -> plugins[url] = ConfigPlugin(url, params["tag"].orEmpty(), enabled)
            }
        }
    }

    val nodeNames = nodes.map { it.name }.toSet()
    val groupNames = groupBuilders.keys
    val groupDefs = groupBuilders.values.map { it.toProxyGroup() }.filter { it.members.isNotEmpty() }
    val nativeRules = mutableListOf<RuleItem>()
    var skippedRules = 0
    var appRules = 0
    rawRules.forEach { (line, raw) ->
        val chunks = splitCsv(raw)
        val options = chunks.asReversed().takeWhile {
            it.equals("no-resolve", true) || it.equals("extended-matching", true) || it.equals("pre-matching", true)
        }
        val parts = chunks.dropLast(options.size)
        if (parts.size < 2) {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "[Rule] line $line", "规则格式无效：$raw")
            return@forEach
        }
        val kind = parts[0].trim().uppercase()
        if (kind == "FINAL" || kind == "MATCH") {
            val target = parts.last().trim()
            if (target.isNotBlank()) finalPolicy = targetAction(target, nodeNames, groupNames, issues, "[Rule] line $line")
            return@forEach
        }
        // 按 App 分流：UID 用数值直接下发；包名类规则保留包名，等内核启动前
        // 由壳层用 PackageManager 解析成 UID 再展开（换机/重装后才能自动重解析）。
        if (kind in setOf("UID", "PROCESS-NAME", "APP", "APP-NAME")) {
            val value = parts.drop(1).dropLast(1).joinToString(",").trim()
            if (value.isBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.ERROR, "[Rule] line $line", "规则缺少值")
                return@forEach
            }
            if (kind == "UID" && value.toIntOrNull() == null) {
                issues += ConfigIssue(
                    ConfigIssueLevel.ERROR,
                    "[Rule] line $line",
                    "UID 规则的值必须是数字：$value",
                )
                return@forEach
            }
            val action = targetAction(parts.last().trim(), nodeNames, groupNames, issues, "[Rule] line $line")
            nativeRules += RuleItem(type = kind, value = value, action = action, source = "[Rule]")
            appRules++
            return@forEach
        }
        if (kind == "PROCESS-PATH") {
            appRules++
            issues += ConfigIssue(
                ConfigIssueLevel.WARNING,
                "[Rule] line $line",
                "PROCESS-PATH 需要路径到包名的映射，尚未支持，已跳过",
            )
            return@forEach
        }
        val type = when (kind) {
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
            "IP-CIDR", "IP-CIDR6", "GEOIP", "PORT", "DST-PORT", "DEST-PORT", "SRC-PORT", "PROTOCOL", "AND", "OR", "NOT", "SCRIPT" -> kind
            else -> null
        }
        if (type == null) {
            skippedRules++
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Rule] line $line", "跳过未实现规则类型：$kind")
            return@forEach
        }
        val valueParts = parts.drop(1).dropLast(1)
        if (valueParts.isEmpty() || valueParts.joinToString(",").isBlank()) {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "[Rule] line $line", "规则缺少值")
            return@forEach
        }
        val joinedValue = valueParts.joinToString(",").trim()
        if ((type in ruleLogicKinds && !ruleLogicValueOk(type, joinedValue)) || (type == "SCRIPT" && joinedValue.any { it.isWhitespace() })) {
            skippedRules++
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Rule] line $line", "跳过非法逻辑/脚本规则：$kind")
            return@forEach
        }
        val target = parts.last().trim()
        val action = targetAction(target, nodeNames, groupNames, issues, "[Rule] line $line")
        nativeRules += RuleItem(
            type = type,
            value = joinedValue,
            action = action,
            source = "[Rule]",
            noResolve = options.any { it.equals("no-resolve", true) },
            extendedMatch = options.any { it.equals("extended-matching", true) },
            preMatch = options.any { it.equals("pre-matching", true) },
        )
    }

    val remoteSources = linkedMapOf<String, RuleSource>()
    rawRemoteRules.forEach { (line, raw) ->
        val parts = splitCsv(raw)
        val url = parts.first()
        val params = options(parts.drop(1))
        val location = "$REMOTE_RULE_SOURCE line $line"
        val host = runCatching { java.net.URI(url).host }.getOrNull()
        val policy = params["policy"].orEmpty()
        val enabled = when (params["enabled"]?.lowercase()) {
            null, "true", "1" -> true
            "false", "0" -> false
            else -> null
        }
        val error = when {
            ModuleFetchPolicy.urlError(url) != null || host.isNullOrBlank() -> "规则集需要有效的 HTTPS 地址"
            enabled == null -> "规则集 enabled 值无效"
            policy !in nodeNames && policy !in groupNames &&
                policy.uppercase() !in setOf("DIRECT", "PROXY", "REJECT", "REJECT-DROP") -> "规则集策略未定义：$policy"
            else -> null
        }
        if (error != null) {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, location, error)
            return@forEach
        }
        val existing = remoteSources[url]
        if (existing != null && existing.enabled != enabled) {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, location, "同一规则集的启用状态冲突，沿用首条状态")
        }
        remoteSources.putIfAbsent(url, RuleSource(
            id = "route:${subscriptionSourceId(url).removePrefix("sub:")}",
            url = url,
            format = "clash-rules",
            enabled = enabled == true,
            name = params["tag"].orEmpty(),
            routingOnly = true,
        ))
        nativeRules += RuleItem(
            type = "RULE-SET",
            value = url,
            action = targetAction(policy, nodeNames, groupNames, issues, location),
            source = REMOTE_RULE_SOURCE,
            noResolve = parts.any { it.equals("no-resolve", true) },
        )
    }

    val knownSections = if (loon) {
        setOf("General", "Proxy", "Proxy Group", "Rule", "Remote Rule", "MITM", "Rewrite", "URL Rewrite", "Header Rewrite", "Host", "DNS", "Plugin")
    } else {
        setOf("General", "Proxy", "Proxy Group", "Rule", "MITM", "URL Rewrite", "Header Rewrite", "Host", "DNS")
    }
    sections.distinct().forEach { section ->
        if (knownSections.none { it.equals(section, ignoreCase = true) }) unknownSections += section
    }
    val supported = mutableListOf<String>()
    if (nodes.isNotEmpty()) supported += "Proxy(${nodes.size})"
    if (groupDefs.isNotEmpty()) supported += "Proxy Group(${groupDefs.size})"
    if (nativeRules.isNotEmpty()) supported += "Rule(${nativeRules.size})"
    if (hasDnsServer || dnsFallback.isNotBlank()) supported += "DNS"
    if (plugins.isNotEmpty()) supported += "Plugin(${plugins.size})"
    if (remoteSources.isNotEmpty()) supported += "Remote Rule(${remoteSources.size})"
    if (dnsPolicies.isNotEmpty()) supported += "DNS策略(${dnsPolicies.size})"
    val partial = mutableListOf<String>()
    val skipped = mutableListOf<String>()
    sections.distinct().forEach {
        when (it.lowercase()) {
            "general" -> if (!hasDnsServer && dnsFallback.isBlank()) partial += "[General] 未找到 dns-server/doh-server"
            "mitm" -> partial += "[MITM] 配置已识别，MITM 需在 MITM 页面单独启用"
            "url rewrite", "header rewrite" -> partial += "[$it] 仅识别，未自动启用"
            "host" -> if (hostMappings.isNotEmpty()) supported += "Host(${hostMappings.size})" else partial += "[Host] 未找到映射"
            "rewrite", "script" -> skipped += "[$it]"
        }
    }
    if (appRules > 0) supported += "按 App 规则($appRules 条)"
    if (skippedRules > 0) skipped += "未实现规则 $skippedRules 条"
    // 预览阶段直接复用保存时的 DNS 校验，不能出现「预览通过、保存才报错」。
    if (hasDnsServer) {
        ConfigDnsInput.error(dnsUpstream)?.let {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "[General] line $dnsServerLine", it)
        }
    }
    if (dnsFallback.isNotBlank()) {
        ConfigDnsInput.error(dnsFallback)?.let {
            issues += ConfigIssue(ConfigIssueLevel.ERROR, "[General] line $dnsFallbackLine", it)
        }
    }
    val errors = issues.any { it.level == ConfigIssueLevel.ERROR }
    val directOnly = loon && finalPolicy == "direct"
    if (directOnly) supported += "FINAL,DIRECT"
    val canImport = !errors && (nodes.isNotEmpty() || groupDefs.isNotEmpty() || nativeRules.isNotEmpty() || directOnly)
    val config = if (canImport) {
        ConfigFile(
            modelVersion = ConfigFile.CURRENT_VERSION,
            general = GeneralConfig(
                mode = "rule",
                dnsUpstream = dnsUpstream.ifBlank { "system" },
                dnsFallback = dnsFallback.ifBlank { "system" },
                blockAaaa = blockAaaa,
                dnsPolicies = dnsPolicies.toList(),
                dnsHijack = dnsHijack,
                ipv6 = ipv6,
                preferIpv6 = preferIpv6,
                alwaysRealIp = alwaysRealIp.toList(),
                finalPolicy = finalPolicy,
            ),
            rules = nativeRules.distinct(),
            proxyGroups = groupDefs,
            ruleSources = remoteSources.values.toList(),
            mitm = MitmConfig(hostMappings = hostMappings),
            sourceFormat = if (loon) ConfigFile.SOURCE_LOON else ConfigFile.SOURCE_SHADOWROCKET,
            unknownRoot = buildJsonObject {
                if (unknownSections.isNotEmpty()) put("sourceUnknownSections", JsonPrimitive(unknownSections.joinToString(",")))
            },
        )
    } else null
    return ConfigSourceResult(
        preview = ConfigSourcePreview(
            format = format,
            displayName = displayName,
            modelVersion = ConfigFile.CURRENT_VERSION,
            canImport = canImport,
            supported = supported,
            partial = partial,
            skipped = skipped,
            unknown = unknownSections,
            issues = issues,
            nodes = nodes.size,
            groups = groupDefs.size,
            rules = nativeRules.size,
            modules = plugins.size,
            routingRuleSets = remoteSources.size,
            rawBytes = text.length,
            reason = if (canImport) {
                "可导入节点/策略组/规则/DNS；未知段落保留在 sourceUnknownSections"
            } else {
                "没有可导入内容或存在应用/UID 规则错误；不会启用"
            },
        ),
        config = config,
        nodes = nodes,
        plugins = plugins.values.toList(),
    )
}

private data class ProxyGroupBuilder(
    val name: String,
    val type: String,
    val members: List<String>,
    val testUrl: String,
    val interval: Int,
    val timeout: Int,
    val tolerance: Int,
    val failureThreshold: Int,
    val recoveryThreshold: Int,
    val noNodeAction: String,
    val lbMode: String,
    val switchInterval: Int,
) {
    fun toProxyGroup(): ProxyGroup = ProxyGroup(
        name = name,
        type = type,
        members = members,
        testUrl = testUrl,
        interval = interval,
        timeout = timeout,
        tolerance = tolerance,
        failureThreshold = failureThreshold,
        recoveryThreshold = recoveryThreshold,
        noNodeAction = noNodeAction,
        lbMode = lbMode,
        switchInterval = switchInterval,
    )
}

private fun splitCsv(raw: String): List<String> =
    raw.split(',').map { it.trim().trim('"', '\'') }

private fun normalizeDnsUpstream(raw: String): String {
    val v = raw.trim()
    if (v.isBlank()) return ""
    if (v.equals("system", true)) return "system"
    val scheme = listOf("http://", "https://", "udp://", "tcp://", "tls://", "quic://")
        .firstOrNull { v.startsWith(it, ignoreCase = true) }
    if (scheme != null) {
        val authority = v.substring(scheme.length).substringBefore('/').substringBefore('?')
        // `udp://2001:db8::53` 是用户复制来的常见写法；URI 解析要求 IPv6 带方括号。
        if (authority.count { it == ':' } > 1 && !authority.startsWith('[')) {
            return scheme + "[" + authority + "]" + v.substring(scheme.length + authority.length)
        }
        return v
    }
    if (v.contains('/')) return v
    if (v.startsWith('[')) return "udp://$v"
    if (v.count { it == ':' } > 1) return "udp://[$v]"
    return "udp://$v"
}

private fun targetAction(
    target: String,
    nodeNames: Set<String>,
    groupNames: Set<String>,
    issues: MutableList<ConfigIssue>,
    path: String,
): String {
    val t = target.trim()
    return when {
        // 组名优先：Loon/Clash 常把默认组直接命名为 Proxy。
        t in groupNames -> t
        t in nodeNames -> "node:$t"
        t.equals("DIRECT", true) -> "direct"
        t.equals("REJECT", true) || t.equals("REJECT-DROP", true) -> "block"
        t.equals("PROXY", true) -> "proxy"
        else -> {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, path, "目标策略未定义：$t，按 proxy 导入")
            "proxy"
        }
    }
}

private fun parseLoonNode(
    name: String,
    parts: List<String>,
    line: Int,
    issues: MutableList<ConfigIssue>,
): NodeInfo? {
    if (name.isBlank() || parts.isEmpty()) return null
    val typeRaw = parts[0].trim().lowercase()
    val server = parts.getOrNull(1)?.trim().orEmpty()
    val port = parts.getOrNull(2)?.toIntOrNull() ?: 0
    if (server.isBlank() || port !in 1..65535) {
        issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "节点 $name 缺少有效 server/port")
        return null
    }
    val opts = parts.drop(3).mapNotNull { token ->
        val i = token.indexOf('=')
        if (i <= 0) null else token.substring(0, i).trim().lowercase() to token.substring(i + 1).trim().trim('"', '\'')
    }.toMap()
    val type = when (typeRaw) {
        "ss", "shadowsocks" -> "ss"
        "trojan" -> "trojan"
        "vless" -> "vless"
        "vmess" -> "vmess"
        "hysteria2", "hy2" -> "hysteria2"
        "tuic" -> "tuic"
        "anytls" -> "anytls"
        "wireguard", "wg" -> "wireguard"
        "snell" -> "snell"
        "socks5", "socks" -> "socks5"
        "http", "https" -> "http"
        else -> {
            issues += ConfigIssue(
                ConfigIssueLevel.WARNING,
                "[Proxy] line $line",
                "$typeRaw 协议未实现，已跳过（Reality 需单独排期）",
            )
            return null
        }
    }
    if (opts["plugin"].orEmpty().isNotBlank()) {
        issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "SS SIP003 plugin 未实现，已跳过 $name")
        return null
    }
    val reality = opts["security"].equals("reality", true) ||
        opts["reality"].equals("true", true) || opts["reality"].equals("1", true)
    val realityPublicKey = opts["public-key"] ?: opts["pbk"] ?: opts["reality-public-key"]
    val realityShortId = opts["short-id"] ?: opts["sid"]
    val clientFingerprint = opts["client-fingerprint"] ?: opts["fingerprint"] ?: opts["fp"]
    if (reality) {
        if (type !in setOf("vless", "trojan")) {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Reality 仅支持 VLESS/Trojan，已跳过 $name")
            return null
        }
        if (realityPublicKey.isNullOrBlank()) {
            issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Reality 缺少 public-key，已跳过 $name")
            return null
        }
    }
    val hysteria2Obfs = if (type == "hysteria2") {
        val kind = opts["obfs"].orEmpty()
        val psk = opts["obfs-password"].orEmpty()
        when {
            kind.isBlank() && psk.isBlank() -> null
            (kind.equals("salamander", true) || kind.equals("gecko", true)) && psk.isNotBlank() -> psk
            else -> {
                issues += ConfigIssue(
                    ConfigIssueLevel.WARNING,
                    "[Proxy] line $line",
                    "Hysteria2 混淆 ${if (kind.isBlank()) "未指定算法" else kind} 未实现（仅支持 Salamander/Gecko），已跳过 $name",
                )
                return null
            }
        }
    } else null
    val flow = opts["flow"].orEmpty()
    if (flow.isNotBlank() && !(type == "vless" && flow.equals("xtls-rprx-vision", true))) {
        issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "XTLS flow=$flow 未实现，已跳过 $name")
        return null
    }
    val transport = opts["transport"] ?: opts["network"] ?: opts["type"] ?: "tcp"
    val ws = transport.equals("ws", true) || transport.equals("websocket", true)
    if (transport !in setOf("tcp", "ws", "websocket")) {
        issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "$type 传输 $transport 未实现，已跳过 $name")
        return null
    }
    if (reality && ws) {
        issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Reality 只支持 TCP，已跳过 $name")
        return null
    }
    val tls = when (type) {
        "trojan" -> opts["tls"]?.let { it != "false" && it != "0" } ?: true
        "vless" -> reality || (opts["security"]?.let { it.equals("tls", true) || it.equals("xtls", true) }
            ?: opts["tls"]?.let { it != "false" && it != "0" } ?: false)
        "vmess" -> opts["security"]?.let { it.equals("tls", true) }
            ?: opts["tls"]?.let { it != "false" && it != "0" } ?: false
        "hysteria2", "tuic", "anytls" -> true
        "http" -> typeRaw == "https" || opts["tls"]?.let { it != "false" } == true
        else -> false
    }
    val node = when (type) {
        "ss" -> NodeInfo(
            name = name, type = "ss", server = server, port = port,
            method = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: "aes-128-gcm",
            password = parts.getOrNull(4)?.takeIf { it.isNotBlank() } ?: opts["password"],
            tls = false,
        )
        "trojan" -> NodeInfo(
            name = name, type = "trojan", server = server, port = port,
            password = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: opts["password"],
            sni = opts["sni"] ?: opts["peer"], insecure = opts["skip-cert-verify"] == "true",
            tls = true, wsPath = if (ws) opts["path"] ?: "/" else null,
            wsHost = if (ws) opts["host"] else null,
            realityPublicKey = realityPublicKey?.takeIf { reality },
            realityShortId = realityShortId?.takeIf { reality },
            clientFingerprint = clientFingerprint?.takeIf { reality },
        )
        "vless" -> {
            val uuid = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: opts["uuid"]
            if (uuid.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "VLESS 缺少 UUID，已跳过 $name")
                return null
            }
            NodeInfo(
                name = name, type = "vless", server = server, port = port, uuid = uuid,
                sni = opts["sni"] ?: opts["servername"], insecure = opts["allowinsecure"] == "1" || opts["skip-cert-verify"] == "true",
                tls = tls, wsPath = if (ws) opts["path"] ?: "/" else null,
                wsHost = if (ws) opts["host"] else null,
                flow = if (flow.equals("xtls-rprx-vision", true)) "xtls-rprx-vision" else null,
                realityPublicKey = realityPublicKey?.takeIf { reality },
                realityShortId = realityShortId?.takeIf { reality },
                clientFingerprint = clientFingerprint?.takeIf { reality },
            )
        }
        "tuic" -> {
            val uuid = parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') } ?: opts["uuid"]
            val password = parts.getOrNull(4)?.takeIf { it.isNotBlank() && !it.contains('=') } ?: opts["password"]
            if (uuid.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "TUIC 缺少 UUID，已跳过 $name")
                return null
            }
            if (password.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "TUIC 缺少密码，已跳过 $name")
                return null
            }
            NodeInfo(
                name = name, type = "tuic", server = server, port = port,
                uuid = uuid, password = password,
                sni = opts["sni"] ?: opts["servername"],
                insecure = opts["allowinsecure"] == "1" || opts["skip-cert-verify"] == "true",
                tls = true, udp = true,
            )
        }
        "hysteria2" -> {
            val password = parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') } ?: opts["password"]
            if (password.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Hysteria2 缺少认证密码，已跳过 $name")
                return null
            }
            NodeInfo(
                name = name, type = "hysteria2", server = server, port = port,
                method = if (hysteria2Obfs != null) opts["obfs"].orEmpty().lowercase() else null,
                password = password, sni = opts["sni"] ?: opts["servername"],
                insecure = opts["allowinsecure"] == "1" || opts["skip-cert-verify"] == "true",
                tls = true, flow = hysteria2Obfs,
                // 端口跳跃：Clash 用 ports=，hy2 分享链接用 mport=，原样交给内核随机选端口。
                portHop = (opts["ports"] ?: opts["mport"])?.takeIf { it.isNotBlank() },
                pinSha256 = opts["pinsha256"] ?: opts["pin-sha256"],
            )
        }
        "anytls" -> {
            val password = parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') } ?: opts["password"]
            if (password.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "AnyTLS 缺少认证密码，已跳过 $name")
                return null
            }
            NodeInfo(
                name = name, type = "anytls", server = server, port = port,
                password = password, sni = opts["sni"] ?: opts["servername"],
                insecure = opts["allowinsecure"] == "1" || opts["skip-cert-verify"] == "true",
                tls = true,
            )
        }
        "snell" -> {
            // [Proxy] 行形如：名字 = snell, 服务器, 端口, psk=..., version=3
            val psk = opts["psk"] ?: parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') }
            if (psk.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Snell 缺少 psk，已跳过 $name")
                return null
            }
            // 缺省 1：与内核 parse_snell 和 mihomo 参考实现保持一致
            val ver = (opts["version"] ?: "1").trim()
            if (ver !in setOf("1", "2", "3")) {
                issues += ConfigIssue(
                    ConfigIssueLevel.WARNING,
                    "[Proxy] line $line",
                    "Snell v$ver 使用固定帧记录层，本机仅支持 v1/v2/v3，已跳过 $name",
                )
                return null
            }
            if (opts["obfs"].orEmpty().isNotBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "Snell obfs 未实现，已跳过 $name")
                return null
            }
            NodeInfo(
                name = name, type = "snell", server = server, port = port,
                // 版本寄存在 method 槽位（Snell 没有真实加密方法名）
                method = ver, password = psk.trim(),
                tls = false, udp = false,
            )
        }
        "wireguard" -> {
            val privateKey = parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') }
                ?: opts["private-key"] ?: opts["privatekey"]
            val publicKey = opts["public-key"] ?: opts["publickey"] ?: opts["peer-public-key"]
            // 双栈：ip 与 ipv6 同时存在时合并，只取其一会让另一族目标连不上
            val v4 = opts["ip"] ?: opts["address"] ?: opts["local-address"]
            val v6 = opts["ipv6"]
            val address = when {
                !v4.isNullOrBlank() && !v6.isNullOrBlank() -> "${v4.trim()},${v6.trim()}"
                !v4.isNullOrBlank() -> v4
                !v6.isNullOrBlank() -> v6
                else -> null
            }
            if (privateKey.isNullOrBlank() || publicKey.isNullOrBlank() || address.isNullOrBlank()) {
                issues += ConfigIssue(
                    ConfigIssueLevel.WARNING,
                    "[Proxy] line $line",
                    "WireGuard 缺少 private-key/public-key/ip，已跳过 $name",
                )
                return null
            }
            NodeInfo(
                name = name, type = "wireguard", server = server, port = port,
                password = privateKey.trim(),
                realityPublicKey = publicKey.trim(),
                wsHost = address.trim(),
                presharedKey = (opts["pre-shared-key"] ?: opts["preshared-key"])?.takeIf { it.isNotBlank() },
                // allowed-ips 必须带过去：丢了内核会按「全量走隧道」处理，
                // 只放行内网段的服务端会把其余流量全部吞掉（内核 connect 按它分流直连）。
                allowedIps = (opts["allowed-ips"] ?: opts["allowed_ips"] ?: opts["allowedips"])?.takeIf { it.isNotBlank() },
                // MTU 只接受 576..1500：越界值写进配置会让内核反序列化失败
                mtu = opts["mtu"]?.toIntOrNull()?.takeIf { it in 576..1500 },
                tls = false, udp = false,
            )
        }
        "vmess" -> {
            val uuid = parts.getOrNull(3)?.takeIf { it.isNotBlank() && !it.contains('=') } ?: opts["uuid"] ?: opts["username"]
            if (uuid.isNullOrBlank()) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "VMess 缺少 UUID，已跳过 $name")
                return null
            }
            val aid = opts["alterid"]?.toIntOrNull() ?: 0
            if (aid > 0) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "VMess 不支持 alterId>0，已跳过 $name")
                return null
            }
            val cipher = opts["cipher"] ?: "auto"
            if (cipher !in setOf("auto", "aes-128-gcm", "chacha20-poly1305")) {
                issues += ConfigIssue(ConfigIssueLevel.WARNING, "[Proxy] line $line", "VMess 不支持 cipher=$cipher，已跳过 $name")
                return null
            }
            val useWs = ws || opts["ws"] == "true"
            NodeInfo(
                name = name, type = "vmess", server = server, port = port, uuid = uuid,
                method = cipher, sni = opts["sni"] ?: opts["servername"],
                insecure = opts["allowinsecure"] == "1" || opts["skip-cert-verify"] == "true",
                tls = tls, wsPath = if (useWs) opts["ws-path"] ?: opts["path"] ?: "/" else null,
                wsHost = if (useWs) opts["ws-host"] ?: opts["host"] else null,
            )
        }
        "socks5" -> NodeInfo(
            name = name, type = "socks5", server = server, port = port,
            uuid = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: opts["username"],
            password = parts.getOrNull(4)?.takeIf { it.isNotBlank() } ?: opts["password"],
            tls = false,
        )
        else -> NodeInfo(
            name = name, type = "http", server = server, port = port,
            uuid = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: opts["username"],
            password = parts.getOrNull(4)?.takeIf { it.isNotBlank() } ?: opts["password"],
            tls = tls,
        )
    }
    return node
}

private fun clashAction(raw: String): String = when (raw.trim().uppercase()) {
    "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "BLOCK" -> "block"
    "DIRECT" -> "direct"
    else -> "proxy"
}

private fun duplicates(values: List<String>): List<String> =
    values.filter { it.isNotBlank() }.groupingBy { it }.eachCount().filter { it.value > 1 }.keys.toList()
