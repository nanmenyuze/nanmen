package com.namu.dns

import com.namu.dns.core.config.REMOTE_RULE_SOURCE

/**
 * 规则集导入的纯逻辑（3.8.9）：无 IO，便于单测。
 *
 * 约束：一个 URL 只对应一条 [RuleSource]。同一列表先按 REJECT 再按代理导入时，
 * 复用已有条目并切换 routingOnly，而不是生成第二条同 id 的源（id 是 URL 哈希）。
 */
object RuleSetImport {
    /** 导入回执：行数用于「已导入 N 行」，DNS 口径用于解释整表 REJECT。 */
    data class ImportSummary(
        val lines: Int,
        val dnsUsable: Int,
        val exceptions: Int,
        val skippedAddress: Int,
        val block: Boolean,
        /** 连接层（IP/CIDR/PORT 等）可用条数；纯地址表按整表 REJECT 分流。 */
        val connectionUsable: Int = 0,
        /** true = 没有 DNS 可用条目，只能在非 DNS-only 模式下由分流引用执行。 */
        val dnsOnlyInapplicable: Boolean = false,
    ) {
        fun message(): String = when {
            block && dnsOnlyInapplicable ->
                "已导入 $lines 行；DNS 过滤无可用域名规则，已按整表 REJECT 接入分流" +
                    "（仅 DNS 模式下无法执行，连接层可用 $connectionUsable 条）"
            block ->
                "已导入 $lines 行；DNS 过滤实际可用 $dnsUsable 条，表内例外 $exceptions 条已按整表 REJECT 覆盖，地址类规则 $skippedAddress 条交给分流引用"
            else -> "已导入 $lines 行"
        }
    }

    data class SourceUpdate(
        val url: String,
        val routingOnly: Boolean,
        val updatedAt: Long,
        val lines: Int,
        val cacheBytes: Long,
        val format: String,
        /** 3.9.2：服务器正文 `# NAME: 中文名`；空表示沿用已有名或 URL 文件名。 */
        val declaredName: String = "",
    )

    private val declaredNameRegex = Regex("^\\s*#\\s*NAME\\s*:\\s*(.*?)\\s*$", RegexOption.IGNORE_CASE)

    /** 服务器文件常见 UTF-8 BOM：不去掉时首行会变成 "\uFEFF# NAME"，声明读不到。 */
    internal fun stripBom(text: String): String =
        if (text.startsWith("\uFEFF")) text.removePrefix("\uFEFF") else text

    /** 读取服务器声明的显示名；只认注释行，不参与规则匹配。 */
    fun declaredName(text: String): String =
        stripBom(text).lineSequence().firstNotNullOfOrNull { line ->
            declaredNameRegex.matchEntire(line)?.groupValues?.get(1)?.trim()?.take(80)?.ifBlank { null }
        }.orEmpty()

    /** 正文声明优先；没有声明时保留已有名称，首次导入回退到 URL 文件名。 */
    fun resolvedName(text: String, currentName: String, url: String): String =
        declaredName(text).ifBlank { currentName.trim().ifBlank { RuleSource.defaultName(url) } }

    /**
     * 把 [update] 合并进 [sources]：按 URL 命中则原位替换（保留 id / enabled / order / 条件请求元数据），
     * 否则追加到末尾。[idOf] 由调用方提供（URL 哈希）。
     */
    fun mergeSource(
        sources: List<RuleSource>,
        update: SourceUpdate,
        idOf: (String) -> String,
    ): List<RuleSource> {
        val index = sources.indexOfFirst { it.url == update.url }
        val fresh = RuleSource(id = idOf(update.url), url = update.url)
        val next = (if (index >= 0) sources[index] else fresh).copy(
            name = update.declaredName.trim().ifBlank {
                (if (index >= 0) sources[index].name else "").ifBlank { RuleSource.defaultName(update.url) }
            },
            updatedAt = update.updatedAt,
            lines = update.lines,
            loadedLines = -1,
            error = "",
            stale = false,
            notModified = false,
            cacheBytes = update.cacheBytes,
            format = update.format,
            routingOnly = update.routingOnly,
        )
        return if (index >= 0) {
            sources.toMutableList().apply { set(index, next) }
        } else {
            sources + next
        }
    }

    /**
     * 存量去重：3.8.8 及之前可能把同一 URL 以「DNS 过滤」和「分流」各导一次，得到两条同 id 的源。
     * 读取时按 URL 合并为一条——优先保留分流源（引用行依赖它），顺序取首次出现的位置。
     */
    fun dedupeByUrl(sources: List<RuleSource>): List<RuleSource> {
        if (sources.size < 2) return sources
        val order = LinkedHashMap<String, Int>()
        sources.forEachIndexed { i, s -> order.putIfAbsent(s.url, i) }
        if (order.size == sources.size) return sources
        return order.map { (url, index) ->
            val same = sources.filter { it.url == url }
            same.firstOrNull { it.routingOnly } ?: same.first()
        }.sortedBy { order[it.url]!! }
    }

    private fun isFinal(rule: RuleItem) = rule.type == "FINAL" || rule.type == "MATCH"

    private fun isRefOf(rule: RuleItem, values: Set<String>) =
        rule.source == REMOTE_RULE_SOURCE &&
            (rule.type == "RULE-SET" || rule.type == "DOMAIN-SET") &&
            rule.value in values

    /**
     * 引用行与源保持一致：
     * - [routingOnly] = true：同 URL 已有引用行则按本次导入更新类型与策略（换策略再导入必须生效），
     *   否则插在 FINAL 之前（没有 FINAL 则追加）。
     * - [routingOnly] = false：源改为 DNS 过滤，删掉该 URL 的引用行，避免留下指向非分流源的悬空引用。
     */
    fun syncReference(
        rules: List<RuleItem>,
        kind: String,
        url: String,
        action: String,
        routingOnly: Boolean,
        sourceId: String? = null,
        keepReference: Boolean = routingOnly,
    ): List<RuleItem> {
        // 换源后引用行会改成稳定来源 ID；重新导入同一来源时只按 URL 找会
        // 找不到旧引用，于是再插一条 URL 引用，旧策略排在前面继续生效。
        // 这里按「稳定 ID 和 URL」共同识别同一来源，并在原位更新、去重。
        val stable = sourceId?.takeIf { it.isNotBlank() }
        val values = setOfNotNull(url, stable)
        val matches = rules.withIndex().filter { isRefOf(it.value, values) }
        if (!routingOnly && !keepReference) {
            return if (matches.isEmpty()) rules else rules.filterIndexed { i, _ -> matches.none { it.index == i } }
        }
        val refValue = stable ?: url
        if (matches.isNotEmpty()) {
            val first = matches.first().index
            val old = rules[first]
            val updated = old.copy(type = kind, action = action, value = refValue)
            val out = rules.toMutableList()
            out[first] = updated
            // 旧版本可能同时留下 URL 引用和稳定 ID 引用：只保留原位的一条，
            // 其余删除，避免旧策略按更早的顺序优先命中。
            for (m in matches.asReversed()) {
                if (m.index != first) out.removeAt(m.index)
            }
            return out
        }
        val ref = RuleItem(kind, refValue, action, REMOTE_RULE_SOURCE)
        val at = rules.indexOfFirst(::isFinal)
        return if (at >= 0) {
            rules.toMutableList().apply { add(at, ref) }
        } else {
            rules + ref
        }
    }

    /** 换源：把指向 [oldUrl] 或 [oldId] 的引用行改指向 [newValue]。 */
    fun rewireReference(rules: List<RuleItem>, oldUrl: String, oldId: String, newValue: String): List<RuleItem> =
        rewireReferences(rules, setOf(oldUrl, oldId), newValue)

    /** 一组旧 ID/URL 同时迁移到稳定引用值。 */
    fun rewireReferences(rules: List<RuleItem>, oldValues: Set<String>, newValue: String): List<RuleItem> =
        rules.map { rule ->
            if (rule.source == REMOTE_RULE_SOURCE && rule.value in oldValues) {
                rule.copy(value = newValue)
            } else {
                rule
            }
        }

    /**
     * 配置文件级引用迁移：保留未知字段，只改 rules[] 里指向旧 URL/旧 ID 的 value。
     * 用于换源时同步其他方案，避免只改当前配置、切回旧方案时引用被过滤。
     * 返回 null 表示没有改动/不是可解析配置。
     */
    fun rewireConfigText(text: String, oldValues: Set<String>, newValue: String): String? = try {
        val root = org.json.JSONObject(text)
        val rules = root.optJSONArray("rules")
        var changed = false
        if (rules != null) {
            for (i in 0 until rules.length()) {
                val rule = rules.optJSONObject(i) ?: continue
                if (rule.optString("source") == REMOTE_RULE_SOURCE &&
                    rule.optString("value") in oldValues
                ) {
                    rule.put("value", newValue)
                    changed = true
                }
            }
        }
        if (changed) root.toString(2) else null
    } catch (_: Exception) {
        null
    }
}
