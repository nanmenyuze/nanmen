package com.namu.dns

/**
 * 单个订阅来源的节点筛选与重命名。
 *
 * 筛选语法（按换行或分号分隔，大小写不敏感）：
 * - `关键词`：节点名包含该关键词才保留；出现任意包含项时，只有命中其一才保留。
 * - `-关键词` / `!关键词`：节点名包含该关键词则排除。
 * - `re:正则` / `-re:正则`：按 Java 正则包含匹配（编译失败视为普通关键词）。
 * 重命名：
 * - `s/旧/新/`（分隔符可用 `/`、`#`、`|`）按正则替换，只替换第一处。
 * - 含 `{name}` 时替换占位符，否则作为前缀（建议自带空格）。
 */
object SubscriptionNodeRules {
    private val SEPARATORS = Regex("[\n;；]")

    /**
     * 机场常把「套餐到期 / 剩余流量 / 过滤掉N条线路」等信息行伪装成节点链接。
     * 只认**固定信息格式**（带日期或带流量数值），不能按单个关键词判断：
     * 正常节点名「新加坡·大流量专线」含「流量」二字，按关键词删会误杀真实节点。
     */
    private val DATE_RE = Regex("""\d{4}\s*[-/.年]\s*\d{1,2}\s*[-/.月]\s*\d{1,2}""")
    private val TRAFFIC_VALUE_RE =
        Regex("""\d+(?:\.\d+)?\s*(?:TB|GB|MB|T|G|M)\b""", RegexOption.IGNORE_CASE)
    private val INFO_WORDS =
        listOf("套餐", "到期", "剩余", "有效期", "过期", "重置", "续费", "过滤掉", "已用", "官网")

    /** 真·信息行：含日期或含流量数值，且命中信息词；或「到期：<值>」这类固定句式。 */
    fun isInfoLine(name: String): Boolean {
        val hasDate = DATE_RE.containsMatchIn(name)
        val hasTraffic = TRAFFIC_VALUE_RE.containsMatchIn(name)
        val hasWord = INFO_WORDS.any { name.contains(it, ignoreCase = true) }
        if (hasWord && (hasDate || hasTraffic)) return true
        // 「套餐到期：长期有效」「有效期：-」「剩余：100%」：信息词 + 冒号 + 值。
        if (Regex("""(套餐|到期|有效期|过期|剩余)[：:]\s*\S""").containsMatchIn(name)) return true
        // 「过滤掉 3 条线路」「过滤 5 条」：信息词 + 数字 + 「条」
        if ((name.contains("过滤掉") || name.contains("过滤")) &&
            Regex("""\d+\s*条""").containsMatchIn(name)
        ) {
            return true
        }
        return false
    }

    data class Token(val exclude: Boolean, val keyword: String, val regex: Regex?)

    fun parse(filter: String): List<Token> =
        filter.split(SEPARATORS).mapNotNull { raw ->
            val t = raw.trim()
            if (t.isEmpty()) return@mapNotNull null
            val exclude = t.startsWith("-") || t.startsWith("!")
            val body = if (exclude) t.substring(1).trim() else t
            if (body.isEmpty()) return@mapNotNull null
            val regex = if (body.startsWith("re:", ignoreCase = true)) {
                runCatching { Regex(body.substring(3).trim(), RegexOption.IGNORE_CASE) }.getOrNull()
            } else null
            Token(exclude, if (regex != null) "" else body, regex)
        }

    fun filter(nodes: List<NodeInfo>, filter: String): List<NodeInfo> {
        val tokens = parse(filter)
        val includes = tokens.filterNot { it.exclude }
        val excludes = tokens.filter { it.exclude }
        fun Token.hitsOn(name: String) = regex?.containsMatchIn(name) ?: name.contains(keyword, ignoreCase = true)
        // 信息行默认剔除（不依赖用户筛选串），但用户显式包含命中该名称时不剔除：
        // 误判的节点（如「新加坡·大流量专线」）只要用户写了包含项就能救回来。
        val real = nodes.filterNot { node ->
            isInfoLine(node.name) && includes.none { it.hitsOn(node.name) }
        }
        if (tokens.isEmpty()) return real
        return real.filter { node ->
            val name = node.name
            fun Token.hits() = hitsOn(name)
            if (excludes.any { it.hits() }) return@filter false
            if (includes.isEmpty()) true else includes.any { it.hits() }
        }
    }

    fun rename(nodes: List<NodeInfo>, rename: String): List<NodeInfo> {
        if (rename.isBlank()) return nodes
        // 前缀模式保留用户输入的首尾空格（「🇭🇰 」本身就是装饰的一部分）。
        val rule = rename
        val substitution = parseSubstitution(rule.trim())
        return nodes.map { node ->
            val newName = if (substitution != null) {
                runCatching { substitution.first.replace(node.name, substitution.second) }.getOrElse { node.name }
            } else if (rule.contains("{name}")) {
                rule.replace("{name}", node.name)
            } else {
                rule + node.name
            }
            if (newName.isBlank() || newName == node.name) node else node.copy(name = newName)
        }
    }

    fun apply(nodes: List<NodeInfo>, filter: String, rename: String): List<NodeInfo> =
        rename(filter(nodes, filter), rename)

    /**
     * 原始订阅节点名 → 本次实际落库节点名。
     * 按 SID 对齐，兼容用户重命名、自动 `(2)` 后缀和同线路去重；
     * 策略组、规则目标、FINAL 与组选择都靠这份别名改写引用。
     */
    fun aliasesAfterMerge(originalNodes: List<NodeInfo>, merged: List<NodeInfo>): Map<String, String> {
        val bySid = merged.associateBy { com.namu.dns.core.repository.NodeIdentity.sid(it) }
        return originalNodes.map { original ->
            val finalName = bySid[com.namu.dns.core.repository.NodeIdentity.sid(original)]?.name
            original.name to (finalName ?: original.name)
        }.toMap()
    }

    /** `s/旧/新/`；旧串是正则，非法则返回 null（调用方按前缀处理并提示）。 */
    internal fun parseSubstitution(rule: String): Pair<Regex, String>? {
        if (!rule.startsWith("s/") && !rule.startsWith("s#") && !rule.startsWith("s|")) return null
        val delimiter = rule[1]
        val parts = rule.substring(2).split(delimiter)
        if (parts.size < 2) return null
        val pattern = parts[0]
        val replacement = parts[1]
        return runCatching { Regex(pattern) to replacement }.getOrNull()
    }

    fun validateFilter(filter: String): String? {
        parse(filter).forEach { token ->
            if (token.keyword.isBlank() && token.regex == null) return "筛选项不能为空"
        }
        return null
    }

    fun validateRename(rename: String): String? {
        val rule = rename.trim()
        if (rule.isEmpty()) return null
        if (rule.startsWith("s/")) {
            val parsed = parseSubstitution(rule) ?: return "正则替换格式应为 s/旧/新/，且旧串必须是合法正则"
            if (!runCatching { Regex(parsed.first.pattern) }.isSuccess) return "旧串不是合法正则"
        }
        return null
    }
}
