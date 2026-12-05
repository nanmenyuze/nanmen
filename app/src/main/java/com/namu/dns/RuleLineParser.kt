package com.namu.dns

/**
 * RULE 行的 CSV 拆分（纯逻辑，可单测）。
 *
 * 值的中间段可能自带逗号：DOMAIN-REGEX 的量词 `{1,3}`、URL-REGEX 的查询串、
 * 规则集 URL 的参数。所以不能硬取 `parts[1]`/`parts[2]`，必须按策略位置切：
 * - 策略优先取末段；
 * - 末段不是策略时（`IP-CIDR,x,DIRECT,no-resolve` 这类尾随参数），回退到第三段；
 * - 类型与策略之间的所有段拼回成完整值。
 *
 * 规则集行允许不带策略（集合策略覆盖行内策略），此时 [requireAction]=false：
 * 只剥掉 `no-resolve` 等已知尾随选项，其余整段都算值。
 */
object RuleLineParser {
    private val POLICIES = setOf(
        "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", "BLOCK", "DIRECT", "PROXY",
    )
    private val TRAILING_OPTIONS = setOf(
        "no-resolve", "no-drop", "pre-matching", "force-remote-dns", "dns-failed", "extended-matching",
    )

    data class Line(
        val type: String,
        val value: String,
        /** 空串表示该行未写策略（仅 requireAction=false 时出现）。 */
        val action: String,
        val trailing: List<String>,
    )

    /**
     * Loon 动作链的顶层分号拆分：引号、括号、方括号、花括号和 `/regex/` 内的
     * 分号属于参数本身，不能拆成动作。与内核 loon.rs 的同名逻辑同口径。
     */
    fun splitTopLevelSemicolons(text: String): List<String> {
        val out = mutableListOf<String>()
        var start = 0
        var quote: Char? = null
        var escaped = false
        var paren = 0
        var bracket = 0
        var brace = 0
        var regex = false
        var lastSig = '\u0000'
        for ((idx, c) in text.withIndex()) {
            if (escaped) {
                escaped = false
                continue
            }
            if (c == '\\' && (quote != null || regex)) {
                escaped = true
                continue
            }
            val q = quote
            if (q != null) {
                if (c == q) quote = null
                continue
            }
            if (regex) {
                if (c == '/') regex = false
                continue
            }
            when (c) {
                '"', '\'' -> quote = c
                '(' -> paren++
                ')' -> if (paren > 0) paren--
                '[' -> bracket++
                ']' -> if (bracket > 0) bracket--
                '{' -> brace++
                '}' -> if (brace > 0) brace--
                '/' -> if (lastSig == '(' || lastSig == ',' || lastSig == '=') regex = true
                ';' -> if (paren == 0 && bracket == 0 && brace == 0) {
                    out.add(text.substring(start, idx))
                    start = idx + 1
                }
            }
            if (!c.isWhitespace()) lastSig = c
        }
        out.add(text.substring(start))
        return out
    }

    internal fun validPortExpression(value: String): Boolean {        fun port(text: String): Int? = text.trim().toIntOrNull()?.takeIf { it in 1..65535 }

        val text = value.trim()
        for (prefix in listOf(">=", "<=", ">", "<")) {
            if (!text.startsWith(prefix)) continue
            val bound = port(text.removePrefix(prefix)) ?: return false
            return when (prefix) {
                ">" -> bound < 65535
                "<" -> bound > 1
                else -> true
            }
        }
        val range = text.split('-', limit = 2)
        val start = port(range[0]) ?: return false
        return range.size == 1 || port(range[1])?.let { start <= it } == true
    }

    fun isPolicy(token: String): Boolean {
        val t = token.trim().uppercase()
        return t in POLICIES || t.startsWith("REJECT-")
    }

    fun split(raw: String, requireAction: Boolean = true): Line? {
        val parts = raw.split(',')
        if (parts.size < 2) return null
        val type = parts[0].trim().uppercase()
        if (type.isEmpty()) return null
        // 尾随修饰符先从右侧剥离；策略位只在剩余字段里找。正则量词 `{1,3}`
        // 自带逗号，不能被当成字段边界，否则 REJECT 会被拼进正则值。
        var end = parts.size
        val trailing = mutableListOf<String>()
        while (end > 2 && parts[end - 1].trim().lowercase() in TRAILING_OPTIONS) {
            trailing.add(0, parts[end - 1].trim())
            end--
        }
        if (end < 2) return null
        if (end == 2) {
            if (requireAction) return null
            val v = parts[1].trim().trim('"')
            return if (v.isEmpty()) null else Line(type, v, "", trailing)
        }
        val actionIdx = when {
            isPolicy(parts[end - 1]) -> end - 1
            isPolicy(parts[2]) -> 2
            requireAction -> {
                // 保持旧语义：末段当作策略位，交给上层判 unsupported。
                end - 1
            }
            else -> -1
        }
        if (actionIdx == -1) {
            val value = parts.subList(1, end).joinToString(",").trim().trim('"')
            if (value.isEmpty()) return null
            return Line(type, value, "", trailing)
        }
        if (actionIdx < 1) return null
        val value = parts.subList(1, actionIdx).joinToString(",").trim().trim('"')
        if (value.isEmpty()) return null
        val allTrailing = trailing + parts.subList(actionIdx + 1, end)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return Line(type, value, parts[actionIdx].trim(), allTrailing)
    }
}
