package com.namu.dns

import android.content.Context
import android.util.Log
import java.io.File

/**
 * 外部 RULE-SET 里的包名规则展开。
 *
 * 3.9.3 起规则集由内核直读文件，内核没有 PackageManager，只认 UID。
 * 直接配置里的 PROCESS-NAME/APP 会由 [AppUidResolver] 展开，外部规则集却
 * 原样落盘，结果同一条规则「直接写能生效、放进规则集就静默跳过」。
 *
 * 这里在下载/构建时把可解析的包名行改写成等价的 UID 行，保留原来的顺序、
 * 缩进、策略与尾随选项；解析失败的包名保留原行并计数，交给界面/日志提示。
 */
internal object AppRuleSetRewriter {
    private val APP_TYPES = setOf("PROCESS-NAME", "APP", "APP-NAME")

    data class Result(
        val text: String,
        val changed: Boolean,
        val resolved: Int,
        val unresolved: List<String>,
    )

    fun rewrite(context: Context, text: String): Result =
        rewrite(text) { pkg -> AppUidResolver.uidOf(context, pkg) }

    /** 纯逻辑入口：测试可注入包名→UID 解析器。 */
    internal fun rewrite(text: String, resolve: (String) -> Int?): Result {
        if (text.isBlank()) return Result(text, changed = false, resolved = 0, unresolved = emptyList())
        val lower = text.lowercase()
        if (APP_TYPES.none { lower.contains(it.lowercase()) }) {
            return Result(text, changed = false, resolved = 0, unresolved = emptyList())
        }
        val hadTrailingNewline = text.endsWith("\n")
        val out = StringBuilder(text.length + 32)
        val unresolved = LinkedHashSet<String>()
        var changed = false
        var resolved = 0
        val lines = text.trimEnd('\n', '\r').lineSequence().toList()
        lines.forEachIndexed { index, raw ->
            val parsed = parseAppLine(raw)
            if (parsed == null) {
                out.append(raw)
            } else {
                val uid = resolve(parsed.packageName)
                if (uid == null) {
                    unresolved += parsed.packageName
                    out.append(raw)
                } else {
                    out.append(parsed.render(uid))
                    changed = true
                    resolved++
                }
            }
            if (index != lines.lastIndex || hadTrailingNewline) out.append('\n')
        }
        return Result(out.toString(), changed, resolved, unresolved.toList())
    }

    /**
     * 读取并在需要时原地改写规则集缓存。返回内核应当读取的正文；
     * 文件不可读时返回 null。写失败时保留原文件并返回原正文。
     */
    fun prepareFile(context: Context, file: File): String? {
        val text = runCatching { file.readText() }.getOrNull() ?: return null
        val result = rewrite(context, text)
        if (result.unresolved.isNotEmpty()) {
            Log.w(
                "NamuRules",
                "${file.name} 有 ${result.unresolved.size} 条包名规则无法解析（应用可能未安装）：" +
                    result.unresolved.take(4).joinToString(","),
            )
        }
        if (!result.changed) return text
        return if (ConfigStore.writeAtomicPublic(file, result.text)) {
            result.text
        } else {
            Log.w("NamuRules", "${file.name} 包名规则展开后写回失败，继续使用原文件")
            text
        }
    }

    private data class ParsedLine(
        val indent: String,
        val listPrefix: String,
        val quote: Char?,
        val packageName: String,
        val rest: List<String>,
    ) {
        fun render(uid: Int): String = buildString {
            append(indent)
            append(listPrefix)
            quote?.let(::append)
            append("UID,")
            append(uid)
            rest.forEach { append(',').append(it) }
            quote?.let(::append)
        }
    }

    private fun parseAppLine(raw: String): ParsedLine? {
        val indent = raw.takeWhile { it.isWhitespace() }
        var body = raw.substring(indent.length)
        val listPrefix = if (body.startsWith("- ")) "- " else ""
        body = body.removePrefix(listPrefix).trimStart()
        if (body.isEmpty() || body.startsWith('#') || body.startsWith("//") || body.startsWith(';')) return null
        // 行内多条目（payload: ['A','B']）不在这里拆；保持原行，避免改坏格式。
        if (body.startsWith('[') || body.startsWith("payload", ignoreCase = true)) return null
        val quote = body.firstOrNull()?.takeIf { it == '\'' || it == '"' }
        if (quote != null) body = body.removePrefix(quote.toString()).trimStart()
        val parts = body.split(',')
        if (parts.size < 2) return null
        val type = parts[0].trim().uppercase()
        if (type !in APP_TYPES) return null
        val pkg = AppUidResolver.packageName(parts[1].trim().trim('"', '\''))
        if (pkg.isEmpty() || pkg.any { it.isWhitespace() }) return null
        val rest = parts.drop(2).map { it.trim().trimEnd('\'', '"') }.filter { it.isNotEmpty() }
        return ParsedLine(indent, listPrefix, quote, pkg, rest)
    }
}
