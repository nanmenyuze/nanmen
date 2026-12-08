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
    internal fun rewrite(text: String, resolve: (String) -> Int?): Result =
        rewrite(text, resolve, hasApp = hasAppRule(text))

    /**
     * 已知正文含包名规则时跳过预筛扫描。
     *
     * 预检与 [hasAppRule] 同口径：旧的 `text.lowercase()` 会为十万行正文复制
     * 一份全小写副本（3 MB 表约 10 ms + 一次 GC 压力），而判定条件完全一样。
     * 调用方（[prepareFile]）刚判过一次，不要再扫第二遍 3 MB。
     */
    internal fun rewrite(text: String, resolve: (String) -> Int?, hasApp: Boolean): Result {
        if (text.isBlank()) return Result(text, changed = false, resolved = 0, unresolved = emptyList())
        if (!hasApp) return Result(text, changed = false, resolved = 0, unresolved = emptyList())
        val hadTrailingNewline = text.endsWith("\n")
        val out = StringBuilder(text.length + 32)
        val unresolved = LinkedHashSet<String>()
        var changed = false
        var resolved = 0
        val lines = text.trimEnd('\n', '\r').lineSequence().toList()
        lines.forEachIndexed { index, raw ->
            val line = rewriteLine(raw, resolve, unresolved)
            if (line == null) {
                out.append(raw)
            } else {
                out.append(line.text)
                resolved += line.resolved
                if (line.resolved > 0) changed = true
            }
            if (index != lines.lastIndex || hadTrailingNewline) out.append('\n')
        }
        return Result(out.toString(), changed, resolved, unresolved.toList())
    }

    private data class LineRewrite(val text: String, val resolved: Int)

    /** 单行或 Clash 行内 `payload: [...]` 列表；没有可改写条目时返回 null。 */
    private fun rewriteLine(
        raw: String,
        resolve: (String) -> Int?,
        unresolved: MutableSet<String>,
    ): LineRewrite? {
        val trimmed = raw.trimStart()
        if (trimmed.isEmpty() || trimmed.startsWith('#') || trimmed.startsWith("//") || trimmed.startsWith(';')) {
            return null
        }
        val body = trimmed.removePrefix("- ").trimStart()
        val inline = body.startsWith('[') || body.startsWith("payload", ignoreCase = true)
        if (inline) {
            val open = raw.indexOf('[')
            val close = raw.lastIndexOf(']')
            if (open >= 0 && close > open) {
                val parts = splitTopLevel(raw.substring(open + 1, close))
                var resolved = 0
                val rebuilt = parts.map { part ->
                    val leading = part.takeWhile { it.isWhitespace() }
                    val trailing = part.takeLastWhile { it.isWhitespace() }
                    val core = part.trim()
                    val parsed = parseRuleBody("", "", core) ?: return@map part
                    val uid = resolve(parsed.packageName)
                    if (uid == null) {
                        unresolved += parsed.packageName
                        part
                    } else {
                        resolved++
                        leading + parsed.render(uid) + trailing
                    }
                }
                if (resolved == 0) return null
                return LineRewrite(
                    raw.substring(0, open + 1) + rebuilt.joinToString(",") + raw.substring(close),
                    resolved,
                )
            }
        }
        val parsed = parseAppLine(raw) ?: return null
        val uid = resolve(parsed.packageName)
        if (uid == null) {
            unresolved += parsed.packageName
            return null
        }
        return LineRewrite(parsed.render(uid), 1)
    }

    /** 只按顶层逗号拆，保留每段前后的空白与引号，拼回去不改变原格式。 */
    private fun splitTopLevel(text: String): List<String> {
        val out = mutableListOf<String>()
        var quote: Char? = null
        var escaped = false
        var depth = 0
        var start = 0
        for (i in text.indices) {
            val c = text[i]
            if (quote != null) {
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == quote) {
                    quote = null
                }
                continue
            }
            when (c) {
                '\'', '"' -> quote = c
                '[', '{', '(' -> depth++
                ']', '}', ')' -> if (depth > 0) depth--
                ',' -> if (depth == 0) {
                    out += text.substring(start, i)
                    start = i + 1
                }
            }
        }
        out += text.substring(start)
        return out
    }

    /**
     * 读取并在需要时原地改写规则集缓存。返回内核应当读取的正文；
     * 文件不可读时返回 null。写失败时保留原文件并返回原正文。
     *
     * `.orig` 保存下载到的原始规则集，`.uid` 保存上次生成的 UID 副本指纹：
     * 缓存被 304/重装复用时始终从原文重新展开，不会丢掉原包名；
     * 正常加载只在镜像损坏时独立修复，不阻断冷启动。
     */
    fun prepareFile(context: Context, file: File): String? {
        // 一次启动里这份文件还会被摘要、冻结各读一遍：正文按 stat 缓存复用。
        val fileText = RuleFileCache.text(file) ?: return null
        val originalFile = File(file.parentFile, file.name + ".orig")
        val markerFile = File(file.parentFile, file.name + ".uid")
        val marker = RuleFileCache.text(markerFile)
        val fileHasApp = RuleFileCache.hasAppRule(file)
        val sourceHasApp: Boolean
        val sourceText = if (marker != null && fileText == marker && originalFile.isFile) {
            sourceHasApp = RuleFileCache.hasAppRule(originalFile)
            RuleFileCache.text(originalFile) ?: fileText
        } else {
            // 当前文件是刚下载的原文（或首轮缓存）：先把原文留档。
            // 必须先确认原文落盘成功，再发布 UID 副本；否则写失败后缓存只剩
            // 数字 UID，应用重装或 304 时没有包名可重新解析。
            sourceHasApp = fileHasApp
            if (fileHasApp) {
                val existing = RuleFileCache.text(originalFile)
                if (existing != fileText) {
                    if (!ConfigStore.writeAtomicPublic(originalFile, fileText)) {
                        Log.w("NamuRules", "${file.name} 原文落盘失败，暂不展开 UID")
                        return fileText
                    }
                    RuleFileCache.put(originalFile, fileText)
                }
            }
            fileText
        }
        val result = rewrite(sourceText, { pkg -> AppUidResolver.uidOf(context, pkg) }, sourceHasApp)
        if (result.unresolved.isNotEmpty()) {
            Log.w(
                "NamuRules",
                "${file.name} 有 ${result.unresolved.size} 条包名规则无法解析（应用可能未安装）：" +
                    result.unresolved.take(4).joinToString(","),
            )
        }
        val needsWrite = result.changed || sourceText != fileText
        if (!needsWrite) {
            if (!fileHasApp) {
                runCatching { markerFile.delete() }
                runCatching { originalFile.delete() }
                RuleFileCache.drop(markerFile)
                RuleFileCache.drop(originalFile)
            }
            return sourceText
        }
        val target = if (result.changed) result.text else sourceText
        // marker 是「当前文件已是 UID 副本」的提交标记。先写 marker 再替换
        // 正文：正文写失败时 marker 与旧正文不匹配，下次仍会从 `.orig` 重来；
        // 反过来先写正文，marker 写失败会让下一轮把 UID 副本当成原文。
        if (result.changed && marker != target) {
            if (!ConfigStore.writeAtomicPublic(markerFile, target)) {
                Log.w("NamuRules", "${file.name} UID 副本标记写入失败，继续使用原文件")
                return sourceText
            }
            RuleFileCache.put(markerFile, target)
        }
        return if (ConfigStore.writeAtomicPublic(file, target)) {
            RuleFileCache.put(file, target)
            if (!result.changed) {
                runCatching { markerFile.delete() }
                RuleFileCache.drop(markerFile)
            }
            target
        } else {
            if (result.changed) {
                runCatching { markerFile.delete() }
                RuleFileCache.drop(markerFile)
            }
            Log.w("NamuRules", "${file.name} 包名规则展开后写回失败，继续使用原文件")
            sourceText
        }
    }

    internal fun hasAppRule(text: String): Boolean {
        // 规则类型一定带逗号（`APP,`、`APP-NAME,`、`PROCESS-NAME,`）。正文里
        // 这三个 token 都不出现时不必逐行解析十万行——国内直连那种纯域名表
        // 即使有 apple.com，也不含 `APP,`，能整份跳过。
        if (!text.contains("PROCESS-NAME", ignoreCase = true) &&
            !text.contains("APP-NAME", ignoreCase = true) &&
            !text.contains("APP,", ignoreCase = true)
        ) {
            return false
        }
        val types = APP_TYPES.map { it.uppercase() }
        return text.lineSequence().any { raw ->
            var body = raw.trimStart()
            body = body.removePrefix("- ").trimStart()
            if (body.startsWith('#') || body.startsWith("//") || body.startsWith(';')) return@any false
            if (body.startsWith('[') || body.startsWith("payload", ignoreCase = true)) {
                // 行内 payload：只认「类型,」边界，避免把域名里的 app 当成应用规则。
                types.any { body.contains("$it,", ignoreCase = true) }
            } else {
                // Clash 允许整条规则带引号：`- "APP-NAME,com.example.app,DIRECT"`。
                // 旧检查只看行首，带引号时认不出应用规则，于是不写 `.orig`；
                // 后续缓存被 UID 副本覆盖，应用重装/304 时就没有原包名可重解析。
                if (body.startsWith('"') || body.startsWith('\'')) {
                    body = body.substring(1).trimStart()
                }
                types.any { body.startsWith("$it,", ignoreCase = true) }
            }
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
        // 行内多条目（payload: ['A','B']）由 rewriteLine 拆开逐条转换。
        if (body.startsWith('[') || body.startsWith("payload", ignoreCase = true)) return null
        return parseRuleBody(indent, listPrefix, body)
    }

    private fun parseRuleBody(indent: String, listPrefix: String, bodyRaw: String): ParsedLine? {
        var body = bodyRaw.trim()
        if (body.isEmpty()) return null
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
