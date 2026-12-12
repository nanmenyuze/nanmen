package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 正则里的花括号量词 `{m,n}` 不能当成参数分隔符。
 *
 * 旧实现遇逗号即切 token，`^https://x/v\d{2,4}/list` 会被切成
 * `^https://x/v\d{2` 和 `4}/list` 两段，pattern 变残缺；
 * 这类正则本身合法，解析器不该改写它。
 */
class ModuleScriptQuantifierTest {
    private val text = """
        #!name=量词正则
        [Script]
        http-request ^https://example\.com/api/v\d{2,4}/list script-path=https://example.com/a.js, requires-body=1, max-size=0
        http-response ^https://example\.com/item/\w{1,3}$ script-path=https://example.com/b.js, requires-body=1
        http-request ^https://example\.com/exact/a{16}$ script-path=https://example.com/c.js
        http-request ^https://example\.com/escaped/\{x\} script-path=https://example.com/d.js
    """.trimIndent()

    @Test
    fun quantifierCommaStaysInPattern() {
        val p = ModuleParser.parse(text)
        assertEquals("解析失败：${p.scriptIssues}", 0, p.scriptIssues.size)
        val patterns = p.scripts.map { it.pattern }
        assertTrue(
            "区间量词被逗号切开：$patterns",
            patterns.any { it == "^https://example\\.com/api/v\\d{2,4}/list" },
        )
        assertTrue(
            "三位上限量词被切开：$patterns",
            patterns.any { it == "^https://example\\.com/item/\\w{1,3}$" },
        )
    }

    @Test
    fun fixedQuantifierAndEscapedBracesSurvive() {
        val p = ModuleParser.parse(text)
        val patterns = p.scripts.map { it.pattern }
        assertTrue("定长量词被切开：$patterns", patterns.any { it.contains("a{16}$") })
        assertTrue("转义花括号被切开：$patterns", patterns.any { it.contains("\\{x\\}") })
    }

    @Test
    fun commasOutsideQuantifiersStillSplitParams() {
        val p = ModuleParser.parse(text)
        val first = p.scripts.first { it.pattern.contains("api") }
        assertEquals("https://example.com/a.js", first.scriptPath)
        // 逗号仍在普通位置分隔参数：requires-body / max-size 都要认出来。
        assertTrue("requires-body 没解析到", first.requiresBody)
    }
}
