package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [Script] 行里 URL 正则自带等号时不能被当成 key=value 吞掉。
 *
 * 真实踩过的两处：酷安 `...?type=hotSearch`、京东 `...&functionId=welcomeHome`。
 * 旧解析把任意含 `=` 的 token 都当参数，键名不在已知表里就静默丢弃，pattern 变空，
 * 整条报「缺少 URL 匹配正则」，模块于是回退旧缓存。
 */
class ModuleScriptEqualsTest {
    private val text = """
        #!name=等号正则
        [Script]
        http-request ^https://api\.coolapk\.com/v6/topic/hotSearch\?type=hotSearch script-path=https://example.com/cool.js, requires-body=1, max-size=0
        http-response ^https://api\.m\.jd\.com/client\.action\?functionId=welcomeHome&appid=x script-path=https://example.com/jd.js, requires-body=1
        http-request pattern=^https://bare\.example\.com/a=b$ type=http-request script-path=https://example.com/bare.js
        http-request type=http-request pattern=^https://explicit\.example\.com/q\?a=1 script-path=https://example.com/explicit.js, requires-body=1, engine=auto
    """.trimIndent()

    @Test
    fun urlRegexWithEqualsKeepsPattern() {
        val p = ModuleParser.parse(text)
        assertEquals("解析失败：${p.scriptIssues}", 0, p.scriptIssues.size)
        val patterns = p.scripts.map { it.pattern }
        assertTrue(
            "酷安热搜正则被吞了：$patterns",
            patterns.any { it.contains("type=hotSearch") && it.contains("coolapk") },
        )
        assertTrue(
            "京东 functionId 正则被吞了：$patterns",
            patterns.any { it.contains("functionId=welcomeHome") },
        )
    }

    @Test
    fun equalsInPatternDoesNotBreakOtherKeys() {
        val p = ModuleParser.parse(text)
        val jd = p.scripts.first { it.pattern.contains("functionId") }
        assertEquals("https://example.com/jd.js", jd.scriptPath)
        assertEquals("response", jd.phase)
        assertTrue("requires-body 没解析到", jd.requiresBody)
        val cool = p.scripts.first { it.pattern.contains("hotSearch") }
        assertEquals("request", cool.phase)
    }

    @Test
    fun explicitPatternKeyStillWins() {
        val p = ModuleParser.parse(text)
        val bare = p.scripts.first { it.pattern.contains("bare") }
        assertEquals("^https://bare\\.example\\.com/a=b$", bare.pattern)
        val explicit = p.scripts.first { it.pattern.contains("explicit") }
        // engine=auto 不在正则里，也不是 pattern：它是已知参数，认出来直接忽略。
        assertEquals("^https://explicit\\.example\\.com/q\\?a=1", explicit.pattern)
    }

    @Test
    fun unknownKvIsNotSwallowedSilently() {
        // `foo=bar` 不在已知键表里，按约定归入正则而不是被静默丢弃：
        // 宁可正则多一段，也不要整条规则消失。
        val p = ModuleParser.parse(
            "[Script]\nhttp-request ^https://x\\.example\\.com/p script-path=https://e/x.js, foo=bar".trimIndent(),
        )
        assertEquals(0, p.scriptIssues.size)
        assertEquals("^https://x\\.example\\.com/p", p.scripts.single().pattern)
    }

    @Test
    fun missingPatternStillReports() {
        val p = ModuleParser.parse("[Script]\nhttp-request type=http-request script-path=https://e/x.js".trimIndent())
        assertTrue("没有 pattern 时必须照旧报错", p.scriptIssues.any { it.contains("缺少 URL 匹配正则") })
        assertNull(p.scripts.firstOrNull())
    }
}