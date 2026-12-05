package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleLineParserTest {
    @Test
    fun regexQuantifierCommaWithTrailingModifierStaysWhole() {
        val line = RuleLineParser.split("DOMAIN-REGEX,^ad{1,3}s\\.example$,REJECT,extended-matching")
        assertEquals("DOMAIN-REGEX", line?.type)
        assertEquals("^ad{1,3}s\\.example$", line?.value)
        assertEquals("REJECT", line?.action)
        assertTrue(line!!.trailing.any { it.equals("extended-matching", true) })
    }

    @Test
    fun regexQuantifierCommaWithoutActionStaysWholeForRuleSet() {
        val line = RuleLineParser.split("DOMAIN-REGEX,^ad{1,3}s\\.example$", requireAction = false)
        assertEquals("^ad{1,3}s\\.example$", line?.value)
        assertEquals("", line?.action)
    }

    @Test
    fun loonActionSemicolonInsideQuotesDoesNotSplit() {
        val calls = RuleLineParser.splitTopLevelSemicolons(
            "request.header.add(\"X-A\", \"a;b\"); request.header.add(\"X-B\", \"c\")",
        )
        assertEquals(2, calls.size)
        assertTrue(calls[0].contains("\"a;b\""))
    }

    @Test
    fun loonActionSemicolonInsideParensDoesNotSplit() {
        val calls = RuleLineParser.splitTopLevelSemicolons(
            "body.replace_regex(\"a;b\", \"c;d\"); request.header.add(\"X\", \"y\")",
        )
        assertEquals(2, calls.size)
    }
}
