package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 规则集（RULE-SET / DOMAIN-SET）与 PROTOCOL 规则类型回归。
 * 规则集由壳层拉取缓存后展开为普通规则，集合策略覆盖行内策略；
 * PROTOCOL(TCP/UDP) 由内核按连接类型匹配。
 */
class RuleSetCompatTest {
    @Test
    fun moduleParserCollectsRuleSetRefs() {
        val text = """
            #!name=规则集测试
            [Rule]
            RULE-SET,https://example.com/list.txt,PROXY
            DOMAIN-SET,https://example.com/domains.txt,REJECT
            DOMAIN-SUFFIX,ads.example.com,REJECT
        """.trimIndent()
        val p = ModuleParser.parse(text)
        assertEquals(2, p.ruleSets.size)
        assertEquals("RULE-SET", p.ruleSets[0].kind)
        assertEquals("https://example.com/list.txt", p.ruleSets[0].url)
        assertEquals("proxy", p.ruleSets[0].action)
        assertEquals("DOMAIN-SET", p.ruleSets[1].kind)
        assertEquals("block", p.ruleSets[1].action)
        assertFalse(p.ignoredReasons.containsKey("unsupported_rule_type"))
        assertEquals(1, p.routeRules.size)
    }

    @Test
    fun ruleSetReferencesKeepTrailingModifiers() {
        val p = ModuleParser.parse(
            """
            [Rule]
            RULE-SET,https://example.com/list.txt,REJECT,pre-matching,extended-matching
            DOMAIN-SET,https://example.com/domains.txt,REJECT,no-resolve
            RULE-SET,https://example.com/list.txt,REJECT
            """.trimIndent(),
        )
        assertEquals("修饰符不同的规则集引用不能互相去重", 3, p.ruleSets.size)
        val routed = p.ruleSets.first { it.kind == "RULE-SET" && it.preMatch }
        assertEquals(true, routed.extendedMatch)
        val domainSet = p.ruleSets.first { it.kind == "DOMAIN-SET" }
        assertEquals(true, domainSet.noResolve)
    }

    @Test
    fun ruleSetInvalidPolicyOrUrlIsDiagnosed() {
        val p = ModuleParser.parse(
            "[Rule]\nRULE-SET,https://example.com/l.txt,SomeGroup\nDOMAIN-SET,ftp://x/y,REJECT"
        )
        assertEquals(0, p.ruleSets.size)
        assertTrue(p.lostRouteTargets.contains("SomeGroup"))
        assertTrue(p.ignoredReasons.containsKey("invalid_rule"))
    }

    @Test
    fun protocolRuleAcceptedAndValidated() {
        val p = ModuleParser.parse(
            "[Rule]\nPROTOCOL,UDP,REJECT\nPROTOCOL,TCP,DIRECT\nPROTOCOL,ICMP,DIRECT"
        )
        assertEquals(2, p.routeRules.size)
        assertEquals("PROTOCOL", p.routeRules[0].type)
        assertEquals("block", p.routeRules[0].action)
        assertEquals(1, p.ignoredReasons["invalid_rule"])
    }

    @Test
    fun ruleSetExpanderAppliesSetPolicyAndSkipsUnsupported() {
        val content = "# comment\nDOMAIN-SUFFIX,ads.example.com\nDOMAIN,exact.example.com,DIRECT\nIP-CIDR,10.0.0.0/8\nUSER-AGENT,Mozilla*\n\n"
        val rules = RuleSetExpander.expand("RULE-SET", content, "proxy", "测试模块")
        assertEquals(3, rules.size)
        assertTrue(rules.all { it.action == "proxy" })
        assertTrue(rules.all { it.source == "测试模块" })
        assertEquals("DOMAIN-SUFFIX", rules[0].type)
        assertEquals("IP-CIDR", rules[2].type)
    }

    @Test
    fun domainSetExpanderForms() {
        val content = ".example.com\nexact.example.com\n*.wild.example.com\n# c\n"
        val rules = RuleSetExpander.expand("DOMAIN-SET", content, "block", "s")
        assertEquals(3, rules.size)
        assertEquals("DOMAIN-SUFFIX", rules[0].type)
        assertEquals("example.com", rules[0].value)
        assertEquals("DOMAIN", rules[1].type)
        assertEquals("exact.example.com", rules[1].value)
        assertEquals("DOMAIN-WILDCARD", rules[2].type)
        assertEquals("*.wild.example.com", rules[2].value)
        assertTrue(rules.all { it.action == "block" })
    }

    /** ⑩ 规则源里的 URL-REGEX/USER-AGENT 提取下沉 MITM，且不混进连接级路由展开。 */
    @Test
    fun ruleSetHttpSinksExtractedWithoutPollutingRouting() {
        val content = """
            # ads-mitm 形态
            DOMAIN-KEYWORD,adservice,REJECT
            URL-REGEX,^https?://ads\.example\.com/banner,REJECT
            URL-REGEX,^https?://track\.example\.com/pixel,REJECT-TINYGIF
            URL-REGEX,^https?://ok\.example\.com/,DIRECT
            USER-AGENT,*BadBot*,REJECT
            USER-AGENT,GoodApp,DIRECT
            IP-CIDR,10.0.0.0/8,REJECT
        """.trimIndent()
        val sinks = RuleSetExpander.expandHttpSinks("RULE-SET", content, "规则集 ads-mitm")
        assertEquals(3, sinks.size)
        assertEquals("URL-REGEX", sinks[0].type)
        assertEquals("^https?://ads\\.example\\.com/banner", sinks[0].value)
        assertEquals("URL-REGEX", sinks[1].type)
        assertEquals("USER-AGENT", sinks[2].type)
        assertEquals("*BadBot*", sinks[2].value)
        // 路由展开保持原口径：HTTP 两类仍跳过，计数与内核加载数一致。
        val routing = RuleSetExpander.expand("RULE-SET", content, "block", "s")
        assertEquals(2, routing.size)
        assertTrue(routing.none { it.type == "URL-REGEX" || it.type == "USER-AGENT" })
        // DOMAIN-SET / sing-box / 空内容不产 sink。
        assertTrue(RuleSetExpander.expandHttpSinks("DOMAIN-SET", "a.com\n", "s").isEmpty())
        assertTrue(RuleSetExpander.expandHttpSinks("RULE-SET", "", "s").isEmpty())
        assertTrue(
            RuleSetExpander.expandHttpSinks(
                "RULE-SET",
                """{"rules":[{"domain_regex":["^ads\\."]}]}""",
                "s",
            ).isEmpty(),
        )
    }
}
