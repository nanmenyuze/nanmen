package com.namu.dns

import com.namu.dns.core.config.ConfigSourceRegistry
import com.namu.dns.core.config.REMOTE_RULE_SOURCE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutingRulesTest {

    @Test
    fun `loon rule sets keep policy and order and require an enabled routing source`() {
        val parsed = ConfigSourceRegistry.parse("""
            [Rule]
            DOMAIN,first.example,DIRECT
            FINAL,DIRECT
            [Remote Rule]
            https://example.test/block.list, policy=REJECT, tag=Block, enabled=true
            https://example.test/off.list, policy=PROXY, tag=Off, enabled=false
            https://example.test/direct.list, policy=DIRECT, tag=Direct, enabled=true
            http://example.test/insecure.list, policy=DIRECT
            https://example.test/missing.list, policy=Unspecified
        """.trimIndent())
        assertTrue(parsed.preview.canImport)
        assertEquals(3, parsed.preview.routingRuleSets)
        assertEquals(2, parsed.preview.warnings.size)
        val cfg = requireNotNull(parsed.config).toAppConfig()
        val dnsOnlySource = cfg.ruleSources[1].copy(id = "dns", routingOnly = false, enabled = true)
        val global = GlobalRuleStore.State(ruleSets = listOf(dnsOnlySource) + cfg.ruleSources)
        val out = ConfigStore.routingRules(cfg, global) { rules ->
            rules.flatMap { rule ->
                if (rule.type == "RULE-SET") {
                    RuleSetExpander.expand(rule.type, "DOMAIN,second.example,PROXY", rule.action, rule.source)
                } else listOf(rule)
            }
        }
        assertEquals(listOf("first.example", "second.example", "second.example"), out.map { it.value })
        assertEquals(listOf("direct", "block", "direct"), out.map { it.action })
        assertEquals(listOf("Block", "Off", "Direct"), cfg.ruleSources.map { it.name })
        val otherReference = cfg.rules.first { it.value == cfg.ruleSources[0].url }.copy(action = "proxy")
        val other = ConfigStore.routingRules(cfg.copy(rules = listOf(otherReference)), global) { it }
        assertEquals("proxy", other.single().action)
        assertTrue(ConfigStore.routingRules(AppConfig(mode = "rule", rules = emptyList()), global) { it }.isEmpty())
    }

    @Test
    fun `whole table block source resolves only through its block reference`() {
        val cfg = AppConfig(
            mode = "rule",
            rules = listOf(RuleItem("RULE-SET", "ads", "block", REMOTE_RULE_SOURCE)),
        )
        val src = RuleSource(
            id = "ads",
            url = "https://example.test/ads.list",
            format = "adblock",
            enabled = true,
            updatedAt = 0L,
            lines = 1,
            routingOnly = false,
        )
        val out = ConfigStore.routingRules(cfg, GlobalRuleStore.State(ruleSets = listOf(src))) { it }
        assertEquals(1, out.size)
        assertEquals("block", out.single().action)
    }

    @Test
    fun `imported profile rules merge with local rules and dedupe`() {
        val cfg = AppConfig(
            mode = "rule",
            rules = listOf(
                RuleItem("DOMAIN-SUFFIX", "a.example", "block", source = "订阅"),
                RuleItem("DOMAIN-SUFFIX", "b.example", "proxy", source = "订阅"),
                RuleItem("FINAL", "", "direct", source = "订阅"),
            ),
        )
        val global = GlobalRuleStore.State(
            localRules = listOf(RuleItem("DOMAIN-SUFFIX", "a.example", "block", source = "本地规则")),
        )
        val merged = ConfigStore.routingRules(cfg, global) { it }
        assertEquals(2, merged.size)
        assertEquals("本地规则", merged[0].source)
        assertEquals("订阅", merged[1].source)
        assertTrue(merged.none { it.type == "FINAL" })
    }

    @Test
    fun `profile rules only participate in rule mode`() {
        val cfg = AppConfig(
            mode = "filter_only",
            rules = listOf(RuleItem("DOMAIN-SUFFIX", "a.example", "block", source = "订阅")),
        )
        val out = ConfigStore.routingRules(cfg, GlobalRuleStore.State()) { it }
        assertTrue(out.isEmpty())
    }

    @Test
    fun `module rules merge trailing modifiers into action`() {
        val module = RuleItem(
            "DOMAIN-SUFFIX",
            "ads.example",
            "block",
            extendedMatch = true,
            preMatch = true,
            noResolve = true,
        )
        val out = ConfigStore.routingRules(
            AppConfig(mode = "rule"),
            GlobalRuleStore.State(),
            listOf(module),
        ) { it }
        assertEquals("block,extended-matching,pre-matching", out.single().action)
        assertTrue(out.single().preMatch)
        assertTrue(out.single().extendedMatch)
        assertTrue(out.single().noResolve)
    }

    @Test
    fun `pre matching survives existing extended modifier`() {
        val module = RuleItem(
            "DOMAIN-SUFFIX",
            "ads.example",
            "block,extended-matching",
            preMatch = true,
        )
        val out = ConfigStore.routingRules(
            AppConfig(mode = "rule"),
            GlobalRuleStore.State(),
            listOf(module),
        ) { it }
        assertEquals("block,extended-matching,pre-matching", out.single().action)
    }

    @Test
    fun `subscription group names colliding with builtin actions get aliases`() {
        val groups = listOf(
            ProxyGroup(name = "proxy", type = "select", members = listOf("n")),
            ProxyGroup(name = "正常组", type = "select", members = listOf("n")),
        )
        val aliases = Actions.subscriptionGroupAliases(groups)
        assertEquals("proxy（策略组）", aliases["proxy"])
        assertTrue(aliases["正常组"] == null)
        assertEquals("node:新名", Actions.subscriptionRuleTarget("node:旧名", emptyMap(), mapOf("旧名" to "新名")))
        assertEquals("proxy（策略组）", Actions.subscriptionRuleTarget("proxy", aliases, emptyMap()))
    }
}
