package com.namu.dns

import com.namu.dns.core.config.REMOTE_RULE_SOURCE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.9：规则集「一 URL 一源」与引用行同步的纯逻辑。 */
class RuleSetImportTest {
    @Test
    fun declared_name_survives_utf8_bom() {
        val text = "\uFEFF# NAME: 广告拦截\nDOMAIN-SUFFIX,a.example\n"
        assertEquals("广告拦截", RuleSetImport.declaredName(text))
        assertEquals("广告拦截", RuleSetImport.resolvedName(text, "旧名", "https://x/a.txt"))
        // BOM 去掉后首条规则也要能展开
        val res = RuleSetExpander.expandDetailed("RULE-SET", text, "block", "s")
        assertTrue(res.items.any { it.value == "a.example" })
    }


    private fun source(url: String, routing: Boolean, enabled: Boolean = true, order: Int = -1) =
        RuleSource(id = "mod_" + url.hashCode().toString(), url = url, routingOnly = routing, enabled = enabled, order = order)

    private fun update(url: String, routing: Boolean) =
        RuleSetImport.SourceUpdate(url, routing, updatedAt = 42L, lines = 10, cacheBytes = 100L, format = "domain")

    private fun ref(url: String, action: String, kind: String = "RULE-SET") = RuleItem(kind, url, action, REMOTE_RULE_SOURCE)

    @Test
    fun sameUrlWithDifferentPolicyReusesOneSource() {
        val a = source("https://x/a", routing = false, enabled = false, order = 3)
        val merged = RuleSetImport.mergeSource(listOf(a), update("https://x/a", routing = true)) { "mod_new" }
        assertEquals(1, merged.size)
        // 原位替换：id / enabled / order / 列表位置都保留，只切换语义。
        assertEquals(a.id, merged[0].id)
        assertFalse(merged[0].enabled)
        assertEquals(3, merged[0].order)
        assertTrue(merged[0].routingOnly)
        assertEquals(10, merged[0].lines)
        assertEquals(42L, merged[0].updatedAt)
    }

    @Test
    fun newUrlIsAppended() {
        val a = source("https://x/a", routing = true)
        val merged = RuleSetImport.mergeSource(listOf(a), update("https://x/b", routing = false)) { "mod_b" }
        assertEquals(listOf("https://x/a", "https://x/b"), merged.map { it.url })
        assertEquals("mod_b", merged[1].id)
        assertFalse(merged[1].routingOnly)
    }

    @Test
    fun referenceIsInsertedBeforeFinalAndUpdatedOnReimport() {
        val rules = listOf(ref("https://x/a", "direct"), RuleItem("FINAL", "", "proxy"))
        val once = RuleSetImport.syncReference(rules, "RULE-SET", "https://x/b", "proxy", routingOnly = true)
        assertEquals(listOf("https://x/a", "https://x/b", "FINAL"), once.map { it.value.ifEmpty { it.type } })

        // 同 URL 换策略再导入：必须更新引用行，而不是静默忽略。
        val twice = RuleSetImport.syncReference(once, "RULE-SET", "https://x/b", "block", routingOnly = true)
        assertEquals("block", twice[1].action)
        assertEquals(3, twice.size)
    }

    @Test
    fun reimportAfterSourceSwitchUpdatesStableIdReferenceInPlace() {
        // 换源后引用已改成稳定 ID；重新导入同一 URL 必须原位更新，
        // 不能只按 URL 找不到旧引用又插一条，让旧策略排前面继续命中。
        val oldId = "mod_stable"
        val rules = listOf(
            RuleItem("RULE-SET", oldId, "direct", REMOTE_RULE_SOURCE),
            RuleItem("DOMAIN", "keep.example", "proxy"),
        )
        val out = RuleSetImport.syncReference(
            rules,
            "RULE-SET",
            "https://x/new",
            "proxy",
            routingOnly = true,
            sourceId = oldId,
        )
        assertEquals(2, out.size)
        assertEquals(oldId, out[0].value)
        assertEquals("proxy", out[0].action)
        assertEquals("keep.example", out[1].value)
    }

    @Test
    fun blockImportKeepsRoutingReferenceAndDeduplicates() {
        val id = "mod_block"
        val rules = listOf(
            RuleItem("RULE-SET", id, "direct", REMOTE_RULE_SOURCE),
            RuleItem("RULE-SET", "https://x/new", "block", REMOTE_RULE_SOURCE),
            RuleItem("FINAL", "", "proxy"),
        )
        val out = RuleSetImport.syncReference(
            rules,
            "RULE-SET",
            "https://x/new",
            "block",
            routingOnly = false,
            sourceId = id,
            keepReference = true,
        )
        assertEquals(2, out.size)
        assertEquals(id, out[0].value)
        assertEquals("block", out[0].action)
        assertEquals("FINAL", out[1].type)
    }

    @Test
    fun switchingToDnsFilterDropsReference() {
        val rules = listOf(ref("https://x/a", "direct"), RuleItem("DOMAIN", "a.com", "proxy"))
        val out = RuleSetImport.syncReference(rules, "RULE-SET", "https://x/a", "block", routingOnly = false)
        assertEquals(1, out.size)
        assertEquals("DOMAIN", out[0].type)
    }

    @Test
    fun rewireCoversBothUrlAndIdReferences() {
        val rules = listOf(ref("https://old", "proxy"), RuleItem("RULE-SET", "mod_old", "direct", REMOTE_RULE_SOURCE), ref("https://keep", "proxy"))
        val out = RuleSetImport.rewireReference(rules, "https://old", "mod_old", "https://new")
        assertEquals(listOf("https://new", "https://new", "https://keep"), out.map { it.value })
    }

    @Test
    fun dedupeKeepsRoutingSourceAndFirstPosition() {
        val other = source("https://x/z", routing = false)
        val filter = source("https://x/a", routing = false, enabled = true)
        val routing = source("https://x/a", routing = true, enabled = false)
        val out = RuleSetImport.dedupeByUrl(listOf(other, filter, routing))
        assertEquals(listOf("https://x/z", "https://x/a"), out.map { it.url })
        assertSame(routing, out[1])
        // 无重复时内容原样返回。
        assertEquals(listOf(other), RuleSetImport.dedupeByUrl(listOf(other)))
    }

    @Test
    fun displayNameUsesUrlFileNameInsteadOfHashId() {
        val ads = RuleSource(id = "mod_bb5d5e4961", url = "https://files.nanmen.wang/modules/mintleaf-rules-ads-lite.txt")
        val direct = RuleSource(id = "mod_61cfacf031", url = "https://files.nanmen.wang/modules/mintleaf-rules-direct.txt")
        assertEquals("mintleaf-rules-ads-lite", ads.displayName)
        assertEquals("mintleaf-rules-direct", direct.displayName)
    }

    @Test
    fun importPersistsReadableNameWithoutOverwritingCustomName() {
        val url = "https://example.com/rules/China%20Direct.list?x=1"
        val imported = RuleSetImport.mergeSource(emptyList(), update(url, routing = true)) { "mod_new" }.single()
        assertEquals("China Direct", imported.displayName)

        val named = source(url, routing = true).copy(name = "我的直连")
        val merged = RuleSetImport.mergeSource(listOf(named), update(url, routing = true)) { "mod_new" }.single()
        assertEquals("我的直连", merged.displayName)
    }

    @Test
    fun serverDeclaredChineseNameIsUsed() {
        val text = "# NAME: 广告拦截\nDOMAIN-SUFFIX,ads.example.com\n"
        assertEquals("广告拦截", RuleSetImport.declaredName(text))
        assertEquals("广告拦截", RuleSetImport.resolvedName(text, "mintleaf-rules-ads-lite", "https://x/a.txt"))

        val url = "https://x/a.txt"
        val merged = RuleSetImport.mergeSource(
            listOf(source(url, routing = false).copy(name = "旧名称")),
            update(url, routing = false).copy(declaredName = "国内直连"),
        ) { "mod_a" }.single()
        assertEquals("国内直连", merged.displayName)
    }

    @Test
    fun ordinaryCommentsDoNotBecomeNames() {
        val text = "# 更新时间：今天\n# name 国内直连\nDOMAIN-SUFFIX,a.com\n"
        assertEquals("", RuleSetImport.declaredName(text))
        assertEquals("a", RuleSetImport.resolvedName(text, "", "https://x/a.txt"))
    }
    @Test
    fun connectionOnlyRejectSummaryExplainsDnsOnlyLimit() {
        val summary = RuleSetImport.ImportSummary(
            lines = 12,
            dnsUsable = 0,
            exceptions = 0,
            skippedAddress = 12,
            block = true,
            connectionUsable = 12,
            dnsOnlyInapplicable = true,
        )
        val text = summary.message()
        assertTrue(text.contains("仅 DNS 模式"))
        assertTrue(text.contains("整表 REJECT"))
        assertTrue(text.contains("连接层可用 12 条"))
    }

}
