package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SubscriptionNodeRulesTest {
    private fun node(name: String) = NodeInfo(name = name, type = "ss", server = "1.1.1.1", port = 443)

    @Test
    fun filterKeepsIncludesAndDropsExcludes() {
        val nodes = listOf(
            node("🇭🇰 香港 01"),
            node("🇯🇵 日本 IEPL"),
            node("剩余流量：1.2 GB"),
            node("套餐到期：2027-01-01"),
        )
        val filtered = SubscriptionNodeRules.filter(nodes, "-剩余流量；-到期\nre:香港|HK")
        assertEquals(listOf("🇭🇰 香港 01"), filtered.map { it.name })
    }

    @Test
    fun filterWithOnlyExcludesKeepsEverythingElse() {
        val nodes = listOf(node("A"), node("B 过期"), node("C"))
        assertEquals(listOf("A", "C"), SubscriptionNodeRules.filter(nodes, "!过期").map { it.name })
    }

    @Test
    fun renameSupportsPrefixPlaceholderAndRegex() {
        val nodes = listOf(node("HK 01"), node("JP 02"))
        assertEquals(listOf("🇭🇰 HK 01", "🇭🇰 JP 02"),
            SubscriptionNodeRules.rename(nodes, "🇭🇰 ").map { it.name })
        assertEquals(listOf("[HK 01]", "[JP 02]"),
            SubscriptionNodeRules.rename(nodes, "[{name}]").map { it.name })
        assertEquals(listOf("HK-01", "JP-02"),
            SubscriptionNodeRules.rename(nodes, "s/ /-/").map { it.name })
    }

    @Test
    fun emptyFilterStillDropsInfoLinesByDefault() {
        val nodes = listOf(
            node("🇭🇰 香港 01"),
            node("剩余流量：126.77 GB"),
            node("套餐到期：长期有效"),
            node("过滤掉14条线路"),
        )
        assertEquals(listOf("🇭🇰 香港 01"), SubscriptionNodeRules.filter(nodes, "").map { it.name })
        assertEquals(true, SubscriptionNodeRules.isInfoLine("剩余流量：126.77 GB"))
        assertEquals(false, SubscriptionNodeRules.isInfoLine("🇭🇰 香港 01"))
    }

    @Test
    fun invalidRegexFailsValidation() {
        assertEquals("正则替换格式应为 s/旧/新/，且旧串必须是合法正则",
            SubscriptionNodeRules.validateRename("s/[a-/x/"))
        assertNull(SubscriptionNodeRules.validateRename("s/a/b/"))
    }

    @Test
    fun infoLineFilterDoesNotEatRealNodes() {
        // 评审：正常节点名含「流量」二字就被按关键词删掉，用户的包含筛选也救不回来。
        val nodes = listOf(
            node("🇸🇬 新加坡·大流量专线"),
            node("剩余流量：126.77 GB"),
            node("套餐到期：2027-01-01"),
            node("已用流量：8.5 GB"),
        )
        val kept = SubscriptionNodeRules.filter(nodes, "").map { it.name }
        assertEquals(listOf("🇸🇬 新加坡·大流量专线"), kept)
        assertEquals(false, SubscriptionNodeRules.isInfoLine("🇸🇬 新加坡·大流量专线"))
    }

    @Test
    fun userIncludeCanRescueMisjudgedLine() {
        // 允许用户显式包含把被误判的行救回来。
        val nodes = listOf(node("剩余流量：1 GB 备用"), node("🇭🇰 香港 01"))
        val kept = SubscriptionNodeRules.filter(nodes, "剩余流量：1 GB 备用").map { it.name }
        assertEquals(listOf("剩余流量：1 GB 备用"), kept)
    }

    @Test
    fun aliasesMapOriginalNamesToRenamedNodes() {
        val original = node("A")
        val renamed = original.copy(name = "🇭🇰 A", nodeId = "id-a")
        assertEquals(
            mapOf("A" to "🇭🇰 A"),
            SubscriptionNodeRules.aliasesAfterMerge(listOf(original), listOf(renamed)),
        )
    }
}
