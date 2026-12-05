package com.namu.dns

import com.namu.dns.core.config.REMOTE_RULE_SOURCE
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

/**
 * 换源引用迁移：稳定 ID 只作为来源引用，旧 URL/重复源 ID 一次性迁走。
 * 这些是纯函数，直接锁住「其他配置方案也一起迁移」的根因。
 */
class RuleSetRewireTest {
    private fun remote(value: String) = RuleItem(
        type = "RULE-SET",
        value = value,
        action = "proxy",
        source = REMOTE_RULE_SOURCE,
    )

    @Test
    fun rewireReferencesMovesEveryOldValueToStableId() {
        val local = RuleItem("DOMAIN", "local.example", "DIRECT")
        val rules = listOf(
            remote("https://old.example/rules.json"),
            remote("old-source-id"),
            remote("https://keep.example/rules.json"),
            local,
        )
        val next = RuleSetImport.rewireReferences(
            rules,
            setOf("https://old.example/rules.json", "old-source-id"),
            "stable-id",
        )
        assertEquals("stable-id", next[0].value)
        assertEquals("stable-id", next[1].value)
        assertEquals("https://keep.example/rules.json", next[2].value)
        assertSame(local, next[3])
    }

    @Test
    fun rewireConfigTextOnlyTouchesRemoteRuleValuesAndKeepsUnknownFields() {
        val text = """
            {
              "mode": "rule",
              "unknown": {"keep": true},
              "rules": [
                {"type": "RULE-SET", "value": "https://old.example/a.json", "action": "proxy", "source": "$REMOTE_RULE_SOURCE"},
                {"type": "RULE-SET", "value": "dup-id", "action": "proxy", "source": "$REMOTE_RULE_SOURCE"},
                {"type": "DOMAIN", "value": "https://old.example/a.json", "action": "DIRECT", "source": "manual"},
                {"type": "FINAL", "value": "DIRECT", "action": "DIRECT"}
              ]
            }
        """.trimIndent()
        val migrated = RuleSetImport.rewireConfigText(
            text,
            setOf("https://old.example/a.json", "dup-id"),
            "stable-id",
        )!!
        val root = JSONObject(migrated)
        assertEquals(true, root.getJSONObject("unknown").getBoolean("keep"))
        val rules = root.getJSONArray("rules")
        assertEquals("stable-id", rules.getJSONObject(0).getString("value"))
        assertEquals("stable-id", rules.getJSONObject(1).getString("value"))
        // 非远端来源的同值规则不能被误改。
        assertEquals("https://old.example/a.json", rules.getJSONObject(2).getString("value"))
        assertEquals("DIRECT", rules.getJSONObject(3).getString("value"))
    }

    @Test
    fun rewireConfigTextReturnsNullWhenNothingToMigrate() {
        val text = """{"rules":[{"type":"FINAL","value":"DIRECT"}]}"""
        assertNull(RuleSetImport.rewireConfigText(text, setOf("old"), "stable-id"))
        assertNull(RuleSetImport.rewireConfigText("not json", setOf("old"), "stable-id"))
    }
}
