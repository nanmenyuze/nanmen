package com.namu.dns

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppRuleSetRewriterTest {
    @Test
    fun `package rules become uid rules and keep order and options`() {
        val text = """
            # mixed rule set
            DOMAIN,ads.example.com,DIRECT
            PROCESS-NAME,com.example.app,DIRECT,no-resolve
            APP,com.example.other,PROXY
        """.trimIndent()
        val out = AppRuleSetRewriter.rewrite(text) { pkg ->
            if (pkg == "com.example.app") 10123 else null
        }
        assertTrue(out.changed)
        assertEquals(1, out.resolved)
        assertEquals(listOf("com.example.other"), out.unresolved)
        assertTrue(out.text.contains("UID,10123,DIRECT,no-resolve"))
        assertFalse(out.text.contains("PROCESS-NAME,com.example.app"))
        // 未解析的包名保留原行，交给上层提示，不能伪造 UID。
        assertTrue(out.text.contains("APP,com.example.other,PROXY"))
    }

    @Test
    fun `quoted clash payload line is rewritten without touching domains`() {
        val text = "- \"APP-NAME,com.example.app,DIRECT\"\n- DOMAIN-SUFFIX,cdn.example.com,DIRECT"
        val out = AppRuleSetRewriter.rewrite(text) { 10086 }
        assertTrue(out.text.contains("- \"UID,10086,DIRECT\""))
        assertTrue(out.text.contains("DOMAIN-SUFFIX,cdn.example.com,DIRECT"))
    }

    @Test
    fun `quoted clash app rule is detected before original is written`() {
        assertTrue(AppRuleSetRewriter.hasAppRule("- \"APP-NAME,com.example.app,DIRECT\""))
        assertTrue(AppRuleSetRewriter.hasAppRule("- 'PROCESS-NAME,com.example.app,DIRECT'"))
        assertFalse(AppRuleSetRewriter.hasAppRule("- DOMAIN-SUFFIX,app.example.com,DIRECT"))
    }

    @Test
    fun `rollback snapshot re-resolves package uids and disables missing apps`() {
        val root = JSONObject().apply {
            put("rules", JSONArray().apply {
                put(JSONObject().put("type", "UID").put("value", "10001").put("app_package", "com.example.app"))
                put(JSONObject().put("type", "UID").put("value", "10002").put("app_package", "com.example.gone"))
                put(JSONObject().put("type", "DOMAIN").put("value", "a.com"))
            })
        }
        val unresolved = ConfigStore.refreshUidRules(root) { pkg ->
            if (pkg == "com.example.app") 20002 else null
        }
        assertEquals(1, unresolved)
        val rules = root.getJSONArray("rules")
        assertEquals("20002", rules.getJSONObject(0).getString("value"))
        assertTrue(rules.getJSONObject(1).has("enabled"))
        assertFalse(rules.getJSONObject(1).getBoolean("enabled"))
        assertEquals("a.com", rules.getJSONObject(2).getString("value"))
    }

    @Test
    fun `rollback snapshot re-resolves mitm and finance package uids`() {
        val root = JSONObject().put(
            "mitm",
            JSONObject()
                .put("app_mode", "deny")
                .put("app_packages", JSONArray().put("com.example.app").put("com.example.gone"))
                .put("app_uids", JSONArray().put(10001).put(10002))
                .put("finance", JSONObject()
                    .put("enabled", true)
                    .put("packages", JSONArray().put("com.bank.app"))
                    .put("mixed_packages", JSONArray().put("com.tencent.mm"))
                    .put("uids", JSONArray().put(20001))
                    .put("mixed_uids", JSONArray().put(20002))),
        )
        val unresolved = ConfigStore.refreshMitmUidLists(root) { pkg ->
            when (pkg) {
                "com.example.app" -> 30001
                "com.bank.app" -> 30002
                "com.tencent.mm" -> 30003
                else -> null
            }
        }
        assertEquals(1, unresolved)
        val mitm = root.getJSONObject("mitm")
        assertEquals(listOf(30001), mitm.getJSONArray("app_uids").toIntList())
        assertTrue(mitm.getBoolean("app_scope_incomplete"))
        val finance = mitm.getJSONObject("finance")
        assertEquals(listOf(30002), finance.getJSONArray("uids").toIntList())
        assertEquals(listOf(30003), finance.getJSONArray("mixed_uids").toIntList())
        assertEquals("deny", mitm.getString("app_mode"))
    }

    private fun JSONArray.toIntList(): List<Int> = (0 until length()).map { optInt(it) }

    @Test
    fun `inline clash payload rewrites app rules and keeps domain rules`() {
        val text = """
            payload: ['PROCESS-NAME,com.example.app,DIRECT', 'DOMAIN-SUFFIX,cdn.example.com,PROXY']
        """.trimIndent()
        val out = AppRuleSetRewriter.rewrite(text) { pkg ->
            if (pkg == "com.example.app") 10086 else null
        }
        assertTrue(out.changed)
        assertEquals(1, out.resolved)
        assertTrue(out.text.contains("UID,10086,DIRECT"))
        assertTrue(out.text.contains("DOMAIN-SUFFIX,cdn.example.com,PROXY"))
        assertFalse(out.text.contains("PROCESS-NAME,com.example.app"))
    }
}
