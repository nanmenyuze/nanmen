package com.namu.dns

import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

class ActionsRegressionTest {
    private fun group(
        type: String = "load-balance",
        strategy: String? = null,
        switchInterval: Int = 30,
    ): JSONObject = JSONObject().apply {
        put("name", "负载均衡")
        put("type", type)
        put("members", JSONArray().put("a").put("b"))
        if (strategy != null) put("strategy", strategy)
        put("switch_interval", switchInterval)
    }

    @Test
    fun refreshReplacesOnlyNodesFromThatSubscription() {
        val source = subscriptionSourceId("https://example.test/sub?token=local-test")
        val original = NodeInfo("同名", "ss", "example.test", 16648, udp = false)
        val old = original.copy(source = source)
        val manual = original.copy(server = "manual.test")
        val another = original.copy(name = "另一订阅", source = subscriptionSourceId("https://other.test/sub"))

        assertEquals(listOf(manual, another), Actions.nodesRetainedOnRefresh(listOf(old, manual, another), source))
        assertEquals("同名 (2)", Actions.nameSubscriptionNodes(listOf(old), setOf(manual.name)).single().name)
        assertEquals(old, NodeInfo.fromJson(old.toJson()))
        assertEquals(false, old.toJson(includeSource = false).get("udp"))
        assertFalse(old.toJson(includeSource = false).has("source"))
        assertFalse(source.contains("local-test"))
        assertEquals(source, NodeInfo.fromJson(old.toJson().put("source", "https://example.test/sub?token=local-test")).source)
    }

    @Test
    fun newScriptWithoutBodyBlocksReplacingExistingModule() {
        val oldText = """
            #!name=旧模块
            [Script]
            http-request ^https://api\.example\.com/v1 script-path=https://cdn.example.com/a.js tag=A
        """.trimIndent()
        val newText = oldText + "\n" +
            "http-request ^https://api\\.example\\.com/v2 script-path=https://cdn.example.com/b.js tag=B"
        val file = java.io.File.createTempFile("module", ".sgmodule")
        try {
            file.writeText(oldText)
            val base = ModuleParser.parse(newText)
            val hydrated = base.copy(
                scripts = base.scripts.map {
                    if (it.scriptPath.endsWith("/a.js")) it.copy(source = "console.log(1)") else it
                },
            )
            assertEquals(listOf("B"), Actions.missingNewScripts(file, newText, hydrated))
            val complete = base.copy(scripts = base.scripts.map { it.copy(source = "console.log(1)") })
            assertTrue(Actions.missingNewScripts(file, newText, complete).isEmpty())
        } finally {
            file.delete()
        }
    }

    @Test
    fun importedPortStaysNumericForDialingAndStringInScriptEnvironment() {
        val node = NodeInfo("测试节点", "ss", "example.test", 16648)
        val environment = JSONObject(ConfigStore.scriptNodeEnvironment(node))

        assertEquals(16648, node.toJson().get("port"))
        assertEquals("16648", environment.get("nodePort"))
    }

    @Test
    fun duplicateSubscriptionNamesPreserveNodesAndOriginalReferences() {
        fun node(name: String, port: Int) = NodeInfo(name, "ss", "example.test", port)
        val nodes = listOf(node("节点", 1), node("节点", 2), node("节点 (2)", 3), node("节点", 4))

        val imported = Actions.nameSubscriptionNodes(nodes)

        assertEquals(listOf("节点", "节点 (3)", "节点 (2)", "节点 (4)"), imported.map { it.name })
        assertEquals(nodes.map { it.port }, imported.map { it.port })
    }

    @Test
    fun `conditional fetch returns not modified without requiring a location`() {
        ServerSocket(0, 2, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5_000
            val served = CompletableFuture.runAsync {
                server.accept().use { socket ->
                    socket.soTimeout = 5_000
                    val request = socket.getInputStream().bufferedReader().lineSequence()
                        .takeWhile { it.isNotEmpty() }.toList()
                    assertTrue(request.any { it.equals("If-None-Match: revision-1", ignoreCase = true) })
                    socket.getOutputStream().write(
                        ("HTTP/1.1 304 Not Modified\r\nETag: revision-1\r\n" +
                            "Connection: close\r\nContent-Length: 0\r\n\r\n").toByteArray(),
                    )
                }
            }
            val result = runBlocking {
                Actions.fetchTextResult(
                    "http://127.0.0.1:${server.localPort}/module",
                    headers = mapOf("If-None-Match" to "revision-1"),
                )
            }
            served.get(5, TimeUnit.SECONDS)
            assertEquals(304, result.status)
            assertEquals("", result.text)
            assertEquals("revision-1", result.headers["etag"])
        }
    }

    @Test
    fun `load balance group keeps strategy and switch interval`() {
        val g = Actions.importedProxyGroup(group(strategy = "consistent-hash", switchInterval = 45))!!
        assertEquals("load-balance", g.type)
        assertEquals("consistent-hash", g.lbMode)
        assertEquals(45, g.switchInterval)
        assertEquals(listOf("a", "b"), g.members)
    }

    @Test
    fun `load balance defaults to round robin like clash`() {
        val g = Actions.importedProxyGroup(group(strategy = null))!!
        assertEquals("round-robin", g.lbMode)
    }

    @Test
    fun `module sync keeps user enabled and interval`() {
        val current = ModuleSource(
            id = "m1",
            name = "旧名",
            url = "https://example.com/m.sgmodule",
            enabled = false,
            intervalSeconds = 60,
        )
        val synced = current.copy(
            name = "新名",
            enabled = true,
            blockRules = 7,
            etag = "\"x\"",
            cacheBytes = 12,
            iconUrl = "https://example.com/icon.png",
        )
        val merged = Actions.mergeModuleSyncState(current, synced)
        assertFalse(merged.enabled)
        assertEquals(60, merged.intervalSeconds)
        assertEquals(current.url, merged.url)
        assertEquals(7, merged.blockRules)
        assertEquals(synced.iconUrl, merged.iconUrl)
        assertEquals("\"x\"", merged.etag)
    }

    @Test
    fun `module icon is read from header without affecting rules`() {
        val url = "https://example.com/icon.png?v=2"
        val text = "#!icon = $url\n[Rule]\nDOMAIN,ads.example.com,REJECT"
        assertEquals(url, ModuleParser.parse(text).iconUrl)
        assertEquals(url, ModuleParser.readIconUrl(("\uFEFF" + text).lineSequence()))
        assertEquals(
            ModuleParser.parse(text.substringAfter('\n')).blockLines,
            ModuleParser.parse(text).blockLines,
        )
        assertEquals("", ModuleParser.parse("[Rule]\n#!icon=$url").iconUrl)
        assertEquals(url, ModuleParser.parse("#!icon=$url").iconUrl)
    }

    @Test
    fun `module icon round trip distinguishes missing and empty values`() {
        val old = ModuleSource.fromJson(JSONObject("""{"id":"m1","name":"模块","url":"local://m1"}"""))
        assertNull(old.iconUrl)
        val icon = old.copy(iconUrl = "https://example.com/icon.png")
        assertEquals(icon, ModuleSource.fromJson(icon.toJson()))
        val noIcon = old.copy(iconUrl = "")
        assertEquals(noIcon, ModuleSource.fromJson(noIcon.toJson()))
    }

    @Test
    fun `module sync result is dropped when url changed during download`() {
        val before = ModuleSource("m1", "A", "https://old.example/m.sgmodule")
        val synced = before.copy(blockRules = 9, enabled = true)
        val after = before.copy(url = "https://new.example/m.sgmodule", enabled = false)
        val merged = Actions.mergeModuleSyncResults(listOf(after), mapOf("m1" to synced))
        assertEquals(after, merged.single())
    }

    @Test
    fun `zero node subscription keeps previous nodes and explains`() {
        val result = Actions.ImportResult(
            nodes = 0,
            rules = 0,
            warnings = emptyList(),
            finalPolicy = null,
            routing = false,
            diagnostics = listOf(Actions.NodeDiagnostic(1, "ss", "parse", "缺少密码", "")),
        )
        val message = Actions.subscriptionRefreshMessage(result)
        assertTrue(message.contains("未解析到可用节点"))
        assertTrue(message.contains("已保留上次节点"))
        assertTrue(message.contains("缺少密码"))
    }

    @Test
    fun pendingProviderBlocksSubscriptionCommit() {
        val expansion = ClashRuleSets.Expansion(
            rules = emptyList(),
            statuses = listOf(
                ClashRuleSets.ProviderStatus("ads", "pending", 0, "无缓存，等待下载：offline"),
            ),
            warnings = emptyList(),
        )
        val error = runCatching { Actions.requireProvidersReady(expansion) }.exceptionOrNull()
        assertTrue(error is IllegalStateException)
        assertTrue(error!!.message!!.contains("ads"))
        assertTrue(error.message!!.contains("保留上一版"))
    }

    @Test
    fun onlyStructuralDiagnosticsTriggerPartialGuard() {
        val invalid = Actions.NodeDiagnostic(3, "vless", "invalid", "UUID 格式无效", "")
        val unsupported = Actions.NodeDiagnostic(4, "ssr", "unsupported_protocol", "暂不支持", "")
        val info = Actions.NodeDiagnostic(1, "ss", "info_line", "订阅信息", "")
        val structural = Actions.structuralDiagnostics(listOf(invalid, unsupported, info))
        assertEquals(listOf(invalid), structural)
    }

    @Test
    fun `partial subscription reports skipped count`() {
        val result = Actions.ImportResult(
            nodes = 2,
            rules = 0,
            warnings = emptyList(),
            finalPolicy = null,
            routing = false,
            skipped = 3,
        )
        assertEquals("订阅已刷新：可用 2 个，跳过 3 个", Actions.subscriptionRefreshMessage(result))
    }

    @Test
    fun auto_suffix_copies_collapse_to_one_node() {
        val base = NodeInfo(
            name = "日本JP-HY2",
            type = "hysteria2",
            server = "jp.example.com",
            port = 443,
            password = "pw",
            source = "47.112.97.173",
        )
        val copy = base.copy(name = "日本JP-HY2 (2)")
        val third = base.copy(name = "日本JP-HY2 (3)")
        val other = base.copy(name = "日本JP-A", server = "jp2.example.com")
        val kept = Actions.dropSidDuplicates(listOf(base, copy, third, other))
        assertEquals(listOf("日本JP-HY2", "日本JP-A"), kept.map { it.name })
    }

    @Test
    fun strict_utf8_decode_rejects_damaged_rule_files() {
        // 本地规则文件替换走 SAF 时必须和 URL 下载一样严格：坏字节不能被
        // 替换成 U+FFFD 后混过预检，最后内核只装入 0 条。
        val bad = byteArrayOf(0xC3.toByte(), 0x28)
        val failed = runCatching { Actions.decodeUtf8(bad, strict = true) }.isFailure
        assertTrue(failed)
        assertEquals("正常", Actions.decodeUtf8("正常".toByteArray(), strict = true))
    }

    @Test
    fun refreshed_nodes_replace_same_sid_instead_of_stacking() {
        val old = NodeInfo(
            name = "香港-优化",
            type = "vmess",
            server = "hk.example.com",
            port = 443,
            uuid = "u",
            source = "47.112.97.173",
        )
        val oldCopy = old.copy(name = "香港-优化 (2)")
        val fresh = old.copy(name = "香港-优化", nodeId = "")
        val merged = Actions.assembledNodes(listOf(old, oldCopy), listOf(fresh))
        assertEquals(1, merged.size)
        assertEquals("香港-优化", merged.single().name)
    }
}
