package com.namu.dns.core.repository

import com.namu.dns.AppConfig
import com.namu.dns.NodeInfo
import com.namu.dns.ProxyGroup
import com.namu.dns.RuleItem
import com.namu.dns.core.config.ConfigFile
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class GlobalNodeStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun store() = GlobalNodeStore(File(tmp.root, "nodes"))

    private fun node(name: String, secret: String = name) = NodeInfo(
        name = name,
        type = "trojan",
        server = "$name.example.com",
        port = 443,
        password = secret,
    )

    @Test
    fun `restart restores global nodes when config has no node fields`() {
        val store = store()
        val initial = store.initialize(AppConfig(nodes = listOf(node("A")), selected = "A"))
        val id = initial.selectionIds[NodeIdentity.DEFAULT_GROUP]!!
        assertTrue(id.isNotBlank())
        val root = JSONObject(ConfigFile.fromAppConfig(initial).toJson())
        assertFalse(root.has("nodes"))
        assertFalse(root.has("selected"))
        assertFalse(root.has("groupSelections"))

        val restarted = store().initialize(AppConfig())
        assertEquals(listOf("A"), restarted.nodes.map { it.name })
        assertEquals(id, restarted.selectionIds[NodeIdentity.DEFAULT_GROUP])
    }

    @Test
    fun `rename and subscription reorder keep permanent selection`() {
        val store = store()
        val initial = store.initialize(AppConfig(nodes = listOf(node("A"), node("B")), selected = "B"))
        val selectedId = initial.selectionIds[NodeIdentity.DEFAULT_GROUP]!!
        val refreshed = listOf(
            initial.nodes[1].copy(name = "B-renamed", nodeId = "", sid = ""),
            initial.nodes[0].copy(name = "A-renamed", nodeId = "", sid = ""),
        )
        val updated = store.synchronize(initial.copy(nodes = refreshed, selected = "B"))
        assertEquals("B-renamed", updated.selected)
        assertEquals(selectedId, updated.selectionIds[NodeIdentity.DEFAULT_GROUP])
    }

    @Test
    fun `deleting selected node falls back without rewriting config`() {
        val store = store()
        val initial = store.initialize(AppConfig(nodes = listOf(node("A"), node("B")), selected = "B"))
        val updated = store.synchronize(initial.copy(nodes = listOf(initial.nodes[0]), selected = "B"))
        assertEquals("A", updated.selected)
        assertEquals(updated.nodes[0].nodeId, updated.selectionIds[NodeIdentity.DEFAULT_GROUP])
        val text = ConfigFile.fromAppConfig(initial).toJson()
        assertEquals(text, ConfigFile.fromAppConfig(updated).toJson())
    }

    @Test
    fun `nodes and routing config commit and restore together`() {
        val store = store()
        val initial = store.initialize(AppConfig(nodes = listOf(node("A")), selected = "A"))
        val routing = listOf(RuleItem("DOMAIN-SUFFIX", "example.com", "block", "订阅"))
        val nextNodes = listOf(initial.nodes.single(), node("B"))
        val committed = store.synchronize(
            initial.copy(nodes = nextNodes, selected = "B", rules = routing),
            "main.conf",
        )
        assertTrue(File(tmp.root, "nodes/nodes.json").readText().contains("\"config\""))
        // 删除兼容镜像，模拟选择文件写失败/滞后；重启仍从同一次 nodes.json 恢复。
        File(tmp.root, "nodes/selection.json").delete()
        val restarted = store().initialize(AppConfig(), "main.conf")
        assertEquals(listOf("A", "B"), restarted.nodes.map { it.name })
        assertEquals("B", restarted.selected)
        assertEquals(routing, restarted.rules)
        assertEquals(committed.selectionIds, restarted.selectionIds)

        // 活动方案不同则不能把另一个方案的策略快照套上来；节点库仍全局恢复。
        val other = store().initialize(AppConfig(rules = emptyList()), "other.conf")
        assertTrue(other.rules.isEmpty())
        assertEquals(listOf("A", "B"), other.nodes.map { it.name })
    }

    @Test
    fun `duplicate sid never inherits old identity and shows notice`() {
        val store = store()
        val initial = store.initialize(AppConfig(nodes = listOf(node("A")), selected = "A"))
        val oldId = initial.nodes.single().nodeId
        val refreshed = listOf("A-copy-1", "A-copy-2").map { name ->
            initial.nodes.single().copy(name = name, nodeId = "", sid = "")
        }
        val updated = store.synchronize(initial.copy(nodes = refreshed, selected = "A"))
        assertFalse(updated.nodes.any { it.nodeId == oldId })
        assertTrue(updated.identityWarnings.any { it.contains("重复 SID") })
        assertEquals(updated.nodes.first().nodeId, updated.selectionIds[NodeIdentity.DEFAULT_GROUP])
    }

    @Test
    fun `subgroup selection is kept as group reference across restart`() {
        val store = store()
        val child = ProxyGroup(name = "子组", type = "select", members = listOf("A"))
        val parent = ProxyGroup(name = "父组", type = "select", members = listOf("子组", "B"))
        val cfg = AppConfig(
            nodes = listOf(node("A"), node("B")),
            selected = "A",
            proxyGroups = listOf(child, parent),
            groupSelections = mapOf("父组" to "子组"),
        )
        val initial = store.initialize(cfg)
        assertEquals("子组", initial.groupSelections["父组"])
        assertEquals("子组", initial.selectionIds["父组"])

        // 选择槽存的是组名，不是 nodeId；重启加载不能把它当坏数据丢掉。
        val restarted = store().initialize(cfg)
        assertEquals("子组", restarted.groupSelections["父组"])
        assertEquals("子组", restarted.selectionIds["父组"])
    }

    @Test
    fun `member change repairs stale group selection before kernel sees it`() {
        val store = store()
        val group = ProxyGroup(name = "自动", type = "fallback", members = listOf("A", "B"))
        val cfg = AppConfig(
            nodes = listOf(node("A"), node("B")),
            selected = "A",
            proxyGroups = listOf(group),
            groupSelections = mapOf("自动" to "A"),
        )
        val initial = store.initialize(cfg)
        val selectedA = initial.selectionIds["自动"]!!
        val narrowed = group.copy(members = listOf("B"))
        val updated = store.synchronize(
            initial.copy(proxyGroups = listOf(narrowed), groupSelections = mapOf("自动" to "A")),
        )
        // A 仍在全局库，但已不属于这个同名组，不能继续沿用。
        assertFalse(updated.selectionIds["自动"] == selectedA)
        assertEquals("B", updated.groupSelections["自动"])
        assertEquals(updated.nodes.first { it.name == "B" }.nodeId, updated.selectionIds["自动"])
    }

    @Test
    fun `same name group from another profile falls back to its own members`() {
        val store = store()
        val group = ProxyGroup(name = "自动", type = "fallback", members = listOf("A"))
        val cfg = AppConfig(
            nodes = listOf(node("A"), node("B")),
            selected = "A",
            proxyGroups = listOf(group),
            groupSelections = mapOf("自动" to "A"),
        )
        val initial = store.initialize(cfg)
        val selectedA = initial.selectionIds["自动"]!!
        val otherProfile = group.copy(members = listOf("B"))
        val switched = store.synchronize(
            initial.copy(
                proxyGroups = listOf(otherProfile),
                groupSelections = mapOf("自动" to "A"),
            ),
        )
        assertFalse(switched.selectionIds["自动"] == selectedA)
        assertEquals("B", switched.groupSelections["自动"])
    }

    @Test
    fun `mirror write failure never aborts cold start with a complete library`() {
        val dir = File(tmp.root, "nodes").apply { mkdirs() }
        val root = JSONObject()
            .put("version", 1)
            .put("nodes", org.json.JSONArray().put(node("A").toJson()))
        File(dir, "nodes.json").writeText(root.toString())
        // 让兼容镜像的临时文件无法写入，模拟镜像修复失败。
        File(dir, "nodes.json.tmp").mkdirs()

        val restarted = store().initialize(AppConfig())
        assertEquals(listOf("A"), restarted.nodes.map { it.name })
    }
}
