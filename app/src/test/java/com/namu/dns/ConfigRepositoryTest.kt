package com.namu.dns

import com.namu.dns.core.config.ConfigFile
import com.namu.dns.core.config.ConfigPlugin
import com.namu.dns.core.repository.ConfigEntry
import com.namu.dns.core.repository.ConfigFileGateway
import com.namu.dns.core.repository.DefaultConfigRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigRepositoryTest {
    private class FakeGateway : ConfigFileGateway {
        val files = linkedMapOf<String, String>()

        override fun ensureDefault(cfg: AppConfig) {
            files.putIfAbsent(ConfigFileStore.DEFAULT_NAME, ConfigFile.fromAppConfig(cfg).toJson())
        }

        override fun list(active: String): List<ConfigEntry> = files.keys.map {
            ConfigEntry(it, 1L, 1L, it == active, it == ConfigFileStore.DEFAULT_NAME)
        }

        override fun load(name: String, current: AppConfig): AppConfig? =
            files[name]?.let { ConfigFile.fromJson(it).toAppConfig(current) }

        override fun save(name: String, cfg: AppConfig): Boolean {
            files[name] = ConfigFile.fromAppConfig(cfg).toJson()
            return true
        }

        override fun exists(name: String): Boolean = files.containsKey(name)

        override fun delete(name: String): Boolean {
            if (name == ConfigFileStore.DEFAULT_NAME) return false
            return files.remove(name) != null
        }
    }

    private fun repository(
        settings: FakeSettingsRepository,
        gateway: FakeGateway,
        onApplied: (AppConfig) -> Unit = {},
        onAssetsImported: (List<ConfigPlugin>, List<RuleSource>) -> Boolean = { plugins, sets ->
            plugins.isEmpty() && sets.isEmpty()
        },
    ) = DefaultConfigRepository(settings, gateway, onApplied = onApplied, onAssetsImported = onAssetsImported)

    @Test
    fun `saveCurrent rejects invalid config without touching disk`() {
        val settings = FakeSettingsRepository(AppConfig(dnsUpstream = "system"))
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val before = gateway.files.getValue(ConfigFileStore.DEFAULT_NAME)
        var applied = 0
        val repo = repository(settings, gateway, onApplied = { applied++ })

        assertNull(repo.saveCurrent { it.copy(dnsUpstream = "not a valid upstream") })
        assertEquals(before, gateway.files[ConfigFileStore.DEFAULT_NAME])
        assertEquals(0, applied)
    }

    @Test
    fun `saveCurrent applies once and keeps node selections out of the file`() {
        val node = NodeInfo("n", "ss", "1.2.3.4", 8388, nodeId = "permanent-id")
        val settings = FakeSettingsRepository(
            AppConfig(nodes = listOf(node), selected = "n", selectionIds = mapOf("PROXY" to "permanent-id")),
        )
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        var applied = 0
        val repo = repository(settings, gateway, onApplied = { applied++ })

        assertEquals("global", repo.saveCurrent { it.copy(mode = "global") }?.mode)
        assertEquals(1, applied)
        val text = gateway.files.getValue(ConfigFileStore.DEFAULT_NAME)
        assertFalse(text.contains("\"nodes\""))
        assertFalse(text.contains("\"selected\""))
        assertFalse(text.contains("groupSelections"))
        assertEquals(mapOf("PROXY" to "permanent-id"), settings.current().selectionIds)
        assertEquals(listOf(node), settings.current().nodes)
    }

    @Test
    fun `importIntoCurrent applies without creating a second profile`() {
        val node = NodeInfo("n", "ss", "1.2.3.4", 8388, nodeId = "permanent-id")
        val settings = FakeSettingsRepository(
            AppConfig(
                mode = "rule",
                nodes = listOf(node),
                selected = "n",
                groupSelections = mapOf("G" to "n"),
                proxyGroups = listOf(ProxyGroup("G", members = listOf("n"))),
                selectionIds = mapOf("PROXY" to "permanent-id", "G" to "permanent-id"),
            ),
        )
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val repository = repository(settings, gateway)
        val imported = ConfigFile.fromAppConfig(AppConfig(mode = "global", customAds = listOf("ad.example"))).toJson()

        assertTrue(repository.importIntoCurrent(imported, null))
        assertEquals(setOf(ConfigFileStore.DEFAULT_NAME), gateway.files.keys)
        assertEquals(ConfigFileStore.DEFAULT_NAME, repository.activeName())
        assertEquals("global", settings.current().mode)
        assertEquals(listOf(node), settings.current().nodes)
        assertEquals(mapOf("G" to "n"), settings.current().groupSelections)
        assertEquals(mapOf("PROXY" to "permanent-id", "G" to "permanent-id"), settings.current().selectionIds)
        assertFalse(gateway.files.getValue(ConfigFileStore.DEFAULT_NAME).contains("groupSelections"))
    }

    @Test
    fun `asset registration failure rolls config text and memory back`() {
        val settings = FakeSettingsRepository(AppConfig(mode = "rule"))
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val before = gateway.files.getValue(ConfigFileStore.DEFAULT_NAME)
        var accept = false
        var registered = emptyList<ConfigPlugin>()
        var registeredSets = emptyList<RuleSource>()
        val repository = repository(settings, gateway, onAssetsImported = { plugins, sets ->
            registered = plugins
            registeredSets = sets
            accept
        })
        val text = """
            [General]
            dns-server = system
            [Rule]
            FINAL,DIRECT
            [Plugin]
            https://example.test/first.lpx, enabled=false
            [Remote Rule]
            https://example.test/direct.list, policy=DIRECT, tag=LAN, enabled=false
        """.trimIndent()

        assertFalse(repository.importIntoCurrent(text, null))
        assertEquals(before, gateway.files.getValue(ConfigFileStore.DEFAULT_NAME))
        assertEquals("rule", settings.current().mode)
        assertEquals(listOf(ConfigPlugin("https://example.test/first.lpx", "", false)), registered)
        assertEquals("LAN", registeredSets.single().name)

        accept = true
        assertTrue(repository.importIntoCurrent(text, null))
        assertEquals("rule", repository.current().mode)
        assertEquals("direct", repository.current().finalPolicy)
        assertTrue(repository.current().nodes.isEmpty())
        assertEquals(registeredSets, repository.current().ruleSources)
    }

    @Test
    fun `remote import records parser format for background refresh`() {
        val node = NodeInfo("n1", "ss", "1.2.3.4", 8388, nodeId = "n1-id")
        val settings = FakeSettingsRepository(
            AppConfig(mode = "rule", nodes = listOf(node), selected = "n1"),
        )
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val repository = repository(settings, gateway)
        val clash = """
            mode: rule
            proxies:
              - name: n1
                type: ss
            proxy-groups:
              - name: G
                type: select
                proxies:
                  - n1
            rules:
              - MATCH,DIRECT
        """.trimIndent()

        val ok = repository.importIntoCurrent(clash, "https://example.test/config.yaml")
        assertTrue(ok)
        assertEquals("CLASH", settings.current().remoteConfigFormat)
        assertEquals("https://example.test/config.yaml", settings.current().remoteConfigUrl)
    }

    @Test
    fun `same name different endpoint gets unique name and references are rewritten`() {
        val old = NodeInfo("node", "ss", "1.1.1.1", 8388, nodeId = "old-id")
        val settings = FakeSettingsRepository(
            AppConfig(mode = "rule", nodes = listOf(old), selected = "node"),
        )
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val repository = repository(settings, gateway)
        val loon = """
            [Proxy]
            node = ss, 2.2.2.2, 8388, aes-128-gcm, pass
            [Proxy Group]
            G = select, node
            [Rule]
            FINAL,node
        """.trimIndent()

        assertTrue(repository.importIntoCurrent(loon, null))
        val current = settings.current()
        assertEquals(listOf("node", "node (2)"), current.nodes.map { it.name })
        assertEquals("2.2.2.2", current.nodes.last().server)
        assertEquals(listOf("node (2)"), current.proxyGroups.single().members)
        assertEquals("node:node (2)", current.finalPolicy)
    }

    @Test
    fun `import rejects unparsable text and keeps current config`() {
        val settings = FakeSettingsRepository(AppConfig(mode = "rule", customAds = listOf("keep.example")))
        val gateway = FakeGateway().apply { ensureDefault(settings.current()) }
        val repository = repository(settings, gateway)

        assertFalse(repository.importIntoCurrent("{ not json", null))
        assertEquals(listOf("keep.example"), settings.current().customAds)
    }
}
