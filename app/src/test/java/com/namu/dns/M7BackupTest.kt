package com.namu.dns

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.InputStream

class M7BackupTest {
    private fun sampleConfig() = AppConfig(
        mode = "rule",
        selected = "hk",
        nodes = listOf(NodeInfo("hk", "ss", "1.2.3.4", 8388)),
        rules = listOf(RuleItem("DOMAIN", "ads.example", "reject")),
    )

    private fun backup(
        schema: Int = M7Backup.SCHEMA,
        app: JSONObject = sampleConfig().toJson(),
        files: Map<String, String> = mapOf(
            "default.conf" to com.namu.dns.core.config.ConfigFile.fromAppConfig(sampleConfig()).toJson(),
        ),
        moduleFiles: Map<String, String> = emptyMap(),
        scriptFiles: Map<String, String> = emptyMap(),
        ruleSetFiles: Map<String, String> = emptyMap(),
        presets: String? = null,
        activePresetId: String? = null,
        includeActivePreset: Boolean = false,
    ): String = JSONObject().apply {
        put("schema", schema)
        put("appVersion", "2.3.7")
        put("app", app)
        put("activeConfig", "default.conf")
        put("configVersion", 3)
        put("configFiles", JSONObject().apply { files.forEach { (k, v) -> put(k, v) } })
        put("moduleFiles", JSONObject().apply { moduleFiles.forEach { (k, v) -> put(k, v) } })
        put("scriptFiles", JSONObject().apply { scriptFiles.forEach { (k, v) -> put(k, v) } })
        put("ruleSetFiles", JSONObject().apply { ruleSetFiles.forEach { (k, v) -> put(k, v) } })
        presets?.let { put("presets", JSONArray(it)) }
        if (includeActivePreset) put("activePresetId", activePresetId ?: JSONObject.NULL)
    }.toString()

    @Test
    fun `only even module publish tokens are stable`() {
        assertTrue(ConfigStore.isStableModulePublishToken(0L))
        assertFalse(ConfigStore.isStableModulePublishToken(1L))
        assertTrue(ConfigStore.isStableModulePublishToken(2L))
        assertFalse(ConfigStore.isStableModulePublishToken(7L))
    }

    @Test
    fun `inspect parses app and config files without writing`() {
        val info = M7Backup.inspect(backup())
        assertEquals("2.3.7", info.appVersion)
        assertEquals("default.conf", info.activeConfig)
        assertEquals(1, info.files.size)
        assertEquals(1, info.config.nodes.size)
        assertEquals("hk", info.config.nodes.first().name)
    }

    @Test
    fun `inspect keeps local module bodies and dependencies`() {
        val info = M7Backup.inspect(
            backup(
                moduleFiles = mapOf("module_abc123.sgmodule" to "[Rule]\nDOMAIN,ads.example,REJECT"),
                scriptFiles = mapOf("script_0123456789abcdef0123456789abcdef.js" to "console.log(1)"),
                ruleSetFiles = mapOf("ruleset_0123456789abcdef.txt" to "DOMAIN,ads.example"),
            ),
        )
        assertEquals(1, info.moduleFiles.size)
        assertEquals(1, info.scriptFiles.size)
        assertEquals(1, info.ruleSetFiles.size)
        assertTrue(info.moduleFiles["module_abc123.sgmodule"]!!.contains("ads.example"))
    }

    @Test
    fun `inspect rejects unsafe asset file names`() {
        try {
            M7Backup.inspect(backup(moduleFiles = mapOf("module_../evil.sgmodule" to "x")))
            fail("路径穿越文件名应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("非法文件名"))
        }
        try {
            M7Backup.inspect(backup(scriptFiles = mapOf("script_ABCDEF.js" to "x")))
            fail("非法脚本文件名应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("非法文件名"))
        }
    }

    @Test
    fun `inspect rejects wrong schema`() {
        try {
            M7Backup.inspect(backup(schema = 2))
            fail("schema 2 应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("schema=2"))
        }
    }

    @Test
    fun `inspect rejects broken config json before any write`() {
        try {
            M7Backup.inspect(backup(files = mapOf("broken.conf" to "{not json")))
            fail("坏 JSON 应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("broken.conf"))
        }
    }

    @Test
    fun `old backup without presets field keeps local presets on restore`() {
        val info = M7Backup.inspect(backup())
        assertFalse(info.presetsPresent)
    }

    @Test
    fun `new backup with empty presets array is explicit and clears presets`() {
        val info = M7Backup.inspect(backup(presets = "[]"))
        assertTrue(info.presetsPresent)
        assertTrue(info.presets.isEmpty())
    }

    @Test
    fun `presets wrong type is rejected before restore`() {
        try {
            M7Backup.inspect(JSONObject(backup()).put("presets", JSONObject()).toString())
            fail("presets 类型错误应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("presets 格式错误"))
        }
    }

    @Test
    fun `module body hash and optional script store round trip`() {
        val body = "[Rule]\nDOMAIN,ads.example,REJECT"
        val hash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(body.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        val raw = JSONObject(backup(moduleFiles = mapOf("module_abc123.sgmodule" to body))).apply {
            put("moduleBodyHashes", JSONObject().put("module_abc123.sgmodule", hash))
            put("scriptStore", """{"k":"v"}""")
        }.toString()
        val info = M7Backup.inspect(raw)
        assertEquals(hash, info.moduleBodyHashes["module_abc123.sgmodule"])
        assertEquals("""{"k":"v"}""", info.scriptStore)
    }

    @Test
    fun `active preset id round trips and old backups stay compatible`() {
        val preset = PresetStore.Preset("p2", "换机方案", 1L, emptyList())
        val presets = JSONArray().put(preset.toJson()).toString()
        val info = M7Backup.inspect(
            backup(presets = presets, activePresetId = "p2", includeActivePreset = true),
        )
        assertTrue(info.activePresetIdPresent)
        assertEquals("p2", info.activePresetId)
        assertEquals("p2", info.presets.single().id)

        val nullActive = M7Backup.inspect(
            backup(presets = presets, activePresetId = null, includeActivePreset = true),
        )
        assertTrue(nullActive.activePresetIdPresent)
        assertEquals(null, nullActive.activePresetId)

        val old = M7Backup.inspect(backup(presets = presets))
        assertFalse(old.activePresetIdPresent)
    }

    @Test
    fun `backup read stops as soon as the shared limit is exceeded`() {
        val oversized = object : InputStream() {
            var left = 32 * 1024 * 1024 + 1
            override fun read(): Int = if (left-- > 0) 'a'.code else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (left <= 0) return -1
                val n = minOf(len, left)
                java.util.Arrays.fill(b, off, off + n, 'a'.code.toByte())
                left -= n
                return n
            }
        }
        try {
            M7Backup.read(oversized)
            fail("超过 32 MiB 的备份流应被拒绝")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("32 MiB"))
        }
    }
}
