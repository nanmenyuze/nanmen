package com.namu.dns

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.fail
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * 回滚快照必须绑定规则内容：上一版 JSON 只存路径时，规则文件被新版覆盖，
 * 重放旧 JSON 实际加载的是新规则（回滚看着成功、跑的是错规则）。
 */
class RollbackSnapshotTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun nativeJson(rule: File): String = JSONObject().apply {
        put("ads_files", JSONArray().put(rule.absolutePath))
        put("ads_file_labels", JSONObject().put(rule.absolutePath, "本地拦截"))
        put("cn_domains_file", File(tmp.root, "cn_domains.txt").absolutePath)
    }.toString()

    @Test
    fun frozenJsonKeepsOldRuleContentAfterFileOverwritten() {
        val live = File(tmp.root, "rules").apply { mkdirs() }.resolve("ads.rules")
        live.writeText("example.com\n")
        val frozenJson = ConfigStore.freezeRollbackRules(File(tmp.root, "rollback"), nativeJson(live))!!

        // 新版覆盖同一个规则文件路径
        live.writeText("newexample.com\n")

        val frozen = JSONObject(frozenJson).getJSONArray("ads_files").getString(0)
        assertFalse("快照不能仍指向会被覆盖的实时文件", frozen == live.absolutePath)
        assertEquals("example.com\n", File(frozen).readText())
        assertEquals(
            "本地拦截",
            JSONObject(frozenJson).getJSONObject("ads_file_labels").getString(frozen),
        )
    }

    /** 配置一个字节都没变时不再整份重写 active.json（一次启动要写两代约 1.9 MB×2）。 */
    @Test
    fun commitSkipsRewriteWhenConfigUnchanged() {
        val live = File(tmp.root, "ads.rules").apply { writeText("a.com\n") }
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val json = nativeJson(live)
        ConfigStore.commitRollback(dir, json)
        val active = File(dir, "active.json")
        val marker = 1_600_000_000_000L
        assertTrue(active.setLastModified(marker))

        ConfigStore.commitRollback(dir, json)
        assertEquals("内容一致时不应重写快照", marker, active.lastModified())

        // 内容真的变了仍然要落盘
        ConfigStore.commitRollback(dir, JSONObject(json).put("mtu", 1400).toString())
        assertTrue(active.lastModified() != marker)
    }

    @Test
    fun freezingTwiceReusesSnapshotWithSameContent() {
        val live = File(tmp.root, "ads.rules").apply { writeText("a.com\n") }
        val dir = File(tmp.root, "rollback")
        val first = ConfigStore.freezeRollbackRules(dir, nativeJson(live))!!
        val second = ConfigStore.freezeRollbackRules(dir, nativeJson(live))!!
        assertEquals(first, second)
        assertEquals(1, dir.listFiles { f -> f.name.endsWith(".rule") }?.size)
    }

    @Test
    fun commitKeepsFilesReferencedByActiveAndNewJson() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        // 造 60 份互不相同的快照文件（模拟长期使用）
        val files = (0 until 60).map { i ->
            File(dir, "old$i.rule").apply {
                writeText("rule-$i\n")
                setLastModified(1_000_000L + i)
            }
        }
        val oldest = files.first().absolutePath
        val activeJson = JSONObject().put("ads_files", JSONArray().put(oldest)).toString()
        ConfigStore.commitRollback(dir, activeJson)

        // 新配置引用最新一份；提交后 old0（当前生效）与新引用都必须还在
        val newest = files.last().absolutePath
        val nextJson = JSONObject().put("ads_files", JSONArray().put(newest)).toString()
        ConfigStore.commitRollback(dir, nextJson)
        assertTrue("当前生效的引用不能被清理", File(oldest).isFile)
        assertTrue("新配置的引用不能被清理", File(newest).isFile)
        assertTrue("无人引用的旧快照应被回收", files.size > dir.listFiles { f -> f.name.endsWith(".rule") }!!.size)
    }

    @Test
    fun loadedSnapshotRulesStillProtectFilesAfterMarkerRemoved() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val files = (0 until 60).map { i ->
            File(dir, "snap-$i.rule").apply {
                writeText("rule-$i")
                setLastModified(1_000_000L + i)
            }
        }
        val protected = files.first()
        val active = JSONObject().apply {
            put("nodes", JSONArray())
            put(
                "rules",
                JSONArray().put(
                    JSONObject().apply {
                        put("type", "RULE-SET")
                        put("value", protected.absolutePath)
                    },
                ),
            )
            put("_frozen_rule_sets", JSONArray().put(protected.absolutePath))
        }
        ConfigStore.commitRollback(dir, active.toString())
        // 冷启动读回会移除 `_frozen_rule_sets`；清理必须仍能从 rules[].value 找到引用。
        val loaded = ConfigStore.loadRollbackSnapshot(dir, "")!!
        ConfigStore.commitRollback(dir, loaded.toString())
        assertTrue("rules[] 仍引用的快照被清理了", protected.isFile)
    }

    @Test
    fun previousRulesSurviveFullSnapshotBudgetAndDuplicateCommit() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val previous = File(dir, "previous.rule").apply { writeText("previous") }
        ConfigStore.commitRollback(dir, nativeJson(previous))
        val current = (0 until 49).map { i ->
            File(dir, "current-$i.rule").apply { writeText("rule-$i") }
        }
        val currentJson = JSONObject().put("ads_files", JSONArray(current.map { it.absolutePath })).toString()
        ConfigStore.commitRollback(dir, currentJson)
        ConfigStore.commitRollback(dir, currentJson)
        assertTrue(previous.isFile)
        assertTrue(current.all { it.isFile })

        val next = File(dir, "next.rule").apply { writeText("next") }
        ConfigStore.commitRollback(dir, nativeJson(next))
        assertFalse(previous.exists())
        assertTrue(current.all { it.isFile })
        assertTrue(next.isFile)
    }

    @Test
    fun duplicateDetectionIgnoresKeyOrderButKeepsPreviousGeneration() {
        // 键序不同、语义相同不能算新一代：否则真正的上一代会被同名配置顶掉，
        // 更早一代的引用随之失去保护（prune 按引用名单清理）。
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val previous = File(dir, "prev.rule").apply { writeText("prev") }
        ConfigStore.commitRollback(dir, nativeJson(previous), "方案A")
        val current = File(dir, "cur.rule").apply { writeText("cur") }
        val a = JSONObject().apply {
            put("ads_files", JSONArray().put(current.absolutePath))
            put("mtu", 9000)
        }
        ConfigStore.commitRollback(dir, a.toString(), "方案A")
        // 同样的内容，键序换一下再提交一次
        val b = JSONObject().apply {
            put("mtu", 9000)
            put("ads_files", JSONArray().put(current.absolutePath))
        }
        ConfigStore.commitRollback(dir, b.toString(), "方案A")

        val active = JSONObject(File(dir, "active.json").readText())
        val keptPrevious = active.optJSONObject("_rollback_previous")
        assertTrue("键序变化被误判成新一代，上一代丢了", keptPrevious != null)
        val kept = keptPrevious!!.getJSONArray("ads_files").getString(0)
        assertEquals("上一代必须是真正的上一份配置", previous.absolutePath, kept)
    }

    @Test
    fun rollbackSnapshotRestoresOnlyForSameProfile() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val nodes = JSONArray().put(JSONObject().put("name", "节点"))
        val json = JSONObject().apply {
            put("nodes", nodes)
            put("mode", "rule")
        }.toString()
        ConfigStore.commitRollback(dir, json, "方案A")

        val same = ConfigStore.loadRollbackSnapshot(dir, "方案A")
        assertEquals("rule", same?.optString("mode"))
        assertFalse("内部标记不能带进内核配置", same!!.has("_profile") || same.has("_rollback_previous"))
        assertNull(
            "换方案后不能把别的方案的节点/规则当成上次成功配置",
            ConfigStore.loadRollbackSnapshot(dir, "方案B"),
        )
    }

    @Test
    fun rollbackSnapshotKeepsLastAppliedTunnelSpec() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        val json = JSONObject().apply {
            put("nodes", JSONArray().put(JSONObject().put("name", "节点")))
            put("mode", "rule")
            put("mtu", 1400)
        }.toString()
        val spec = TunnelSpec(mode = "rule", mtu = 1400, fullRoute = true, ipv6 = false)
        ConfigStore.commitRollback(dir, json, "方案A", spec)

        val loadedSpec = ConfigStore.loadRollbackTunnelSpec(dir, "方案A")
        assertEquals(spec, loadedSpec)
        val loadedJson = ConfigStore.loadRollbackSnapshot(dir, "方案A")!!
        assertFalse("TUN 规格是快照元数据，不能下发给内核配置", loadedJson.has("_tunnel_spec"))
        assertEquals("rule", loadedJson.optString("mode"))
    }

    @Test
    fun rollbackSnapshotWithoutNodesIsRejected() {
        val dir = File(tmp.root, "rollback").apply { mkdirs() }
        ConfigStore.commitRollback(dir, JSONObject().put("mode", "rule").toString(), "方案A")
        assertNull(ConfigStore.loadRollbackSnapshot(dir, "方案A"))
    }

    @Test
    fun missingRuleFileAbortsFreeze() {
        // 不能悄悄回退到原路径：后续订阅更新会改掉「回滚」实际加载的内容。
        val missing = File(tmp.root, "gone.rules")
        assertNull(ConfigStore.freezeRollbackRules(File(tmp.root, "rollback"), nativeJson(missing)))
    }

    @Test
    fun frozenRuleSetKeepsOriginalPackagesAndRebuildsCurrentUid() {
        val live = File(tmp.root, "cache.rules").apply { writeText("UID,10001,DIRECT\n") }
        File(tmp.root, "cache.rules.orig").writeText("PROCESS-NAME,com.example,DIRECT\n")
        val json = JSONObject().put(
            "rules",
            JSONArray().put(
                JSONObject().apply {
                    put("type", "RULE-SET")
                    put("value", live.absolutePath)
                },
            ),
        ).toString()
        val frozen = JSONObject(ConfigStore.freezeRollbackRules(File(tmp.root, "rollback"), json)!!)
        val snapshot = frozen.getJSONArray("rules").getJSONObject(0).getString("value")
        val source = File("$snapshot.src")
        assertTrue("冻结时必须保存带包名的原文", source.isFile)
        assertEquals("PROCESS-NAME,com.example,DIRECT\n", source.readText())

        val unresolved = ConfigStore.refreshFrozenRuleSets(frozen) { pkg ->
            if (pkg == "com.example") 20002 else null
        }
        assertEquals(0, unresolved)
        assertEquals("UID,20002,DIRECT\n", File(snapshot).readText())
    }

    @Test
    fun frozenRuleSetIsRestoredToFrozenBytesEvenAfterRollbackRewrite() {
        val live = File(tmp.root, "cache.rules").apply { writeText("UID,10001,DIRECT\n") }
        File(tmp.root, "cache.rules.orig").writeText("PROCESS-NAME,com.example,DIRECT\n")
        val json = JSONObject().put(
            "rules",
            JSONArray().put(
                JSONObject().apply {
                    put("type", "RULE-SET")
                    put("value", live.absolutePath)
                },
            ),
        ).toString()
        val dir = File(tmp.root, "rollback")
        val first = JSONObject(ConfigStore.freezeRollbackRules(dir, json)!!)
        val snapshot = first.getJSONArray("rules").getJSONObject(0).getString("value")
        // 回滚重放把快照目标改写成当前 UID，长度相同；再次冻结同一份配置时
        // 不能因为目标文件长度相同就复用它，否则「回滚」读到的不是本次快照。
        ConfigStore.refreshFrozenRuleSets(first) { 20002 }
        assertEquals("UID,20002,DIRECT\n", File(snapshot).readText())
        ConfigStore.freezeRollbackRules(dir, json)
        assertEquals("UID,10001,DIRECT\n", File(snapshot).readText())
    }
    @Test
    fun missingOriginalAbortsFrozenRuleSetInsteadOfReusingOldUid() {
        val snapshot = File(tmp.root, "rollback").apply { mkdirs() }.resolve("abc.rule")
        snapshot.writeText("PROCESS-NAME,com.example,DIRECT\n")
        val root = JSONObject().put(
            "rules",
            JSONArray().put(JSONObject().put("type", "RULE-SET").put("value", snapshot.absolutePath)),
        )
        try {
            ConfigStore.refreshFrozenRuleSets(root) { 20002 }
            fail("缺少原文时必须中止快照，不能继续用旧 UID")
        } catch (e: ConfigStore.RollbackRuleSetException) {
            assertTrue(e.message.orEmpty().contains("缺少原文"))
        }
    }

    @Test
    fun numericUidOnlySnapshotKeepsSemantics() {
        val snapshot = File(tmp.root, "rollback").apply { mkdirs() }.resolve("uid.rule")
        snapshot.writeText("UID,10001,DIRECT\n")
        val root = JSONObject().put(
            "rules",
            JSONArray().put(JSONObject().put("type", "RULE-SET").put("value", snapshot.absolutePath)),
        )
        assertEquals(0, ConfigStore.refreshFrozenRuleSets(root) { 20002 })
        assertEquals("UID,10001,DIRECT\n", snapshot.readText())
    }

}
