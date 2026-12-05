package com.namu.dns

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleWriteTxTest {
    private fun tempDir(): File = Files.createTempDirectory("module-tx").toFile()

    @Test
    fun commit_then_rollback_restores_old_file() {
        val dir = tempDir()
        try {
            val target = File(dir, "mod.txt").apply { writeText("old") }
            Actions.ModuleWriteTx().use { tx ->
                tx.stage(target, "new")
                assertEquals("old", target.readText())
                assertTrue(tx.commit())
                assertEquals("new", target.readText())
                tx.rollback()
                assertEquals("old", target.readText())
                tx.seal()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun close_after_commit_without_seal_rolls_back_instead_of_leaving_new_body() {
        val dir = tempDir()
        try {
            val target = File(dir, "mod.txt").apply { writeText("old") }
            Actions.ModuleWriteTx().use { tx ->
                tx.stage(target, "new")
                assertTrue(tx.commit())
                assertEquals("new", target.readText())
                // 模拟提交后、清单/聚合发布前被取消：use 的 close 必须还原。
            }
            assertEquals("old", target.readText())
            assertTrue(
                "回滚后不能留下备份/暂存文件",
                dir.listFiles().orEmpty().none {
                    it.name.contains(".bak-") || it.name.contains(".pending")
                },
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun two_transactions_on_same_target_roll_back_in_reverse_order() {
        val dir = tempDir()
        try {
            val target = File(dir, "shared.txt").apply { writeText("old") }
            val first = Actions.ModuleWriteTx()
            val second = Actions.ModuleWriteTx()
            try {
                first.stage(target, "first")
                assertTrue(first.commit())
                second.stage(target, "second")
                assertTrue(second.commit())
                assertEquals("second", target.readText())
                // 第二个事务先回滚，必须回到第一个事务写入的内容；
                // 再回滚第一个事务，才回到同步前的 old。
                assertTrue(second.rollback())
                assertEquals("first", target.readText())
                assertTrue(first.rollback())
                assertEquals("old", target.readText())
            } finally {
                first.close()
                second.close()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun close_without_commit_leaves_target_and_removes_staging() {
        val dir = tempDir()
        try {
            val target = File(dir, "mod.txt")
            Actions.ModuleWriteTx().use { tx ->
                tx.stage(target, "new")
                assertFalse(target.exists())
            }
            assertFalse("取消后不能留下正式文件", target.exists())
            assertTrue(
                "取消后必须清掉暂存文件",
                dir.listFiles().orEmpty().none { it.name.contains(".pending") },
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun commit_replaces_multiple_files_together() {
        val dir = tempDir()
        try {
            val module = File(dir, "mod.txt").apply { writeText("old-module") }
            val script = File(dir, "script.js").apply { writeText("old-script") }
            Actions.ModuleWriteTx().use { tx ->
                tx.stage(module, "new-module")
                tx.stage(script, "new-script")
                assertTrue(tx.commit())
                assertEquals("new-module", module.readText())
                assertEquals("new-script", script.readText())
                tx.seal()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun only_new_missing_rule_sets_block_module_update() {
        val dir = tempDir()
        try {
            val module = java.io.File(dir, "mod.sgmodule").apply {
                writeText(
                    """
                    #!name=old
                    [Rule]
                    RULE-SET,https://old.example/rules.list,REJECT
                    """.trimIndent(),
                )
            }
            assertTrue(
                "旧规则集缺失不能误伤本次更新",
                Actions.missingNewRuleSets(module, listOf("https://old.example/rules.list")).isEmpty(),
            )
            assertEquals(
                listOf("https://new.example/rules.list"),
                Actions.missingNewRuleSets(module, listOf("https://new.example/rules.list")),
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}
