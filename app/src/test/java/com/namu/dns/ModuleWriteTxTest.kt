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
}
