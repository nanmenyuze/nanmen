package com.namu.dns

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApplyCoordinatorTest {
    @After
    fun clearAppliedState() {
        ApplyCoordinator.onServiceStopped()
    }

    @Test
    fun staleResultsLeaveLatestRequestPending() {
        ApplyCoordinator.registerRequest(true, "第一份设置")
        val first = ApplyCoordinator.currentRevision()
        ApplyCoordinator.registerRequest(true, "第二份设置")
        val latest = ApplyCoordinator.currentRevision()

        assertFalse(ApplyCoordinator.onServiceResult(first, false, "第一份失败", null))
        assertTrue(ApplyCoordinator.applying)
        assertFalse(ApplyCoordinator.onServiceResult(first, true, "第一份成功", """{"app":"first"}"""))
        assertEquals("""{"app":"first"}""", ApplyCoordinator.lastAppliedJson)
        assertTrue(ApplyCoordinator.applying)

        assertTrue(ApplyCoordinator.onServiceResult(latest, false, "第二份失败", null))
        assertFalse(ApplyCoordinator.applying)
        assertEquals("第二份失败", ApplyCoordinator.lastResult?.message)
        assertEquals("""{"app":"first"}""", ApplyCoordinator.lastAppliedJson)
    }

    @Test
    fun rollbackFailureStillPublishesActuallyStartedSnapshot() {
        ApplyCoordinator.registerRequest(true, "切换到新配置")
        val revision = ApplyCoordinator.currentRevision()

        assertTrue(
            ApplyCoordinator.onServiceResult(
                revision,
                false,
                "新配置启动失败，已回退到上次成功配置",
                """{"app":"rollback"}""",
                appliedSnapshot = true,
            ),
        )
        assertEquals("""{"app":"rollback"}""", ApplyCoordinator.lastAppliedJson)
        assertFalse(ApplyCoordinator.lastResult?.ok ?: true)
    }
    @Test
    fun kernelCountsBindOnlyToAppliedRuleSetVersion() {
        ApplyCoordinator.registerRequest(true, "应用规则集")
        val revision = ApplyCoordinator.currentRevision()
        val applied = """{"applied_rule_sets":[{"id":"m1","url":"https://x/a","updated_at":42}]}"""
        ApplyCoordinator.onServiceResult(revision, true, "应用成功", applied)
        val src = RuleSource(id = "m1", url = "https://x/a", updatedAt = 42L)
        assertTrue(ApplyCoordinator.appliedRuleSetBinding(src))
        assertFalse(ApplyCoordinator.appliedRuleSetBinding(src.copy(updatedAt = 43L)))
        assertFalse(ApplyCoordinator.appliedRuleSetBinding(src.copy(url = "https://x/b")))
        assertFalse(ApplyCoordinator.appliedRuleSetBinding(src.copy(id = "m2")))
    }

}
