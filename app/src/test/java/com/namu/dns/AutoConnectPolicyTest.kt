package com.namu.dns

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 自动连接与手动启动共用零节点判定，不能只允许 FINAL=DIRECT。 */
class AutoConnectPolicyTest {
    @Test
    fun zero_node_rule_mode_can_run_even_when_final_blocks() {
        val cfg = AppConfig(
            mode = "rule",
            nodes = emptyList(),
            blockWhenNoNode = true,
            finalPolicy = "block",
        )
        assertTrue("规则模式下列表外的流量可拦截，但指定直连流量仍可收发", cfg.canRunWithoutNodes())
    }

    @Test
    fun zero_node_global_mode_depends_on_direct_fallback() {
        val block = AppConfig(
            mode = "global",
            nodes = emptyList(),
            blockWhenNoNode = true,
            finalPolicy = "proxy",
        )
        assertFalse("全局模式且无节点回落直连时必须拒绝", block.canRunWithoutNodes())
        assertTrue("允许无节点回落直连时，零节点仍可运行", block.copy(blockWhenNoNode = false).canRunWithoutNodes())
    }

    @Test
    fun zero_node_dns_and_filter_modes_are_allowed() {
        assertTrue(AppConfig(mode = "dns_only", nodes = emptyList(), blockWhenNoNode = true).canRunWithoutNodes())
        assertTrue(AppConfig(mode = "filter_only", nodes = emptyList(), blockWhenNoNode = true).canRunWithoutNodes())
    }
}
