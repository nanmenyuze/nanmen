package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 切网滞回纯决策测试：
 * - 当前网络真正丢失 → 立即重建（真切换不能慢）；
 * - 当前仍可用但出现更优网络 → 先确认（验证位抖动不能触发整隧道重建）；
 * - 无变化 / 无可用网络 → 不动。
 */
class NamuVpnServiceSwitchTest {

    @Test
    fun noChangeKeepsCurrent() {
        assertEquals(
            NamuVpnService.NetSwitchDecision.NONE,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = false,
                pickedIsCurrent = true,
                currentUsable = true,
            ),
        )
    }

    @Test
    fun allNetworksLostWaitsForRecovery() {
        assertEquals(
            NamuVpnService.NetSwitchDecision.NONE,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = true,
                pickedIsCurrent = false,
                currentUsable = false,
            ),
        )
    }

    @Test
    fun currentLostRebuildsImmediately() {
        // onLost / 失去 INTERNET：真断网，必须立即切，不等确认窗口。
        assertEquals(
            NamuVpnService.NetSwitchDecision.REBUILD_NOW,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = false,
                pickedIsCurrent = false,
                currentUsable = false,
            ),
        )
    }

    @Test
    fun currentUsableButBetterAppearedConfirmsLater() {
        // Wi-Fi 验证位抖动场景：当前网络还能用，"更优"网络要先稳定一个窗口。
        assertEquals(
            NamuVpnService.NetSwitchDecision.CONFIRM_LATER,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = false,
                pickedIsCurrent = false,
                currentUsable = true,
            ),
        )
    }

    @Test
    fun confirmWindowIsSecondsNotMilliseconds() {
        // 窗口必须足够长以覆盖常见验证抖动（秒级），又不能长到真断网恢复不可感。
        assertEquals(5000L, NamuVpnService.NETWORK_SWITCH_CONFIRM_MS)
        assertEquals(3000L, NamuVpnService.REBUILD_RETRY_DELAY_MS)
    }

    @Test
    fun tunnelSpecTracksMtuRouteAndMode() {
        val base = AppConfig(mode = "dns_only", dnsOnlyFullRoute = false, mtu = 1500)
        assertEquals(TunnelSpec("dns_only", 1500, fullRoute = false), tunnelSpec(base))
        // 连接中只改 MTU 也必须重建：setMtu 只在 establish 时生效。
        assertNotEquals(tunnelSpec(base), tunnelSpec(base.copy(mtu = 9000)))
        // DNS-only 全量接管会加默认路由，同样不是热重载能改的。
        assertNotEquals(tunnelSpec(base), tunnelSpec(base.copy(dnsOnlyFullRoute = true)))
        assertNotEquals(tunnelSpec(base), tunnelSpec(base.copy(mode = "global")))
        // establish 回退 1500 时，已应用状态必须记录实际值，不能记配置里的 9000。
        assertEquals(1500, tunnelSpec(base.copy(mtu = 9000), appliedMtu = 1500).mtu)
    }
    @Test
    fun mitmTemporarilyEnablesConnectionRoutingWithoutChangingDirectMode() {
        // 3.0.18：MITM 总开关设备级（全局 scope），不再随配置方案。
        val saved = GlobalRuleStore.state
        try {
            val light = AppConfig(mode = "dns_only", dnsOnlyFullRoute = false, mtu = 1500)
            GlobalRuleStore.state = saved.copy(scope = saved.scope.copy(enabled = true))
            assertEquals(TunnelSpec("dns_only", 1500, fullRoute = true), tunnelSpec(light))
            assertEquals(false, light.dnsOnlyFullRoute)
            GlobalRuleStore.state = saved.copy(scope = saved.scope.copy(enabled = false))
            assertEquals(false, tunnelSpec(light).fullRoute)
            assertEquals(true, tunnelSpec(light.copy(dnsOnlyFullRoute = true)).fullRoute)
        } finally {
            GlobalRuleStore.state = saved
        }
    }

    @Test
    fun rechecksQueuedThirdNetworkAfterFirstRebuild() {
        assertEquals(
            NamuVpnService.NetSwitchDecision.REBUILD_NOW,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = false,
                pickedIsCurrent = false,
                currentUsable = true,
                queuedTargetConfirmed = true,
            ),
        )
        assertEquals(
            NamuVpnService.NetSwitchDecision.NONE,
            NamuVpnService.decideNetworkSwitch(
                pickedIsNull = false,
                pickedIsCurrent = true,
                currentUsable = true,
                queuedTargetConfirmed = true,
            ),
        )
    }

    @Test
    fun rejectsAutoStartIssuedBeforeManualStop() {
        val stop = 1_000L
        // 停止前发出、停止后才到的自动请求：拒绝。
        assertTrue(NamuVpnService.shouldRejectAutoStart(900L, stop, autoConnect = true, ssidTriggerEnabled = false))
        assertTrue(NamuVpnService.shouldRejectAutoStart(stop, stop, autoConnect = true, ssidTriggerEnabled = false))
        // 停止后重新发出的请求：放行。
        assertFalse(NamuVpnService.shouldRejectAutoStart(1_100L, stop, autoConnect = true, ssidTriggerEnabled = false))
        // 开关都关了：无论时间都不自动启动。
        assertTrue(NamuVpnService.shouldRejectAutoStart(1_100L, stop, autoConnect = false, ssidTriggerEnabled = false))
        // 仅 SSID 触发开启也算有效需求。
        assertFalse(NamuVpnService.shouldRejectAutoStart(1_100L, stop, autoConnect = false, ssidTriggerEnabled = true))
    }

    @Test
    fun dnsObservationOnlyReloadsNewerValueOnSameNetwork() {
        val applied = DnsConfigSample("A|1.1.1.1,8.8.8.8", "A", 100L)
        // 切网后旧网络的观察值即使签名不同，也不能触发新配置反复重载。
        assertFalse(
            NamuVpnService.shouldReloadForDnsObservation(
                applied,
                DnsObservation("B|2.2.2.2", "B", 101L),
            ),
        )
        // 同网络但早于/等于采样序号的观察值同样不能重载。
        assertFalse(
            NamuVpnService.shouldReloadForDnsObservation(
                applied,
                DnsObservation("A|9.9.9.9", "A", 100L),
            ),
        )
        // 只有同网络、晚于采样且签名变化才补跑一次。
        assertTrue(
            NamuVpnService.shouldReloadForDnsObservation(
                applied,
                DnsObservation("A|9.9.9.9", "A", 101L),
            ),
        )
    }

}
