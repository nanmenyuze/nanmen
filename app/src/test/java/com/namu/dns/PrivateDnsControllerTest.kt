package com.namu.dns

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivateDnsControllerTest {
    @Test
    fun `reuse snapshot only while system still holds takeover state`() {
        assertTrue(
            PrivateDnsController.reuseSnapshot(
                pending = true,
                snapshotHost = "dns.google",
                currentMode = "off",
                currentHost = "dns.google",
            ),
        )
        assertFalse(
            "用户换过服务商后不能复用旧快照",
            PrivateDnsController.reuseSnapshot(
                pending = true,
                snapshotHost = "dns.google",
                currentMode = "off",
                currentHost = "dns.quad9.net",
            ),
        )
        assertFalse(
            "用户改回自动模式后不能复用旧快照",
            PrivateDnsController.reuseSnapshot(
                pending = true,
                snapshotHost = "dns.google",
                currentMode = "opportunistic",
                currentHost = "dns.google",
            ),
        )
        assertFalse(
            PrivateDnsController.reuseSnapshot(
                pending = false,
                snapshotHost = "dns.google",
                currentMode = "off",
                currentHost = "dns.google",
            ),
        )
    }
}
