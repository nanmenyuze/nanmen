package com.namu.dns

import java.net.Inet6Address
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemDnsTest {
    @Test
    fun mixedUpstreamDetectsSystemEntry() {
        assertTrue(SystemDns.usesSystem("system"))
        assertTrue(SystemDns.usesSystem(" SYSTEM "))
        assertTrue(SystemDns.usesSystem("system,223.5.5.5"))
        assertTrue(SystemDns.usesSystem("223.5.5.5,system"))
        assertTrue(SystemDns.usesSystem("223.5.5.5\nsystem"))
        assertFalse(SystemDns.usesSystem("223.5.5.5"))
        assertFalse(SystemDns.usesSystem("systemdns.example"))
        assertFalse(SystemDns.usesSystem(null))
    }

    @Test
    fun manualLanResolverIsDetectedForCacheScope() {
        assertTrue(SystemDns.isLanResolver("192.168.1.1"))
        assertTrue(SystemDns.isLanResolver("udp://192.168.1.1:53"))
        assertTrue(SystemDns.isLanResolver("10.0.0.53"))
        assertTrue(SystemDns.isLanResolver("172.20.0.1"))
        assertTrue(SystemDns.isLanResolver("169.254.1.1"))
        assertTrue(SystemDns.isLanResolver("fe80::1%wlan0"))
        assertTrue(SystemDns.isLanResolver("router.local"))
        assertTrue(SystemDns.isLanResolver("router"))
        assertFalse(SystemDns.isLanResolver("223.5.5.5"))
        assertFalse(SystemDns.isLanResolver("https://dns.alidns.com/dns-query"))
        assertFalse(SystemDns.isLanResolver("system"))
        assertTrue(SystemDns.usesLanResolver("223.5.5.5", "192.168.1.1"))
        assertFalse(SystemDns.usesLanResolver("223.5.5.5", null))
    }

    @Test
    fun linkLocalV6CarriesInterfaceScope() {
        val addr = Inet6Address.getByAddress(
            null,
            byteArrayOf(
                0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 1,
            ),
            0,
        )
        val linkLocal = SystemDns.upstreamHost(addr, "wlan0")
        assertTrue("链路本地地址必须带接口作用域：$linkLocal", linkLocal.endsWith("%wlan0"))
        assertTrue("解析器地址不应丢失：$linkLocal", linkLocal.startsWith("fe80"))
        // 全局 IPv6 不带作用域，多出来会破坏 URL/内核解析。
        val global = InetAddress.getByName("2001:db8::1")
        assertFalse(SystemDns.upstreamHost(global, "wlan0").contains('%'))
        val v4 = InetAddress.getByName("223.5.5.5")
        assertEquals("223.5.5.5", SystemDns.upstreamHost(v4, "wlan0"))
    }
}
