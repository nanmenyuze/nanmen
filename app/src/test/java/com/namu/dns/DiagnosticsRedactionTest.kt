package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticsRedactionTest {

    @Test
    fun dohEndpointDropsPathQueryAndToken() {
        val raw = "https://dns.example.com/dns-query?token=secret#frag"
        val shown = Diagnostics.redactEndpoint(raw)
        assertEquals("https://dns.example.com:443（DoH）", shown)
        assertFalse(shown.contains("secret"))
        assertFalse(shown.contains("dns-query"))
    }

    @Test
    fun dotAndUdpKeepSchemeHostPortAndType() {
        assertEquals("tls://dns.example.com:853（DoT）", Diagnostics.redactEndpoint("tls://dns.example.com"))
        assertEquals("udp://1.1.1.1:53（UDP）", Diagnostics.redactEndpoint("udp://1.1.1.1"))
        assertEquals("udp://9.9.9.9:53（UDP）", Diagnostics.redactEndpoint("9.9.9.9"))
    }

    @Test
    fun multipleUpstreamsAreRedactedIndividually() {
        val shown = Diagnostics.redactEndpoint(
            "https://a.example/dns?token=a, tls://b.example:8853, 1.2.3.4",
        )
        assertTrue(shown.contains("https://a.example:443（DoH）"))
        assertTrue(shown.contains("tls://b.example:8853（DoT）"))
        assertTrue(shown.contains("udp://1.2.3.4:53（UDP）"))
        assertFalse(shown.contains("token"))
    }

    @Test
    fun userInfoTokenIsDropped() {
        val url = Diagnostics.redactEndpoint("https://user:pass@dns.example.com/dns-query?token=abc")
        assertEquals("https://dns.example.com:443（DoH）", url)
        assertFalse(url.contains("user"))
        assertFalse(url.contains("pass"))

        val bare = Diagnostics.redactEndpoint("token@1.2.3.4")
        assertEquals("udp://1.2.3.4:53（UDP）", bare)
        assertFalse(bare.contains("token"))
    }

    @Test
    fun ruleSourceUrlDropsPathAndQuery() {
        val shown = Diagnostics.redactUrl("https://rules.example.com/sub/private?token=abc")
        assertEquals("https://rules.example.com", shown)
        assertFalse(shown.contains("private"))
        assertFalse(shown.contains("abc"))
    }
}
