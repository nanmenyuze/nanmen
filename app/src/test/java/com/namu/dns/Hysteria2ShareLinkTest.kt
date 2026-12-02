package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Hysteria2ShareLinkTest {
    @Test
    fun `hysteria2 share link keeps IPv6 and the port range`() {
        val node = NodeInfo(
            name = "HY2",
            type = "hysteria2",
            server = "2001:db8::1",
            port = 443,
            password = "test pass",
            portHop = "20000-20005, 30000",
        )
        // authority 必须是单端口：范围塞进 host:port 会让标准客户端的
        // url.Parse 在端口上失败。范围只走 mport。
        assertEquals(
            "hysteria2://test%20pass@[2001:db8::1]:443?mport=20000-20005%2C%2030000#HY2",
            node.shareLink(),
        )
    }

    @Test
    fun `hysteria2 port hop round trips through mport`() {
        val node = NodeInfo(
            name = "HY2",
            type = "hysteria2",
            server = "hy.example.com",
            port = 8443,
            password = "pw",
            portHop = "20000-30000",
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("hysteria2://pw@hy.example.com:8443?"))
        assertTrue(link.contains("mport=20000-30000"))
    }

    @Test
    fun `hysteria2 stores and exports the certificate pin and full auth`() {
        val pin = List(32) { "AB" }.joinToString(":")
        val node = NodeInfo(
            name = "HY2", type = "hysteria2", server = "hy.example.com", port = 443,
            password = "user:p@ss:word", insecure = true, pinSha256 = pin,
        )
        val restored = NodeInfo.fromJson(node.toJson())
        assertEquals(pin, restored.pinSha256)
        assertEquals(node.password, restored.password)
        val link = restored.shareLink()
        assertTrue(link.startsWith("hysteria2://user:p%40ss%3Aword@hy.example.com:443?"))
        assertTrue(link.contains("pinSHA256=" + pin.replace(":", "%3A")))
        assertTrue(link.contains("insecure=1"))
    }

    @Test
    fun `hysteria2 salamander share link keeps obfs password`() {
        val node = NodeInfo(
            name = "Salamander 节点",
            type = "hysteria2",
            server = "hy.example.com",
            port = 8443,
            method = "salamander",
            password = "secret",
            flow = "obfs pass",
            sni = "cdn.example.com",
            insecure = true,
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("hysteria2://secret@hy.example.com:8443?"))
        assertTrue(link.contains("obfs=salamander"))
        assertTrue(link.contains("obfs-password=obfs%20pass"))
        assertTrue(link.contains("sni=cdn.example.com"))
        assertEquals("Hysteria2·Salamander", node.typeLabel)
    }

    @Test
    fun `hysteria2 gecko share link keeps obfs password`() {
        val node = NodeInfo(
            name = "Gecko 节点",
            type = "hysteria2",
            server = "hy.example.com",
            port = 8443,
            method = "gecko",
            password = "secret",
            flow = "gecko pass",
        )
        val link = node.shareLink()
        assertTrue(link.contains("obfs=gecko"))
        assertTrue(link.contains("obfs-password=gecko%20pass"))
        assertEquals("Hysteria2·Gecko", node.typeLabel)
    }

    @Test
    fun `plain hysteria2 share link does not add obfs`() {
        val node = NodeInfo(
            name = "Hy2",
            type = "hysteria2",
            server = "hy.example.com",
            port = 443,
            password = "secret",
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("hysteria2://secret@hy.example.com:443"))
        assertTrue(!link.contains("obfs"))
        assertEquals("Hysteria2", node.typeLabel)
    }
}
