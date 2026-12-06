package com.namu.dns.core.repository

import com.namu.dns.Actions
import com.namu.dns.NodeInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeIdentityTest {
    private fun node(
        name: String,
        id: String = "",
        password: String = "secret",
        path: String = "/Api",
    ) = NodeInfo(
        name = name,
        type = "trojan",
        server = "Edge.Example.com",
        port = 443,
        password = password,
        sni = "CDN.Example.com",
        wsHost = "WWW.Example.com",
        wsPath = path,
        nodeId = id,
    )

    @Test
    fun `display name and order do not change sid or nodeId`() {
        val first = NodeIdentity.ensure(node("香港"))
        val renamed = first.copy(name = "香港 · 解锁")
        assertEquals(first.sid, NodeIdentity.sid(renamed))
        val merged = NodeIdentity.merge(listOf(first), listOf(renamed.copy(nodeId = "")))
        assertEquals(first.nodeId, merged.nodes.single().nodeId)
    }

    @Test
    fun `subscription reorder preserves all selections by nodeId`() {
        val a = NodeIdentity.ensure(node("A"))
        val b = NodeIdentity.ensure(node("B", password = "other"))
        val result = NodeIdentity.merge(
            listOf(a, b),
            listOf(b.copy(name = "B2", nodeId = ""), a.copy(name = "A2", nodeId = "")),
        )
        assertEquals(listOf(b.nodeId, a.nodeId), result.nodes.map { it.nodeId })
    }

    @Test
    fun `unique endpoint permits credential rotation`() {
        val old = NodeIdentity.ensure(node("A", password = "old"))
        val rotated = old.copy(password = "new", nodeId = "", sid = "")
        val merged = NodeIdentity.merge(listOf(old), listOf(rotated))
        assertEquals(old.nodeId, merged.nodes.single().nodeId)
        assertNotEquals(old.sid, merged.nodes.single().sid)
    }

    @Test
    fun `ambiguous sid never auto inherits`() {
        val one = NodeIdentity.ensure(node("one"))
        val two = NodeIdentity.ensure(node("two"))
        val result = NodeIdentity.merge(
            listOf(one, two),
            listOf(node("new-one"), node("new-two")),
        )
        assertEquals(2, result.nodes.map { it.nodeId }.toSet().size)
        assertTrue(result.nodes.none { it.nodeId == one.nodeId || it.nodeId == two.nodeId })
        assertTrue(result.ambiguousSids.isNotEmpty())
    }

    @Test
    fun `endpoint rotation never inherits across subscription sources`() {
        val old = NodeIdentity.ensure(node("A", password = "old").copy(source = "src-a"))
        // 另一订阅源出现同 server:port 但不同凭证的节点：不得继承 src-a 的 nodeId。
        val other = node("B", password = "new").copy(source = "src-b", nodeId = "", sid = "")
        val merged = NodeIdentity.merge(listOf(old), listOf(other))
        assertNotEquals(old.nodeId, merged.nodes.single().nodeId)
        // 同源轮换仍然继承。
        val same = node("A2", password = "new").copy(source = "src-a", nodeId = "", sid = "")
        val mergedSame = NodeIdentity.merge(listOf(old), listOf(same))
        assertEquals(old.nodeId, mergedSame.nodes.single().nodeId)
    }

    @Test
    fun `websocket path remains case sensitive`() {
        assertNotEquals(NodeIdentity.sid(node("A", path = "/Api")), NodeIdentity.sid(node("A", path = "/api")))
        // Host/SNI 仅做协议规定的归一化，不改变 SID 的确定性。
        val normalized = node("A").copy(
            server = "edge.example.com",
            sni = "cdn.example.com",
            wsHost = "www.example.com",
        )
        assertEquals(NodeIdentity.sid(node("A")), NodeIdentity.sid(normalized))
    }

    @Test
    fun `grpc service name and mode separate nodes with same endpoint`() {
        val base = node("grpc").copy(
            type = "vless",
            uuid = "11111111-1111-1111-1111-111111111111",
            password = null,
            wsPath = null,
            wsHost = null,
            transport = "grpc",
            grpcServiceName = "service-a",
            grpcMultiMode = false,
        )
        val other = base.copy(name = "grpc-b", grpcServiceName = "service-b")
        val multi = base.copy(name = "grpc-multi", grpcMultiMode = true)
        assertNotEquals(NodeIdentity.sid(base), NodeIdentity.sid(other))
        assertNotEquals(NodeIdentity.sid(base), NodeIdentity.sid(multi))
        val merged = NodeIdentity.merge(emptyList(), listOf(base, other, multi))
        assertEquals(3, merged.nodes.map { it.nodeId }.toSet().size)
    }

    @Test
    fun `tls verification setting is part of sid and upgrade keeps both lines`() {
        val strict = NodeIdentity.ensure(node("strict").copy(insecure = false))
        val insecure = strict.copy(name = "insecure", nodeId = "", sid = "", insecure = true)
        assertNotEquals(strict.sid, NodeIdentity.sid(insecure))
        assertEquals(2, Actions.dropSidDuplicates(listOf(strict, insecure)).size)

        // 4.8.2 的旧 SID 未含 insecure：升级刷新同时收到两条时，
        // 与旧节点证书设置相同的那条继承 nodeId，另一条拿新身份，不能被去重。
        val incomingStrict = node("strict-new").copy(insecure = false, nodeId = "", sid = "")
        val incomingInsecure = node("insecure-new").copy(insecure = true, nodeId = "", sid = "")
        val merged = NodeIdentity.merge(listOf(strict), listOf(incomingStrict, incomingInsecure))
        assertEquals(2, merged.nodes.size)
        assertEquals(2, merged.nodes.map { it.nodeId }.toSet().size)
        assertEquals(strict.nodeId, merged.nodes.first { !it.insecure }.nodeId)
        assertNotEquals(strict.nodeId, merged.nodes.first { it.insecure }.nodeId)
    }

    @Test
    fun `udp capability is part of node identity and never merges two live lines`() {
        val udpOn = NodeIdentity.ensure(node("udp-on").copy(udp = true))
        val udpOff = udpOn.copy(name = "udp-off", nodeId = "", sid = "", udp = false)
        assertNotEquals(udpOn.sid, NodeIdentity.sid(udpOff))
        // 同一份订阅里 udp=true / udp=false 是两条线路，不能按 SID 去重掉一条。
        val both = NodeIdentity.merge(emptyList(), listOf(udpOn, udpOff))
        assertEquals(2, both.nodes.size)
        assertEquals(2, both.nodes.map { it.nodeId }.toSet().size)
        assertEquals(2, Actions.dropSidDuplicates(listOf(udpOn, udpOff)).size)
        // 刷新只回来一条时仍按同源同端点轮换保留原 nodeId，选择不丢。
        val refreshed = NodeIdentity.merge(listOf(udpOn), listOf(udpOff))
        assertEquals(udpOn.nodeId, refreshed.nodes.single().nodeId)
        // 未声明 udp（null）与显式 true 语义相同。
        val implied = udpOn.copy(name = "udp-default", nodeId = "", sid = "", udp = null)
        assertEquals(udpOn.sid, NodeIdentity.sid(implied))
    }
}
