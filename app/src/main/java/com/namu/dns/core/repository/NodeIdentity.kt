package com.namu.dns.core.repository

import com.namu.dns.NodeInfo
import java.security.MessageDigest
import java.util.UUID

/**
 * 节点库身份规则。nodeId 只在本机生成一次；SID 仅用于订阅刷新时寻找继承关系。
 * 节点显示名、列表顺序、延迟和订阅流量信息均不参与身份计算。
 */
object NodeIdentity {
    const val DEFAULT_GROUP = "PROXY"

    fun ensure(node: NodeInfo): NodeInfo {
        val sid = sid(node)
        return node.copy(
            nodeId = node.nodeId.trim().ifEmpty { UUID.randomUUID().toString() },
            sid = sid,
        )
    }

    fun sid(node: NodeInfo): String = sidFor(node, includeInsecure = true)

    /** 4.8.2 及以前的 SID：证书校验设置未入指纹，只用于升级时继承 nodeId。 */
    internal fun legacySid(node: NodeInfo): String = sidFor(node, includeInsecure = false)

    private fun sidFor(node: NodeInfo, includeInsecure: Boolean): String {
        val secret = listOfNotNull(
            node.uuid?.trim()?.takeIf { it.isNotEmpty() },
            node.password?.trim()?.takeIf { it.isNotEmpty() },
        ).joinToString(":")
        val host = node.wsHost?.trim()?.lowercase().orEmpty()
        val sni = node.sni?.trim()?.lowercase().orEmpty()
        // path 是协议语义的一部分，不做 trim/lowercase，避免把不同 WS 路由合并。
        val path = node.wsPath ?: ""
        // 实际传输类型优先看显式 transport：gRPC 节点也可能带 wsPath/wsHost 旧字段，
        // 不能再只凭字段推断成 ws，否则只差 serviceName 的两条 gRPC 线路会撞同一 SID。
        val actualTransport = node.transport?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            ?: if (!node.grpcServiceName.isNullOrBlank() || node.grpcMultiMode != null) {
                "grpc"
            } else if (!node.wsPath.isNullOrBlank() || !node.wsHost.isNullOrBlank()) {
                "ws"
            } else {
                "tcp"
            }
        val transport = when (actualTransport) {
            "ws" -> "ws|host=$host|path=$path"
            "grpc" -> "grpc|service=${node.grpcServiceName?.trim().orEmpty()}|multi=${node.grpcMultiMode == true}"
            "h2", "http2" -> "h2|host=$host|path=$path"
            "httpupgrade" -> "httpupgrade|host=$host|path=$path"
            else -> actualTransport
        } + "|tls=${node.tls == true}|sni=$sni"
        // 会改变连接语义的协议参数全部入指纹；显示名、分组、测速与来源不入。
        val protocol = listOf(
            "method" to node.method?.trim().orEmpty(),
            "flow" to node.flow?.trim().orEmpty(),
            "pbk" to node.realityPublicKey?.trim().orEmpty(),
            "rsid" to node.realityShortId?.trim().orEmpty(),
            "fp" to node.clientFingerprint?.trim().orEmpty(),
            "mtu" to (node.mtu?.toString() ?: ""),
            // UDP 是能力差异，不是显示属性：udp=false 与 true/null 不能共用 nodeId，
            // 否则刷新后一条没有 UDP 的线路会继承另一条的永久身份。
            "udp" to (node.udp != false).toString(),
            "psk" to node.presharedKey?.trim().orEmpty(),
            "allowed" to node.allowedIps?.trim().orEmpty(),
            "hop" to node.portHop?.trim().orEmpty(),
            "pin" to node.pinSha256?.trim().orEmpty(),
            // 证书校验会改变线路可用性与安全语义：同端点一条 insecure、一条严格校验
            // 不能被 SID 去重成一条，否则策略组选择会落到另一条线上。
            "insecure" to if (includeInsecure) node.insecure.toString() else "",
        ).filter { it.second.isNotEmpty() }
            .joinToString("|") { "${it.first}=${it.second}" }
        val canonical = listOf(
            node.type.trim().lowercase(),
            node.server.trim().lowercase(),
            node.port.toString(),
            secret,
            transport,
            protocol,
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }

    fun endpoint(node: NodeInfo): Triple<String, String, Int> =
        Triple(node.type.trim().lowercase(), node.server.trim().lowercase(), node.port)

    /** ref 可来自新 nodeId，也可来自旧版本保存的显示名。 */
    fun idForReference(nodes: List<NodeInfo>, ref: String?): String? {
        val value = ref?.trim().orEmpty()
        if (value.isEmpty()) return null
        nodes.firstOrNull { it.nodeId == value }?.let { return it.nodeId }
        val named = nodes.filter { it.name == value }
        return named.singleOrNull()?.nodeId
    }

    fun nameForId(nodes: List<NodeInfo>, id: String?): String? =
        id?.let { wanted -> nodes.firstOrNull { it.nodeId == wanted }?.name }

    fun merge(oldNodes: List<NodeInfo>, incoming: List<NodeInfo>): NodeMergeResult {
        val old = oldNodes.map(::ensure)
        val incomingSidCounts = incoming.groupingBy { sid(it) }.eachCount()
        val oldBySid = old.groupBy { it.sid }
        // 升级迁移：4.8.2 的旧 SID 不含 insecure；按旧指纹 + 实际校验设置唯一对应时
        // 继承原 nodeId，保证「只差 insecure」的两条线路各留各的，组选择不漂移。
        val incomingLegacyCounts = incoming.groupingBy { legacySid(it) to it.insecure }.eachCount()
        val oldByLegacy = old.groupBy { legacySid(it) to it.insecure }
        val oldByEndpoint = old.groupBy(::endpoint)
        // 轮换兜底按订阅源计数：跨源同 server:port 不算唯一对应。
        val incomingEndpointCounts = incoming.groupingBy { it.source to endpoint(it) }.eachCount()
        val usedIds = mutableSetOf<String>()
        val ambiguous = mutableSetOf<String>()
        val merged = incoming.map { raw ->
            val sid = sid(raw)
            var id = raw.nodeId.trim().takeIf { it.isNotEmpty() && it !in usedIds }
            if (id == null) {
                val exact = oldBySid[sid].orEmpty().filter { it.nodeId !in usedIds }
                if (exact.size == 1 && incomingSidCounts[sid] == 1) {
                    id = exact.single().nodeId
                } else {
                    if (oldBySid[sid].orEmpty().size > 1 || incomingSidCounts.getOrDefault(sid, 0) > 1) {
                        ambiguous += sid
                    }
                    // 4.8.3 升级：新 SID 因 insecure 入指纹而变化时，旧 SID + 相同
                    // 证书校验设置唯一对应才继承；否则继续走同源端点轮换兜底。
                    val legacyKey = legacySid(raw) to raw.insecure
                    val legacyCandidates = oldByLegacy[legacyKey].orEmpty()
                        .filter { it.nodeId !in usedIds }
                    if (legacyCandidates.size == 1 && incomingLegacyCounts.getOrDefault(legacyKey, 0) == 1) {
                        id = legacyCandidates.single().nodeId
                    } else {
                        // 凭证或 transport 轮换：只有三元组在刷新前后都唯一、
                        // 且限定同一订阅源时才继承，避免把组选择切到别源线路。
                        val endpoint = endpoint(raw)
                        val candidates = oldByEndpoint[endpoint].orEmpty()
                            .filter { it.nodeId !in usedIds && it.source == raw.source }
                        if (candidates.size == 1 && incomingEndpointCounts[raw.source to endpoint] == 1) {
                            id = candidates.single().nodeId
                        }
                    }
                }
            }
            val finalId = id ?: UUID.randomUUID().toString()
            usedIds += finalId
            raw.copy(nodeId = finalId, sid = sid)
        }
        return NodeMergeResult(merged, ambiguous.toSet())
    }

    /**
     * 合并导入节点时给同名但连接参数不同的节点生成唯一显示名。
     *
     * 旧实现 `distinctBy { name }` 保留旧节点，把新节点直接丢掉；Loon/小火箭
     * 配置里的策略组、`node:` 规则仍按旧名字引用，于是新线路永远不生效。
     * 这里只处理显示名，nodeId/SID 仍由 [merge] 在全局节点库提交时分配。
     */
    fun uniqueIncomingNames(
        base: List<NodeInfo>,
        incoming: List<NodeInfo>,
    ): Pair<List<NodeInfo>, Map<String, String>> {
        val used = base.mapTo(linkedSetOf()) { it.name }
        val existing = base.map(::ensure).toMutableList()
        val accepted = mutableListOf<NodeInfo>()
        val renames = linkedMapOf<String, String>()
        for (raw in incoming.map(::ensure)) {
            val name = raw.name.trim().ifBlank { "节点" }
            val sameName = existing.filter { it.name == name }
            if (sameName.isEmpty()) {
                existing += raw.copy(name = name)
                accepted += raw.copy(name = name)
                used += name
                continue
            }
            // 同名且连接语义完全一致：复用已存在的节点，不重复导入。
            val incomingSid = sid(raw)
            if (sameName.any { it.sid == incomingSid }) continue
            var suffix = 2
            var unique = "$name ($suffix)"
            while (unique in used) {
                suffix++
                unique = "$name ($suffix)"
            }
            used += unique
            val renamed = raw.copy(name = unique)
            existing += renamed
            accepted += renamed
            renames.putIfAbsent(name, unique)
        }
        return accepted to renames
    }
}

data class NodeMergeResult(
    val nodes: List<NodeInfo>,
    val ambiguousSids: Set<String>,
)
