package com.namu.dns.core.repository

import android.content.Context
import com.namu.dns.AppConfig
import com.namu.dns.NodeInfo
import com.namu.dns.SubscriptionSource
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * 全局唯一节点库与选择槽。配置文件只保存分流/去广告语义，不拥有这里的任何字段。
 * AppConfig 中的节点与名称选择仅是旧 UI/内核协议使用的只读兼容镜像。
 */
class GlobalNodeStore internal constructor(private val directory: File) {
    constructor(context: Context) : this(File(context.applicationContext.filesDir, "nodes"))

    private val nodesFile = File(directory, "nodes.json")
    private val selectionFile = File(directory, "selection.json")
    private var loaded = false
    private var hasPersistentLibrary = false
    private var library: List<NodeInfo> = emptyList()
    private var selections: Map<String, String> = emptyMap()
    private var subscription = ""
    private var sources: List<SubscriptionSource> = emptyList()

    @Synchronized
    fun initialize(config: AppConfig): AppConfig {
        loadOnce()
        if (!hasPersistentLibrary) {
            val merged = NodeIdentity.merge(emptyList(), config.nodes).nodes
            library = merged
            val default = NodeIdentity.idForReference(merged, config.selected) ?: merged.firstOrNull()?.nodeId
            selections = buildMap {
                default?.let { put(NodeIdentity.DEFAULT_GROUP, it) }
                config.groupSelections.forEach { (group, ref) ->
                    NodeIdentity.idForReference(merged, ref)?.let { put(group, it) }
                }
            }
            subscription = config.subscription
            sources = config.subscriptionSources
            hasPersistentLibrary = true
            persistNodes()
            persistSelections()
        } else {
            var repaired = false
            val defaultValid = selections[NodeIdentity.DEFAULT_GROUP]
                ?.let { id -> library.any { it.nodeId == id } } == true
            if (!defaultValid && library.isNotEmpty()) {
                selections = selections + (NodeIdentity.DEFAULT_GROUP to library.first().nodeId)
                repaired = true
            }
            config.proxyGroups.forEach { group ->
                val valid = selections[group.name]?.let { id -> library.any { it.nodeId == id } } == true
                if (!valid) {
                    val fallback = group.members.asSequence()
                        .mapNotNull { NodeIdentity.idForReference(library, it) }
                        .firstOrNull()
                    if (fallback != null) {
                        selections = selections + (group.name to fallback)
                        repaired = true
                    }
                }
            }
            if (repaired || !selectionFile.isFile) persistSelections()
        }
        return mirror(config)
    }

    /** 将旧 AppConfig 变更同步到全局节点库；所有 nodeId/选择迁移在一次调用内原子完成。 */
    @Synchronized
    fun synchronize(config: AppConfig): AppConfig {
        loadOnce()
        check(hasPersistentLibrary) { "GlobalNodeStore must be initialized before synchronization" }
        val oldNodes = library
        val oldDefaultName = NodeIdentity.nameForId(oldNodes, selections[NodeIdentity.DEFAULT_GROUP])
        val oldGroupNames = selections.mapValues { (group, id) ->
            NodeIdentity.nameForId(oldNodes, id) ?: config.groupSelections[group].orEmpty()
        }
        val mergeResult = NodeIdentity.merge(oldNodes, config.nodes)
        val merged = mergeResult.nodes
        val notices = mutableListOf<String>()
        if (mergeResult.ambiguousSids.isNotEmpty()) {
            notices += "发现 ${mergeResult.ambiguousSids.size} 组重复 SID，相关节点未自动继承旧选择"
        }

        val requestedDefault = if (config.selected != oldDefaultName) {
            NodeIdentity.idForReference(merged, config.selected)
        } else null
        val retainedDefault = selections[NodeIdentity.DEFAULT_GROUP]
            ?.takeIf { id -> merged.any { it.nodeId == id } }
        if (selections[NodeIdentity.DEFAULT_GROUP] != null && retainedDefault == null && merged.isNotEmpty()) {
            notices += "原默认节点已删除，已回退到首个可用节点"
        }
        val nextDefault = requestedDefault ?: retainedDefault ?: merged.firstOrNull()?.nodeId

        val nextSelections = mutableMapOf<String, String>()
        nextDefault?.let { nextSelections[NodeIdentity.DEFAULT_GROUP] = it }
        val groupNames = config.proxyGroups.map { it.name }.toSet()
        for (group in groupNames) {
            if (group == NodeIdentity.DEFAULT_GROUP) continue
            val incomingRef = config.groupSelections[group]
            val requested = if (incomingRef != oldGroupNames[group]) {
                NodeIdentity.idForReference(merged, incomingRef)
            } else null
            val retained = selections[group]?.takeIf { id -> merged.any { it.nodeId == id } }
            if (selections[group] != null && retained == null && merged.isNotEmpty()) {
                notices += "策略组 $group 的原节点已删除，已按组内顺序回退"
            }
            var selected = requested ?: retained
            if (selected == null) {
                // 仅回落到该 select 组成员中的首个可用节点，不能跨组借用。
                val groupDef = config.proxyGroups.firstOrNull { it.name == group }
                selected = groupDef?.members.orEmpty().asSequence()
                    .mapNotNull { NodeIdentity.idForReference(merged, it) }
                    .firstOrNull()
            }
            selected?.let { nextSelections[group] = it }
        }

        library = merged
        selections = nextSelections
        subscription = config.subscription
        sources = config.subscriptionSources
        persistNodes()
        persistSelections()
        return mirror(config).copy(identityWarnings = notices)
    }

    @Synchronized
    fun currentNodes(): List<NodeInfo> {
        loadOnce()
        return library
    }

    @Synchronized
    fun selectionIds(): Map<String, String> {
        loadOnce()
        return selections
    }

    /** DataStore 的兼容配置快照必须彻底剔除节点库与选择槽。 */
    fun persistentConfig(config: AppConfig): AppConfig = config.copy(
        nodes = emptyList(),
        selected = null,
        groupSelections = emptyMap(),
        subscription = "",
        subscriptionSources = emptyList(),
        selectionIds = emptyMap(),
    )

    private fun mirror(config: AppConfig): AppConfig {
        val names = selections.mapValues { (_, id) -> NodeIdentity.nameForId(library, id).orEmpty() }
            .filterValues { it.isNotEmpty() }
        val groups = names.filterKeys { it != NodeIdentity.DEFAULT_GROUP }
        return config.copy(
            nodes = library,
            selected = names[NodeIdentity.DEFAULT_GROUP] ?: library.firstOrNull()?.name,
            groupSelections = groups,
            subscription = subscription,
            subscriptionSources = sources,
            selectionIds = selections,
            identityWarnings = emptyList(),
        )
    }

    private fun loadOnce() {
        if (loaded) return
        loaded = true
        if (!nodesFile.isFile) return
        val nodesOk = runCatching {
            val root = JSONObject(nodesFile.readText())
            val arr = root.optJSONArray("nodes") ?: JSONArray()
            val parsed = buildList {
                for (i in 0 until arr.length()) add(NodeInfo.fromJson(arr.getJSONObject(i)))
            }
            library = NodeIdentity.merge(emptyList(), parsed).nodes
            subscription = root.optString("subscription", "")
            sources = root.optJSONArray("subscriptionSources")?.let { items ->
                buildList {
                    for (i in 0 until items.length()) {
                        SubscriptionSource.fromJson(items.getJSONObject(i))?.let(::add)
                    }
                }
            }.orEmpty()
        }.isSuccess
        if (!nodesOk) {
            // 损坏的全局库不冒充实例化成功；调用方会从最后一份旧配置迁移。
            hasPersistentLibrary = false
            library = emptyList()
            selections = emptyMap()
            return
        }
        hasPersistentLibrary = true
        // 选中项是独立文件：它坏了只重建选择，绝不能把已经读好的节点库一起清空。
        val validIds = library.map { it.nodeId }.toSet()
        var selectionChanged = false
        if (selectionFile.isFile) {
            runCatching {
                val obj = JSONObject(selectionFile.readText())
                val parsed = buildMap {
                    obj.keys().forEach { key ->
                        val id = obj.optString(key, "").trim()
                        if (key.isNotBlank() && id.isNotBlank() && id in validIds) put(key, id)
                    }
                }
                if (parsed.size != obj.length()) selectionChanged = true
                selections = parsed
            }.onFailure {
                selections = emptyMap()
                selectionChanged = true
            }
        }
        // 老全局文件可能尚无 nodeId/SID；加载后立刻补齐，后续不再随机变化。
        persistNodes()
        if (selectionChanged) persistSelections()
    }

    private fun persistNodes() {
        if (!directory.exists() && !directory.mkdirs()) return
        val root = JSONObject()
            .put("version", 1)
            .put("subscription", subscription)
            .put("subscriptionSources", JSONArray().apply { sources.forEach { put(it.toJson()) } })
            .put("nodes", JSONArray().apply { library.forEach { put(it.toJson()) } })
        writeAtomic(nodesFile, root.toString(2))
    }

    private fun persistSelections() {
        if (!directory.exists() && !directory.mkdirs()) return
        val root = JSONObject()
        selections.forEach { (group, id) -> root.put(group, id) }
        writeAtomic(selectionFile, root.toString(2))
    }

    private fun writeAtomic(target: File, text: String) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeText(text)
        try {
            Files.move(
                tmp.toPath(), target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }
}
