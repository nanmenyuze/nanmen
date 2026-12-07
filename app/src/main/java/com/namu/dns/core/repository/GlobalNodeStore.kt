package com.namu.dns.core.repository

import android.content.Context
import com.namu.dns.AppConfig
import com.namu.dns.NodeInfo
import com.namu.dns.ProxyGroup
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
    /** 与节点/选择同一次原子写入的完整策略配置快照。 */
    private var configJson: String? = null
    private var profileName: String? = null

    @Synchronized
    fun initialize(config: AppConfig, profile: String? = null): AppConfig {
        loadOnce()
        // 4.8.3：nodes.json 内嵌同一提交的配置快照。nodes 与策略配置不再分两次
        // 落盘，进程在中间被杀时重启会一起恢复，不会出现新节点配旧策略组。
        // 旧快照没有 profile 字段（升级前）或 profile 相同才采信；切换方案
        // 中途崩溃时以活动方案文件为准，节点库仍是全局的。
        val snapshot = configJson
            ?.takeIf { profileName == null || profile == null || profileName == profile }
            ?.let { runCatching { AppConfig.fromJson(it) }.getOrNull() }
        if (!hasPersistentLibrary) {
            val merged = NodeIdentity.merge(emptyList(), config.nodes).nodes
            library = merged
            val default = NodeIdentity.idForReference(merged, config.selected) ?: merged.firstOrNull()?.nodeId
            selections = buildMap {
                default?.let { put(NodeIdentity.DEFAULT_GROUP, it) }
                config.proxyGroups.forEach { group ->
                    canonicalSelection(merged, config.proxyGroups, group.name, config.groupSelections[group.name])
                        ?.let { put(group.name, it) }
                }
            }
            subscription = config.subscription
            sources = config.subscriptionSources
            hasPersistentLibrary = true
            persistNodes()
            persistSelections()
        } else {
            val effective = snapshot ?: config
            var repaired = false
            val defaultValid = canonicalSelection(
                library,
                effective.proxyGroups,
                NodeIdentity.DEFAULT_GROUP,
                selections[NodeIdentity.DEFAULT_GROUP],
            ) != null
            if (!defaultValid && library.isNotEmpty()) {
                selections = selections + (NodeIdentity.DEFAULT_GROUP to library.first().nodeId)
                repaired = true
            }
            effective.proxyGroups.forEach { group ->
                val valid = canonicalSelection(
                    library,
                    effective.proxyGroups,
                    group.name,
                    selections[group.name],
                ) != null
                if (!valid) {
                    val fallback = fallbackSelection(library, effective.proxyGroups, group.name)
                    if (fallback != null) {
                        selections = selections + (group.name to fallback)
                        repaired = true
                    }
                }
            }
            if (repaired || !selectionFile.isFile) persistSelections()
            return mirror(effective)
        }
        return mirror(config)
    }

    /** 将旧 AppConfig 变更同步到全局节点库；所有 nodeId/选择迁移在一次调用内原子完成。 */
    @Synchronized
    fun synchronize(config: AppConfig, profile: String? = null): AppConfig {
        loadOnce()
        check(hasPersistentLibrary) { "GlobalNodeStore must be initialized before synchronization" }
        val oldNodes = library
        val oldGroups = configJson
            ?.let { runCatching { AppConfig.fromJson(it).proxyGroups }.getOrNull() }
            ?: config.proxyGroups
        val oldDefaultName = NodeIdentity.nameForId(oldNodes, selections[NodeIdentity.DEFAULT_GROUP])
        val oldGroupNames = selections.mapValues { (group, value) ->
            NodeIdentity.nameForId(oldNodes, value)
                ?: value.takeIf { oldGroups.any { it.name == value } }
                ?: config.groupSelections[group].orEmpty()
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
        val retainedDefault = canonicalSelection(
            merged,
            config.proxyGroups,
            NodeIdentity.DEFAULT_GROUP,
            selections[NodeIdentity.DEFAULT_GROUP],
        )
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
                canonicalSelection(merged, config.proxyGroups, group, incomingRef)
            } else null
            // 旧值必须按“新方案的当前组成员”复核。仅检查全局库还存在该节点
            // 会把已不属于同名组的旧选择带进内核，内核判定失效后整组被禁用。
            val retained = canonicalSelection(
                merged,
                config.proxyGroups,
                group,
                selections[group],
            )
            if (selections[group] != null && retained == null) {
                notices += "策略组 $group 的原选择已不在组内，已按组内顺序回退"
            } else if (requested == null && !incomingRef.isNullOrBlank() &&
                incomingRef != oldGroupNames[group] && retained == null
            ) {
                notices += "策略组 $group 的选择不在成员内，已按组内顺序回退"
            }
            val selected = requested ?: retained
                ?: fallbackSelection(merged, config.proxyGroups, group)
            selected?.let { nextSelections[group] = it }
        }

        val oldLibrary = library
        val oldSelections = selections
        val oldSubscription = subscription
        val oldSources = sources
        val oldConfigJson = configJson
        val oldProfileName = profileName
        library = merged
        selections = nextSelections
        subscription = config.subscription
        sources = config.subscriptionSources
        configJson = persistentConfig(config).toJson().toString()
        profileName = profile
        try {
            // 唯一权威提交：节点、选择、订阅元数据和策略配置写进同一个 JSON，
            // 原子 rename 成功后这次更新才算成立；DataStore/.conf 只是镜像。
            persistNodes()
        } catch (t: Throwable) {
            library = oldLibrary
            selections = oldSelections
            subscription = oldSubscription
            sources = oldSources
            configJson = oldConfigJson
            profileName = oldProfileName
            throw t
        }
        // 兼容镜像失败不回滚已提交的 nodes.json，下次启动会从内嵌 selections 修复。
        runCatching { persistSelections() }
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

    /**
     * 把节点 ID/名称或子策略组名规范成内核可保存的选择值：
     * 节点统一存 nodeId，子组保留组名。父组不包含该值就返回 null。
     */
    private fun canonicalSelection(
        nodes: List<NodeInfo>,
        groups: List<ProxyGroup>,
        group: String,
        ref: String?,
    ): String? {
        val value = ref?.trim().orEmpty()
        if (value.isEmpty()) return null
        if (group == NodeIdentity.DEFAULT_GROUP) {
            return NodeIdentity.idForReference(nodes, value)
        }
        val def = groups.firstOrNull { it.name == group } ?: return null
        nodes.firstOrNull { it.nodeId == value }?.let { node ->
            return node.nodeId.takeIf { def.members.contains(node.name) }
        }
        // 子策略组引用：内核按父组成员匹配组名，不能强转成某个节点。
        if (groups.any { it.name == value } && def.members.contains(value)) return value
        nodes.firstOrNull { it.name == value }?.let { node ->
            return node.nodeId.takeIf { def.members.contains(node.name) }
        }
        return null
    }

    private fun fallbackSelection(
        nodes: List<NodeInfo>,
        groups: List<ProxyGroup>,
        group: String,
    ): String? {
        val def = groups.firstOrNull { it.name == group } ?: return null
        return def.members.asSequence()
            .mapNotNull { canonicalSelection(nodes, groups, group, it) }
            .firstOrNull()
    }

    private fun mirror(config: AppConfig): AppConfig {
        val groupNames = config.proxyGroups.map { it.name }.toSet()
        val names = selections.mapNotNull { (group, value) ->
            val name = NodeIdentity.nameForId(library, value)
                ?: value.takeIf { group != NodeIdentity.DEFAULT_GROUP && groupNames.contains(value) }
            name?.let { group to it }
        }.toMap()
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
        var nodesChanged = false
        val nodesOk = runCatching {
            val root = JSONObject(nodesFile.readText())
            val arr = root.optJSONArray("nodes") ?: JSONArray()
            val parsed = buildList {
                for (i in 0 until arr.length()) add(NodeInfo.fromJson(arr.getJSONObject(i)))
            }
            val merged = NodeIdentity.merge(emptyList(), parsed).nodes
            library = merged
            // 只有加载/合并真的补了 nodeId/SID 或去重时才需要回写；
            // 完整有效的快照直接使用，不能每次冷启动都强制重写。
            nodesChanged = merged.size != parsed.size ||
                merged.indices.any { i ->
                    runCatching {
                        NodeInfo.fromJson(arr.getJSONObject(i)) != merged[i]
                    }.getOrDefault(true)
                }
            subscription = root.optString("subscription", "")
            configJson = root.optJSONObject("config")?.toString()
                ?: root.optString("config", "").takeIf { it.isNotBlank() }
            profileName = root.optString("profile", "").takeIf { it.isNotBlank() }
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
        // 选中项优先用 nodes.json 内嵌的那一份：它与节点同一次原子提交。
        // selection.json 只是兼容镜像，镜像损坏/滞后不能反向覆盖新提交。
        val validIds = library.map { it.nodeId }.toSet()
        val persistedGroups = configJson
            ?.let { runCatching { AppConfig.fromJson(it).proxyGroups }.getOrNull() }
            .orEmpty()
        fun storedSelectionValid(group: String, value: String): Boolean {
            if (value in validIds) return true
            if (group == NodeIdentity.DEFAULT_GROUP) return false
            // 子策略组选择存的是组名，不是 nodeId；重启加载不能把它当坏数据丢掉。
            return persistedGroups.any { it.name == value } &&
                persistedGroups.firstOrNull { it.name == group }?.members?.contains(value) == true
        }
        var selectionChanged = false
        val embeddedSelections = runCatching {
            JSONObject(nodesFile.readText()).optJSONObject("selections")?.let { obj ->
                buildMap {
                    obj.keys().forEach { key ->
                        val id = obj.optString(key, "").trim()
                        if (key.isNotBlank() && id.isNotBlank() && storedSelectionValid(key, id)) {
                            put(key, id)
                        }
                    }
                }
            }
        }.getOrNull()
        if (embeddedSelections != null) {
            selections = embeddedSelections
            // 内嵌选择本来就在 nodes.json 里，不算“需要重写镜像”。
        } else if (selectionFile.isFile) {
            runCatching {
                val obj = JSONObject(selectionFile.readText())
                val parsed = buildMap {
                    obj.keys().forEach { key ->
                        val id = obj.optString(key, "").trim()
                        if (key.isNotBlank() && id.isNotBlank() && storedSelectionValid(key, id)) {
                            put(key, id)
                        }
                    }
                }
                if (parsed.size != obj.length()) selectionChanged = true
                selections = parsed
            }.onFailure {
                selections = emptyMap()
                selectionChanged = true
            }
        }
        // 老全局文件可能尚无 nodeId/SID/内嵌 selections；只在确有升级需求时
        // 回写。镜像修复失败单独记日志，绝不能打断冷启动初始化。
        if (nodesChanged || embeddedSelections == null) {
            runCatching { persistNodes() }
                .onFailure { logMirrorFailure("节点库镜像修复失败", it) }
        }
        if (selectionChanged) {
            runCatching { persistSelections() }
                .onFailure { logMirrorFailure("选择镜像修复失败", it) }
        }
    }

    /// 镜像修复失败只记日志；日志本身也不能把冷启动带走。
    private fun logMirrorFailure(what: String, error: Throwable) {
        runCatching { android.util.Log.w("NamuNodeStore", "$what: ${error.message}") }
    }

    private fun persistNodes() {
        if (!directory.exists() && !directory.mkdirs()) {
            throw java.io.IOException("无法创建节点库目录: ${directory.absolutePath}")
        }
        val root = JSONObject()
            .put("version", 2)
            .put("subscription", subscription)
            .put("subscriptionSources", JSONArray().apply { sources.forEach { put(it.toJson()) } })
            .put("nodes", JSONArray().apply { library.forEach { put(it.toJson()) } })
            .put("selections", JSONObject().apply { selections.forEach { (group, id) -> put(group, id) } })
        configJson?.let { runCatching { root.put("config", JSONObject(it)) } }
        profileName?.let { root.put("profile", it) }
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
