package com.namu.dns.core.repository

import android.os.Handler
import android.os.Looper
import com.namu.dns.Actions
import com.namu.dns.AppConfig
import com.namu.dns.NativeCore
import com.namu.dns.NodeInfo
import com.namu.dns.NodeSelectionRevision
import com.namu.dns.NamuVpnService

interface NodeRepository {
    fun nodes(): List<NodeInfo>
    fun selected(): String?
    fun select(name: String): Boolean
    fun selectGroup(group: String, name: String): Boolean = true
    fun replace(nodes: List<NodeInfo>, selected: String? = null)
    fun update(config: (AppConfig) -> AppConfig): AppConfig
    suspend fun testAll(): Int
}

class DefaultNodeRepository(
    private val settings: SettingsRepository,
) : NodeRepository {
    // 单元测试没有 Android Looper；只有真正需要补发/回滚时才创建 Handler。
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }

    override fun nodes(): List<NodeInfo> = settings.current().nodes

    override fun selected(): String? = settings.current().selected

    override fun select(name: String): Boolean {
        // 用户每次点选都推进一次逻辑时钟，即使设置里已经是 B：内核可能仍是 A
        //（上次 JNI 被拒/被后台重载覆盖），不能再早退吞掉补救点击。
        val revision = NodeSelectionRevision.bump()
        val updated = if (settings.current().selected == name) {
            settings.current()
        } else {
            settings.update { it.copy(selected = name) }
        }
        return hotSelect(
            NodeIdentity.DEFAULT_GROUP,
            updated.selectionIds[NodeIdentity.DEFAULT_GROUP],
            name,
            revision,
        )
    }

    override fun selectGroup(group: String, name: String): Boolean {
        val revision = NodeSelectionRevision.bump()
        val updated = if (settings.current().groupSelections[group] == name) {
            settings.current()
        } else {
            settings.update { cfg ->
                cfg.copy(groupSelections = cfg.groupSelections + (group to name))
            }
        }
        return hotSelect(group, updated.selectionIds[group], name, revision)
    }

    private fun isStillTarget(group: String, targetName: String): Boolean {
        val cfg = settings.current()
        return if (group == NodeIdentity.DEFAULT_GROUP) {
            cfg.selected == targetName
        } else {
            cfg.groupSelections[group] == targetName
        }
    }

    private fun hotSelect(
        group: String,
        selection: String?,
        targetName: String,
        revision: Long,
        attempt: Int = 0,
    ): Boolean {
        if (selection.isNullOrBlank() || !NativeCore.available) return true
        if (!NamuVpnService.isRunning()) return true
        // 退避期间用户可能已点选别的节点；旧请求不能再覆盖新选择。
        if (attempt > 0 && !isStillTarget(group, targetName)) return true
        val ok = runCatching {
            NativeCore.nativeSelectNode(group, selection, revision)
        }.getOrDefault(false)
        if (ok) return true
        // 引擎正忙/热重载窗口内被拒：按退避补发，不把界面留在错误值上。
        if (attempt < 2) {
            mainHandler.postDelayed({
                hotSelect(group, selection, targetName, revision, attempt + 1)
            }, 300L * (attempt + 1))
            return false
        }
        // 补发仍被拒：以内核实际选择回滚界面，避免显示 B、实际仍走 A。
        val actual = runCatching { NativeCore.nativeSelection(group) }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: return false
        val cfg = settings.current()
        val actualName = NodeIdentity.nameForId(cfg.nodes, actual) ?: actual
        if (actualName == targetName) return true
        if (!isStillTarget(group, targetName)) return true
        settings.update { current ->
            if (group == NodeIdentity.DEFAULT_GROUP) {
                current.copy(selected = actualName)
            } else {
                current.copy(groupSelections = current.groupSelections + (group to actualName))
            }
        }
        return false
    }

    override fun replace(nodes: List<NodeInfo>, selected: String?) {
        settings.update { cfg ->
            cfg.copy(
                nodes = nodes,
                selected = selected ?: cfg.selected?.takeIf { name -> nodes.any { it.name == name } }
                    ?: nodes.firstOrNull()?.name,
            )
        }
    }

    override fun update(config: (AppConfig) -> AppConfig): AppConfig = settings.update(config)

    override suspend fun testAll(): Int = Actions.testAllNodes()
}
