package com.namu.dns.core.repository

import com.namu.dns.AppConfig
import com.namu.dns.ConfigFileStore
import com.namu.dns.NodeInfo
import com.namu.dns.RuleSource
import com.namu.dns.core.config.ConfigDnsInput
import com.namu.dns.core.config.ConfigFormat
import com.namu.dns.core.config.ConfigPlugin
import com.namu.dns.core.config.ConfigSourceRegistry
import com.namu.dns.core.config.GroupValidator

/**
 * 单份配置仓库：只作用于当前唯一配置，不提供多 Profile 生命周期。
 * 节点、订阅与各组选择由 GlobalNodeStore 拥有，这里既不读取也不写入。
 */
interface ConfigRepository {
    fun current(): AppConfig
    fun set(config: AppConfig)
    fun update(transform: (AppConfig) -> AppConfig): AppConfig
    fun save()

    /** 当前配置文件名，仅用于展示、导出与快照命名。 */
    fun activeName(): String

    /** 校验任意配置，返回首个问题；null 表示通过。 */
    fun validate(config: AppConfig): String?

    /** 原子保存到当前配置；失败返回 null 且磁盘保持原样。 */
    fun saveCurrent(transform: (AppConfig) -> AppConfig): AppConfig?

    /** 导入：预览通过后直接替换当前配置，不创建第二份 Profile。 */
    fun importIntoCurrent(
        text: String,
        sourceUrl: String?,
        sourceFormat: ConfigFormat? = null,
    ): Boolean
}

class DefaultConfigRepository(
    private val settings: SettingsRepository,
    private val files: ConfigFileGateway,
    private val onApplied: (AppConfig) -> Unit = {},
    private val onAssetsImported: (List<ConfigPlugin>, List<RuleSource>) -> Boolean = { plugins, sets ->
        plugins.isEmpty() && sets.isEmpty()
    },
) : ConfigRepository {
    override fun current(): AppConfig = settings.current()

    override fun set(config: AppConfig) = settings.set(config)

    override fun update(transform: (AppConfig) -> AppConfig): AppConfig = settings.update(transform)

    override fun save() = settings.save()

    override fun activeName(): String = ConfigFileStore.sanitize(settings.activeConfigName())

    override fun validate(config: AppConfig): String? =
        ConfigDnsInput.error(config.dnsUpstream.ifBlank { "system" })
            ?: config.dnsFallback.takeIf { config.allowDnsFallback && it.isNotBlank() }
                ?.let(ConfigDnsInput::error)
            ?: GroupValidator.validate(activeName(), config).errors
                .firstOrNull()?.let { it.message }

    override fun saveCurrent(transform: (AppConfig) -> AppConfig): AppConfig? {
        val current = settings.current()
        val next = transform(current)
        if (next == current) return current
        val name = activeName()
        if (validate(next) != null) return null
        // 文件写入成功后才切换运行态；写失败时内存与磁盘都保持旧配置。
        if (!files.save(name, next)) return null
        settings.applySavedProfile(name, next)
        onApplied(next)
        return next
    }

    override fun importIntoCurrent(
        text: String,
        sourceUrl: String?,
        sourceFormat: ConfigFormat?,
    ): Boolean {
        val current = settings.current()
        val result = ConfigSourceRegistry.parseAs(sourceFormat, text, current)
        if (!result.preview.canImport) return false
        val parsed = result.config ?: return false
        val next = withImportedNodes(parsed.toAppConfig(current), result.nodes).copy(
            remoteConfigUrl = sourceUrl.orEmpty(),
            remoteConfigName = if (sourceUrl.isNullOrBlank()) "" else activeName(),
            remoteConfigUpdatedAt = if (sourceUrl.isNullOrBlank()) 0L else System.currentTimeMillis(),
            // 刷新必须复用首次导入的解析器；没有远端地址的本地导入不保留来源。
            remoteConfigFormat = if (sourceUrl.isNullOrBlank()) "" else
                (sourceFormat ?: result.preview.format).name,
        )
        if (saveCurrent { next } == null) return false
        val ruleSets = parsed.ruleSources.filter { it.routingOnly }
        if ((result.plugins.isEmpty() && ruleSets.isEmpty()) || onAssetsImported(result.plugins, ruleSets)) return true
        // 资产注册失败时回滚配置文本；导入节点属全局资产，回滚配置不删除已合并节点。
        saveCurrent { current }
        return false
    }

    /** 导入附带的节点合并进全局库镜像；同名保留原 nodeId 由 GlobalNodeStore 处理。 */
    private fun withImportedNodes(config: AppConfig, imported: List<NodeInfo>): AppConfig {
        if (imported.isEmpty()) return config
        val (accepted, renames) = NodeIdentity.uniqueIncomingNames(config.nodes, imported)
        if (accepted.isEmpty() && renames.isEmpty()) return config
        val nodes = config.nodes + accepted
        fun rename(ref: String): String = renames[ref] ?: ref
        fun renameAction(action: String): String =
            if (action.startsWith("node:")) "node:${rename(action.removePrefix("node:"))}" else action
        val rewritten = config.copy(
            nodes = nodes,
            proxyGroups = config.proxyGroups.map { group ->
                group.copy(members = group.members.map(::rename))
            },
            rules = config.rules.map { rule ->
                rule.copy(action = renameAction(rule.action))
            },
            finalPolicy = renameAction(config.finalPolicy),
        )
        return rewritten.copy(selected = rewritten.selected ?: nodes.firstOrNull()?.name)
    }
}
