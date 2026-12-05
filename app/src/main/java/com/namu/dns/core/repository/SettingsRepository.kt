package com.namu.dns.core.repository

import com.namu.dns.AppConfig
import kotlinx.coroutines.flow.StateFlow

/**
 * 设置仓库：DataStore 是唯一持久化来源，内存 StateFlow 供 UI/Service 同步读取。
 * 旧的 SharedPreferences 只在首次启动迁移时读取一次。
 */
interface SettingsRepository {
    val config: StateFlow<AppConfig>
    val activeProfile: StateFlow<String>

    fun current(): AppConfig
    fun activeSnapshot(): Pair<String, AppConfig> = activeConfigName() to current()
    fun set(config: AppConfig)
    fun update(transform: (AppConfig) -> AppConfig): AppConfig
    fun save()
    fun applySavedProfile(name: String, config: AppConfig) {
        setActiveConfigName(name)
        set(config)
    }

    fun assetStamp(): Int
    fun setAssetStamp(stamp: Int)
    fun defaultRulesMigrated(): Boolean
    fun markDefaultRulesMigrated()
    fun legacyAdsMigrated(): Boolean
    fun markLegacyAdsMigrated()

    fun activeConfigName(): String
    fun setActiveConfigName(name: String)

    /**
     * 等所有已入队的 DataStore 写入真正落盘。备份恢复/回滚在宣布结果前调用，
     * 避免“界面已成功、进程被杀后设置又回到旧值”。
     */
    suspend fun flush() {}

    /** 原子写入配置与活动配置名，并等持久化确认；恢复事务专用。 */
    suspend fun applyRestored(config: AppConfig, activeName: String) {
        set(config)
        setActiveConfigName(activeName)
        flush()
    }

    fun privateDnsPending(): Boolean
    fun privateDnsMode(): String
    fun privateDnsHost(): String
    fun setPrivateDnsSnapshot(mode: String, host: String, pending: Boolean)
    fun setPrivateDnsPending(pending: Boolean)

    /**
     * 等本次私人 DNS 备份真正落到磁盘。默认实现供测试替身使用；
     * DataStore 实现会排在写锁之后，返回时 pending 已持久化。
     */
    suspend fun awaitPrivateDnsPending(): Boolean = privateDnsPending()
}
