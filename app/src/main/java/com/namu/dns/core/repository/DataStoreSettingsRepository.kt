package com.namu.dns.core.repository

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.namu.dns.Actions
import com.namu.dns.AppConfig
import com.namu.dns.ConfigFileStore
import com.namu.dns.ConfigStore
import com.namu.dns.core.config.ConfigFile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicInteger

private val Context.namuSettingsDataStore: DataStore<Preferences> by preferencesDataStore(name = "namu_settings")

private object Keys {
    val CONFIG = stringPreferencesKey("config_json")
    val ASSET_STAMP = intPreferencesKey("assets_stamp")
    val DEFAULT_RULES_V2 = booleanPreferencesKey("default_rules_v2")
    val LEGACY_ADS_MIGRATED = booleanPreferencesKey("legacy_ads_migrated")
    val ACTIVE_CONFIG = stringPreferencesKey("active_config_file")
    val PRIVATE_DNS_PENDING = booleanPreferencesKey("private_dns_pending")
    val PRIVATE_DNS_MODE = stringPreferencesKey("private_dns_mode")
    val PRIVATE_DNS_HOST = stringPreferencesKey("private_dns_host")
    val PRIVATE_DNS_MODE_PRESENT = booleanPreferencesKey("private_dns_mode_present")
    val PRIVATE_DNS_SPECIFIER_PRESENT = booleanPreferencesKey("private_dns_specifier_present")
    val PRIVATE_DNS_TXN = longPreferencesKey("private_dns_txn")
    val PROFILE_DEVICE_PREFS = booleanPreferencesKey("profile_device_prefs_migrated")
    val LEGACY_MIGRATED = booleanPreferencesKey("legacy_migrated")
}

class DataStoreSettingsRepository(private val context: Context) : SettingsRepository {
    private val nodeStore = GlobalNodeStore(context)
    private val dataStore = context.namuSettingsDataStore
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val writeLock = Mutex()
    private val stateLock = Any()
    /** 已入队但尚未完成磁盘写入的 DataStore 任务；备份恢复前必须清零。 */
    private val pendingWrites = AtomicInteger()
    /** 已入队但尚未完成的 .conf 镜像写入；订阅提交必须等到并检查结果。 */
    private val pendingFileWrites = java.util.concurrent.CopyOnWriteArrayList<java.util.concurrent.Future<Boolean>>()

    private val _config = MutableStateFlow(AppConfig())
    override val config: StateFlow<AppConfig> = _config.asStateFlow()

    @Volatile private var assetStampCache = -1
    @Volatile private var defaultRulesMigratedCache = false
    @Volatile private var legacyAdsMigratedCache = false
    private val _activeProfile = MutableStateFlow(ConfigFileStore.DEFAULT_NAME)
    override val activeProfile = _activeProfile.asStateFlow()
    private var activeConfigCache: String
        get() = _activeProfile.value
        set(value) { _activeProfile.value = value }
    @Volatile private var privateDnsPendingCache = false
    @Volatile private var privateDnsModeCache = "opportunistic"
    @Volatile private var privateDnsHostCache = ""
    @Volatile private var privateDnsModePresentCache = false
    @Volatile private var privateDnsSpecifierPresentCache = false
    @Volatile private var privateDnsTxnCache = 0L

    init {
        // 只在首次启动读一次磁盘；之后全部走内存 StateFlow + DataStore 异步落盘。
        runBlocking(Dispatchers.IO) {
            migrateLegacyOnce()
            val p = dataStore.data.first()
            assetStampCache = p[Keys.ASSET_STAMP] ?: -1
            defaultRulesMigratedCache = p[Keys.DEFAULT_RULES_V2] ?: false
            legacyAdsMigratedCache = p[Keys.LEGACY_ADS_MIGRATED] ?: false
            activeConfigCache = p[Keys.ACTIVE_CONFIG] ?: ConfigFileStore.DEFAULT_NAME
            privateDnsPendingCache = p[Keys.PRIVATE_DNS_PENDING] ?: false
            privateDnsModeCache = p[Keys.PRIVATE_DNS_MODE] ?: "opportunistic"
            privateDnsHostCache = p[Keys.PRIVATE_DNS_HOST] ?: ""
            // 4.8.3 及更早的快照没有 presence 字段。旧快照只能按“显式写入”
            // 处理，避免升级后第一次恢复误删用户已设置的值。
            privateDnsModePresentCache = p[Keys.PRIVATE_DNS_MODE_PRESENT]
                ?: (p[Keys.PRIVATE_DNS_PENDING] == true)
            privateDnsSpecifierPresentCache = p[Keys.PRIVATE_DNS_SPECIFIER_PRESENT]
                ?: privateDnsHostCache.isNotEmpty()
            privateDnsTxnCache = p[Keys.PRIVATE_DNS_TXN] ?: 0L
            val text = p[Keys.CONFIG]
                ?: ConfigStore.baseConfigFile(context).takeIf { it.exists() && it.length() > 0 }?.readText()
                // 首次安装：ensureAssets 还没跑，baseConfigFile 可能不存在。
                // 直接读内置 default.json，避免把资产里的默认策略丢掉。
                ?: runCatching {
                    context.assets.open("default.json").bufferedReader().use { it.readText() }
                }.getOrNull()
            val stored = if (text.isNullOrBlank()) {
                AppConfig.freshDefaults()
            } else {
                runCatching { AppConfig.fromJson(text) }.getOrElse { AppConfig() }
            }
            // 2.x 起 active .conf 才是配置源；旧扁平文件先不用，等 2.2 迁移完成后再切过来。
            val activeText = ConfigFileStore.exportText(context, activeConfigCache)
            val activeProfile = activeText?.takeIf(ConfigFile::isNewFormat)
                ?.let { ConfigFile.fromExternal(it, stored) }
            val base = if (p[Keys.PROFILE_DEVICE_PREFS] == true) stored else {
                activeProfile?.general?.restoreLegacyDevicePreferences(stored) ?: stored
            }
            val loaded = activeProfile?.toAppConfig(base) ?: base
            val initialized = nodeStore.initialize(
                loaded.copy(nodes = Actions.nameSubscriptionNodes(loaded.nodes)),
                activeConfigCache,
            )
            _config.value = initialized
            // nodes.json 内嵌的提交可能比 .conf/DataStore 镜像新（上次写入中途被杀）。
            // 启动时以它为准，并立刻把活动方案文件补齐到同一版本。
            runCatching {
                ConfigStore.runProfileFileIo {
                    ConfigFileStore.save(context, activeConfigCache, initialized)
                }
            }
            if (p[Keys.PROFILE_DEVICE_PREFS] != true) {
                dataStore.edit {
                    it[Keys.CONFIG] = nodeStore.persistentConfig(initialized).toJson().toString()
                    it[Keys.PROFILE_DEVICE_PREFS] = true
                }
            }
        }
    }

    override fun applySavedProfile(name: String, config: AppConfig) {
        // 与恢复事务保持同一锁序：fileIoBarrier → stateLock。配置文件已由
        // ConfigFileGateway 在同一队列里写完，这里只提交内存与 DataStore。
        ConfigStore.withProfileFileBarrier {
            synchronized(stateLock) {
                activeConfigCache = name
                val normalized = nodeStore.synchronize(config, name)
                _config.value = normalized
                val json = nodeStore.persistentConfig(normalized).toJson().toString()
                enqueue(startUndispatched = true) {
                    dataStore.edit {
                        it[Keys.ACTIVE_CONFIG] = name
                        it[Keys.CONFIG] = json
                    }
                }
            }
        }
    }

    override fun current(): AppConfig = _config.value

    override fun activeSnapshot(): Pair<String, AppConfig> = synchronized(stateLock) {
        activeConfigCache to _config.value
    }

    override fun set(config: AppConfig) {
        ConfigStore.withProfileFileBarrier {
            synchronized(stateLock) {
                val normalized = nodeStore.synchronize(config, activeConfigCache)
                _config.value = normalized
                persist(normalized)
            }
        }
    }

    override fun update(transform: (AppConfig) -> AppConfig): AppConfig =
        ConfigStore.withProfileFileBarrier {
            synchronized(stateLock) {
                val candidate = transform(_config.value)
                if (candidate == _config.value) return@synchronized candidate
                val next = nodeStore.synchronize(candidate, activeConfigCache)
                _config.value = next
                persist(next)
                next
            }
        }

    override fun save() = ConfigStore.withProfileFileBarrier {
        synchronized(stateLock) { persist(_config.value) }
    }

    private fun enqueue(
        startUndispatched: Boolean = false,
        block: suspend () -> Unit,
    ) {
        pendingWrites.incrementAndGet()
        scope.launch(
            start = if (startUndispatched) kotlinx.coroutines.CoroutineStart.UNDISPATCHED
            else kotlinx.coroutines.CoroutineStart.DEFAULT,
        ) {
            try {
                writeLock.withLock { block() }
            } finally {
                pendingWrites.decrementAndGet()
            }
        }
    }

    /** 等已入队的快照写入全部落盘，再做磁盘读取确认。 */
    override suspend fun flush() {
        while (pendingWrites.get() > 0) delay(5)
        writeLock.withLock { dataStore.data.first() }
        // 订阅入口要求「全部落盘成功后再宣布刷新成功」：等待已排队的
        // .conf 写入并检查返回值，不能只看 DataStore。
        val futures = pendingFileWrites.toList()
        pendingFileWrites.removeAll(futures)
        val failed = futures.any { future ->
            runCatching { future.get() }.getOrDefault(false).not()
        }
        check(!failed) { "活动配置文件写入失败，本次更新已保留上一版" }
    }

    /**
     * 恢复事务专用：配置与活动配置名在同一次 edit 内写入，并等到 DataStore
     * 完成磁盘提交才返回。调用前应先 flush，避免旧异步任务反向覆盖。
     */
    override suspend fun applyRestored(config: AppConfig, activeName: String) {
        val json = synchronized(stateLock) {
            activeConfigCache = activeName
            val normalized = nodeStore.synchronize(config, activeName)
            _config.value = normalized
            nodeStore.persistentConfig(normalized).toJson().toString()
        }
        writeLock.withLock {
            dataStore.edit {
                it[Keys.ACTIVE_CONFIG] = activeName
                it[Keys.CONFIG] = json
            }
        }
    }

    private fun persist(cfg: AppConfig) {
        val json = nodeStore.persistentConfig(cfg).toJson().toString()
        enqueue(startUndispatched = true) {
            dataStore.edit { it[Keys.CONFIG] = json }
        }
        // 2.5：配置改动只写当前 active .conf，不再刷新全局 default.json。
        // DataStore 只保存设备侧兜底快照；节点/订阅/选择由 GlobalNodeStore 独立持久化。
        //
        // 入队时必须同时冻结文件名和配置快照：用户改完 A 立刻切到 B 时，
        // activeConfigCache 已经变成 B；若任务执行时才读 active，会把 A 的内容
        // 写进 B，A 反而保留旧版本。ConfigStore 是单线程队列，冻结后顺序仍可靠。
        val activeSnapshot = activeConfigCache
        pendingFileWrites += ConfigStore.submitFileIoResult {
            check(ConfigFileStore.save(context, activeSnapshot, cfg)) {
                "写入 $activeSnapshot 失败"
            }
        }
    }

    override fun assetStamp(): Int = assetStampCache

    override fun setAssetStamp(stamp: Int) {
        synchronized(stateLock) { assetStampCache = stamp }
        enqueue { dataStore.edit { it[Keys.ASSET_STAMP] = stamp } }
    }

    override fun defaultRulesMigrated(): Boolean = defaultRulesMigratedCache

    override fun markDefaultRulesMigrated() {
        synchronized(stateLock) { defaultRulesMigratedCache = true }
        enqueue { dataStore.edit { it[Keys.DEFAULT_RULES_V2] = true } }
    }

    override fun legacyAdsMigrated(): Boolean = legacyAdsMigratedCache

    override fun markLegacyAdsMigrated() {
        synchronized(stateLock) { legacyAdsMigratedCache = true }
        enqueue { dataStore.edit { it[Keys.LEGACY_ADS_MIGRATED] = true } }
    }

    override fun activeConfigName(): String = synchronized(stateLock) { activeConfigCache }

    override fun setActiveConfigName(name: String) {
        synchronized(stateLock) { activeConfigCache = name }
        enqueue { dataStore.edit { it[Keys.ACTIVE_CONFIG] = name } }
    }

    override fun privateDnsPending(): Boolean = privateDnsPendingCache
    override fun privateDnsMode(): String = privateDnsModeCache
    override fun privateDnsHost(): String = privateDnsHostCache
    override fun privateDnsModePresent(): Boolean = privateDnsModePresentCache
    override fun privateDnsSpecifierPresent(): Boolean = privateDnsSpecifierPresentCache

    override fun setPrivateDnsSnapshot(
        mode: String,
        host: String,
        modePresent: Boolean,
        specifierPresent: Boolean,
        pending: Boolean,
    ): Long {
        val transaction = synchronized(stateLock) {
            privateDnsModeCache = mode
            privateDnsHostCache = host
            privateDnsModePresentCache = modePresent
            privateDnsSpecifierPresentCache = specifierPresent
            privateDnsPendingCache = pending
            // 墙钟只用于跨进程保持单调；同一毫秒内多次尝试靠 +1 分开。
            privateDnsTxnCache = maxOf(privateDnsTxnCache + 1, System.currentTimeMillis())
            privateDnsTxnCache
        }
        enqueue(startUndispatched = true) {
            dataStore.edit {
                it[Keys.PRIVATE_DNS_MODE] = mode
                it[Keys.PRIVATE_DNS_HOST] = host
                it[Keys.PRIVATE_DNS_MODE_PRESENT] = modePresent
                it[Keys.PRIVATE_DNS_SPECIFIER_PRESENT] = specifierPresent
                it[Keys.PRIVATE_DNS_PENDING] = pending
                it[Keys.PRIVATE_DNS_TXN] = transaction
            }
        }
        return transaction
    }

    override fun setPrivateDnsPending(pending: Boolean) {
        synchronized(stateLock) {
            privateDnsPendingCache = pending
        }
        enqueue(startUndispatched = true) {
            dataStore.edit { it[Keys.PRIVATE_DNS_PENDING] = pending }
        }
    }

    /**
     * 写锁与所有 DataStore 写入共用：拿到锁说明先前的快照写入已经落盘。
     * 这里必须核对磁盘上的事务编号，不能只看 pending：上一次超时的写入
     * 可能在本轮检查之后才落盘，旧 pending=true 会把新事务误判成已备份。
     */
    override suspend fun awaitPrivateDnsSnapshot(transaction: Long): Boolean {
        if (transaction <= 0L) return privateDnsPending()
        while (true) {
            val state = writeLock.withLock {
                val p = dataStore.data.first()
                val diskTxn = p[Keys.PRIVATE_DNS_TXN] ?: 0L
                when {
                    diskTxn == transaction -> p[Keys.PRIVATE_DNS_PENDING] == true
                    diskTxn > transaction -> false
                    else -> null
                }
            }
            if (state != null) return state
            delay(10)
        }
    }

    override suspend fun awaitPrivateDnsPending(): Boolean =
        awaitPrivateDnsSnapshot(privateDnsTxnCache)

    /** 旧 SharedPreferences 一次性迁移；有 marker，重复启动不会覆盖新值。 */
    private suspend fun migrateLegacyOnce() {
        val existing = dataStore.data.first()
        if (existing[Keys.LEGACY_MIGRATED] == true) return

        val legacy = context.getSharedPreferences("namu_prefs", Context.MODE_PRIVATE)
        val legacyPrivate = context.getSharedPreferences("namu_private_dns", Context.MODE_PRIVATE)
        val fallbackConfig = legacy.getString("config_json", null)
            ?: ConfigStore.baseConfigFile(context).takeIf { it.exists() && it.length() > 0 }?.readText()

        dataStore.edit { p ->
            if (p[Keys.CONFIG].isNullOrBlank() && !fallbackConfig.isNullOrBlank()) {
                p[Keys.CONFIG] = fallbackConfig
            }
            if (p[Keys.ASSET_STAMP] == null) {
                p[Keys.ASSET_STAMP] = legacy.getInt("assets_stamp", -1)
            }
            if (p[Keys.DEFAULT_RULES_V2] == null) {
                p[Keys.DEFAULT_RULES_V2] = legacy.getBoolean("default_rules_v2", false)
            }
            if (p[Keys.LEGACY_ADS_MIGRATED] == null) {
                p[Keys.LEGACY_ADS_MIGRATED] = legacy.getBoolean("legacy_ads_migrated", false)
            }
            if (p[Keys.ACTIVE_CONFIG] == null) {
                p[Keys.ACTIVE_CONFIG] = legacy.getString("active_config_file", ConfigFileStore.DEFAULT_NAME)
                    ?: ConfigFileStore.DEFAULT_NAME
            }
            if (p[Keys.PRIVATE_DNS_PENDING] == null) {
                p[Keys.PRIVATE_DNS_PENDING] = legacyPrivate.getBoolean("pending", false)
            }
            if (p[Keys.PRIVATE_DNS_MODE] == null) {
                p[Keys.PRIVATE_DNS_MODE] = legacyPrivate.getString("mode", "opportunistic") ?: "opportunistic"
            }
            if (p[Keys.PRIVATE_DNS_HOST] == null) {
                p[Keys.PRIVATE_DNS_HOST] = legacyPrivate.getString("host", "") ?: ""
            }
            p[Keys.LEGACY_MIGRATED] = true
        }
    }
}
