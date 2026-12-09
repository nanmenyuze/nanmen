package com.namu.dns

import com.namu.dns.core.config.REMOTE_RULE_SOURCE

import android.content.Context
import android.os.Build
import com.namu.dns.core.config.ScriptConfig
import com.namu.dns.core.config.SsidTrigger
import com.namu.dns.core.config.normalizeMitmAppMode
import com.namu.dns.core.repository.NodeIdentity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object ConfigStore {
    /** 回滚快照的规则集原文缺失/重写失败：必须中止整份快照，不能用旧 UID。 */
    class RollbackRuleSetException(message: String) : IllegalStateException(message)

    /** 模块正文/依赖/聚合按版本目录发布；此锁保证同一时刻只有一个重建在抓取快照。 */
    private val moduleBuildLock = Any()
    /** 模块「正文 + 清单 + 聚合」发布代次；导出用它在读前读后校验同一版本。 */
    private val modulePublishEpoch = java.util.concurrent.atomic.AtomicLong(0L)
    private const val MODULE_VERSION_PREFIX = "modules-build-"
    private const val MODULE_VERSION_POINTER = "modules-current.txt"
    /** 脚本运行时持久化存储；不能进入模块快照，也不能被回滚覆盖。 */
    private const val SCRIPT_STORE_FILE = "store.json"

    /** 模块正文写入与版本抓取共用一把锁，避免快照复制到写了一半的模块文件。 */
    internal fun <T> withModuleBuildLock(block: () -> T): T = synchronized(moduleBuildLock) { block() }

    internal fun modulePublishToken(): Long = modulePublishEpoch.get()

    /** 只有偶数代次代表发布事务之间；奇数表示正文已换、清单/聚合尚未完成。 */
    internal fun isStableModulePublishToken(token: Long): Boolean = token % 2L == 0L

    /**
     * 把「正文提交 → 清单写入 → 聚合重建 → seal」包成一个发布事务。
     * 导出只需比较前后代次，不必持有模块构建锁；中途有发布就整包重试。
     */
    internal fun <T> withModulePublish(block: () -> T): T {
        modulePublishEpoch.incrementAndGet()
        try {
            return block()
        } finally {
            modulePublishEpoch.incrementAndGet()
        }
    }

    internal fun scriptNodeEnvironment(node: NodeInfo): Map<String, String> = mapOf(
        "nodeName" to node.name,
        "nodeType" to node.type,
        "nodeServer" to node.server,
        "nodePort" to node.port.toString(),
    )

    internal fun profileRoutingRules(cfg: AppConfig): List<RuleItem> =
        if (cfg.mode == "rule") cfg.rules.filter {
            it.enabled && isImportedRoutingRule(it) &&
                it.type !in NON_ROUTING_TYPES && it.type !in FINAL_RULE_TYPES
        } else emptyList()

    internal fun routingRules(
        cfg: AppConfig,
        global: GlobalRuleStore.State,
        modules: List<RuleItem> = emptyList(),
        expand: (List<RuleItem>) -> List<RuleItem>,
    ): List<RuleItem> {
        val local = if (global.localRulesEnabled) {
            global.localRules.filter { it.enabled && it.type !in NON_ROUTING_TYPES }
        } else emptyList()
        val seen = local.mapTo(HashSet()) { routingRuleKey(it) }
        // 引用行可能写 URL，也可能写规则集 id：前置过滤与展开必须共用同一套解析口径，
        // 只认 URL 会把按 id 保存的引用整条跳过（规则集明明启用却不生效）。
        // 整表 REJECT 的 DNS 过滤源也会保留分流引用：只有确实带
        // REJECT 引用行的非 routingOnly 源才放行，普通 DNS 过滤源不能
        // 因为列表里有一条同名 URL 就误参与分流。
        val enabledRoutingKeys = global.ruleSets.filter { it.routingOnly && it.enabled }
            .flatMap { listOf(it.url, it.id) }.toHashSet()
        val blockRefKeys = profileRoutingRules(cfg).asSequence()
            .filter { it.source == REMOTE_RULE_SOURCE }
            .filter { r ->
                val a = r.action.trim().lowercase()
                a == "block" || a == "deny" || a.startsWith("reject")
            }
            .flatMap { sequenceOf(it.value) }
            .toHashSet()
        val enabledBlockKeys = global.ruleSets.filter { it.enabled }
            .flatMap { listOf(it.url, it.id) }
            .filter { it in blockRefKeys }
            .toHashSet()
        val enabledRemoteKeys = (enabledRoutingKeys + enabledBlockKeys).toHashSet()
        val profile = profileRoutingRules(cfg)
            .filter { it.source != REMOTE_RULE_SOURCE || it.value in enabledRemoteKeys }
            .filter { seen.add(routingRuleKey(it)) }
        val (subscriptions, config) = profile.partition(::isSubscriptionRoutingRule)
        var order = 0L
        return expand(local).map { rule ->
            prepareRoutingRule(rule, "本地规则", GlobalRuleStore.ID_LOCAL_RULES, "dns", order++)
        } + expand(config).map { rule ->
            prepareRoutingRule(rule, "当前配置", "config", "route", order++)
        } + modules.map { rule ->
            // 模块规则与手写规则共用同一套 action 转换：布尔字段只用于壳层
            // 去重/展示，内核只认 action 里的修饰符尾段。
            rule.copy(action = ruleActionWithModifiers(rule))
        } + expand(subscriptions).map { rule ->
            prepareRoutingRule(rule, "订阅", rule.subscriptionSource.ifBlank { "config" }, "route", order++)
        }
    }

    private val PROFILE_RULE_SOURCES = setOf("Clash 导入", "[Rule]", REMOTE_RULE_SOURCE)
    private val NON_ROUTING_TYPES = setOf("URL-REGEX", "USER-AGENT")
    private val FINAL_RULE_TYPES = setOf("FINAL", "MATCH")

    /**
     * 3.8.4：规则源重排同步重排 cfg.rules 里的 RULE-SET/DOMAIN-SET 引用行。
     * 只交换引用行自身占的槽位，手写/订阅规则位置不动；纯函数便于单测。
     */
    internal fun reorderRuleSetReferences(rules: List<RuleItem>, sourceOrder: List<RuleSource>): List<RuleItem> {
        val position = HashMap<String, Int>()
        sourceOrder.forEachIndexed { i, s ->
            position[s.id] = i
            position[s.url] = i
        }
        fun refIndex(rule: RuleItem): Int? {
            if (rule.type != "RULE-SET" && rule.type != "DOMAIN-SET") return null
            if (rule.source != REMOTE_RULE_SOURCE) return null
            return position[rule.value]
        }
        val slots = rules.withIndex().filter { refIndex(it.value) != null }.map { it.index }
        if (slots.size < 2) return rules
        val sorted = slots.map { rules[it] }.sortedBy { refIndex(it) ?: Int.MAX_VALUE }
        val out = rules.toMutableList()
        slots.forEachIndexed { i, slot -> out[slot] = sorted[i] }
        return out
    }

    private fun isSubscriptionRoutingRule(rule: RuleItem): Boolean =
        rule.subscriptionSource.isNotBlank() || rule.source == "订阅"

    internal fun isImportedRoutingRule(rule: RuleItem): Boolean =
        isSubscriptionRoutingRule(rule) || rule.source in PROFILE_RULE_SOURCES

    private fun routingRuleKey(rule: RuleItem): String =
        "${rule.type}|${rule.value}|${rule.action}|${rule.extendedMatch}|${rule.preMatch}|${rule.noResolve}"

    private fun prepareRoutingRule(
        rule: RuleItem,
        sourceName: String,
        sourceId: String,
        section: String,
        order: Long,
    ): RuleItem = rule.copy(
        action = ruleActionWithModifiers(rule),
        source = rule.source.ifBlank { sourceName },
        meta = rule.meta ?: makeMeta(
            section, "${rule.type}|${rule.value}|${rule.action}", sourceId, sourceName, order,
        ),
    )

    /**
     * 内核只从 action 尾段识别 pre-matching / extended-matching；RuleItem 的布尔
     * 字段必须在最终下发前合入 action，模块规则和模块规则集引用同样走这里。
     */
    private fun ruleActionWithModifiers(rule: RuleItem): String = buildString {
        val baseAction = rule.action.substringBefore(',').trim()
        append(rule.action)
        if (rule.extendedMatch && !rule.action.split(',').any { it.trim().equals("extended-matching", true) }) {
            append(",extended-matching")
        }
        if (rule.preMatch && baseAction.equals("block", true) &&
            !rule.action.split(',').any { it.trim().equals("pre-matching", true) }
        ) {
            append(",pre-matching")
        }
    }

    private fun shortRuleId(vararg parts: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(parts.joinToString("|").toByteArray())
        return digest.joinToString("") { "%02x".format(it) }.take(12)
    }

    private fun makeMeta(
        section: String,
        key: String,
        sourceId: String,
        sourceName: String,
        order: Long,
    ): RuleMeta = RuleMeta(
        section = section,
        key = key,
        ruleId = shortRuleId(sourceId, section, key),
        sourceType = section,
        sourceId = sourceId.ifBlank { "config" },
        sourceName = sourceName.ifBlank { "当前配置" },
        order = order,
    )

    /** 配置文件自身的规则身份；模块规则优先，手写/当前配置只在同名 key 上补位。 */
    private fun configMeta(section: String, key: String, order: Long): RuleMeta =
        makeMeta(section, key, "config", "当前配置", order)

    /** 配置文件落盘统一走单线程队列：不阻塞主线程，且保证写入顺序。 */
    private val fileIo = java.util.concurrent.Executors.newSingleThreadExecutor()

    /**
     * 入队与“等待队列清空后执行”必须互斥：备份恢复要先把旧写入排完，
     * 再在同一个队列边界内提交恢复文件和 DataStore；否则恢复直写 .conf 后，
     * 队列里旧的普通保存还会晚一步覆盖回去。
     */
    private val fileIoBarrier = java.util.concurrent.locks.ReentrantLock()

    fun submitFileIo(task: () -> Unit) {
        fileIoBarrier.lock()
        try {
            fileIo.execute { runCatching { task() } }
        } finally {
            fileIoBarrier.unlock()
        }
    }

    /** 与普通保存同队列，但返回 Future；订阅提交用它确认 .conf 真的落盘。 */
    fun submitFileIoResult(task: () -> Unit): java.util.concurrent.Future<Boolean> {
        fileIoBarrier.lock()
        try {
            return fileIo.submit(java.util.concurrent.Callable { runCatching { task() }.isSuccess })
        } finally {
            fileIoBarrier.unlock()
        }
    }

    /**
     * 配置状态与配置文件的统一事务边界。
     *
     * 普通保存以前在持有 DataStore stateLock 时再 submitFileIo（stateLock →
     * fileIoBarrier），而备份恢复在 fileIoBarrier 内调用 applyRestored
     * （fileIoBarrier → stateLock），两边反向会互等。所有同时碰这两把锁的
     * 路径必须先拿 fileIoBarrier，再进 stateLock；此函数就是那个唯一入口。
     */
    fun <T> withProfileFileBarrier(task: () -> T): T {
        fileIoBarrier.lock()
        try {
            return task()
        } finally {
            fileIoBarrier.unlock()
        }
    }

    /** 等待已入队的配置写入，然后读取或写入指定方案。 */
    fun <T> runProfileFileIo(task: () -> T): T {
        fileIoBarrier.lock()
        try {
            return fileIo.submit(java.util.concurrent.Callable { task() }).get()
        } finally {
            fileIoBarrier.unlock()
        }
    }

    fun baseConfigFile(context: Context): File = File(context.filesDir, "default.json")

    fun ensureAssets(context: Context, settings: com.namu.dns.core.repository.SettingsRepository, config: com.namu.dns.core.repository.ConfigRepository) {
        val stamp = settings.assetStamp()
        val dir = context.filesDir
        if (!baseConfigFile(context).exists()) {
            // 首次安装时拷贝内置的基础配置；失败则回退到当前内存配置。
            try {
                context.assets.open("default.json").use { input ->
                    baseConfigFile(context).outputStream().use { output -> input.copyTo(output) }
                }
            } catch (_: Exception) {
                try { baseConfigFile(context).writeText(settings.current().toJson().toString(2)) } catch (_: Exception) {}
            }
        }
        // 1.7 的默认规则带有 github/google -> proxy；没有节点时这两条会被无节点策略阻断。
        // 只迁移一次，之后用户手动添加的同名规则不会被反复删除。
        if (!settings.defaultRulesMigrated()) {
            val cfg = settings.current()
            val legacy = setOf(
                RuleItem("DOMAIN-SUFFIX", "github.com", "proxy"),
                RuleItem("DOMAIN-SUFFIX", "google.com", "proxy"),
            )
            if (cfg.nodes.isEmpty() && cfg.rules.any { it in legacy }) {
                settings.update { it.copy(rules = it.rules.filterNot { rule -> rule in legacy }) }
            }
            settings.markDefaultRulesMigrated()
        }
        // 不再内置广告规则：删除旧版本内置的 ads.txt，仅保留用户从 URL 下载的规则
        val bundledAds = File(dir, "ads.txt")
        if (bundledAds.exists()) bundledAds.delete()
        val downloaded = File(dir, "ads_url.txt")
        val legacyCustom = File(dir, "ads_custom.txt")
        // 旧版 ads_custom.txt 只迁移一次。否则用户删掉最后一条本地域名后，
        // 下次启动仍会从旧文件把它“复活”。
        if (!settings.legacyAdsMigrated()) {
            if (legacyCustom.exists() && legacyCustom.length() > 0) {
                val cfg = settings.current()
                if (cfg.customAds.isEmpty()) {
                    val domains = legacyCustom.readLines()
                        .mapNotNull { normalizeAdsDomain(it) }
                        .distinct()
                    if (domains.isNotEmpty()) settings.update { it.copy(customAds = domains) }
                }
            }
            settings.markLegacyAdsMigrated()
        }
        // 下载中断或文件损坏时回滚到上一份可用规则
        if (!downloaded.exists() || downloaded.length() == 0L) {
            val backup = File(dir, "ads_url.txt.bak")
            if (backup.exists() && backup.length() > 0) {
                try { backup.copyTo(downloaded, overwrite = true) } catch (_: Exception) {}
            }
        }
        File(dir, "ads_url.txt.tmp").delete()
        File(dir, "modules").mkdirs()
        // 3.0.18：规则/模块全局化迁移（幂等），必须先于聚合重建。
        GlobalRuleStore.migrateIfNeeded(context, config)
        // 4.7：详情页旧版写进方案 mitm 的改写/脚本参数，一次性并入全局入口。
        GlobalRuleStore.migrateProfileMitm(context, config.current())
        // 多规则源同样在下载中断时保留上一份可用文件
        val cfg = settings.current()
        // 模块文件变化后重建合并规则；启动时也保证聚合文件存在。
        rebuildModules(context, cfg)
        val profileCacheMigration = File(dir, "profile_rule_cache_migrated")
        if (!profileCacheMigration.exists()) {
            runCatching {
                if (cfg.rulesUrl.isNotBlank() && downloaded.length() > 0L && !rulesFile(context, cfg.rulesUrl, settings.activeConfigName()).exists()) {
                    downloaded.copyTo(rulesFile(context, cfg.rulesUrl, settings.activeConfigName()), overwrite = false)
                }
                cfg.ruleSources.forEach { source ->
                    val legacy = ruleSourceFile(context, source.id)
                    val target = ruleSourceFile(context, source, settings.activeConfigName())
                    if (legacy.length() > 0L && !target.exists()) legacy.copyTo(target)
                }
                profileCacheMigration.writeText("1")
            }
        }
        GlobalRuleStore.state.ruleSets.forEach { src ->
            val target = globalRuleSetFile(context, src.url)
            val backup = File(target.parentFile, target.name + ".bak")
            if (!target.exists() || target.length() == 0L) {
                if (backup.exists() && backup.length() > 0) {
                    try { backup.copyTo(target, overwrite = true) } catch (_: Exception) {}
                }
            }
            File(target.parentFile, target.name + ".tmp").delete()
        }
        val names = listOf("cn_domains.txt", "cnip.txt", "geoip_v4.bin", "asn_v4.bin")
        val needCopy = stamp != BuildConfig.VERSION_CODE ||
            names.any { !File(dir, it).exists() }
        if (!needCopy) return
        names.forEach { name ->
            try {
                val target = File(dir, name)
                if (stamp != BuildConfig.VERSION_CODE || !target.exists()) {
                    context.assets.open(name).use { input ->
                        target.outputStream().use { output -> input.copyTo(output) }
                    }
                }
            } catch (_: Exception) {
            }
        }
        settings.setAssetStamp(BuildConfig.VERSION_CODE)
    }

    /**
     * 模块版本快照：一次配置应用只读一次模块指针和 modules_mitm.json。
     * 建 TUN、重载判断、生成内核 JSON 都从同一份快照取值，避免中途发布
     * 新模块版本时 Android 路由和内核读到不同的 IPv6/Host 设置。
     */
    data class ModuleSnapshot(
        val version: java.io.File?,
        val enabled: Boolean,
        val mitm: JSONObject?,
    ) {
        fun effectiveIpv6(cfg: AppConfig): Boolean = ConfigStore.effectiveIpv6(cfg, mitm)
    }

    fun moduleSnapshot(context: Context): ModuleSnapshot {
        val enabled = GlobalRuleStore.enabledModules().isNotEmpty()
        val version = moduleVersionDir(context)
        // 已停用模块时不再读旧模块文件：否则上一版模块的 ipv6=false 会继续生效。
        val mitm = if (enabled && version != null) {
            runCatching { JSONObject(moduleMitmFile(context, version).readText()) }.getOrNull()
        } else {
            null
        }
        return ModuleSnapshot(version, enabled, mitm)
    }

    /**
     * 内核实际生效的 IPv6 开关：显式配置优先，否则取启用模块的 generalOptions.ipv6。
     * 建 TUN、下发 IPv6 DNS、判断是否需要重建必须共用这一个值，不能一处按
     * 「未设置=开启」、另一处按模块的 false 处理。
     */
    fun effectiveIpv6(context: Context, cfg: AppConfig): Boolean =
        effectiveIpv6(cfg, moduleSnapshot(context).mitm)

    internal fun effectiveIpv6(cfg: AppConfig, moduleMitm: JSONObject?): Boolean =
        cfg.ipv6
            ?: moduleMitm?.optJSONObject("generalOptions")?.takeIf { it.has("ipv6") }
                ?.let { it.optString("ipv6").equals("true", true) || it.optString("ipv6") == "1" }
            ?: true

    /**
     * 规则集正文摘要；读取失败返回空串，诊断按「未记录」处理。
     * 走 [RuleFileCache]：同一次启动里正文已为分流展开/回滚冻结读过，不再重读。
     */
    internal fun ruleSetDigest(context: Context, url: String): String = runCatching {
        val f = globalRuleSetFile(context, url)
        if (!f.isFile) return@runCatching ""
        RuleFileCache.digest(f).orEmpty()
    }.getOrDefault("")

    /** 上一次 buildNative 的分项耗时（诊断用，毫秒）。 */
    @Volatile
    internal var lastBuildDetail: String = ""

    /** 单调时钟毫秒：不用 SystemClock，纯文件路径的单测也能覆盖计时分支。 */
    private fun nowMs(): Long = System.nanoTime() / 1_000_000

    /** 上一次回滚快照的分项（份数 / 哈希 / 比对 / 写入，毫秒）。 */
    @Volatile
    internal var lastFreezeDetail: String = ""

    /** 冻结一趟的累计耗时，只在冻结线程内使用。 */
    private class FreezeStats {
        var files = 0
        var parseMs = 0L
        var serializeMs = 0L
        var hashMs = 0L
        var compareMs = 0L
        var writeMs = 0L
    }

    /**
     * 生成内核配置并直接返回对象：启动链路要用它做 MTU 回填、冻结快照，
     * 每次都 `toString()` → `JSONObject(...)` 往返一次 1.9 MB 是纯浪费。
     * 需要字符串的调用方仍用 [buildNative]。
     */
    internal fun buildNativeObject(
        context: Context,
        cfg: AppConfig,
        profileName: String = ConfigFileStore.activeName(context),
        network: android.net.Network? = null,
        module: ModuleSnapshot? = null,
    ): JSONObject {
        val dir = context.filesDir
        // 一次构建固定使用同一个模块版本：不能用当前指针逐个文件取路径，
        // 否则构建中途发布新版本会拼出「新聚合 + 旧依赖」的混合配置。
        val modules = module ?: moduleSnapshot(context)
        val moduleVersion = modules.version
        val ads = mutableListOf<File>()
        // 规则文件 → 归属名，只用于 DNS 命中归因（日志显示「哪份规则集命中」），不改匹配。
        val adsLabels = LinkedHashMap<String, String>()
        val adsIds = LinkedHashMap<String, String>()
        // 有远端 manifest 的多规则源时，以 manifest 为准；否则兼容旧的单 rulesUrl。
        GlobalRuleStore.enabledRuleSets().filterNot { it.routingOnly }.forEach { src ->
            val f = globalRuleSetFile(context, src.url)
            if (f.exists() && f.length() > 0) {
                ads.add(f)
                adsLabels[f.absolutePath] = src.displayName.ifBlank {
                    src.url.substringAfterLast('/').ifBlank { "规则集" }.take(36)
                }
                // 快照路径会随回滚变化：内核按稳定来源 ID 上报实际加载数，
                // 界面再按 ID 查，避免一直显示下载行数。
                adsIds[f.absolutePath] = src.id
            }
        }
        // 手动维护的本地广告域名，与服务器 URL 规则相互独立。
        val custom = File(dir, "ads_custom.txt")
        custom.writeText(
            (if (GlobalRuleStore.state.localRulesEnabled) GlobalRuleStore.state.localAds else emptyList())
                .mapNotNull { normalizeAdsDomain(it) }
                .distinct()
                .joinToString("\n") { "||$it^" },
        )
        if (custom.length() > 0) {
            ads.add(custom)
            adsLabels[custom.absolutePath] = "本地广告域名"
        }

        // 小火箭式模块：启用中的模块规则合并到本地过滤/分流。
        val moduleBlock = moduleBlockFile(context, moduleVersion)
        if (modules.enabled && moduleBlock.exists() && moduleBlock.length() > 0) {
            ads.add(moduleBlock)
            adsLabels[moduleBlock.absolutePath] = "模块拦截"
        }

        val root = JSONObject()
        // MITM/Host 分区：active 配置 + 启用模块合并。DNS 也要读同一份 Host 映射。
        val moduleMitm = modules.mitm
        val hostMeta = LinkedHashMap<String, RuleMeta>()
        moduleMitm?.optJSONArray("ruleMeta")?.let { a ->
            for (i in 0 until a.length()) {
                val m = a.optJSONObject(i)?.let { RuleMeta.fromJson(it) }
                if (m != null && m.section == "host") hostMeta[m.key] = m
            }
        }
        var hostMetaOrder = (hostMeta.values.maxOfOrNull { it.order } ?: -1L) + 1
        cfg.mitm.hostMappings.forEach { (k, _) ->
            val key = k.trim().lowercase()
            if (key.isNotBlank()) hostMeta[key] = configMeta("host", key, hostMetaOrder++)
        }
        root.put("mode", cfg.mode)
        // 诊断必须展示「这一次内核实际加载的模块/规则集」，不能拿当前保存值冒充。
        // 把构建这份 JSON 时的模块版本、启用名单一并写进快照；回滚重放旧 JSON 时
        // 诊断仍能看到旧版本，而不是页面切回新配置后的复选框。
        root.put("applied_modules", JSONObject().apply {
            put("version", moduleVersion?.name.orEmpty())
            put("enabled", modules.enabled)
            put("ids", JSONArray().apply {
                GlobalRuleStore.enabledModules().forEach { put(it.id) }
            })
            put("names", JSONArray().apply {
                GlobalRuleStore.enabledModules().forEach { put(it.name) }
            })
        })
        // 分项计时：这三段是壳层启动的主要开销，诊断里要能看到各自多少。
        val tDigest0 = nowMs()
        val appliedRuleSets = JSONArray().apply {
            GlobalRuleStore.enabledRuleSets().forEach { src ->
                put(JSONObject().apply {
                    put("id", src.id)
                    put("name", src.name)
                    put("url", src.url)
                    put("routing_only", src.routingOnly)
                    // 内容版本：仅比较启用名单会把「同 ID 换源/改正文」误判成已生效。
                    put("updated_at", src.updatedAt)
                    put("digest", ruleSetDigest(context, src.url))
                })
            }
        }
        val digestMs = nowMs() - tDigest0
        root.put("applied_rule_sets", appliedRuleSets)
        // 仅过滤/DNS-only 全部直连，节点不参与转发：不下发节点表，
        // 节点表的问题（重名、坏字段、订阅残留）不再拖累这两种模式的启动。
        val nodelessMode = cfg.mode == "filter_only" || cfg.mode == "dns_only"
        val defaultNodeId = cfg.selectionIds[NodeIdentity.DEFAULT_GROUP]
            ?: NodeIdentity.idForReference(cfg.nodes, cfg.selected)
            ?: cfg.selected.orEmpty()
        root.put("selected", if (nodelessMode) "" else defaultNodeId)
        root.put("final_policy", cfg.finalPolicy)
        // 3.9.8：广告过滤总闸删除，拦截全由规则/模块定义；内核恒装广告规则源。
        root.put("block_enabled", true)
        root.put("block_mode", cfg.blockMode)
        root.put("cn_direct", cfg.cnDirect)
        root.put("block_when_no_node", cfg.blockWhenNoNode)
        root.put("fake_ip", cfg.fakeIp)
        // Fake-IP 映射落盘（内核 1.1.0：mihomo/sing-box cache_file 同款），重启后连接层仍能反查域名
        root.put("fake_ip_file", File(context.filesDir, "namu_fakeip.json").absolutePath)
        // D2/D3：轻量命中摘要与小时历史；关闭命中摘要后内核不写盘。
        root.put("hit_history_file", File(File(context.filesDir, "stats"), "history.json").absolutePath)
        root.put("sniff", cfg.sniff)
        root.put(
            "ipv6",
            effectiveIpv6(cfg, moduleMitm),
        )
        root.put(
            "prefer_ipv6",
            cfg.preferIpv6
                ?: moduleMitm?.optJSONObject("generalOptions")?.takeIf { it.has("prefer-ipv6") }
                    ?.let { it.optString("prefer-ipv6").equals("true", true) || it.optString("prefer-ipv6") == "1" }
                ?: false,
        )
        root.put("skip_proxy", JSONArray().apply { cfg.skipProxyHosts.forEach { put(it) } })
        root.put("mtu", cfg.mtu.coerceIn(1280, 9000))
        root.put("bbr", cfg.bbr)
        root.put("tun_rx_checksum_verify", cfg.tunRxChecksumVerify)
        root.put("quicFallback", cfg.quicFallback)
        // 局域网直连基线：内核在「用户规则全都没命中」之后判定，显式规则仍优先。
        root.put("lanDirect", cfg.lanDirect)
        root.put("block_dot", true)
        // 「system」表示手机当前底层网络的 DNS；下发前转成内核可用的 UDP 地址。
        val sysDns = SystemDns.selection(context, network)
        fun resolveDnsList(raw: String, systemValue: String?): String = raw.split(',', '\n')
            .map { it.trim() }.filter { it.isNotBlank() }
            .joinToString(",") { value ->
                if (SystemDns.isFollow(value)) systemValue.orEmpty() else value
            }
        val effectiveUpstream = resolveDnsList(cfg.dnsUpstream, sysDns.primaryUpstream ?: SystemDns.FAIL_CLOSED)
            .ifBlank { sysDns.primaryUpstream ?: SystemDns.FAIL_CLOSED }
        val effectiveFallback = resolveDnsList(cfg.dnsFallback, sysDns.secondaryUpstream)
        root.put(
            "dns",
            JSONObject().apply {
                put("upstream", effectiveUpstream)
                put("fallback", if (cfg.allowDnsFallback) effectiveFallback else "")
                put("bootstrap", cfg.dnsBootstrap)
                put("headers", JSONObject().apply {
                    if (cfg.dnsHeaderName.isNotBlank() && cfg.dnsHeaderValue.isNotBlank()) {
                        put(cfg.dnsHeaderName.trim(), cfg.dnsHeaderValue)
                    }
                })
                // [Host] 是 DNS 配置态：当前配置优先，模块只补未占用的 key。
                put("hosts", JSONObject().apply {
                    val merged = LinkedHashMap<String, String>()
                    cfg.mitm.hostMappings.forEach { (k, v) ->
                        if (k.isNotBlank() && v.isNotBlank()) merged[k.trim().lowercase()] = v.trim()
                    }
                    moduleMitm?.optJSONObject("hostMappings")?.let { h ->
                        h.keys().forEach { k ->
                            val v = h.optString(k, "").trim()
                            val key = k.trim().lowercase()
                            if (key.isNotBlank() && v.isNotBlank() && !merged.containsKey(key)) merged[key] = v
                        }
                    }
                    merged.forEach { (k, v) -> put(k, v) }
                })
                put("host_meta", JSONArray(hostMeta.values.map { it.toJson() }))
                put("cache_ttl", cfg.dnsCacheTtl)
                put("cache_size", 2048)
                put("block_ttl", cfg.blockTtl)
                put("negative_ttl", 30)
                put("fallback_filter", cfg.fallbackFilter)
                put("fallback_geo_check", cfg.fallbackGeoCheck)
                put("query_log", cfg.dnsQueryLog)
                put("block_aaaa", cfg.blockAaaa)
                // [DNS] 按域名策略：当前配置优先，模块只补未占用的 pattern。
                put("policies", JSONArray().apply {
                    val merged = LinkedHashMap<String, String>()
                    cfg.dnsPolicies.forEach {
                        if (it.pattern.isNotBlank() && it.servers.isNotBlank()) merged[it.pattern.trim().lowercase()] = it.servers.trim()
                    }
                    moduleMitm?.optJSONArray("dnsPolicies")?.let { arr ->
                        for (i in 0 until arr.length()) {
                            val o = arr.optJSONObject(i) ?: continue
                            val k = o.optString("pattern").trim().lowercase()
                            val v = o.optString("servers").trim()
                            if (k.isNotBlank() && v.isNotBlank() && !merged.containsKey(k)) merged[k] = v
                        }
                    }
                    merged.forEach { (k, v) -> put(JSONObject().put("pattern", k).put("servers", v)) }
                })
                // always-real-ip / fake-ip-filter：当前配置优先，模块只补未占用条目。
                put("fake_ip_filter", JSONArray().apply {
                    val merged = LinkedHashSet<String>()
                    cfg.alwaysRealIp.forEach { if (it.isNotBlank()) merged += it.trim().lowercase() }
                    moduleMitm?.optJSONArray("alwaysRealIp")?.let { arr ->
                        for (i in 0 until arr.length()) {
                            val v = arr.optString(i).trim().lowercase()
                            if (v.isNotBlank()) merged += v
                        }
                    }
                    merged.forEach { put(it) }
                })
                put(
                    "hijack",
                    cfg.dnsHijack
                        ?: moduleMitm?.optJSONObject("generalOptions")?.takeIf { it.has("hijack-dns") }
                            ?.let { com.namu.dns.core.config.parseHijackDns(it.optString("hijack-dns")) }
                        ?: true,
                )
                // 缓存落盘（sing-box cache_file 同款）：重启后热域直接命中。
                // 跟随系统 DNS 时把实际承接网络纳入作用域：不同网络可能下发
                // 完全相同的 192.168.1.1，却给出不同答案。
                put("cache_file", File(context.filesDir, "namu_cache.json").absolutePath)
                put(
                    "cache_network",
                    if (SystemDns.usesSystem(cfg.dnsUpstream) ||
                        SystemDns.usesSystem(cfg.dnsFallback) ||
                        SystemDns.usesLanResolver(cfg.dnsUpstream, cfg.dnsFallback)
                    ) {
                        sysDns.networkKey
                    } else {
                        ""
                    },
                )
            },
        )
        // 回滚/冷启动重放时要按新网络重新解析「跟随系统」的 DNS。内核配置里
        // 只有解析后的地址，必须额外保存原始表达式，不能拿旧网络地址硬套。
        if (SystemDns.usesSystem(cfg.dnsUpstream) ||
            SystemDns.usesSystem(cfg.dnsFallback) ||
            SystemDns.usesLanResolver(cfg.dnsUpstream, cfg.dnsFallback)
        ) {
            root.put("_dns_signature", SystemDns.signature(sysDns))
            root.put("_dns_sample_network", sysDns.networkKey)
            root.put("_dns_sample_seq", sysDns.observationSeq)
        }
        // 节点选择时钟与 DNS 来源无关；静态 DNS 下也必须写入，否则热重载会拿旧 JSON 覆盖刚点选的值。
        root.put("_selection_revision", NodeSelectionRevision.current())
        if (SystemDns.usesSystem(cfg.dnsUpstream) || SystemDns.usesSystem(cfg.dnsFallback)) {
            root.put("_raw_dns_upstream", cfg.dnsUpstream)
            root.put("_raw_dns_fallback", cfg.dnsFallback)
            root.put("_raw_allow_dns_fallback", cfg.allowDnsFallback)
        }
        root.put("nodes", JSONArray().apply {
            if (!nodelessMode) cfg.nodes.forEach { put(it.toJson(includeSource = false)) }
        })
        val moduleRules = if (modules.enabled) {
            runCatching { JSONArray(moduleRulesFile(context, moduleVersion).readText()) }.getOrNull()
        } else null
        root.put("proxy_groups", JSONArray().apply {
            if (!nodelessMode) cfg.proxyGroups.forEach { g ->
                put(JSONObject().apply {
                    put("name", g.name)
                    put("type", g.type)
                    put("members", JSONArray().apply { g.members.forEach { put(it) } })
                    put("test_url", g.testUrl)
                    put("interval", g.interval)
                    put("timeout", g.timeout)
                    put("tolerance", g.tolerance)
                    put("failure_threshold", g.failureThreshold)
                    put("recovery_threshold", g.recoveryThreshold)
                    put("no_node_action", g.noNodeAction)
                    put("lb_mode", g.lbMode)
                    put("switch_interval", g.switchInterval)
                })
            }
        })
        root.put("group_selections", JSONObject().apply {
            if (nodelessMode) return@apply
            cfg.proxyGroups.forEach { group ->
                val ref = cfg.selectionIds[group.name] ?: cfg.groupSelections[group.name]
                // 子策略组引用不是 nodeId，不能再被 idForReference 丢掉；按父组成员
                // 原样写入，内核的 with_node_selection 会把它当组名校验。
                val id = NodeIdentity.idForReference(cfg.nodes, ref)
                    ?: ref?.trim()?.takeIf { it.isNotEmpty() && group.members.contains(it) }
                if (!id.isNullOrBlank()) put(group.name, id)
            }
        })
        // ⑩ 规则源里的 URL-REGEX/USER-AGENT 不进连接级路由，收集后下沉 MITM 分区。
        val ruleSetHttpSinks = mutableListOf<Pair<RuleItem, RuleSource?>>()
        // 3.9.3：规则集展开结果按正文哈希落盘缓存，正文没变就不再重新解析一遍。
        val expandCache = RuleSetExpandCache.directory(context)
        // ② 规则源展开条目自带归因 meta：否则 prepareRoutingRule 兜底归到 config，
        // 内核 per-source 计数拿不到规则源 id，UI 条数绑不上。
        var ruleSetMetaOrder = 0L
        val tRules0 = nowMs()
        var prepareMs = 0L
        var sinksMs = 0L
        root.put("rules", JSONArray().apply {
            val modules = (0 until (moduleRules?.length() ?: 0)).mapNotNull { i ->
                moduleRules?.optJSONObject(i)?.let(RuleItem::fromJson)
            }
            val global = GlobalRuleStore.state
            routingRules(cfg, global, modules) { rules ->
                val routed = rules.flatMap { rule ->
                    if (rule.type != "RULE-SET" && rule.type != "DOMAIN-SET") return@flatMap listOf(rule)
                    val remote = rule.source == REMOTE_RULE_SOURCE
                    val source = global.ruleSets.firstOrNull {
                        it.id == rule.value || it.url == rule.value
                    }
                    if (remote && source?.enabled != true) return@flatMap emptyList()
                    // 模块重建时已把模块自带规则集换成绝对文件路径，直接复用；
                    // 否则按规则源 / 旧单文件约定定位本地缓存。
                    val fileBacked = rule.value.startsWith("/")
                    val file = when {
                        fileBacked -> java.io.File(rule.value)
                        source != null -> globalRuleSetFile(context, source.url)
                        else -> ruleSetFile(context, rule.value)
                    }
                    if (!file.exists() || file.length() == 0L) {
                        android.util.Log.w("NamuRules", "规则集尚无本地缓存：${rule.value}")
                        return@flatMap emptyList()
                    }
                    val label = source?.name?.ifBlank { rule.value }?.let { "规则集 $it" }
                        ?: rule.source.ifBlank { "规则集 ${file.name}" }
                    val tPrepare0 = nowMs()
                    val content = AppRuleSetRewriter.prepareFile(context, file)
                    prepareMs += nowMs() - tPrepare0
                    if (content.isNullOrBlank()) {
                        android.util.Log.w("NamuRules", "规则集内容为空：${rule.value}")
                        return@flatMap emptyList()
                    }
                    // 3.9.3：分流规则集不再在壳层展开成十万条再序列化（十万条约 3 秒），
                    // 只把本地缓存文件路径下发，内核按同一套口径自行直读。
                    // 仍需扫一遍正文：URL-REGEX / USER-AGENT 在连接级判不了，要下沉 MITM。
                    // 模块自带规则集沿用旧语义（只参与分流），只有订阅/配置里的
                    // 规则源才把 HTTP 两类下沉 MITM，避免顺手改变模块行为。
                    if (!fileBacked) {
                        val tSinks0 = nowMs()
                        RuleSetExpander.expandHttpSinks(rule.type, content, label, expandCache).forEach {
                            ruleSetHttpSinks.add(it to source)
                        }
                        sinksMs += nowMs() - tSinks0
                    }
                    listOf(
                        rule.copy(
                            value = file.absolutePath,
                            source = label,
                            noResolve = rule.noResolve,
                            // 全局规则集把归因绑到规则集 id（界面条数直接读内核 per-source
                            // 计数）；模块行保留模块自己的 meta，不能改归属。
                            meta = if (source != null) {
                                makeMeta(
                                    "route",
                                    "${rule.type}|${rule.value}|${rule.action}",
                                    source.id,
                                    source.name.ifBlank { label },
                                    ruleSetMetaOrder++,
                                )
                            } else {
                                rule.meta
                            },
                        ),
                    )
                }
                val (expanded, unresolved) = AppUidResolver.expand(context, routed)
                if (unresolved.isNotEmpty()) {
                    android.util.Log.w("NamuUid", "包名规则未解析（应用可能未安装）：$unresolved")
                }
                expanded
            }.forEach { put(it.toJson()) }
        })
        val rulesMs = nowMs() - tRules0
        // MITM 分区：active 配置 + 启用模块合并。内核 1.11 消费；
        // url_rewrites/header_rewrites 下发原始模块规则行，由内核统一解析成结构化规则。
        val mitmMeta = LinkedHashMap<String, RuleMeta>()
        moduleMitm?.optJSONArray("ruleMeta")?.let { a ->
            for (i in 0 until a.length()) {
                val m = a.optJSONObject(i)?.let { RuleMeta.fromJson(it) }
                if (m != null && m.section != "host") mitmMeta["${m.section}|${m.key}"] = m
            }
        }
        var mitmMetaOrder = (mitmMeta.values.maxOfOrNull { it.order } ?: -1L) + 1
        fun putLocalMitmMeta(section: String, key: String) {
            mitmMeta["$section|$key"] = makeMeta(section, key, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", mitmMetaOrder++)
        }
        val gm = GlobalRuleStore.state
        val localForMeta = (if (gm.localMitmEnabled) listOf(gm.localMitm) else emptyList()) +
            GlobalRuleStore.enabledExtraMitm().map { it.content }
        localForMeta.forEach { c ->
            c.urlRewrites.forEach { putLocalMitmMeta("url", it) }
            c.headerRewrites.forEach { putLocalMitmMeta("header", it) }
            // Loon 归因按「来源 ID|行」对齐下发的 loon_rewrite_keys，不能只用行。
            c.loonRewrites.forEach { putLocalMitmMeta("loon", "${GlobalRuleStore.ID_LOCAL_MITM}|$it") }
            c.bodyRewrites.forEach { putLocalMitmMeta("body", it) }
            c.wsRewrites.forEach { putLocalMitmMeta("ws", it) }
            c.scripts.forEach { putLocalMitmMeta("script", scriptKey(it)) }
        }
        root.put("mitm", JSONObject().apply {
            val g = GlobalRuleStore.state
            val localContents = (if (g.localMitmEnabled) listOf(g.localMitm) else emptyList()) +
                GlobalRuleStore.enabledExtraMitm().map { it.content }
            val hosts = LinkedHashSet(g.scope.hostnames)
            val skips = LinkedHashSet(g.scope.skipHostnames)
            val urls = LinkedHashSet<String>()
            val headers = LinkedHashSet<String>()
            // 键（来源 ID|原始行）→ 行；同一行可由不同来源各声明一次，各带各的参数。
            val loon = LinkedHashMap<String, String>()
            // 键 → 模块 [Argument]；[Rewrite] 条件里的 $argument 由内核按模块取值。
            val loonArguments = LinkedHashMap<String, Map<String, String>>()
            val body = LinkedHashSet<String>()
            val wsRules = LinkedHashSet<String>()
            val scripts = LinkedHashMap<String, ScriptConfig>()
            localContents.forEach { c ->
                urls.addAll(c.urlRewrites); headers.addAll(c.headerRewrites)
                c.loonRewrites.forEach { line -> loon.putIfAbsent("${GlobalRuleStore.ID_LOCAL_MITM}|$line", line) }
                body.addAll(c.bodyRewrites); wsRules.addAll(c.wsRewrites)
                c.scripts.forEach { sc -> scripts.putIfAbsent(scriptKey(sc), sc) }
            }
            val mitmLocalRules = if (g.localRulesEnabled) g.localRules else emptyList()
            fun addHttpRule(rule: RuleItem, sourceId: String): String {
                val action = rule.action.trim().lowercase().let { if (it == "block") "reject" else it }
                val line = if (rule.type == "URL-REGEX") {
                    "${rule.value} $action"
                } else {
                    val regex = buildString {
                        append("(?i)^")
                        rule.value.forEach { c ->
                            when (c) {
                                '*' -> append(".*")
                                '?' -> append('.')
                                else -> append(Regex.escape(c.toString()))
                            }
                        }
                        append('$')
                    }
                    val quoted = regex.replace("\\", "\\\\").replace("\"", "\\\"")
                    "^.*$ $action user-agent-regex \"$quoted\""
                }
                val key = "$sourceId|$line"
                loon.putIfAbsent(key, line)
                return key
            }
            // 本地规则 + 订阅 [Rule] 里的 HTTP 类型：连接级无法判定，统一延后到 MITM 请求阶段。
            mitmLocalRules.filter { it.enabled }.forEach { addHttpRule(it, GlobalRuleStore.ID_LOCAL_MITM) }
            cfg.rules.filter {
                it.enabled && it.type in NON_ROUTING_TYPES && isImportedRoutingRule(it)
            }.forEach { addHttpRule(it, GlobalRuleStore.ID_LOCAL_RULES) }
            // ⑩ 规则源展开出的 HTTP 类型同口径下沉，归因到规则源本身。
            ruleSetHttpSinks.forEach { (rule, src) ->
                val key = addHttpRule(rule, src?.id ?: GlobalRuleStore.ID_LOCAL_RULES)
                mitmMeta["loon|$key"] = makeMeta(
                    "loon", key,
                    src?.id ?: GlobalRuleStore.ID_LOCAL_RULES,
                    src?.name ?: "规则集",
                    mitmMetaOrder++,
                )
            }
            scripts.values.toList().forEach { sc ->
                val key = scriptKey(sc)
                if (sc.meta == null) scripts[key] = sc.copy(meta = makeMeta("script", key, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", 0))
            }
            moduleMitm?.let { m ->
                m.optJSONArray("hostnames")?.let { a -> for (i in 0 until a.length()) hosts.add(a.optString(i)) }
                m.optJSONArray("skipHostnames")?.let { a -> for (i in 0 until a.length()) skips.add(a.optString(i)) }
                m.optJSONArray("urlRewrites")?.let { a -> for (i in 0 until a.length()) urls.add(a.optString(i)) }
                m.optJSONArray("headerRewrites")?.let { a -> for (i in 0 until a.length()) headers.add(a.optString(i)) }
                m.optJSONArray("loonRewrites")?.let { a ->
                    val keys = m.optJSONArray("loonRewriteKeys")
                    for (i in 0 until a.length()) {
                        val line = a.optString(i)
                        val key = keys?.optString(i, "")?.ifBlank { "$line" } ?: line
                        loon.putIfAbsent(key, line)
                    }
                }
                m.optJSONObject("loonArguments")?.let { o ->
                    o.keys().forEach { key ->
                        o.optJSONObject(key)?.let { args ->
                            val values = LinkedHashMap<String, String>()
                            args.keys().forEach { k -> values[k] = args.optString(k) }
                            if (values.isNotEmpty()) loonArguments[key] = values
                        }
                    }
                }
                m.optJSONArray("bodyRewrites")?.let { a -> for (i in 0 until a.length()) body.add(a.optString(i)) }
                m.optJSONArray("wsRewrites")?.let { a -> for (i in 0 until a.length()) wsRules.add(a.optString(i)) }
                m.optJSONArray("scripts")?.let { a ->
                    for (i in 0 until a.length()) {
                        a.optJSONObject(i)?.let { o ->
                            val sc = ScriptConfig.fromJsonObject(o)
                            scripts[scriptKey(sc)] = sc
                        }
                    }
                }
            }
            put("enabled", g.scope.enabled)
            // 上游复用属于 MITM 配置的一部分：备份/导出必须一起带上，
            // 否则恢复后连接池会退回默认关闭，和备份前的行为不一致。
            put("pool_enabled", g.scope.poolEnabled)
            put("pool_idle_secs", g.scope.poolIdleSecs)
            put("hostnames", JSONArray(hosts.toList()))
            put("skip_hostnames", JSONArray(skips.toList()))
            put("url_rewrites", JSONArray(urls.toList()))
            put("header_rewrites", JSONArray(headers.toList()))
            // Loon [Rewrite] 与 Surge [URL Rewrite] 分开下发，内核不把一种语法推导成另一种。
            put("loon_rewrites", JSONArray(loon.values.toList()))
            put("loon_rewrite_keys", JSONArray(loon.keys.toList()))
            put("loon_arguments", JSONObject(loonArguments as Map<*, *>))
            put("body_rewrites", JSONArray(body.toList()))
            put("websocket_rewrites", JSONArray(wsRules.toList()))
            // ScriptConfig.toJsonObject 使用 camelCase，Rust serde 已按 camelCase 对齐。
            // 参数当前值按脚本键覆盖模块默认值；只影响 $argument，不参与源码展开。
            val allScripts = scripts.values.toList()
            put("scripts", JSONArray(allScripts.map { sc ->
                // 新键（模块 ID+规则身份）优先；旧键只在唯一对应时迁移，避免串参。
                val values = migrateScriptArguments(g.scriptArguments, allScripts, sc)
                if (values.isEmpty()) sc else sc.copy(argumentValues = values)
            }.map { it.toJsonObject() }))
            put("script_store_file", File(File(dir, "scripts"), "store.json").absolutePath)
            // Map Local 相对 data-path 的基准目录；`$notification` 队列供服务轮询发系统通知。
            put("mock_base_dir", context.filesDir.absolutePath)
            put("notification_file", File(context.filesDir, "script_notifications.jsonl").absolutePath)
            put("environment", JSONObject().apply {
                put("app", "南门DNS")
                put("appVersion", BuildConfig.VERSION_NAME)
                put("buildVersion", BuildConfig.VERSION_CODE.toString())
                put("version", BuildConfig.VERSION_NAME)
                put("system", "Android")
                put("systemVersion", Build.VERSION.RELEASE)
                put("device", Build.MODEL)
                put("language", java.util.Locale.getDefault().language)
                put("timezone", java.util.TimeZone.getDefault().id)
                put("packageName", context.packageName)
                // S5 NodeInfo：脚本可读取当前节点摘要；不含密码/UUID 等凭据。
                val node = cfg.nodes.firstOrNull { it.name == cfg.selected } ?: cfg.nodes.firstOrNull()
                if (node != null) {
                    scriptNodeEnvironment(node).forEach { (key, value) -> put(key, value) }
                }
            })
            put("rule_meta", JSONArray(mitmMeta.values.map { it.toJson() }))
            // CA 必须与 MitmManager.caFile 保持一致；未导出前内核会自行生成。
            put("ca_file", File(File(dir, "mitm"), "ca.pem").absolutePath)
            put("body_limit", 8 * 1024 * 1024)
            // 必须与内核 default_fail_open_ttl() 一致；这里每次下发都会覆盖内核默认值，
            // 只改内核不改这里等于没改。
            put("fail_open_ttl", 60)
            // 上一轮确认过的证书绑定通道：证书绑定是 App 的稳定属性，回传后冷启
            // 第一条连接就直接透明转发，不再先失败两次（用户看到的是「请检查网络」）。
            put("pinned_channels", org.json.JSONArray(MitmPinnedStore.channels(context)))
            put("upstream_insecure", false)
            // 按 App MITM：配置里保留包名（可读、换机可重解析），下发前才展开成 UID。
            val (mitmUids, unresolved) = AppUidResolver.resolveUids(context, g.scope.apps)
            val appMode = normalizeMitmAppMode(g.scope.appMode)
            put("app_mode", appMode)
            // 回滚快照也要能重解析：只存 app_uids 时，应用重装后旧 UID 会
            // 被原样下发，原来的排除/允许名单直接失效。
            put("app_packages", JSONArray().apply { g.scope.apps.forEach { put(it) } })
            put("app_uids", JSONArray(mitmUids))
            put("app_scope_incomplete", appMode == "deny" && unresolved.isNotEmpty())
            // 金融保护：支付/银行连接在 MITM 判定之前排除，默认开启。
            put("finance", FinanceProtect.toJson(context, cfg.financeProtect))
        })
        root.put(
            "rule_meta",
            JSONArray().apply {
                moduleMitm?.optJSONArray("dnsRuleMeta")?.let { a ->
                    for (i in 0 until a.length()) put(a.get(i))
                }
            },
        )
        root.put(
            "ads_files",
            JSONArray().apply { ads.forEach { put(it.absolutePath) } },
        )
        root.put(
            "ads_file_labels",
            JSONObject().apply { adsLabels.forEach { (path, label) -> put(path, label) } },
        )
        root.put(
            "ads_file_ids",
            JSONObject().apply { adsIds.forEach { (path, id) -> put(path, id) } },
        )
        root.put("cn_domains_file", File(dir, "cn_domains.txt").absolutePath)
        root.put("cn_ip_file", File(dir, "cnip.txt").absolutePath)
        // 离线国家/ASN 段表；文件缺失时内核只保留 CN（cnip 兜底）并在日志说明。
        root.put("geoip_db_file", File(dir, "geoip_v4.bin").absolutePath)
        root.put("asn_db_file", File(dir, "asn_v4.bin").absolutePath)
        lastBuildDetail = "规则集摘要 ${digestMs} ms · 分流展开 ${rulesMs} ms" +
            "（规则集 ${prepareMs} · HTTP 下沉 ${sinksMs}）"
        return root
    }

    /** 兼容入口：需要 JSON 文本的调用方（导出、诊断、旧链路）继续用这个。 */
    fun buildNative(
        context: Context,
        cfg: AppConfig,
        profileName: String = ConfigFileStore.activeName(context),
        network: android.net.Network? = null,
        module: ModuleSnapshot? = null,
    ): String {
        val tJson0 = nowMs()
        val root = buildNativeObject(context, cfg, profileName, network, module)
        val json = root.toString()
        lastBuildDetail = lastBuildDetail + " · 序列化 ${nowMs() - tJson0} ms"
        return json
    }

    /**
     * 把 JSON 里引用的规则文件冻结成内容快照，返回可安全重放的 JSON。
     *
     * 只存路径时，规则文件被新版本覆盖后，重放旧 JSON 实际加载的是新规则：
     * 所谓「回滚」看起来成功，跑的却不是上一版规则。这里按内容哈希把
     * `ads_files` 复制到 filesDir/rollback，回滚 JSON 指向快照路径。
     * 二进制段表（geoip/asn/cnip）与 cn_domains 不进快照：它们由规则同步
     * 整体替换、体积大，回滚语义在验收说明里单独标注。
     */
    fun freezeRollbackRules(context: Context, json: String): String? =
        runCatching { JSONObject(json) }.getOrNull()
            ?.let { freezeRollbackRules(context, it) }
            ?.toString()

    /** 对象入口：构建配置的那份对象直接冻结，省掉一次 1.9 MB 的解析与序列化。 */
    fun freezeRollbackRules(context: Context, root: JSONObject): JSONObject? {
        // 规则集缓存可能已由内核/壳层展开成 UID。冻结前先把原文补成 `.orig`，
        // 否则快照里的 `.src` 会是 UID 副本，回滚到应用重装后的设备仍然失效。
        val tPrepare = nowMs()
        runCatching {
            root.optJSONArray("rules")?.let { rules ->
                for (i in 0 until rules.length()) {
                    val rule = rules.optJSONObject(i) ?: continue
                    if (rule.optString("type", "").uppercase() !in setOf("RULE-SET", "DOMAIN-SET")) continue
                    val value = rule.optString("value", "")
                    if (!value.startsWith("/")) continue
                    val file = File(value)
                    if (file.isFile) AppRuleSetRewriter.prepareFile(context, file)
                }
            }
        }
        val prepareMs = nowMs() - tPrepare
        val frozen = freezeRollbackRules(File(context.filesDir, "rollback"), root)
        if (frozen != null && lastFreezeDetail.isNotBlank()) {
            lastFreezeDetail = "原文补齐 $prepareMs ms｜$lastFreezeDetail"
        }
        return frozen
    }

    /**
     * 纯文件版本：便于单测覆盖「旧 JSON 不能指向被覆盖后的规则文件」。
     * 任何一步失败（目录不可写、读不到规则、临时文件写不成）都返回 null，
     * 由调用方中止本次应用——绝不能悄悄回退到原路径，否则后续订阅更新
     * 会改掉「回滚」实际加载的内容。
     */
    internal fun freezeRollbackRules(snapshotDir: File, json: String): String? {
        val tParse = nowMs()
        val parsed = try {
            JSONObject(json)
        } catch (_: Throwable) {
            return null
        }
        val parseMs = nowMs() - tParse
        return freezeRollbackRules(snapshotDir, parsed)?.let { frozen ->
            if (lastFreezeDetail.isNotBlank()) {
                lastFreezeDetail = "解析 $parseMs ms｜$lastFreezeDetail"
            }
            frozen.toString()
        }
    }

    /** 冻结核心：直接改写传入的对象并返回它（调用方不再复用它时最省）。 */
    internal fun freezeRollbackRules(snapshotDir: File, root: JSONObject): JSONObject? {
        val stats = FreezeStats()
        lastFreezeDetail = ""
        return try {
            if (!snapshotDir.isDirectory && !snapshotDir.mkdirs()) return null
            // ① 广告/过滤源：ads_files 整组换成快照路径。
            val files = root.optJSONArray("ads_files")
            val labels = root.optJSONObject("ads_file_labels")
            val ids = root.optJSONObject("ads_file_ids")
            if (files != null) {
                val frozen = JSONArray()
                val frozenLabels = JSONObject()
                val frozenIds = JSONObject()
                for (i in 0 until files.length()) {
                    val path = files.optString(i, "")
                    if (path.isEmpty()) {
                        frozen.put(path)
                        continue
                    }
                    val target = freezeOneFile(snapshotDir, File(path), stats) ?: return null
                    frozen.put(target)
                    labels?.optString(path)?.takeIf { it.isNotBlank() }?.let {
                        frozenLabels.put(target, it)
                    }
                    ids?.optString(path)?.takeIf { it.isNotBlank() }?.let {
                        frozenIds.put(target, it)
                    }
                }
                root.put("ads_files", frozen)
                if (frozenLabels.length() > 0) root.put("ads_file_labels", frozenLabels)
                if (frozenIds.length() > 0) root.put("ads_file_ids", frozenIds)
            }
            // ② 分流规则集：RULE-SET / DOMAIN-SET 的 value 是绝对路径时，内核直读该文件。
            // 订阅更新会原地覆盖，回滚配置就会读到新版分流规则——同样按内容冻结。
            root.optJSONArray("rules")?.let { rules ->
                val frozenSets = linkedSetOf<String>()
                for (i in 0 until rules.length()) {
                    val rule = rules.optJSONObject(i) ?: continue
                    val type = rule.optString("type", "").uppercase()
                    if (type != "RULE-SET" && type != "DOMAIN-SET") continue
                    val value = rule.optString("value", "")
                    if (!value.startsWith("/")) continue
                    val target = freezeOneFile(snapshotDir, File(value), stats) ?: return null
                    // 规则集缓存可能已被 AppRuleSetRewriter 原地展开成数字 UID；
                    // 同目录的 .orig 才是带包名的原文。冻结时一并保存原文，
                    // 回放时按当前 UID 重新生成，避免应用重装后沿用旧 UID。
                    val original = File("$value.orig")
                    if (original.isFile) {
                        val text = RuleFileCache.text(original) ?: return null
                        val srcFile = File("$target.src")
                        // 原文没变就不重写伴生 `.src`：10 万行的表每次启动写一遍
                        // 3 MB，内容却和上次完全一样。
                        val sameAsFrozen = srcFile.isFile &&
                            RuleFileCache.digestOnly(srcFile)?.equals(RuleFileCache.digest(original)) == true
                        if (!sameAsFrozen) {
                            if (!writeAtomicPublic(srcFile, text)) return null
                            RuleFileCache.put(srcFile, text)
                        }
                    } else if (
                        File("$value.uid").isFile ||
                        RuleFileCache.text(File(value))?.let {
                            AppRuleSetRewriter.hasAppRule(it)
                        } == true
                    ) {
                        // 只有 UID 副本、没有原文时宁可不冻结：带着旧 UID 的回滚
                        // 快照比没有快照更危险（应用重装后名单会错位）。
                        android.util.Log.e("NamuRules", "规则集缺少原文，拒绝冻结：$value")
                        return null
                    }
                    rule.put("value", target)
                    frozenSets.add(target)
                }
                if (frozenSets.isNotEmpty()) {
                    root.put("_frozen_rule_sets", JSONArray(frozenSets.toList()))
                }
            }
            // 冻结只负责产出快照，不清理：清理统一放在内核确认后的 commitRollback。
            // 序列化交给调用方（对象链路只序列化一次），这里不再额外 toString。
            lastFreezeDetail = "冻结 ${stats.files} 份 · 哈希 ${stats.hashMs} ms · " +
                "比对 ${stats.compareMs} ms · 写入 ${stats.writeMs} ms"
            root
        } catch (_: Throwable) {
            null
        }
    }

    /** 按内容哈希把一份规则文件冻结进快照目录，返回快照绝对路径；失败返回 null。 */
    private fun freezeOneFile(snapshotDir: File, src: File, stats: FreezeStats): String? {
        if (!src.isFile) return null
        stats.files++
        // 这次启动的构建已经读过同一份规则集，直接复用缓存正文；编码后的
        // 长度与文件对不上（非法 UTF-8 等）才回落到读盘。
        val cached = RuleFileCache.text(src)
        val bytes = cached?.toByteArray()?.takeIf { it.size.toLong() == src.length() }
            ?: runCatching { src.readBytes() }.getOrNull()
            ?: return null
        val digest = if (cached != null) {
            // 摘要已在 applied_rule_sets 那段算过，不必对 3 MB 再算一遍。
            RuleFileCache.digest(src) ?: sha256(bytes, stats)
        } else {
            sha256(bytes, stats)
        }
        val dst = File(snapshotDir, "$digest.rule")
        // 目标文件可能在上次回滚时被 `.src` 按新 UID 重写过；哈希文件名相同
        // 不代表内容仍等于本次输入。比对用 dst 的摘要缓存：同一进程里重连时
        // 旧快照没动过就不必再读一遍 3 MB（SHA-256 相等即字节相等）。
        val same = if (dst.isFile && dst.length() == bytes.size.toLong()) {
            val tCompare = nowMs()
            val sameContent = RuleFileCache.digestOnly(dst)?.equals(digest) == true
            stats.compareMs += nowMs() - tCompare
            sameContent
        } else {
            false
        }
        if (!same) {
            val tWrite = nowMs()
            val tmp = File.createTempFile("rule-", ".tmp", snapshotDir)
            try {
                tmp.writeBytes(bytes)
                if (!tmp.renameTo(dst)) return null
                RuleFileCache.drop(dst)
            } finally {
                tmp.delete()
            }
            stats.writeMs += nowMs() - tWrite
        }
        return dst.absolutePath
    }

    private fun sha256(bytes: ByteArray, stats: FreezeStats): String {
        val t = nowMs()
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
        stats.hashMs += nowMs() - t
        return digest
    }

    /**
     * 内核确认应用成功后才调用：把当前可回滚 JSON 落盘，并按引用做清理。
     * 清理必须保护「正在应用」「当前生效」「上一版可回滚」三处的文件引用，
     * 只删无人引用的旧快照。
     */
    internal fun commitRollback(
        context: Context,
        json: String,
        profile: String = "",
        spec: TunnelSpec? = null,
    ) {
        commitRollback(File(context.filesDir, "rollback"), json, profile, spec)
    }

    @Synchronized
    internal fun commitRollback(
        dir: File,
        json: String,
        profile: String = "",
        spec: TunnelSpec? = null,
    ) {
        runCatching {
            dir.mkdirs()
            val active = File(dir, "active.json")
            val current = JSONObject(json)
            val existingText = if (active.isFile) {
                runCatching { active.readText() }.getOrNull()
            } else null
            val old = existingText?.let { runCatching { JSONObject(it) }.getOrNull() }
            val oldPrevious = old?.remove("_rollback_previous") as? JSONObject
            // 去重必须比较「规范化后的完整配置」：JSON 文本相等依赖键的插入顺序，
            // 同一次连接里 mtu 被回退改写、或壳层换了字段顺序，都会被当成新一代，
            // 把真正的上一代从保护名单里挤掉（更早一代的快照随之被清理）。
            // 规范化只对对象键排序，规则数组保持原序——顺序就是优先级。
            val sameConfig = old != null && canonicalConfig(old) == canonicalConfig(current)
            val previous = if (old == null || sameConfig) oldPrevious else old
            // 一次原子替换提交两代配置。重复提交当前配置时保留原来的上一代。
            val protected = referencedSnapshots(current) + referencedSnapshots(previous)
            if (previous != null) current.put("_rollback_previous", previous)
            // TUN 规格必须和快照一起落盘：冷启动回退到旧 JSON 时，IPv6/接管范围
            // 若仍按当前配置的规格建 TUN，内核与系统实际接管的流量会不一致。
            if (spec != null) {
                current.put(
                    "_tunnel_spec",
                    JSONObject()
                        .put("mode", spec.mode)
                        .put("mtu", spec.mtu)
                        .put("fullRoute", spec.fullRoute)
                        .put("ipv6", spec.ipv6),
                )
            } else {
                current.remove("_tunnel_spec")
            }
            // 回滚目录是全局的：标上所属方案，冷启动恢复时不能把别的方案的
            // 规则/节点当成「上次成功配置」套用。
            if (profile.isNotBlank()) current.put("_profile", profile)
            val text = current.toString()
            // 内容与已落盘的完全一致时不再整份重写：一次启动要写两代约 1.9 MB×2，
            // 切网重连时这份 JSON 经常一个字节都没变。
            if (existingText == text) {
                return@runCatching
            }
            val tmp = File.createTempFile("active-", ".tmp", dir)
            try {
                tmp.writeText(text)
                if (!tmp.renameTo(active)) {
                    // 同目录 rename 就是原子替换。失败时**不能** delete 后再 rename：
                    // 中间失败会把现存的回滚点一起丢掉。保留旧文件并记录原因。
                    android.util.Log.e(
                        "NamuVpn",
                        "回滚快照写入失败，保留旧文件：" + active.absolutePath,
                    )
                    return@runCatching
                }
            } finally {
                tmp.delete()
            }
            pruneRollbackSnapshots(dir, 48, protected)
        }
    }

    /**
     * 冷启动恢复入口：读回上次成功提交的配置。
     *
     * 调用方必须先试「用户当前配置」，失败后才用这里的结果——顺序反了等于
     * 每次启动都回滚，新配置永远不生效。快照只有在 `_profile` 与当前方案
     * 一致时可用；全局目录里存着上一次连接用的方案，换方案后直接套用
     * 会把别的方案的节点/规则加载进来。
     */
    fun loadRollbackSnapshot(context: Context, profile: String): JSONObject? =
        loadRollbackSnapshot(File(context.filesDir, "rollback"), profile)

    internal fun loadRollbackSnapshot(dir: File, profile: String): JSONObject? {
        val root = readRollbackRoot(dir, profile) ?: return null
        root.remove("_rollback_previous")
        root.remove("_frozen_rule_sets")
        root.remove("_tunnel_spec")
        return root
    }

    /** 冷启动回退前按上次成功提交的 TUN 规格重建，而不是只把新 JSON 的 MTU 改掉。 */
    internal fun loadRollbackTunnelSpec(context: Context, profile: String): TunnelSpec? =
        loadRollbackTunnelSpec(File(context.filesDir, "rollback"), profile)

    internal fun loadRollbackTunnelSpec(dir: File, profile: String): TunnelSpec? {
        val root = readRollbackRoot(dir, profile) ?: return null
        val spec = root.optJSONObject("_tunnel_spec") ?: return null
        val mode = spec.optString("mode", "").trim()
        val mtu = spec.optInt("mtu", 0)
        if (mode.isBlank() || mtu !in 1280..9000) return null
        return TunnelSpec(
            mode = mode,
            mtu = mtu,
            fullRoute = spec.optBoolean("fullRoute", true),
            ipv6 = spec.optBoolean("ipv6", true),
        )
    }

    private fun readRollbackRoot(dir: File, profile: String): JSONObject? {
        val active = File(dir, "active.json")
        if (!active.isFile) return null
        val root = runCatching { JSONObject(active.readText()) }.getOrNull() ?: return null
        val owner = root.optString("_profile", "")
        root.remove("_profile")
        if (owner.isNotEmpty() && profile.isNotEmpty() && owner != profile) return null
        // 必须有可执行的最小骨架，残缺文件不能拿去当回滚配置。
        if (root.optJSONArray("nodes") == null) return null
        return root
    }

    /**
     * 把配置里「跟随系统」的 DNS 重新解析到指定底层网络。
     * 只改内核实际使用的 dns.upstream/fallback，原始表达式保留在隐藏字段里，
     * 这样冷启动回滚和切网重建都不会沿用上一张网络的地址。
     */
    fun refreshFollowedDns(context: Context, json: String, network: android.net.Network?): String? {
        return try {
        runCatching {
            val root = JSONObject(json)
            val dnsObj = root.optJSONObject("dns")
            val followsSystem = root.has("_raw_dns_upstream") || root.has("_raw_dns_fallback")
            // 手动填写的局域网 DNS 同样是“网络相关解析器”：两台路由器的
            // 192.168.1.1 地址相同但答案不同，切网重放时必须更新缓存作用域。
            val manualLan = SystemDns.usesLanResolver(
                dnsObj?.optString("upstream"),
                dnsObj?.optString("fallback"),
            )
            // 跟随系统的 DNS 只在原配置确实写了 follow 时才重解析；包名→UID
            // 的重解析则每次回滚/切网都要做，不能因为 DNS 不是 follow 就跳过。
            if (followsSystem || manualLan) {
                val sys = SystemDns.selection(context, network)
                if (followsSystem) {
                    val rawUp = root.optString("_raw_dns_upstream", "")
                    val rawFallback = root.optString("_raw_dns_fallback", "")
                    val allowFallback = root.optBoolean("_raw_allow_dns_fallback", true)
                    fun resolve(raw: String, systemValue: String?): String = raw.split(',', '\n')
                        .map { it.trim() }.filter { it.isNotBlank() }
                        .joinToString(",") { value ->
                            if (SystemDns.isFollow(value)) systemValue.orEmpty() else value
                        }
                    val upstream = resolve(
                        rawUp,
                        sys.primaryUpstream ?: SystemDns.FAIL_CLOSED,
                    ).ifBlank { sys.primaryUpstream ?: SystemDns.FAIL_CLOSED }
                    val fallback = resolve(rawFallback, sys.secondaryUpstream)
                    dnsObj?.apply {
                        put("upstream", upstream)
                        put("fallback", if (allowFallback) fallback else "")
                    }
                }
                dnsObj?.put("cache_network", sys.networkKey)
                // 同一份返回值里更新签名，内核实际用的地址与提交记录必须同源。
                root.put("_dns_signature", SystemDns.signature(sys))
                root.put("_dns_sample_network", sys.networkKey)
                root.put("_dns_sample_seq", sys.observationSeq)
            }
            val unresolvedSets = refreshFrozenRuleSets(root) { pkg -> AppUidResolver.uidOf(context, pkg) }
            if (unresolvedSets > 0) {
                android.util.Log.w(
                    "NamuUid",
                    "回滚快照中有 $unresolvedSets 条外部规则集包名无法重新解析，已保留原包名行",
                )
            }
            val unresolved = refreshUidRules(root) { pkg -> AppUidResolver.uidOf(context, pkg) }
            if (unresolved > 0) {
                android.util.Log.w(
                    "NamuUid",
                    "回滚快照中有 $unresolved 条包名规则无法重新解析（应用可能已卸载），已停用",
                )
            }
            val unresolvedMitm = refreshMitmUidLists(root) { pkg -> AppUidResolver.uidOf(context, pkg) }
            if (unresolvedMitm > 0) {
                android.util.Log.w(
                    "NamuUid",
                    "回滚快照中有 $unresolvedMitm 个 MITM/金融保护包名无法重新解析（应用可能已卸载）",
                )
            }
            root.toString()
        }.getOrElse { e ->
            // 规则集原文缺失/重写失败必须让回滚整体中止；其他 DNS/UID 解析异常
            // 仍按旧行为回退原文，避免一次网络切换阻断已有配置。
            if (e is RollbackRuleSetException) throw e
            json
        }
        } catch (e: RollbackRuleSetException) {
            android.util.Log.e("NamuUid", e.message ?: "回滚规则集原文不可用，已中止该快照")
            null
        }
    }

    /**
     * 回滚/切网重放时重新解析快照里的包名。快照保存的是当时展开后的数字 UID；
     * 应用重装会换 UID，直接复用会让分流或排除规则指向旧应用。
     * 纯逻辑入口便于单测；返回无法解析的条数。
     */
    internal fun refreshUidRules(root: JSONObject, resolve: (String) -> Int?): Int {
        val rules = root.optJSONArray("rules") ?: return 0
        var unresolved = 0
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            val pkg = rule.optString("app_package", "").trim()
            if (pkg.isEmpty()) continue
            val uid = resolve(pkg)
            if (uid == null) {
                unresolved++
                // 旧 UID 可能已经属于另一个应用，必须停用而不是继续用旧值。
                rule.put("enabled", false)
            } else {
                rule.put("value", uid.toString())
                rule.remove("enabled")
            }
        }
        return unresolved
    }

    /**
     * 回滚/热重载回退/切网恢复时按当前安装状态重算 MITM 与金融保护 UID。
     *
     * 快照里同时保存原始包名和当次 UID；只沿用旧 UID 会在应用重装或
     * 系统重新分配 UID 后让按 App 解密/排除名单失效。返回无法解析的包名数。
     */
    internal fun refreshMitmUidLists(root: JSONObject, resolve: (String) -> Int?): Int {
        val mitm = root.optJSONObject("mitm") ?: return 0
        var unresolved = 0

        fun resolvePackages(owner: JSONObject, packages: JSONArray, target: String): Int {
            val uids = LinkedHashSet<Int>()
            var missing = 0
            for (i in 0 until packages.length()) {
                val pkg = packages.optString(i, "").trim()
                if (pkg.isEmpty()) continue
                val uid = resolve(pkg)
                if (uid == null || uid <= 0) missing++ else uids += uid
            }
            owner.put(target, JSONArray(uids.toList()))
            return missing
        }

        mitm.optJSONArray("app_packages")?.let { packages ->
            val missing = resolvePackages(mitm, packages, "app_uids")
            unresolved += missing
            val mode = mitm.optString("app_mode", "all").trim().lowercase()
            // 只对「排除名单」保留不完整状态：允许名单缺一个包只是少接管一个 App，
            // 排除名单缺包会把本该直连的金融/敏感 App 送进解密。
            mitm.put("app_scope_incomplete", mode == "deny" && missing > 0)
        }
        mitm.optJSONObject("finance")?.let { finance ->
            finance.optJSONArray("packages")?.let { unresolved += resolvePackages(finance, it, "uids") }
            finance.optJSONArray("mixed_packages")?.let { unresolved += resolvePackages(finance, it, "mixed_uids") }
        }
        return unresolved
    }

    /**
     * 回放冻结的 RULE-SET/DOMAIN-SET 文件：若冻结时保存了 `.src` 原文，
     * 按当前 UID 重新生成快照文件。快照文件里是上次展开后的数字 UID，
     * 应用重装后直接加载会指向旧 UID。
     * 纯逻辑入口便于单测；返回无法解析的包名条数。
     */
    internal fun refreshFrozenRuleSets(root: JSONObject, resolve: (String) -> Int?): Int {
        val rules = root.optJSONArray("rules") ?: return 0
        var unresolved = 0
        val pending = mutableListOf<Pair<File, String>>()
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            val type = rule.optString("type", "").uppercase()
            if (type != "RULE-SET" && type != "DOMAIN-SET") continue
            val value = rule.optString("value", "")
            if (!value.startsWith("/")) continue
            val target = File(value)
            val current = runCatching { target.readText() }.getOrNull()
            val source = File("$value.src")
            if (!source.isFile) {
                // 纯数字 UID 表没有 `.src` 是正常的，保持原语义；但只要还有包名
                // 规则却读不到原文，就绝不能把旧 UID 快照拿去应用。
                if (current != null && AppRuleSetRewriter.hasAppRule(current)) {
                    throw RollbackRuleSetException("回滚规则集缺少原文：${target.name}")
                }
                continue
            }
            val text = runCatching { source.readText() }.getOrNull()
                ?: throw RollbackRuleSetException("回滚规则集原文读取失败：${target.name}")
            val result = AppRuleSetRewriter.rewrite(text, resolve)
            unresolved += result.unresolved.size
            if (result.text != current) pending.add(target to result.text)
        }
        // 先完成全部读取/改写，再统一写盘；中途任一失败不产生半套新 UID。
        pending.forEach { (target, text) ->
            if (!writeAtomicPublic(target, text) ||
                runCatching { target.readText() == text }.getOrDefault(false).not()
            ) {
                throw RollbackRuleSetException("回滚规则集重新展开写盘失败：${target.name}")
            }
        }
        return unresolved
    }

    /** 规范化：对象键排序，数组保持原序；内部标记键不参与比较。 */
    private fun canonicalConfig(value: Any?): String = when (value) {
        is JSONObject -> value.keys().asSequence().sorted()
            .filter { it != "_rollback_previous" && it != "_profile" && it != "_tunnel_spec" }
            .joinToString(prefix = "{", postfix = "}") { key ->
                JSONObject.quote(key) + ":" + canonicalConfig(value.opt(key))
            }
        is JSONArray -> (0 until value.length()).joinToString(prefix = "[", postfix = "]") {
            canonicalConfig(value.opt(it))
        }
        is String -> JSONObject.quote(value)
        is Number, is Boolean -> value.toString()
        JSONObject.NULL, null -> "null"
        else -> JSONObject.quote(value.toString())
    }

    private fun referencedSnapshots(json: JSONObject?): Set<String> {
        if (json == null) return emptySet()
        val out = mutableSetOf<String>()
        json.optJSONArray("ads_files")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optString(i, "").takeIf { it.isNotEmpty() }?.let { out.add(it) }
            }
        }
        // 分流规则集快照与 ads_files 一样受保护：清理只能删无人引用的文件。
        json.optJSONArray("_frozen_rule_sets")?.let { arr ->
            for (i in 0 until arr.length()) {
                val value = arr.optString(i, "")
                if (value.isNotEmpty()) {
                    out.add(value)
                    // 伴生 `.src` 是回放时重新展开 UID 的原文，必须与快照同生共死。
                    val src = File("$value.src")
                    if (src.isFile) out.add(src.absolutePath)
                }
            }
        }
        // 冷启动读回 active.json 时会移除 `_frozen_rule_sets`，不能只靠标记保护。
        // 直接扫描 rules[] 的绝对路径，旧备份缺标记也能保住实际加载的文件。
        json.optJSONArray("rules")?.let { rules ->
            for (i in 0 until rules.length()) {
                val rule = rules.optJSONObject(i) ?: continue
                val type = rule.optString("type", "").uppercase()
                if (type != "RULE-SET" && type != "DOMAIN-SET") continue
                val value = rule.optString("value", "")
                if (value.startsWith("/")) {
                    out.add(value)
                    val src = File("$value.src")
                    if (src.isFile) out.add(src.absolutePath)
                }
            }
        }
        return out
    }

    /** 只保留最近若干份**无人引用**的规则快照；被引用的文件永不删除。 */
    private fun pruneRollbackSnapshots(dir: File, keep: Int, protected: Set<String>) {
        runCatching {
            val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".rule") } ?: return
            val pinned = files.filter { it.absolutePath in protected }
            val budget = (keep - pinned.size).coerceAtLeast(0)
            val free = files.filterNot { it.absolutePath in protected }
                .sortedByDescending { it.lastModified() }
            free.drop(budget).forEach {
                it.delete()
                // `.rule.src` 是快照的伴生原文，主文件回收时一并删除。
                File("${it.path}.src").delete()
            }
            // 主快照已不存在（历史版本或手工清理）的孤儿 `.src` 也回收。
            dir.listFiles { f -> f.isFile && f.name.endsWith(".rule.src") }?.forEach { src ->
                val base = File(src.path.removeSuffix(".src"))
                if (!base.isFile && src.absolutePath !in protected) src.delete()
            }
        }
    }

    /** S6：Profile 名单 + 模块 [General] 的 ssid-trigger 合并；仍要求本地 opt-in。 */
    fun effectiveSsidTriggers(context: Context, cfg: AppConfig): List<String> {
        // Profile 名单是逐项字符串，不能 trim：SSID 允许首尾空格。
        val out = LinkedHashSet(
            cfg.ssidTriggerNames.map { SsidTrigger.normalizeSsid(it) }.filter { it.isNotEmpty() },
        )
        runCatching { JSONObject(moduleMitmFile(context).readText()) }
            .getOrNull()
            ?.optJSONObject("generalEffects")
            ?.optJSONArray("ssidTriggers")
            ?.let { a ->
                for (i in 0 until a.length()) {
                    val name = SsidTrigger.normalizeSsid(a.optString(i, ""))
                    if (name.isNotEmpty()) out.add(name)
                }
            }
        return out.toList()
    }

    fun rulesFile(context: Context): File = File(context.filesDir, "ads_url.txt")

    fun rulesFile(context: Context, url: String, profileName: String = ConfigFileStore.activeName(context)): File =
        ruleSetFile(context, "ads-url:$profileName\n$url")

    fun ruleSourceFile(context: Context, source: RuleSource, profileName: String = ConfigFileStore.activeName(context)): File =
        ruleSetFile(context, "rule-source:$profileName\n${source.url}")

    /** 3.0.18：规则集缓存全局共享，不再随配置方案隔离。 */
    fun globalRuleSetFile(context: Context, url: String): File =
        ruleSetFile(context, "rule-source-global\n$url")

    private fun ruleSourceFile(context: Context, id: String): File {
        val safe = id.lowercase().replace(Regex("[^a-z0-9_-]"), "_").take(40)
            .ifBlank { "source" }
        return File(context.filesDir, "rules_$safe.txt")
    }

    /** 规则集内容缓存：按 URL 哈希命名，拉取失败时保留旧内容继续展开。 */
    fun ruleSetFile(context: Context, url: String): File =
        File(context.filesDir, ruleSetFileName(url))

    private fun ruleSetFile(version: File, url: String): File =
        File(version, ruleSetFileName(url))

    private fun ruleSetFileName(url: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(url.toByteArray()).joinToString("") { "%02x".format(it) }.take(16)
        return "ruleset_$digest.txt"
    }

    fun moduleFile(context: Context, id: String): File =
        File(File(context.filesDir, "modules"), moduleFileName(id))

    private fun moduleFile(version: File, id: String): File =
        File(File(version, "modules"), moduleFileName(id))

    private fun moduleFileName(id: String): String {
        val safe = id.lowercase().replace(Regex("[^a-z0-9_-]"), "_").take(40)
            .ifBlank { "module" }
        return "module_$safe.sgmodule"
    }

    /** 当前已发布的模块快照目录；没有指针时退回旧版文件位置。 */
    private fun moduleVersionDir(context: Context): File? {
        val name = runCatching {
            File(context.filesDir, MODULE_VERSION_POINTER).readText().trim()
        }.getOrNull().orEmpty()
        if (name.isBlank() || name.contains('/') || name.contains("..")) return null
        val dir = File(context.filesDir, name)
        return dir.takeIf { it.isDirectory }
    }

    /** 备份事务用：模块聚合版本指针。 */
    fun modulePointerFile(context: Context): File = File(context.filesDir, MODULE_VERSION_POINTER)

    fun moduleBlockFile(context: Context): File = moduleBlockFile(context, moduleVersionDir(context))

    private fun moduleBlockFile(context: Context, version: File?): File =
        File(version ?: context.filesDir, "modules_block.txt")

    fun moduleRulesFile(context: Context): File = moduleRulesFile(context, moduleVersionDir(context))

    private fun moduleRulesFile(context: Context, version: File?): File =
        File(version ?: context.filesDir, "modules_rules.json")

    fun moduleMitmFile(context: Context): File = moduleMitmFile(context, moduleVersionDir(context))

    private fun moduleMitmFile(context: Context, version: File?): File =
        File(version ?: context.filesDir, "modules_mitm.json")

    fun scriptCacheFile(context: Context, url: String): File =
        File(File(context.filesDir, "scripts"), scriptCacheFileName(url))

    private fun scriptCacheFile(version: File, url: String): File =
        File(File(version, "scripts"), scriptCacheFileName(url))

    private fun scriptCacheFileName(url: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(url.toByteArray())
            .joinToString("") { "%02x".format(it) }
        return "script_${digest.take(32)}.js"
    }

    /**
     * 只读本地脚本缓存补正文，不联网。
     *
     * 模块原文里 script-path 只是一个 URL，正文要靠同步单独下载落盘。装配内核配置和
     * 模块详情页都必须走这里：详情页只 `ModuleParser.parse` 的话正文永远是空的，
     * 已缓存的脚本会全部显示成「不可用 · 脚本正文未缓存」。
     */
    fun cachedScriptBody(context: Context, scriptPath: String): String {
        if (scriptPath.isBlank()) return ""
        val cache = scriptCacheFile(context, scriptPath)
        if (!cache.exists() || cache.length() == 0L) return ""
        return runCatching { cache.readText() }.getOrDefault("")
    }

    /** 构建时从固定版本目录读脚本正文，不能和正文/聚合版本错开。 */
    private fun cachedScriptBody(version: File, scriptPath: String): String {
        if (scriptPath.isBlank()) return ""
        val cache = scriptCacheFile(version, scriptPath)
        if (!cache.exists() || cache.length() == 0L) return ""
        return runCatching { cache.readText() }.getOrDefault("")
    }

    /** 按本地缓存补全模块里所有脚本正文（不联网），供展示与装配共用。 */
    fun fillScriptBodiesFromCache(context: Context, parsed: ParsedModule): ParsedModule {
        if (parsed.scripts.isEmpty()) return parsed
        return parsed.copy(
            scripts = parsed.scripts.map { rule ->
                if (rule.source.isNotBlank()) {
                    rule
                } else {
                    rule.copy(source = cachedScriptBody(context, rule.scriptPath))
                }
            },
        )
    }

    fun scriptKey(rule: ScriptConfig): String {
        // 完整条件、cron 表达式和触发类型都参与去重：同一模块下同名同路径的脚本
        // 可以分别设在早/晚执行（或 network-changed/generic），不能只留下第一条。
        val base = "${rule.phase}|${rule.pattern}|${rule.name}|${rule.scriptPath}|" +
            "${rule.condition}|${rule.cron}|${rule.trigger}"
        return if (rule.id.isBlank()) base else "${rule.id}|$base"
    }

    /** 与 Rust CompiledScriptRule.key 对齐：优先用模块内稳定 ID。 */
    fun scriptArgumentKey(rule: ScriptConfig): String =
        rule.id.ifBlank { "${rule.phase.trim().lowercase()}|${rule.pattern.trim()}|${rule.name}" }

    /** 旧键只在能唯一对应一条脚本时迁移到新键。 */
    fun migrateScriptArguments(
        saved: Map<String, Map<String, String>>,
        scripts: List<ScriptConfig>,
        rule: ScriptConfig,
    ): Map<String, String> {
        saved[scriptArgumentKey(rule)]?.let { return it }
        val legacy = "${rule.phase.trim().lowercase()}|${rule.pattern.trim()}|${rule.name}"
        // 4.5.5 及更早的稳定键：模块 ID|phase|pattern|name，本次补上了条件与脚本路径。
        val srcId = rule.id.substringBefore('|')
        val oldStable = "$srcId|$legacy"
        // 4.8.3 的稳定键含条件/脚本路径，但不含 cron/trigger；升级后先把旧键
        // 上的参数迁移过来，避免定时脚本一改身份就丢用户参数。
        val previousStable = "$srcId|${rule.phase.trim().lowercase()}|${rule.pattern.trim()}|" +
            "${rule.condition.trim()}|${rule.scriptPath.trim()}|${rule.name}"
        if (previousStable != rule.id) {
            // 4.8.3 时这几条规则共用同一个键，参数本来就是共享的：升级后即使
            // 拆成早/晚两条，也把旧参数复制给每一条，不能因为“不唯一”全丢掉。
            saved[previousStable]?.let { return it }
        }
        if (oldStable != rule.id) {
            val owners = scripts.count {
                "${it.id.substringBefore('|')}|${it.phase.trim().lowercase()}|${it.pattern.trim()}|${it.name}" == oldStable
            }
            if (owners == 1) saved[oldStable]?.let { return it }
        }
        if (legacy == scriptArgumentKey(rule)) return emptyMap()
        val owners = scripts.count {
            "${it.phase.trim().lowercase()}|${it.pattern.trim()}|${it.name}" == legacy
        }
        return if (owners == 1) saved[legacy] ?: emptyMap() else emptyMap()
    }

    /**
     * 把所有启用模块的规则重新合并成一份 DNS 阻断文件 + 一份分流规则 JSON。
     * 模块被关闭/删除时，旧聚合文件会被清空，不会继续生效。
     */
    fun rebuildModules(context: Context, cfg: AppConfig): Boolean = synchronized(moduleBuildLock) {
        // 失败时把根目录的模块正文/脚本/规则集缓存恢复到上一版，
        // 否则会留下「旧模块正文配新依赖」，下一次聚合才暴露。
        val previousVersion = moduleVersionDir(context)
        val versionDir = createModuleVersionDir(context) ?: return false
        if (!snapshotModuleAssets(context, versionDir)) {
            versionDir.deleteRecursively()
            return false
        }
        try {
        // 规则集展开缓存目录（3.9.3）：正文哈希命中就跳过重新解析。
        val expandCache = RuleSetExpandCache.directory(context)
        val blocks = LinkedHashSet<String>()
        val allows = LinkedHashSet<String>()
        val routes = mutableListOf<RuleItem>()
        val mitmHosts = LinkedHashSet<String>()
        val mitmSkips = LinkedHashSet<String>()
        val generalOptions = LinkedHashMap<String, String>()
        val moduleDnsPolicies = mutableListOf<com.namu.dns.core.config.DnsPolicyRule>()
        val mitmOptions = LinkedHashMap<String, String>()
        val urlRewrites = LinkedHashSet<String>()
        val headerRewrites = LinkedHashSet<String>()
        // 键 = 模块 ID|原始行。两个模块可以声明同一条 [Rewrite] 但 [Argument] 不同，
        // 不能按行去重——否则排在后面的模块连规则带参数一起丢（用户表第 5 项）。
        val loonRewrites = LinkedHashMap<String, String>()
        // 每条 [Rewrite] 行所属模块的 [Argument]：内核求值 $argument 时按模块取值。
        val loonArguments = LinkedHashMap<String, Map<String, String>>()
        val bodyRewrites = LinkedHashSet<String>()
        val wsRewrites = LinkedHashSet<String>()
        val hostMappings = LinkedHashMap<String, String>()
        val scripts = LinkedHashMap<String, ScriptConfig>()
        val dnsMeta = LinkedHashMap<String, RuleMeta>()
        val mitmMeta = LinkedHashMap<String, RuleMeta>()
        var ruleOrder = 0L
        val scriptIssues = LinkedHashSet<String>()
        val ruleSetIssues = LinkedHashSet<String>()
        var ignored = 0
        GlobalRuleStore.orderedModules().filter { it.enabled }.forEach { src ->
            val file = moduleFile(versionDir, src.id)
            if (!file.exists() || file.length() == 0L) return@forEach
            val parsed = runCatching { ModuleParser.parse(file.readText()) }.getOrNull()
            if (parsed == null) {
                ruleSetIssues.add("${src.name.ifBlank { "模块" }}｜模块正文解析失败，整份模块不会生效")
                return@forEach
            }
            parsed.blockLines.forEach { line ->
                if (blocks.add(line)) {
                    dnsMeta[line] = makeMeta("dns", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.allowLines.forEach { line ->
                if (allows.add(line)) {
                    dnsMeta[line] = makeMeta("dns", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.routeRules.forEach { rule ->
                routes.add(
                    rule.copy(
                        source = src.name.ifBlank { "模块" },
                        meta = makeMeta("route", "${rule.type}|${rule.value}|${rule.action}", src.id, src.name, ruleOrder++),
                    ),
                )
            }
            // 规则集：用已缓存内容展开；未缓存/为空时跳过（导入/同步阶段负责拉取）。
            // 展开结果与跳过原因统一进 modules_mitm.json，避免「一条都没生效」无人察觉。
            parsed.ruleSets.forEach rsLoop@{ rs ->
                val cache = ruleSetFile(versionDir, rs.url)
                val label = rs.url.substringAfterLast('/').ifBlank { rs.url }.take(36)
                if (!cache.exists() || cache.length() == 0L) {
                    ruleSetIssues.add("${src.name.ifBlank { "模块" }}｜${label}：内容未缓存，整个规则集不会生效（同步模块后重试）")
                    return@rsLoop
                }
                val content = AppRuleSetRewriter.prepareFile(context, cache) ?: ""
                val ruleSetLabel = src.name.ifBlank { "模块" } + "·规则集"
                // 3.9.3：模块附带的规则集同样只下发文件路径、由内核直读，
                // 展开结果只用来算诊断条数（走内容哈希缓存，正文没变不重复解析）。
                val res = RuleSetExpander.expandDetailed(
                    rs.kind,
                    content,
                    rs.action,
                    ruleSetLabel,
                    expandCache,
                )
                routes.add(
                    RuleItem(
                        type = rs.kind,
                        value = cache.absolutePath,
                        action = rs.action,
                        source = ruleSetLabel,
                        extendedMatch = rs.extendedMatch,
                        preMatch = rs.preMatch,
                        noResolve = rs.noResolve,
                        meta = makeMeta(
                            "route",
                            "${rs.kind}|${rs.url}|${rs.action}",
                            src.id,
                            ruleSetLabel,
                            ruleOrder++,
                        ),
                    ),
                )
                if (res.note != null || res.items.isEmpty()) {
                    ruleSetIssues.add(
                        "${src.name.ifBlank { "模块" }}｜$label：${res.format} 展开 ${res.items.size} 条" +
                            (res.note?.let { "，$it" } ?: ""),
                    )
                }
            }
            mitmHosts.addAll(parsed.mitmHostnames)
            mitmSkips.addAll(parsed.mitmSkipHostnames)
            // 3.0.18：模块附带 DNS 参数须经导入预览确认（dnsApproved）才合并。
            if (src.dnsApproved) {
                parsed.generalOptions.forEach { (k, v) -> if (!generalOptions.containsKey(k)) generalOptions[k] = v }
                parsed.dnsPolicies.forEach { moduleDnsPolicies += it }
            }
            parsed.mitmOptions.forEach { (k, v) -> if (!mitmOptions.containsKey(k)) mitmOptions[k] = v }
            parsed.urlRewrites.forEach { line ->
                if (urlRewrites.add(line)) {
                    mitmMeta["url|$line"] = makeMeta("url", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.headerRewrites.forEach { line ->
                if (headerRewrites.add(line)) {
                    mitmMeta["header|$line"] = makeMeta("header", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.loonRewrites.forEach { line ->
                val key = "${src.id}|$line"
                if (loonRewrites.putIfAbsent(key, line) == null) {
                    mitmMeta["loon|$key"] = makeMeta("loon", key, src.id, src.name, ruleOrder++)
                    if (parsed.arguments.isNotEmpty()) loonArguments[key] = parsed.arguments
                }
            }
            parsed.bodyRewrites.forEach { line ->
                if (bodyRewrites.add(line)) {
                    mitmMeta["body|$line"] = makeMeta("body", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.wsRewrites.forEach { line ->
                if (wsRewrites.add(line)) {
                    mitmMeta["ws|$line"] = makeMeta("ws", line, src.id, src.name, ruleOrder++)
                }
            }
            parsed.hostMappings.forEach { (k, v) ->
                // 先加载的模块优先；重复 key 不让后加载模块静默覆盖。
                val key = k.trim().lowercase()
                if (!hostMappings.containsKey(key)) {
                    hostMappings[key] = v
                    mitmMeta["host|$key"] = makeMeta("host", key, src.id, src.name, ruleOrder++)
                }
            }
            val legacyChain = parsed.generalOptions["legacy-chain"]
                ?.let { it.equals("true", ignoreCase = true) || it == "1" } ?: false
            parsed.scripts.forEach { rule ->
                val body = if (rule.source.isNotBlank()) {
                    rule.source
                } else {
                    cachedScriptBody(versionDir, rule.scriptPath)
                }
                if (body.isBlank()) {
                    scriptIssues.add("${src.name.ifBlank { "模块" }}｜${rule.name}: 脚本正文未缓存，不会执行")
                } else {
                    // 稳定 ID = 模块 ID + 完整规则身份（条件、脚本路径也要纳入）：
                    // 同模块 GET/POST 两条同名脚本预筛相同但条件不同，不能共用一个键。
                    val stableId = "${src.id}|${rule.phase.trim().lowercase()}|${rule.pattern.trim()}|" +
                        "${rule.condition.trim()}|${rule.scriptPath.trim()}|${rule.cron.trim()}|" +
                        "${rule.trigger.trim()}|${rule.name}"
                    val identified = rule.copy(id = stableId)
                    val key = scriptKey(identified)
                    if (!scripts.containsKey(key)) {
                        val meta = makeMeta("script", key, src.id, src.name, ruleOrder++)
                        mitmMeta["script|$key"] = meta
                        scripts[key] = identified.copy(
                            source = body,
                            meta = meta,
                            legacyChain = rule.legacyChain || legacyChain,
                        )
                    }
                }
            }
            parsed.scriptIssues.forEach { scriptIssues.add("${src.name.ifBlank { "模块" }}｜$it") }
            ignored += parsed.ignored
        }
        // 3.0.18：本地重写与脚本（含其他方案启用项）并入同一聚合，归因到伪模块。
        val localContents = (if (GlobalRuleStore.state.localMitmEnabled) listOf(GlobalRuleStore.state.localMitm) else emptyList()) +
            GlobalRuleStore.enabledExtraMitm().map { it.content }
        localContents.forEach { c ->
            c.urlRewrites.forEach { line ->
                if (urlRewrites.add(line)) mitmMeta["url|$line"] = makeMeta("url", line, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
            }
            c.headerRewrites.forEach { line ->
                if (headerRewrites.add(line)) mitmMeta["header|$line"] = makeMeta("header", line, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
            }
            c.loonRewrites.forEach { line ->
                val key = "${GlobalRuleStore.ID_LOCAL_MITM}|$line"
                if (loonRewrites.putIfAbsent(key, line) == null) {
                    mitmMeta["loon|$key"] = makeMeta("loon", key, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
                }
            }
            c.bodyRewrites.forEach { line ->
                if (bodyRewrites.add(line)) mitmMeta["body|$line"] = makeMeta("body", line, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
            }
            c.wsRewrites.forEach { line ->
                if (wsRewrites.add(line)) mitmMeta["ws|$line"] = makeMeta("ws", line, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
            }
            c.scripts.forEach { rule ->
                val key = scriptKey(rule)
                if (!scripts.containsKey(key)) {
                    val meta = makeMeta("script", key, GlobalRuleStore.ID_LOCAL_MITM, "本地重写与脚本", ruleOrder++)
                    mitmMeta["script|$key"] = meta
                    scripts[key] = rule.copy(meta = meta)
                }
            }
        }
        // S6：模块 General 里只影响壳行为的键在写盘前映射一次。
        val generalEffects = com.namu.dns.core.config.ModuleGeneral.parse(generalOptions)
        mitmSkips.addAll(generalEffects.skipHosts)
        // block 与 allow 必须写入同一个过滤文件：FilterEngine 按文件顺序处理 @@ 例外。
        // 三份聚合必须全部落盘成功才算重建完成：任何一份失败都返回 false，
        // 调用方不得据此提交状态或请求热重载（否则界面显示已生效、实际还是旧规则）。
        val blockText = (blocks + allows).joinToString("\n")
        val rulesText = JSONArray().apply {
            routes.distinctBy { "${it.type}|${it.value}|${it.action}|${it.extendedMatch}|${it.preMatch}|${it.noResolve}" }
                .forEach { put(it.toJson()) }
        }.toString()
        val mitmText = JSONObject().apply {
                put("hostnames", JSONArray(mitmHosts.toList()))
                put("skipHostnames", JSONArray(mitmSkips.toList()))
                put("generalOptions", JSONObject(generalOptions as Map<*, *>))
                put("dnsPolicies", JSONArray(moduleDnsPolicies.map { JSONObject().put("pattern", it.pattern).put("servers", it.servers) }))
                put("alwaysRealIp", JSONArray(generalEffects.alwaysRealIp))
                put("mitmOptions", JSONObject(mitmOptions as Map<*, *>))
                put("urlRewrites", JSONArray(urlRewrites.toList()))
                put("headerRewrites", JSONArray(headerRewrites.toList()))
                put("loonRewrites", JSONArray(loonRewrites.values.toList()))
                put("loonRewriteKeys", JSONArray(loonRewrites.keys.toList()))
                put("loonArguments", JSONObject(loonArguments as Map<*, *>))
                put("bodyRewrites", JSONArray(bodyRewrites.toList()))
                put("wsRewrites", JSONArray(wsRewrites.toList()))
                put("hostMappings", JSONObject(hostMappings as Map<*, *>))
                put("scripts", JSONArray(scripts.values.map { it.toJsonObject() }))
                put("dnsRuleMeta", JSONArray(dnsMeta.values.map { it.toJson() }))
                put("ruleMeta", JSONArray(mitmMeta.values.map { it.toJson() }))
                put("scriptIssues", JSONArray(scriptIssues.toList()))
                put("ruleSetIssues", JSONArray(ruleSetIssues.toList()))
                put("generalEffects", JSONObject().apply {
                    put("skipHosts", JSONArray(generalEffects.skipHosts))
                    put("ssidTriggers", JSONArray(generalEffects.ssidTriggers))
                    put("testUrl", generalEffects.testUrl)
                    put("testTimeout", generalEffects.testTimeout)
                    put("forceCloseConnections", generalEffects.forceCloseConnections)
                })
                put("ignoredRules", ignored)
            }.toString()
        // 三份聚合写进本次版本目录；正文/依赖早在版本目录里，最后只切换指针。
        if (!writeModuleAggregates(context, versionDir, blockText, rulesText, mitmText)) {
            restoreRootAssets(context, previousVersion)
            versionDir.deleteRecursively()
            return false
        }
        if (!publishModuleVersion(context, versionDir)) {
            restoreRootAssets(context, previousVersion)
            versionDir.deleteRecursively()
            return false
        }
        cleanupModuleVersions(context, versionDir)
        true
        } catch (_: Throwable) {
            restoreRootAssets(context, previousVersion)
            versionDir.deleteRecursively()
            false
        }
    }

    /**
     * 聚合失败时把根目录资产回退到上一版：模块正文、脚本缓存、规则集依赖
     * 必须与旧聚合指针指向的版本一起回滚，不能只回滚其中一部分。
     */
    private fun restoreRootAssets(context: Context, previous: File?) {
        if (previous == null || !previous.isDirectory) return
        runCatching {
            copyFiles(File(previous, "modules"), File(context.filesDir, "modules"))
            // scripts/store.json 是运行时 $persistentStore，不属于模块版本资产。
            // 聚合失败时若把旧副本盖回去，会把运行期间脚本刚写入的新值回退。
            copyFiles(
                File(previous, "scripts"),
                File(context.filesDir, "scripts"),
                skipNames = setOf(SCRIPT_STORE_FILE),
            )
            previous.listFiles()?.forEach { f ->
                if (f.isFile && f.name.matches(Regex("ruleset_[0-9a-f]{16}\\.txt"))) {
                    f.copyTo(File(context.filesDir, f.name), overwrite = true)
                }
            }
        }
    }

    /**
     * 三份聚合只是版本目录里的文件；写入并逐字节校验后由调用方最后切指针。
     * 不在原路径逐个替换，VPN 构建线程不会看到「第一份新、第二份旧」的中间态。
     */
    private fun writeModuleAggregates(
        context: Context,
        version: File,
        blockText: String,
        rulesText: String,
        mitmText: String,
    ): Boolean {
        val targets = listOf(
            File(version, "modules_block.txt") to blockText,
            File(version, "modules_rules.json") to rulesText,
            File(version, "modules_mitm.json") to mitmText,
        )
        return targets.all { (target, text) ->
            ConfigStore.writeAtomicPublic(target, text) &&
                target.isFile && target.readText() == text
        }
    }

    private fun createModuleVersionDir(context: Context): File? {
        val dir = File(context.filesDir, "$MODULE_VERSION_PREFIX${System.nanoTime()}")
        return dir.takeIf { it.mkdirs() || it.isDirectory }
    }

    /** 把当前模块正文、脚本缓存和规则集依赖整体复制进新版本目录。 */
    private fun snapshotModuleAssets(context: Context, version: File): Boolean = runCatching {
        copyFiles(File(context.filesDir, "modules"), File(version, "modules"))
        // store.json 是脚本运行时状态，不是模块正文；复制进快照会在聚合失败时
        // 用旧副本覆盖新值，造成 $persistentStore 数据回退。
        copyFiles(
            File(context.filesDir, "scripts"),
            File(version, "scripts"),
            skipNames = setOf(SCRIPT_STORE_FILE),
        )
        context.filesDir.listFiles()?.forEach { f ->
            if (f.isFile && f.name.matches(Regex("ruleset_[0-9a-f]{16}\\.txt"))) {
                f.copyTo(File(version, f.name), overwrite = true)
            }
        }
        true
    }.getOrDefault(false)

    private fun copyFiles(src: File, dst: File, skipNames: Set<String> = emptySet()) {
        if (!src.isDirectory) return
        if (!dst.isDirectory && !dst.mkdirs()) error("创建模块版本目录失败")
        src.listFiles()?.forEach { f ->
            if (f.isFile && f.name !in skipNames) f.copyTo(File(dst, f.name), overwrite = true)
        }
    }

    private fun publishModuleVersion(context: Context, version: File): Boolean {
        val pointer = File(context.filesDir, MODULE_VERSION_POINTER)
        return ConfigStore.writeAtomicPublic(pointer, version.name) &&
            runCatching { pointer.readText().trim() == version.name }.getOrDefault(false)
    }

    /** 保留最近几个版本，避免构建线程刚取到旧指针就被清理。 */
    private fun cleanupModuleVersions(context: Context, current: File) {
        val dirs = context.filesDir.listFiles { f ->
            f.isDirectory && f.name.startsWith(MODULE_VERSION_PREFIX)
        }?.sortedByDescending { it.lastModified() } ?: return
        dirs.drop(6).forEach { old ->
            if (old != current) old.deleteRecursively()
        }
    }

    private fun moveReplace(source: File, target: File) {
        try {
            java.nio.file.Files.move(
                source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
            java.nio.file.Files.move(
                source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    fun writeAtomicPublic(file: File, text: String): Boolean = writeAtomic(file, text)

    /** 规则源同步的事务提交：先把正文写进临时文件，元数据确认可提交后再原子换入。 */
    fun commitTempPublic(temp: File, target: File): Boolean = runCatching {
        val expected = temp.length()
        moveReplace(temp, target)
        target.isFile && target.length() == expected
    }.getOrDefault(false)

    private fun writeAtomic(file: File, text: String): Boolean {
        return try {
            file.parentFile?.mkdirs()
            val temporary = File.createTempFile(".${file.name}-", ".tmp", file.parentFile)
            try {
                temporary.writeText(text)
                moveReplace(temporary, file)
            } finally {
                temporary.delete()
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    /** 所有当前会参与本地过滤的规则文件。 */
    fun ruleFiles(context: Context, cfg: AppConfig): List<File> {
        val files = mutableListOf<File>()
        GlobalRuleStore.enabledRuleSets().filterNot { it.routingOnly }.forEach { src ->
            globalRuleSetFile(context, src.url).takeIf { it.exists() && it.length() > 0 }?.let { files.add(it) }
        }
        File(context.filesDir, "ads_custom.txt").takeIf { it.exists() && it.length() > 0 }?.let { files.add(it) }
        moduleBlockFile(context).takeIf {
            GlobalRuleStore.enabledModules().isNotEmpty() && it.exists() && it.length() > 0
        }?.let { files.add(it) }
        return files
    }
}
