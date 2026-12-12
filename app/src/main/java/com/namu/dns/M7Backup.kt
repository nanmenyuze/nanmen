package com.namu.dns

import android.content.Context
import android.net.Uri
import com.namu.dns.core.config.ConfigFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * M7 完整备份：单份当前配置 + 全局节点库 + 模块/脚本/规则集正文。
 *
 * 备份包含节点密码/UUID、订阅地址和模块 URL，属于敏感数据；只写到用户选择的本地文件，
 * 不上传；恢复前整包校验，避免半包覆盖。
 */
object M7Backup {
    const val SCHEMA = 1
    private const val MAX_BYTES = 32 * 1024 * 1024
    /** DataStore 的实际落盘文件；恢复前必须纳入同一份事务日志。 */
    private const val DATASTORE_REL = "datastore/namu_settings.preferences_pb"

    data class BackupInfo(
        val appVersion: String,
        val activeConfig: String,
        val configVersion: Int,
        val files: Map<String, String>,
        val config: AppConfig,
        /** 本地导入/缓存的模块正文；key 为 files/modules 下的文件名。 */
        val moduleFiles: Map<String, String> = emptyMap(),
        /** script-path 正文缓存；key 为 files/scripts 下的文件名。 */
        val scriptFiles: Map<String, String> = emptyMap(),
        /** 模块规则集缓存；key 为 files 下的 ruleset_*.txt。 */
        val ruleSetFiles: Map<String, String> = emptyMap(),
        val profileNodes: Map<String, List<NodeInfo>> = emptyMap(),
        /** P1：模块清单属于全局资产，不再依赖 .conf 里的旧字段。 */
        val modules: List<ModuleSource> = emptyList(),
        /** 3.9.0：规则方案（只含开关与分流四项，无敏感内容）。 */
        val presets: List<PresetStore.Preset> = emptyList(),
        /** 新备份即使 presets 为空数组也明确带字段；旧备份缺字段才保留本机方案。 */
        val presetsPresent: Boolean = false,
        /** 备份时的活动方案 ID；旧备份没有该字段。 */
        val activePresetId: String? = null,
        val activePresetIdPresent: Boolean = false,
        /**
         * 全局规则状态（模块/规则集源/本地规则/本地拦截/本地重写/额外 MITM/作用域/脚本参数）。
         * 旧备份没有该段时为 null，恢复走兼容路径只合并 modules，避免清空本机资产。
         */
        val ruleState: GlobalRuleStore.State? = null,
        /** 模块正文哈希：文件名 → SHA-256，恢复时按同一份清单校验正文。 */
        val moduleBodyHashes: Map<String, String> = emptyMap(),
        /** 可选迁移的脚本 `$persistentStore` 状态（scripts/store.json 原文）。 */
        val scriptStore: String? = null,
    )

    data class RestoreResult(
        val files: Int,
        val nodes: Int,
        val activeConfig: String,
        /** 当前配置中正文可用、能参与 rebuildModules 的启用模块数。 */
        val modules: Int = 0,
        /** 本次从备份正文恢复的模块数；复用旧缓存需版本/来源可确认才计入。 */
        val verifiedModules: Int = 0,
        val warnings: List<String> = emptyList(),
    )

    /**
     * 生成完整 JSON 备份；调用方负责用 SAF/MediaStore 落盘。
     *
     * 模块正文、脚本/规则集缓存与全局清单必须来自同一个已提交版本。模块发布
     * 会在提交正文后、写清单前短暂出现「文件新、清单旧」的窗口；这里用发布
     * 代次做乐观快照：读到的代次前后不一致就整包重读，绝不把两个版本拼进备份。
     */
    fun exportJson(context: Context, includeScriptStore: Boolean = false): String = ConfigStore.runProfileFileIo {
        var raw = ""
        var stable = false
        for (attempt in 0 until 6) {
            val token = ConfigStore.modulePublishToken()
            raw = buildExportJson(context, includeScriptStore)
            // 代次相等还不够：发布事务进行中时前后都可能读到同一个奇数代次，
            // 此时正文已换、清单/聚合还没完成。只接受事务之间的偶数代次。
            if (token == ConfigStore.modulePublishToken() && ConfigStore.isStableModulePublishToken(token)) {
                stable = true
                break
            }
            Thread.sleep(50)
        }
        check(stable) { "模块正在更新，版本尚未稳定，请稍后重试备份" }
        // 导出与恢复共用同一个上限：不能生成一份自己恢复不了的备份。
        require(raw.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) {
            "备份超过 ${MAX_BYTES / 1024 / 1024} MiB，请减少模块/规则集正文后重试"
        }
        return@runProfileFileIo raw
    }

    private fun buildExportJson(context: Context, includeScriptStore: Boolean): String {
        // 与普通保存共用同一个文件队列边界：先等已入队的 .conf 写完，再在
        // 队列任务里同时取内存快照和磁盘正文，避免 app 配置是新版、正文是旧版。
        val (activeName, cfg) = App.container.settings.activeSnapshot()
        val active = ConfigFileStore.sanitize(activeName)
        val text = ConfigFileStore.exportText(context, active) ?: ConfigFile.fromAppConfig(cfg).toJson()
        // 先取清单再读正文，仍由发布代次兜底：中途有提交就整包重试。
        val modules = GlobalRuleStore.orderedModules()
        val moduleFiles = readFiles(File(context.filesDir, "modules"), MODULE_FILE_RE)
        val scriptFiles = readFiles(File(context.filesDir, "scripts"), SCRIPT_FILE_RE)
        val ruleSetFiles = readFiles(context.filesDir, RULESET_FILE_RE)
        val moduleHashes = JSONObject().apply {
            for (name in moduleFiles.keys()) {
                put(name, sha256(moduleFiles.optString(name).toByteArray(Charsets.UTF_8)))
            }
        }
        val scriptStore = if (includeScriptStore) readScriptStore(context) else null
        return JSONObject().apply {
            put("schema", SCHEMA)
            put("createdAt", System.currentTimeMillis())
            put("appVersion", BuildConfig.VERSION_NAME)
            put("versionCode", BuildConfig.VERSION_CODE)
            put("activeConfig", active)
            put("configVersion", ConfigFile.CURRENT_VERSION)
            put("app", cfg.toJson())
            // 单配置：只备份当前一份，避免恢复时又造出多份日常 Profile。
            put("configFiles", JSONObject().put(active, text))
            // 节点是全局资产，随备份带出；字段名沿用 profileNodes 以兼容旧备份读取。
            put("profileNodes", JSONObject().put(active, JSONArray().apply {
                cfg.nodes.forEach { put(it.toJson()) }
            }))
            put("moduleFiles", moduleFiles)
            put("moduleBodyHashes", moduleHashes)
            put("scriptFiles", scriptFiles)
            put("ruleSetFiles", ruleSetFiles)
            put("modules", JSONArray().apply { modules.forEach { put(it.toJson()) } })
            // 规则集源/本地规则/本地拦截/本地重写等全局状态：只带缓存文件会丢源，
            // 换机恢复后从规则页导入的规则集与手写规则全部消失。
            put("ruleState", GlobalRuleStore.state.toJson())
            put("presets", JSONArray().apply { PresetStore.state.forEach { put(it.toJson()) } })
            put("activePresetId", PresetStore.activeId ?: JSONObject.NULL)
            scriptStore?.let { put("scriptStore", it) }
        }.toString(2)
    }

    private fun readScriptStore(context: Context): String? {
        val f = File(context.filesDir, "scripts/store.json")
        if (!f.isFile || f.length() <= 0L || f.length() > 1024 * 1024L) return null
        val text = runCatching { f.readText() }.getOrNull() ?: return null
        return text.takeIf { runCatching { JSONObject(it) }.isSuccess }
    }

    /** 文件选择器入口：边读边限长，不能先读完 36 MiB 再检查。 */
    fun read(context: Context, uri: Uri): String {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IllegalArgumentException("无法读取备份文件")
        return input.use(::read)
    }

    fun read(input: InputStream): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            require(total <= MAX_BYTES) { "备份文件超过 ${MAX_BYTES / 1024 / 1024} MiB" }
            out.write(buf, 0, n)
        }
        return out.toString("UTF-8")
    }

    private val MODULE_FILE_RE = Regex("""module_[a-z0-9_-]{1,40}\.sgmodule""")
    private val SCRIPT_FILE_RE = Regex("""script_[0-9a-f]{32}\.js""")
    private val RULESET_FILE_RE = Regex("""ruleset_[0-9a-f]{16}\.txt""")

    /** 只备份符合命名规则的文件，恢复时再校验一次，拒绝路径分隔符/..。 */
    private fun readFiles(dir: File, nameRe: Regex): JSONObject {
        val out = JSONObject()
        dir.listFiles()?.forEach { f ->
            if (f.isFile && nameRe.matches(f.name) && f.length() > 0) {
                runCatching { f.readText() }.getOrNull()?.let { out.put(f.name, it) }
            }
        }
        return out
    }

    private fun readFiles(root: JSONObject?, key: String, nameRe: Regex): Map<String, String> {
        val obj = root?.optJSONObject(key) ?: return emptyMap()
        val out = linkedMapOf<String, String>()
        obj.keys().forEach { name ->
            require(nameRe.matches(name)) { "备份包含非法文件名 $name" }
            val text = obj.optString(name, "")
            require(text.isNotBlank()) { "备份文件 $name 为空" }
            out[name] = text
        }
        return out
    }

    suspend fun export(context: Context, includeScriptStore: Boolean = false): String = withContext(Dispatchers.IO) {
        val ts = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
            .format(java.util.Date())
        Actions.exportText(
            context,
            "南门DNS-备份-$ts.json",
            exportJson(context, includeScriptStore),
            mimeType = "application/json",
        )
    }

    /** 只校验和解析，不落盘；单元测试与恢复预览共用。 */
    fun inspect(raw: String): BackupInfo {
        require(raw.toByteArray().size <= MAX_BYTES) { "备份文件超过 32 MiB" }
        val root = JSONObject(raw)
        require(root.optInt("schema", 0) == SCHEMA) {
            "不是南门DNS M7 备份（schema=${root.optInt("schema", 0)}）"
        }
        val app = root.optJSONObject("app") ?: throw IllegalArgumentException("备份缺少 app 配置")
        require(app.length() > 0) { "app 配置为空" }
        val cfg = AppConfig.fromJson(app.toString())
        val filesObj = root.optJSONObject("configFiles")
        val files = mutableMapOf<String, String>()
        if (filesObj != null) {
            filesObj.keys().forEach { name ->
                val text = filesObj.optString(name, "")
                require(text.isNotBlank()) { "配置文件 $name 为空" }
                runCatching { JSONObject(text) }.getOrElse {
                    throw IllegalArgumentException("配置文件 $name 不是合法 JSON")
                }
                files[ConfigFileStore.sanitize(name)] = text
            }
        }
        val profileNodes = linkedMapOf<String, List<NodeInfo>>()
        root.optJSONObject("profileNodes")?.let { all ->
            all.keys().forEach { name ->
                require(name in files) { "备用节点没有对应配置 $name" }
                val nodes = all.getJSONArray(name)
                profileNodes[name] = List(nodes.length()) { NodeInfo.fromJson(nodes.getJSONObject(it)) }
            }
        }
        val requestedActive = root.optString("activeConfig", ConfigFileStore.DEFAULT_NAME)
        // presets 必须区分「缺失（旧备份，保留本机方案）」「合法空数组（显式清空）」
        // 与「类型错误（拒绝预览）」。optJSONArray 会把类型错误吞成 null，不能再用它判断。
        val presetsArr = if (root.has("presets")) {
            require(!root.isNull("presets")) { "备份字段 presets 格式错误：应为数组，实际为 null" }
            require(root.get("presets") is JSONArray) {
                "备份字段 presets 格式错误：应为数组，实际为 ${root.get("presets")::class.java.simpleName}"
            }
            root.getJSONArray("presets")
        } else {
            null
        }
        val storeText = if (root.has("scriptStore") && !root.isNull("scriptStore")) {
            val text = root.optString("scriptStore", "")
            require(text.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) { "备份字段 scriptStore 超过 32 MiB" }
            require(text.isBlank() || runCatching { JSONObject(text) }.isSuccess) {
                "备份字段 scriptStore 格式错误：应为 JSON 对象"
            }
            text.takeIf { it.isNotBlank() }
        } else null
        return BackupInfo(
            appVersion = root.optString("appVersion", "?"),
            activeConfig = ConfigFileStore.sanitize(requestedActive),
            configVersion = root.optInt("configVersion", ConfigFile.CURRENT_VERSION),
            files = files,
            config = cfg,
            moduleFiles = readFiles(root, "moduleFiles", MODULE_FILE_RE),
            moduleBodyHashes = root.optJSONObject("moduleBodyHashes")?.let { obj ->
                buildMap {
                    obj.keys().forEach { name ->
                        require(MODULE_FILE_RE.matches(name)) { "备份包含非法模块文件名 $name" }
                        val hash = obj.optString(name, "")
                        require(hash.matches(Regex("[0-9a-f]{64}"))) { "模块 $name 的哈希格式无效" }
                        put(name, hash)
                    }
                }
            } ?: emptyMap(),
            scriptStore = storeText,
            scriptFiles = readFiles(root, "scriptFiles", SCRIPT_FILE_RE),
            ruleSetFiles = readFiles(root, "ruleSetFiles", RULESET_FILE_RE),
            profileNodes = profileNodes,
            modules = root.optJSONArray("modules")?.let { arr ->
                List(arr.length()) { i -> arr.optJSONObject(i)?.let { ModuleSource.fromJson(it) } }
                    .filterNotNull()
            } ?: cfg.moduleSources,
            ruleState = if (root.has("ruleState") && !root.isNull("ruleState")) {
                val rsObj = root.optJSONObject("ruleState")
                    ?: throw IllegalArgumentException("备份中的 ruleState 格式无效")
                GlobalRuleStore.State.fromJson(rsObj)
            } else null,
            presets = presetsArr?.let { arr ->
                List(arr.length()) { i -> arr.optJSONObject(i)?.let { PresetStore.Preset.fromJson(it) } }
                    .filterNotNull()
            } ?: emptyList(),
            presetsPresent = presetsArr != null,
            activePresetId = if (root.isNull("activePresetId")) {
                null
            } else {
                root.optString("activePresetId", "").takeIf { it.isNotBlank() }
            },
            activePresetIdPresent = root.has("activePresetId"),
        )
    }

    /**
     * 校验并恢复。会先验证所有 .conf 都是合法 JSON，再写入；任何一项失败都不写入。
     * 恢复后由调用方触发内核重载。
     */
    fun restore(context: Context, raw: String): RestoreResult {
        val info = inspect(raw)
        val active = ConfigFileStore.sanitize(ConfigFileStore.activeName(context))
        val warnings = mutableListOf<String>()
        val backupActive = info.activeConfig
        val sourceText = info.files[backupActive]
            ?: info.files[ConfigFileStore.DEFAULT_NAME]
            ?: info.files.values.firstOrNull()
        if (info.files.size > 1) warnings += "备份含 ${info.files.size} 份配置，只恢复当前一份，其余忽略"
        if (sourceText == null) warnings += "备份未包含配置正文，按 app 配置重建当前文件"
        // 先处理上次崩溃/回滚失败留下的事务；旧文件没有确认还原前不能开始新恢复，
        // 否则新的暂存/备份会覆盖掉唯一一份旧副本。
        recoverPending(context)
        // 恢复前把已入队的 DataStore 快照全部落盘：接下来的文件备份才是最新状态，
        // 也避免旧异步任务在恢复完成后反向覆盖备份里的设置。
        runBlocking(Dispatchers.IO) { App.container.settings.flush() }
        val tx = newTransaction(context)
        val staging = File(tx, STAGING_SUBDIR)
        check(staging.mkdirs() || staging.isDirectory) { "创建恢复暂存目录失败" }
        val staged = mutableListOf<String>()
        writeJournal(tx, PHASE_PREPARED, emptyList())
        try {
            info.moduleFiles.forEach { (name, text) ->
                val expected = info.moduleBodyHashes[name]
                require(expected == null || sha256(text.toByteArray(Charsets.UTF_8)) == expected) {
                    "模块正文校验失败：$name 与备份清单不一致"
                }
                stage(staging, "$MODULES_DIR/$name", text)
                staged += "$MODULES_DIR/$name"
            }
            info.scriptFiles.forEach { (name, text) ->
                stage(staging, "$SCRIPTS_DIR/$name", text)
                staged += "$SCRIPTS_DIR/$name"
            }
            info.ruleSetFiles.forEach { (name, text) ->
                stage(staging, name, text)
                staged += name
            }
            // 可选迁移：脚本 $persistentStore 的键值。只替换这一份文件，未勾选导出
            // 时保持目标机原状态；恢复后的内核内存由 shared_script_store 重新读盘。
            info.scriptStore?.let { text ->
                val rel = "$SCRIPTS_DIR/store.json"
                stage(staging, rel, text)
                staged += rel
            }
            commitStaging(context, tx, staged)
            staging.deleteRecursively()
        } catch (t: Throwable) {
            // commitStaging 自己会尝试回滚；只有旧文件确认还原/事务确实未开始时
            // 才能删事务目录，否则必须留给下次启动继续恢复。
            val entries = readJournal(tx)?.entries.orEmpty()
            val safe = entries.isEmpty() || rollbackAssets(context, tx, entries)
            if (safe) tx.deleteRecursively()
            throw t
        }
        // 资产已经切换到位。从这里到最后一步（模块重建）都算同一次事务：
        // 旧资产备份必须等全部状态（.conf / 节点库 / 全局规则 / 方案 / 模块重建）
        // 都写入成功才能删。
        val assetEntries = readJournal(tx)?.entries.orEmpty()
        val entries = try {
            // 把随后要写的持久状态也纳入同一份 journal：进程在 .conf/节点库/
            // 全局规则/方案/模块指针写了一半时退出，启动恢复能按同一清单回滚，
            // 不会留下「新配置配旧资源」。
            (assetEntries + captureStateBackups(context, tx, active, assetEntries.map { it.rel }.toSet()))
                .also {
                    writeJournal(tx, PHASE_ASSETS, it)
                }
        } catch (t: Throwable) {
            val safe = rollbackAssets(context, tx, assetEntries)
            if (safe) tx.deleteRecursively()
            throw t
        }
        val backupDir = File(tx, BACKUP_SUBDIR)
        val hadConf = ConfigFileStore.exists(context, active)
        val oldConf = if (hadConf) ConfigFileStore.exportText(context, active) else null
        val oldSettings = App.container.settings.current()
        val oldActive = App.container.settings.activeConfigName()
        val oldRuleState = GlobalRuleStore.state
        val oldPresets = PresetStore.state
        val oldActivePresetId = PresetStore.activeId
        val backupNodes = info.profileNodes[backupActive] ?: info.profileNodes.values.firstOrNull().orEmpty()
        val mergedNodes = (backupNodes + info.config.nodes).distinctBy { it.name }
        val restored = info.config.copy(nodes = mergedNodes)
        try {
            // 和普通设置保存共用同一条文件队列：先在队列边界内排完旧写入，
            // 再提交恢复后的 .conf 与 DataStore，避免旧任务晚一步把文件覆盖回去。
            ConfigStore.runProfileFileIo {
                if (sourceText != null) {
                    check(ConfigFileStore.writeRaw(context, active, sourceText)) { "写入 $active 失败" }
                } else {
                    // 旧备份可能只有 DataStore/节点，没有 .conf 正文。若此时
                    // 目标机已有旧 .conf 就跳过重建，重启后旧 .conf 会覆盖
                    // 刚恢复的设置。必须在同一事务内用备份配置重写正文并校验。
                    check(ConfigFileStore.save(context, active, restored)) { "写入 $active 失败" }
                }
                // DataStore 的配置/活动文件必须在同一事务里等到磁盘确认；
                // 只改内存会让“已恢复成功”在进程被杀后回到旧设置。
                // applyRestored 同时设置 activeConfigCache，不再额外调用 setActive。
                runBlocking(Dispatchers.IO) { App.container.settings.applyRestored(restored, active) }
            }
            // 全局规则状态：新备份整段替换（含规则集源与本地规则）；旧备份只合并模块清单。
            val incoming = info.ruleState
            if (incoming != null) {
                check(GlobalRuleStore.update(context) { incoming }) { "全局规则写入失败" }
            } else if (info.modules.isNotEmpty()) {
                check(GlobalRuleStore.update(context) { it.copy(modules = info.modules) }) {
                    "全局模块清单写入失败"
                }
            }
            // 新备份明确带 presets（哪怕 []）就整体替换；旧备份缺字段才保留本机方案。
            if (info.presetsPresent) {
                check(PresetStore.update(context) { info.presets }) { "方案写入失败" }
                // 活动标记以备份为准：换机后目标机原 activeId 通常指向不存在的方案。
                // 旧备份没有该字段时才回退到目标机当前值；显式空值表示备份时无活动方案。
                val sourceActive = if (info.activePresetIdPresent) {
                    info.activePresetId
                } else {
                    PresetStore.activeId
                }
                val stillValid = sourceActive?.takeIf { id -> info.presets.any { it.id == id } }
                check(PresetStore.setActive(context, stillValid)) { "活动方案状态写入失败" }
            }
            check(ConfigStore.rebuildModules(context, restored)) { "模块聚合写入失败" }
            // 完成标记也是事务的一部分：写标记失败必须走同一套回滚，
            // 不能出现「界面报失败、磁盘却已经切到新设置」的半提交状态。
            writeJournal(tx, PHASE_DONE, entries)
        } catch (t: Throwable) {
            // 回滚顺序：资产 → .conf → 持久状态。每一步都看结果，不做「失败也照删」。
            val assetFailures = mutableListOf<String>()
            val assetsOk = rollbackAssets(context, tx, entries, assetFailures)
            val confOk = rollbackConf(context, active, hadConf, oldConf)
            val stateFailures = mutableListOf<String>()
            // GlobalRuleStore.update / PresetStore.update 返回 Boolean；普通写盘
            // 失败不会抛异常，旧代码只包 runCatching 会把它当成回滚成功。
            if (!runCatching { GlobalRuleStore.update(context) { oldRuleState } }.getOrDefault(false)) {
                stateFailures += "全局规则"
            }
            if (!runCatching { PresetStore.update(context) { oldPresets } }.getOrDefault(false)) {
                stateFailures += "方案"
            }
            if (!runCatching { PresetStore.setActive(context, oldActivePresetId) }.getOrDefault(false)) {
                stateFailures += "活动方案"
            }
            // 配置状态必须走 DataStore 等待落盘；异步写会让回滚结果不可确认。
            val stateOk = runCatching {
                runBlocking(Dispatchers.IO) {
                    App.container.settings.applyRestored(oldSettings, oldActive)
                    App.container.settings.flush()
                }
            }.isSuccess
            if (!stateOk) stateFailures += "配置状态"
            val clean = assetsOk && confOk && stateFailures.isEmpty()
            // 回滚不干净时绝不能删备份：那里是唯一的旧资产副本。
            if (clean) tx.deleteRecursively() else writeJournal(tx, PHASE_ROLLBACK_FAILED, entries)
            val note = buildString {
                append("恢复失败，已回滚：${t.message ?: "未知错误"}")
                if (!assetsOk) {
                    append("；部分持久文件回滚失败")
                    if (assetFailures.isNotEmpty()) append("（${assetFailures.joinToString("、")}）")
                    append("，旧文件保留在 ${backupDir.absolutePath}")
                }
                if (!confOk) append("；旧配置回写失败，旧文件保留在 ${backupDir.absolutePath}")
                if (stateFailures.isNotEmpty()) append("；${stateFailures.joinToString("、")}回滚失败")
            }
            throw IllegalStateException(note, t)
        }
        // 只有 done 事务记录落盘后才算恢复成功；记录失败已在上面按同一事务回滚。
        tx.deleteRecursively()
        if (info.scriptStore != null) {
            val store = File(context.filesDir, "scripts/store.json")
            val reloaded = runCatching {
                NativeCore.nativeReloadScriptStore(store.absolutePath)
            }.getOrDefault(false)
            if (!reloaded) warnings += "脚本持久数据已写入，但内核未运行时未能立即重载，下次启动生效"
        }
        val enabledModules = GlobalRuleStore.orderedModules().filter { it.enabled }
        // 只统计本次由备份正文恢复的模块。目标机旧缓存即使同 ID 存在，也不能
        // 直接算成功：文本相同不代表来源/版本一致，缺正文必须明确告警。
        val restoredBodies = info.moduleFiles.keys
        val liveModules = enabledModules.count { module ->
            val name = ConfigStore.moduleFile(context, module.id).name
            val file = File(context.filesDir, "$MODULES_DIR/$name")
            name in restoredBodies && file.isFile && file.length() > 0L
        }
        val missing = enabledModules.filterNot { module ->
            ConfigStore.moduleFile(context, module.id).name in restoredBodies
        }
        missing.take(8).forEach {
            warnings += "模块 ${it.name.ifBlank { it.id }} 缺正文，目标机旧缓存未计入恢复成功"
        }
        // 规则集/脚本依赖缺失时 rebuildModules 会写进 modules_mitm.json；恢复结果一并带出。
        runCatching {
            val mitm = JSONObject(ConfigStore.moduleMitmFile(context).readText())
            for (key in listOf("ruleSetIssues", "scriptIssues")) {
                val arr = mitm.optJSONArray(key) ?: continue
                for (i in 0 until minOf(arr.length(), 8)) {
                    val issue = arr.optString(i, "")
                    if (issue.isNotBlank()) warnings += issue
                }
            }
        }
        return RestoreResult(
            files = (if (sourceText != null) 1 else 0) + staged.size,
            nodes = mergedNodes.size,
            activeConfig = active,
            modules = liveModules,
            verifiedModules = liveModules,
            warnings = warnings.distinct(),
        )
    }

    /**
     * 阶段一：把内容写进 staging 下的相对路径并逐字节校验。
     * 这一阶段不动任何现有文件，空间不足/校验失败只会留下 staging 自身。
     */
    private fun stage(staging: File, rel: String, text: String) {
        require(!rel.contains("..")) { "非法恢复路径 $rel" }
        val f = File(staging, rel)
        f.parentFile?.mkdirs()
        f.writeText(text)
        check(f.length() > 0L && f.readText() == text) { "暂存 $rel 校验失败" }
    }

    /**
     * 阶段二：把 staging 内文件原子切换到位。切换前把被覆盖的原文件移进 backup，
     * 任一 rename 失败则按 backup 全量回滚，保证「要么全换、要么保持原样」。
     * rename 同分区不占新空间，因此这一步几乎不会因磁盘不足而失败。
     */
    private fun commitStaging(context: Context, tx: File, rels: List<String>) {
        val root = context.filesDir
        val backup = File(tx, BACKUP_SUBDIR)
        check(backup.mkdirs() || backup.isDirectory) { "创建恢复备份目录失败" }
        val entries = rels.map { rel ->
            val dst = File(root, rel)
            val existed = dst.isFile
            TxEntry(rel, existed, if (existed) sha256(dst) else "")
        }
        writeJournal(tx, PHASE_COMMITTING, entries)
        // target -> (原文件备份, 原文件哈希)；无原文件时备份为 null。
        val committed = mutableListOf<Triple<File, File?, String>>()
        try {
            for (entry in entries) {
                val rel = entry.rel
                val src = File(File(tx, STAGING_SUBDIR), rel)
                check(src.isFile) { "暂存文件缺失 $rel" }
                val dst = File(root, rel)
                dst.parentFile?.mkdirs()
                val old = if (dst.exists()) {
                    // 换入前先确认当前文件仍是建立事务时记录的那份；若已被
                    // 其他任务改写，直接失败回滚，不能把来路不明的内容当旧副本。
                    check(dst.isFile && sha256(dst) == entry.sha256) { "原文件 $rel 在校验前已变化" }
                    val b = File(backup, rel)
                    b.parentFile?.mkdirs()
                    check(dst.renameTo(b)) { "备份原文件 $rel 失败" }
                    b
                } else {
                    null
                }
                // 先登记再改名：旧文件已经移走，这一步失败也必须能回滚，
                // 否则它会留在 backup 里、dst 缺失，回滚清单漏掉这一项。
                committed += Triple(dst, old, entry.sha256)
                check(src.renameTo(dst)) { "切换 $rel 失败" }
            }
        } catch (t: Throwable) {
            // 回滚：已切换的恢复原样，原本不存在的删掉。
            for ((dst, old, hash) in committed.asReversed()) {
                runCatching {
                    if (old != null) restoreFromBackup(old, dst, hash)
                    else if (dst.exists()) dst.delete()
                }
            }
            throw t
        }
        writeJournal(tx, PHASE_ASSETS, entries)
    }

    /**
     * 把恢复过程中随后会写的持久文件复制进事务备份，并返回 journal 条目。
     * 只复制不移动：这一阶段目标文件还没有被修改，崩溃时按备份还原即可。
     */
    private fun captureStateBackups(
        context: Context,
        tx: File,
        active: String,
        alreadyStaged: Set<String> = emptySet(),
    ): List<TxEntry> {
        val root = context.filesDir
        val backup = File(tx, BACKUP_SUBDIR)
        // 资产阶段已经换入并备份过的路径不能再复制一次：这一阶段目标文件已是新内容，
        // 再 copy(overwrite) 会把唯一的旧副本覆盖成新文件，回滚就还原不回旧状态。
        val rels = listOf(
            ConfigFileStore.fileFor(context, active),
            File(root, "nodes/nodes.json"),
            File(root, "nodes/selection.json"),
            GlobalRuleStore.file(context),
            PresetStore.file(context),
            File(root, "preset-active.txt"),
            File(root, "scripts/store.json"),
            ConfigStore.modulePointerFile(context),
            // DataStore 设置同样属于恢复事务；崩溃发生在设置写入一半时，
            // 启动恢复要能把 preferences_pb 一起还原。
            File(root, DATASTORE_REL),
        ).map { it.relativeTo(root).path }.filter { it !in alreadyStaged }.distinct()
        return rels.map { rel ->
            require(!rel.contains("..")) { "非法恢复路径 $rel" }
            val src = File(root, rel)
            val existed = src.isFile
            if (existed) {
                val dst = File(backup, rel)
                dst.parentFile?.mkdirs()
                check(src.copyTo(dst, overwrite = true).isFile) { "备份持久文件 $rel 失败" }
            }
            TxEntry(rel, existed, if (existed) sha256(src) else "")
        }
    }

    /**
     * 资产回滚：按事务 journal 的 rels 把每个目标还原。
     * backup 里有旧文件的换回去；原本不存在就删掉；已经还原过的用旧哈希确认。
     */
    private fun rollbackAssets(
        context: Context,
        tx: File,
        entries: List<TxEntry>,
        failures: MutableList<String>? = null,
    ): Boolean {
        val root = context.filesDir
        val backup = File(tx, BACKUP_SUBDIR)
        var ok = true
        for (entry in entries) {
            val dst = File(root, entry.rel)
            val old = File(backup, entry.rel)
            val step = runCatching {
                if (old.isFile) {
                    // 先校验旧副本，再原子替换；任何一步失败都保留 dst 与 old 两份，
                    // 不能先删当前文件，否则改名失败会把目标文件直接弄丢。
                    restoreFromBackup(old, dst, entry.sha256)
                } else if (entry.existed) {
                    // 上次回滚已经把它换回去了（backup 里的副本已被移走）。
                    dst.isFile && sha256(dst) == entry.sha256
                } else {
                    !dst.exists() || dst.delete()
                }
            }.getOrDefault(false)
            if (!step) {
                ok = false
                failures?.add(entry.rel)
            }
        }
        return ok
    }

    /** 启动/重试前处理未完成事务；旧文件未确认还原时抛错，绝不删唯一副本。 */
    fun recoverPending(context: Context) {
        val root = File(context.filesDir, TX_ROOT)
        val dirs = root.listFiles()?.filter { it.isDirectory }?.sortedBy { it.name }.orEmpty()
        for (tx in dirs) {
            val journal = readJournal(tx)
            if (journal == null) {
                val hasBackup = File(tx, BACKUP_SUBDIR).walkTopDown().any { it.isFile }
                if (hasBackup) {
                    throw IllegalStateException("上次恢复缺少事务记录，旧文件保留在 ${tx.absolutePath}")
                }
                tx.deleteRecursively()
                continue
            }
            if (journal.phase == PHASE_PREPARED || journal.phase == PHASE_DONE) {
                tx.deleteRecursively()
                continue
            }
            if (!rollbackAssets(context, tx, journal.entries)) {
                throw IllegalStateException("上次恢复未完成，旧文件尚未还原：${tx.absolutePath}")
            }
            tx.deleteRecursively()
        }
        recoverLegacy(context)
    }

    /** 兼容 4.5.9 及更早版本的固定 .restore-staging/.restore-backup。 */
    private fun recoverLegacy(context: Context) {
        val root = context.filesDir
        val backup = File(root, LEGACY_BACKUP_DIR)
        val staging = File(root, LEGACY_STAGING_DIR)
        if (!backup.isDirectory) {
            staging.deleteRecursively()
            return
        }
        val stagingRels = staging.walkTopDown().filter { it.isFile }
            .map { it.relativeTo(staging).path }.toList()
        var ok = true
        // staging 里存在、backup 里不存在的 rel：只有目标内容仍等于暂存内容才删，
        // 证明它是上次恢复新建的，不是用户原有文件。
        for (rel in stagingRels) {
            if (File(backup, rel).exists()) continue
            val dst = File(root, rel)
            val src = File(staging, rel)
            if (dst.isFile && src.isFile && runCatching { dst.readText() == src.readText() }.getOrDefault(false)) {
                if (!dst.delete()) ok = false
            }
        }
        backup.walkTopDown().filter { it.isFile }.forEach { old ->
            val rel = old.relativeTo(backup).path
            val dst = File(root, rel)
            val step = runCatching {
                if (dst.exists() && !dst.delete()) return@runCatching false
                normalDir(dst.parentFile)
                old.renameTo(dst)
            }.getOrDefault(false)
            if (!step) ok = false
        }
        if (!ok) throw IllegalStateException("旧版恢复备份未能全部还原：${backup.absolutePath}")
        backup.deleteRecursively()
        staging.deleteRecursively()
    }

    private fun newTransaction(context: Context): File {
        val root = File(context.filesDir, TX_ROOT)
        if (!root.isDirectory && !root.mkdirs()) error("创建恢复事务目录失败")
        val tx = File(root, "tx-${System.currentTimeMillis()}-${System.nanoTime()}")
        check(tx.mkdirs() || tx.isDirectory) { "创建恢复事务失败" }
        return tx
    }

    private fun writeJournal(tx: File, phase: String, entries: List<TxEntry>) {
        val json = JSONObject().apply {
            put("phase", phase)
            put("entries", JSONArray().apply {
                entries.forEach { entry ->
                    put(JSONObject().apply {
                        put("rel", entry.rel)
                        put("existed", entry.existed)
                        put("sha256", entry.sha256)
                    })
                }
            })
        }.toString()
        check(ConfigStore.writeAtomicPublic(File(tx, JOURNAL_FILE), json)) { "写入恢复事务记录失败" }
    }

    private fun readJournal(tx: File): TxJournal? = runCatching {
        val root = JSONObject(File(tx, JOURNAL_FILE).readText())
        val arr = root.optJSONArray("entries") ?: JSONArray()
        val entries = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val rel = o.optString("rel", "")
                if (rel.isBlank() || rel.contains("..")) continue
                add(TxEntry(rel, o.optBoolean("existed", false), o.optString("sha256", "")))
            }
        }
        TxJournal(root.optString("phase", ""), entries)
    }.getOrNull()

    private fun sha256(file: File): String = sha256(file.readBytes())

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private data class TxEntry(val rel: String, val existed: Boolean, val sha256: String)
    private data class TxJournal(val phase: String, val entries: List<TxEntry>)

    /** 回写旧 .conf：原本有就写回原文，原本没有就删掉新写的（默认配置名无法删除时保留）。 */
    private fun rollbackConf(context: Context, active: String, hadConf: Boolean, oldText: String?): Boolean {
        if (hadConf) {
            if (oldText == null) return false
            return ConfigFileStore.writeRaw(context, active, oldText)
        }
        if (active == ConfigFileStore.DEFAULT_NAME) return true
        return runCatching { ConfigFileStore.delete(context, active) }.getOrDefault(false)
    }

    /**
     * 用事务备份原子替换 [dst]。先把旧副本复制到目标目录并校验哈希，再移走
     * 当前文件、换入新副本；校验或换入失败时尽量恢复原文件，并保留备份副本。
     */
    private fun restoreFromBackup(old: File, dst: File, expected: String): Boolean {
        if (!old.isFile) return false
        if (expected.isNotBlank() && sha256(old) != expected) return false
        val parent = dst.parentFile ?: return false
        normalDir(parent)
        val tmp = File(parent, ".${dst.name}.restore-${System.nanoTime()}")
        if (!runCatching { old.copyTo(tmp, overwrite = true).isFile }.getOrDefault(false)) return false
        if (expected.isNotBlank() && sha256(tmp) != expected) {
            tmp.delete()
            return false
        }
        val hadDst = dst.exists()
        val displaced = File(parent, ".${dst.name}.displaced-${System.nanoTime()}")
        if (hadDst && !dst.renameTo(displaced)) {
            tmp.delete()
            return false
        }
        if (!tmp.renameTo(dst)) {
            if (hadDst) displaced.renameTo(dst)
            tmp.delete()
            return false
        }
        if (expected.isNotBlank() && sha256(dst) != expected) {
            dst.delete()
            if (hadDst) displaced.renameTo(dst)
            return false
        }
        if (hadDst) displaced.delete()
        return true
    }

    private fun normalDir(dir: File?) {
        if (dir != null && !dir.isDirectory) dir.mkdirs()
    }

    private const val TX_ROOT = ".restore-tx"
    private const val JOURNAL_FILE = "journal.json"
    private const val STAGING_SUBDIR = "staging"
    private const val BACKUP_SUBDIR = "backup"
    private const val PHASE_PREPARED = "prepared"
    private const val PHASE_COMMITTING = "committing"
    private const val PHASE_ASSETS = "assets"
    private const val PHASE_DONE = "done"
    private const val PHASE_ROLLBACK_FAILED = "rollback_failed"
    private const val LEGACY_STAGING_DIR = ".restore-staging"
    private const val LEGACY_BACKUP_DIR = ".restore-backup"
    private const val MODULES_DIR = "modules"
    private const val SCRIPTS_DIR = "scripts"
}
