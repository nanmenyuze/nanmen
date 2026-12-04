package com.namu.dns

import android.content.Context
import com.namu.dns.core.config.ConfigFile
import java.io.File
import kotlinx.coroutines.Dispatchers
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
        /**
         * 全局规则状态（模块/规则集源/本地规则/本地拦截/本地重写/额外 MITM/作用域/脚本参数）。
         * 旧备份没有该段时为 null，恢复走兼容路径只合并 modules，避免清空本机资产。
         */
        val ruleState: GlobalRuleStore.State? = null,
    )

    data class RestoreResult(
        val files: Int,
        val nodes: Int,
        val activeConfig: String,
        /** 当前配置中正文可用、能参与 rebuildModules 的启用模块数。 */
        val modules: Int = 0,
        val warnings: List<String> = emptyList(),
    )

    /** 生成完整 JSON 备份；调用方负责用 SAF/MediaStore 落盘。 */
    fun exportJson(context: Context): String {
        val cfg = App.container.settings.current()
        val active = ConfigFileStore.sanitize(ConfigFileStore.activeName(context))
        val text = ConfigFileStore.exportText(context, active) ?: ConfigFile.fromAppConfig(cfg).toJson()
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
            put("moduleFiles", readFiles(File(context.filesDir, "modules"), MODULE_FILE_RE))
            put("scriptFiles", readFiles(File(context.filesDir, "scripts"), SCRIPT_FILE_RE))
            put("ruleSetFiles", readFiles(context.filesDir, RULESET_FILE_RE))
            put("modules", JSONArray().apply {
                GlobalRuleStore.orderedModules().forEach { put(it.toJson()) }
            })
            // 规则集源/本地规则/本地拦截/本地重写等全局状态：只带缓存文件会丢源，
            // 换机恢复后从规则页导入的规则集与手写规则全部消失。
            put("ruleState", GlobalRuleStore.state.toJson())
            put("presets", JSONArray().apply { PresetStore.state.forEach { put(it.toJson()) } })
        }.toString(2)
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

    suspend fun export(context: Context): String = withContext(Dispatchers.IO) {
        val ts = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
            .format(java.util.Date())
        Actions.exportText(
            context,
            "南门DNS-备份-$ts.json",
            exportJson(context),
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
        return BackupInfo(
            appVersion = root.optString("appVersion", "?"),
            activeConfig = ConfigFileStore.sanitize(requestedActive),
            configVersion = root.optInt("configVersion", ConfigFile.CURRENT_VERSION),
            files = files,
            config = cfg,
            moduleFiles = readFiles(root, "moduleFiles", MODULE_FILE_RE),
            scriptFiles = readFiles(root, "scriptFiles", SCRIPT_FILE_RE),
            ruleSetFiles = readFiles(root, "ruleSetFiles", RULESET_FILE_RE),
            profileNodes = profileNodes,
            modules = root.optJSONArray("modules")?.let { arr ->
                List(arr.length()) { i -> arr.optJSONObject(i)?.let { ModuleSource.fromJson(it) } }
                    .filterNotNull()
            } ?: cfg.moduleSources,
            ruleState = root.optJSONObject("ruleState")?.let {
                runCatching { GlobalRuleStore.State.fromJson(it) }.getOrNull()
            },
            presets = root.optJSONArray("presets")?.let { arr ->
                List(arr.length()) { i -> arr.optJSONObject(i)?.let { PresetStore.Preset.fromJson(it) } }
                    .filterNotNull()
            } ?: emptyList(),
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
        // 两阶段恢复：先把所有资产写进 staging 并逐字节校验，全部成功后再原子切换。
        // 旧写法逐个写目标，磁盘空间不足等中途失败会留下新旧混合的模块/脚本/规则集。
        val staging = File(context.filesDir, STAGING_DIR)
        staging.deleteRecursively()
        check(staging.mkdirs() || staging.isDirectory) { "创建恢复暂存目录失败" }
        val staged = mutableListOf<String>()
        try {
            info.moduleFiles.forEach { (name, text) ->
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
            commitStaging(context, staging, staged)
        } catch (t: Throwable) {
            staging.deleteRecursively()
            throw t
        }
        staging.deleteRecursively()
        // 资产已经切换到位。从这里到最后一步（模块重建）都算同一次事务：
        // 旧资产备份必须等全部状态（.conf / 节点库 / 全局规则 / 方案 / 模块重建）
        // 都写入成功才能删。旧写法在写完 .conf 就删备份，后面节点库/全局规则写失败
        // 就无法回滚，留下「模块是新的、节点/规则还是旧的」半套数据。
        val backupDir = File(context.filesDir, BACKUP_DIR)
        val hadConf = ConfigFileStore.exists(context, active)
        val oldConf = if (hadConf) ConfigFileStore.exportText(context, active) else null
        val oldSettings = App.container.settings.current()
        val oldActive = App.container.settings.activeConfigName()
        val oldRuleState = GlobalRuleStore.state
        val oldPresets = PresetStore.state
        val backupNodes = info.profileNodes[backupActive] ?: info.profileNodes.values.firstOrNull().orEmpty()
        val mergedNodes = (backupNodes + info.config.nodes).distinctBy { it.name }
        val restored = info.config.copy(nodes = mergedNodes)
        try {
            if (sourceText != null) check(ConfigFileStore.writeRaw(context, active, sourceText)) { "写入 $active 失败" }
            ConfigFileStore.setActive(context, active)
            App.container.settings.set(restored)
            // 让 active .conf 与恢复后的内存配置保持一致；节点/订阅不写入 .conf。
            if (!ConfigFileStore.exists(context, active)) {
                check(ConfigFileStore.save(context, active, restored)) { "创建 $active 失败" }
            }
            // 全局规则状态：新备份整段替换（含规则集源与本地规则）；旧备份只合并模块清单。
            val incoming = info.ruleState
            if (incoming != null) {
                GlobalRuleStore.update(context) { incoming }
            } else if (info.modules.isNotEmpty()) {
                GlobalRuleStore.update(context) { it.copy(modules = info.modules) }
            }
            // 3.9.0：旧备份没有 presets 段，保留本机现有方案；有则整体替换。
            if (info.presets.isNotEmpty()) {
                PresetStore.update(context) { info.presets }
            }
            check(ConfigStore.rebuildModules(context, restored)) { "模块聚合写入失败" }
        } catch (t: Throwable) {
            // 回滚顺序：资产 → .conf → 持久状态。每一步都看结果，不做「失败也照删」。
            val assetsOk = rollbackAssets(context, staged)
            val confOk = rollbackConf(context, active, hadConf, oldConf)
            val stateFailures = mutableListOf<String>()
            runCatching {
                App.container.settings.set(oldSettings)
                App.container.settings.setActiveConfigName(oldActive)
            }.onFailure { stateFailures += "配置状态" }
            runCatching { GlobalRuleStore.update(context) { oldRuleState } }
                .onFailure { stateFailures += "全局规则" }
            runCatching { PresetStore.update(context) { oldPresets } }
                .onFailure { stateFailures += "方案" }
            val clean = assetsOk && confOk && stateFailures.isEmpty()
            // 回滚不干净时绝不能删备份：那里是唯一的旧资产副本。
            if (clean) backupDir.deleteRecursively()
            val note = buildString {
                append("恢复失败，已回滚：${t.message ?: "未知错误"}")
                if (!assetsOk) append("；部分模块/脚本/规则集回滚失败，旧文件保留在 ${backupDir.absolutePath}")
                if (!confOk) append("；旧配置回写失败，旧文件保留在 ${backupDir.absolutePath}")
                if (stateFailures.isNotEmpty()) append("；${stateFailures.joinToString("、")}回滚失败")
            }
            throw IllegalStateException(note, t)
        }
        backupDir.deleteRecursively()
        val enabledModules = GlobalRuleStore.orderedModules().filter { it.enabled }
        val liveModules = enabledModules.count {
            ConfigStore.moduleFile(context, it.id).let { f -> f.exists() && f.length() > 0L }
        }
        val missing = enabledModules.filterNot {
            ConfigStore.moduleFile(context, it.id).let { f -> f.exists() && f.length() > 0L }
        }
        missing.take(8).forEach { warnings += "模块 ${it.name.ifBlank { it.id }} 缺正文，未生效" }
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
    private fun commitStaging(context: Context, staging: File, rels: List<String>) {
        val root = context.filesDir
        val backup = File(root, BACKUP_DIR)
        backup.deleteRecursively()
        check(backup.mkdirs() || backup.isDirectory) { "创建恢复备份目录失败" }
        // target -> 原文件备份（无原文件时为 null）
        val committed = mutableListOf<Pair<File, File?>>()
        try {
            for (rel in rels) {
                val src = File(staging, rel)
                check(src.isFile) { "暂存文件缺失 $rel" }
                val dst = File(root, rel)
                dst.parentFile?.mkdirs()
                val old = if (dst.exists()) {
                    val b = File(backup, rel)
                    b.parentFile?.mkdirs()
                    check(dst.renameTo(b)) { "备份原文件 $rel 失败" }
                    b
                } else {
                    null
                }
                // 先登记再改名：旧文件已经移走，这一步失败也必须能回滚，
                // 否则它会留在 backup 里、dst 缺失，回滚清单漏掉这一项。
                committed += dst to old
                check(src.renameTo(dst)) { "切换 $rel 失败" }
            }
        } catch (t: Throwable) {
            // 回滚：已切换的恢复原样，原本不存在的删掉。
            for ((dst, old) in committed.asReversed()) {
                runCatching {
                    dst.delete()
                    old?.renameTo(dst)
                }
            }
            throw t
        }
    }

    /**
     * 资产回滚：按 backup 目录把每个 rel 还原。
     * backup 里有旧文件的换回去，原本不存在（backup 里没有）的直接删掉。
     * 每一步都检查结果并返回是否全部还原成功——调用方据此决定能否删除备份目录。
     */
    private fun rollbackAssets(context: Context, rels: List<String>): Boolean {
        val root = context.filesDir
        val backup = File(root, BACKUP_DIR)
        var ok = true
        for (rel in rels) {
            val dst = File(root, rel)
            val old = File(backup, rel)
            val step = runCatching {
                if (old.isFile) {
                    if (dst.exists() && !dst.delete()) return@runCatching false
                    normalDir(dst.parentFile)
                    old.renameTo(dst)
                } else {
                    !dst.exists() || dst.delete()
                }
            }.getOrDefault(false)
            if (!step) ok = false
        }
        return ok
    }

    /** 回写旧 .conf：原本有就写回原文，原本没有就删掉新写的（默认配置名无法删除时保留）。 */
    private fun rollbackConf(context: Context, active: String, hadConf: Boolean, oldText: String?): Boolean {
        if (hadConf) {
            if (oldText == null) return false
            return ConfigFileStore.writeRaw(context, active, oldText)
        }
        if (active == ConfigFileStore.DEFAULT_NAME) return true
        return runCatching { ConfigFileStore.delete(context, active) }.getOrDefault(false)
    }

    private fun normalDir(dir: File?) {
        if (dir != null && !dir.isDirectory) dir.mkdirs()
    }

    private const val STAGING_DIR = ".restore-staging"
    private const val BACKUP_DIR = ".restore-backup"
    private const val MODULES_DIR = "modules"
    private const val SCRIPTS_DIR = "scripts"
}
