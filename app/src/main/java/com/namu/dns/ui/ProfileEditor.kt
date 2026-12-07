package com.namu.dns.ui

import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.namu.dns.Actions
import com.namu.dns.GlobalRuleStore
import com.namu.dns.App
import com.namu.dns.AppConfig
import com.namu.dns.MitmManager
import com.namu.dns.NamuVpnService
import com.namu.dns.NativeCore
import com.namu.dns.RootCaManager
import com.namu.dns.core.AppContainer
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.config.ConfigFile
import com.namu.dns.ui.viewmodel.MitmViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** 单配置编辑器：始终读写当前唯一配置，不再保留非激活快照分支。 */
internal class ProfileEditor(val name: String, private val container: AppContainer) {
    val isActive: Boolean get() = true

    fun current(): AppConfig = container.settings.config.value

    fun update(transform: (AppConfig) -> AppConfig): Boolean {
        val saved = container.config.saveCurrent(transform)
        if (saved == null) {
            container.messages.show("保存失败：$name")
            return false
        }
        return true
    }

    fun refresh() = Unit
}

@Composable
internal fun rememberProfileEditor(name: String): ProfileEditor {
    val container = LocalAppContainer.current
    return remember(name, container) { ProfileEditor(name, container) }
}

internal suspend fun prepareProfileCa(config: AppConfig, context: Context): Boolean =
    !config.mitm.enabled || MitmManager.caFile(context).exists() || MitmManager.export(context).ok

internal suspend fun exportProfile(name: String) {
    val container = App.container
    try {
        val config = container.config.current()
        val location = Actions.exportText(container.context, name, ConfigFile.fromAppConfig(config).toJson())
        container.messages.show("已导出到 $location")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        container.messages.show("导出失败：${e.message}")
    }
}

@Composable
internal fun ConfigHostsScreen(editor: ProfileEditor) {
    val hosts = editor.current().mitm.hostMappings
    var editing by remember { mutableStateOf(false) }
    DetailList {
        SectionHeader("域名映射", trailing = { TextAction("编辑") { editing = true } })
        GroupCard {
            if (hosts.isEmpty()) {
                SettingsRow("暂无映射", chevron = true, onClick = { editing = true }, showDivider = false)
            }
            hosts.entries.forEachIndexed { index, (host, address) ->
                SettingsRow(host, value = address, chevron = true, onClick = { editing = true }, showDivider = index < hosts.size - 1)
            }
        }
    }
    if (editing) HostMapDialog(
        initial = hosts,
        onDismiss = { editing = false },
        onDone = { map ->
            if (editor.update { it.copy(mitm = it.mitm.copy(hostMappings = map)) }) editing = false
        },
    )
}

@Composable
internal fun ConfigRewriteScreen(editor: ProfileEditor, kind: String) {
    // 配置详情页只做入口：内核组装读的是全局本地重写，直接改 AppConfig.mitm
    // 会写进一份没人消费的副本。这里统一走 Actions.updateLocalMitm。
    val content = GlobalRuleStore.state.localMitm
    var editing by remember { mutableStateOf(false) }
    var text by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val values = when (kind) {
        "URL 重写" -> content.urlRewrites
        "头部重写" -> content.headerRewrites
        else -> content.bodyRewrites
    }
    DetailList {
        SectionHeader(kind)
        GroupCard {
            SettingsRow(
                title = "编辑重写规则",
                subtitle = if (kind == "URL 重写") "每行一条；支持 reject 族 / 302 / 307 / mock / header / body" else "每行一条，保存后立即应用到全局重写",
                value = "${values.size} 条",
                chevron = true,
                showDivider = false,
                onClick = { text = values.joinToString("\n"); editing = true },
            )
        }
        Spacer(Modifier.height(24.dp))
    }
    if (editing) {
        NamuDialog(
            title = kind,
            confirmText = "保存",
            onDismiss = { editing = false },
            onConfirm = {
                val entries = text.lines().map(String::trim).filter(String::isNotEmpty).distinct()
                scope.launch {
                    Actions.updateLocalMitm { current ->
                        when (kind) {
                            "URL 重写" -> current.copy(urlRewrites = entries)
                            "头部重写" -> current.copy(headerRewrites = entries)
                            else -> current.copy(bodyRewrites = entries)
                        }
                    }
                    editing = false
                }
            },
        ) {
            NamuTextField(
                text,
                { text = it },
                if (kind == "URL 重写") "每行一条，例如：\n^https://a.com/ad reject-dict\n^https://a.com/old https://a.com/new 302\n^https://a.com/x mock-response-body data-type=json data={\"code\":0}" else "每行一条",
                maxLines = 12,
            )
        }
    }
}

@Composable
internal fun ConfigScriptsScreen(editor: ProfileEditor) {
    // 脚本与参数同样以全局入口为准；editor 仅保留签名兼容，不再参与读写。
    val content = GlobalRuleStore.state.localMitm
    val scripts = content.scripts
    val savedArguments = GlobalRuleStore.state.scriptArguments
    var showArgs by remember { mutableStateOf(false) }
    val context = LocalAppContainer.current.context
    var moduleScripts by remember {
        mutableStateOf<List<Pair<String, com.namu.dns.core.config.ScriptConfig>>>(emptyList())
    }
    val scope = rememberCoroutineScope()
    LaunchedEffect(context) {
        moduleScripts = withContext(Dispatchers.IO) { collectModuleScripts(context) }
    }
    DetailList {
        SectionHeader("脚本", trailing = {
            Row {
                TextAction("参数") { showArgs = true }
                TextAction("运行 generic") {
                    if (!NamuVpnService.isRunning()) {
                        App.container.messages.show("请先连接 VPN 再运行 generic 脚本")
                    } else {
                        scope.launch {
                            val result = runCatching {
                                withContext(Dispatchers.IO) {
                                    NativeCore.nativeTriggerScripts("generic")
                                }
                            }.getOrNull()
                            val obj = result?.let { runCatching { JSONObject(it) }.getOrNull() }
                            val started = obj?.optInt("started", -1) ?: -1
                            val queued = obj?.optInt("queued", 0) ?: 0
                            val message = when {
                                started < 0 -> "generic 脚本触发失败：内核未运行"
                                started > 0 && queued > 0 -> "已启动 $started 条，已排队 $queued 条 generic 脚本"
                                started > 0 -> "已触发 $started 条 generic 脚本"
                                queued > 0 -> "已排队 $queued 条 generic 脚本，等待当前任务结束"
                                else -> "没有匹配当前配置的 generic 脚本"
                            }
                            App.container.messages.show(message)
                        }
                    }
                }
            }
        })
        GroupCard {
            if (scripts.isEmpty()) {
                SettingsRow(
                    "暂无脚本",
                    subtitle = "随配置或模块导入；可在编辑纯文本中修改",
                    showDivider = false,
                )
            }
            scripts.forEachIndexed { index, script ->
                SettingsRow(
                    title = script.name.ifBlank { script.pattern.ifBlank { script.source } },
                    subtitle = script.phase +
                        (if (script.cron.isNotBlank()) " · cron" else "") +
                        (if (!script.enabled) " · 已停用" else ""),
                    showDivider = index != scripts.lastIndex,
                    rightContent = {
                        IosSwitch(checked = script.enabled, onCheckedChange = { on ->
                            scope.launch {
                                Actions.updateLocalMitm { current ->
                                    current.copy(
                                        scripts = current.scripts.mapIndexed { i, old ->
                                            if (i == index) old.copy(enabled = on) else old
                                        },
                                    )
                                }
                            }
                        })
                    },
                )
            }
        }
        if (moduleScripts.isNotEmpty()) {
            Spacer(Modifier.height(18.dp))
            SectionHeader("模块脚本")
            GroupCard {
                moduleScripts.forEachIndexed { index, (moduleName, script) ->
                    SettingsRow(
                        title = script.name.ifBlank { script.pattern.ifBlank { script.source } },
                        subtitle = moduleName + " · " + script.phase +
                            (if (!script.enabled) " · 已停用" else ""),
                        showDivider = index != moduleScripts.lastIndex,
                    )
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
    if (showArgs) {
        ScriptArgumentsDialog(
            scripts = scripts,
            saved = savedArguments,
            onSave = { script, values ->
                scope.launch {
                    // 与全局参数入口同一条路：写 global_rules.scriptArguments 并热更新内核。
                    Actions.setMitmScriptArguments(script, values)
                }
            },
            onDismiss = { showArgs = false },
        )
    }
}

@Composable
internal fun HttpsScopeSection(onOpenCertificate: () -> Unit) {
    val scope = GlobalRuleStore.state.scope
    val container = LocalAppContainer.current
    val context = container.context
    val coroutine = rememberCoroutineScope()
    val vm: MitmViewModel = viewModel(factory = MitmViewModel.factory(container, context))
    val trust by vm.trust.collectAsStateWithLifecycle()
    val exists by vm.caExists.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { vm.refresh() }
    // 从系统设置/模块管理器装完证书返回时，页面还停在旧状态，必须重新核验。
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.refresh() }
    val ready = RootCaManager.resolveTrustState(exists, trust) == RootCaManager.TrustState.ACTIVE
    var preparing by remember { mutableStateOf(false) }
    var field by remember { mutableStateOf<String?>(null) }
    var apps by remember { mutableStateOf(false) }
    var text by remember { mutableStateOf("") }

    SectionHeader("HTTPS 解密")
    GroupCard {
        SwitchRow("启用 HTTPS 解密", subtitle = if (preparing) "正在准备证书" else "设备级总开关；模块声明的解密域名仍受此控制", checked = scope.enabled) { enabled ->
            if (preparing) return@SwitchRow
            coroutine.launch {
                preparing = true
                try {
                    if (MitmManager.caFile(context).exists() || MitmManager.export(context).ok) {
                        Actions.setMitmEnabled(enabled)
                    } else container.messages.show("CA 准备失败")
                } finally {
                    preparing = false
                }
            }
        }
        SettingsRow("手动解密域名", value = "${scope.hostnames.size} 个", chevron = true, onClick = {
            field = "手动解密域名"; text = scope.hostnames.joinToString("\n")
        })
        SettingsRow("排除域名", value = "${scope.skipHostnames.size} 个", chevron = true, onClick = {
            field = "排除域名"; text = scope.skipHostnames.joinToString("\n")
        })
        SettingsRow("应用范围", value = when (scope.appMode) {
            "allow" -> "仅 ${scope.apps.size} 个应用"
            "deny" -> "排除 ${scope.apps.size} 个应用"
            else -> "全部应用"
        }, chevron = true, showDivider = false, onClick = { apps = true })
    }
    SectionHeader("证书")
    GroupCard {
        SettingsRow("MITM 证书", value = if (ready) "已生效" else "未核验生效",
            valueColor = if (ready) NamuColors.Green else NamuColors.Orange,
            chevron = true, showDivider = false, onClick = onOpenCertificate)
    }
    SectionHeader("高级")
    GroupCard {
        SwitchRow("上游连接复用（实验）", checked = scope.poolEnabled, showDivider = false) { enabled ->
            coroutine.launch { Actions.setMitmPoolEnabled(enabled) }
        }
    }
    if (apps) {
        AppScopeDialog(scope.appMode, scope.apps, onDismiss = { apps = false }) { mode, selection ->
            coroutine.launch { Actions.setMitmApps(mode, selection) }
            apps = false
        }
    }
    field?.let { title ->
        NamuDialog(
            title = title,
            confirmText = "保存",
            onDismiss = { field = null },
            onConfirm = {
                val values = MitmManager.parseHostList(text)
                val k = title
                coroutine.launch {
                    if (k == "手动解密域名") Actions.setMitmHostnames(values) else Actions.setMitmSkip(values)
                }
                field = null
            },
        ) {
            NamuTextField(text, { text = it }, "每行一条", maxLines = 9)
        }
    }
}
