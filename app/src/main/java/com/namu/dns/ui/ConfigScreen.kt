package com.namu.dns.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.IconButton
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.rounded.Sync
import com.namu.dns.AppConfig
import com.namu.dns.App
import com.namu.dns.MitmManager
import com.namu.dns.core.LocalDockClearance
import com.namu.dns.core.config.ConfigFile
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.namu.dns.Actions
import com.namu.dns.GlobalRuleStore
import com.namu.dns.normalizeAdsDomain
import com.namu.dns.ConfigFileStore
import com.namu.dns.ConfigSnapshotStore
import com.namu.dns.ConfigStore
import com.namu.dns.NamuVpnService
import com.namu.dns.RuleSource
import com.namu.dns.RuleItem
import com.namu.dns.RuleLineParser
import com.namu.dns.core.ConfigSection
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.config.DirectFilterScope
import com.namu.dns.core.config.ProxyGroupValidation
import com.namu.dns.core.config.RoutingMode
import com.namu.dns.core.repository.SettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ConfigScreen(onOpenPanel: (String) -> Unit, onOpenModules: () -> Unit) {
    var showImportLocal by remember { mutableStateOf(false) }
    var showImportUrl by remember { mutableStateOf(false) }
    var addMenu by remember { mutableStateOf(false) }
    var revision by remember { mutableIntStateOf(0) }
    val container = LocalAppContainer.current
    val settings = container.settings
    val cfg by settings.config.collectAsStateWithLifecycle()
    val messages = container.messages
    val context = container.context
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        ConfigFileStore.ensureDefault(context, cfg)
        revision++
    }
    val activeName by settings.activeProfile.collectAsStateWithLifecycle()
    // 单配置：只展示当前这份，不再提供切换/新建入口。
    val current = remember(revision, activeName) {
        ConfigFileStore.list(context, activeName).firstOrNull { it.active }
    }
    val issue = remember(revision, cfg, current) {
        current?.let { container.config.validate(cfg) }
    }

    MainPageChrome(
        title = "配置",
        trailing = {
            Box {
                Box(
                    Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(NamuColors.Blue.copy(alpha = 0.12f))
                        .clickable(onClickLabel = "导入配置") { addMenu = true },
                    contentAlignment = Alignment.Center,
                ) {
                    NamuIcon(Icons.Outlined.Add, tint = NamuColors.Blue, size = 20.dp)
                }
                FloatingMenu(
                    expanded = addMenu,
                    onDismissRequest = { addMenu = false },
                    modifier = Modifier.width(148.dp),
                ) {
                    DropdownMenuItem(
                        text = { Text("本地导入", fontSize = 14.sp) },
                        modifier = Modifier.height(44.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp),
                        onClick = { addMenu = false; showImportLocal = true },
                    )
                    DropdownMenuItem(
                        text = { Text("URL 导入", fontSize = 14.sp) },
                        modifier = Modifier.height(44.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp),
                        onClick = { addMenu = false; showImportUrl = true },
                    )
                }
            }
        },
    ) {
        SectionHeader("当前配置")
        GroupCard {
            if (current == null) {
                SettingsRow(title = "暂无配置文件", showDivider = false)
            } else {
                ConfigFileRow(
                    info = current,
                    showDivider = false,
                    issue = issue,
                    onOpen = { onOpenPanel(current.name) },
                )
            }
        }
        Spacer(Modifier.height(20.dp))
        GroupCard {
            SettingsRow(
                title = "模块",
                value = "${GlobalRuleStore.state.modules.count { it.enabled }} 个已启用",
                chevron = true,
                showDivider = false,
                onClick = onOpenModules,
            )
        }
        Spacer(Modifier.height(LocalDockClearance.current + 24.dp))
    }

    if (showImportLocal || showImportUrl) {
        ConfigImportDialog(
            urlMode = showImportUrl,
            onDone = {
                showImportLocal = false
                showImportUrl = false
                revision++
                messages.show("已应用到当前配置")
            },
            onDismiss = {
                showImportLocal = false
                showImportUrl = false
            },
        )
    }
}

@Composable
private fun ConfigFileRow(
    info: ConfigFileStore.FileInfo,
    showDivider: Boolean,
    issue: String?,
    onOpen: () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // 单配置下当前文件始终是激活态，蓝勾仅作状态标识。
        Box(Modifier.width(28.dp), contentAlignment = Alignment.Center) {
            Box(
                Modifier.size(20.dp).clip(CircleShape).background(NamuColors.Blue),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Filled.Check, contentDescription = "当前配置", tint = Color.White, modifier = Modifier.size(13.dp))
            }
        }
        Column(Modifier.weight(1f).clickable(onClick = onOpen).padding(vertical = 12.dp)) {
            Text(info.name, fontSize = 16.sp, color = NamuColors.TextMain)
            if (issue != null) {
                Text("! $issue", fontSize = 12.sp, color = NamuColors.Red)
            } else {
                Text("唯一配置", fontSize = 12.sp, color = NamuColors.TextSub)
            }
        }
        IconButton(onClick = onOpen) { NamuIcon(Icons.Outlined.Edit, "编辑 ${info.name}") }
    }
    if (showDivider) RowDivider()
}

internal fun SettingsRepository.applyRouting(mode: String, fullRoute: Boolean): Boolean {
    val current = current()
    if (current.mode == mode && current.dnsOnlyFullRoute == fullRoute) return false
    update {
        val resetFinal = mode == DirectFilterScope.Connections.mode && it.mode != mode
        it.copy(
            mode = mode,
            dnsOnlyFullRoute = fullRoute,
            finalPolicy = if (resetFinal) "direct" else it.finalPolicy,
            finalPolicySource = if (resetFinal) "" else it.finalPolicySource,
        )
    }
    return true
}

@Composable
fun ConfigDetailScreen(
    name: String,
    onOpenSection: (ConfigSection) -> Unit,
    onOpenRaw: () -> Unit,
    onDeleted: () -> Unit = {},
) {
    val editor = rememberProfileEditor(name)
    val cfg = editor.current()
    val scope = rememberCoroutineScope()
    val container = LocalAppContainer.current
    val context = LocalContext.current
    var showTest by remember { mutableStateOf(false) }
    var showRestoreSnapshot by remember { mutableStateOf(false) }
    var showResetDefault by remember { mutableStateOf(false) }
    val ruleSets = GlobalRuleStore.state.ruleSets
    DetailList {
        // 3.8.7：小火箭配置详情四卡格局（定稿效果图）。
        GroupCard {
            SettingsRow("通用", value = "${generalEntryCount(cfg)}", chevron = true, onClick = { onOpenSection(ConfigSection.General) })
            SettingsRow(
                "规则",
                value = "${GlobalRuleStore.state.localRules.size + GlobalRuleStore.state.localAds.size}",
                chevron = true,
                onClick = { onOpenSection(ConfigSection.Rules) },
            )
            SettingsRow("Hosts", value = "${cfg.mitm.hostMappings.size}", chevron = true, onClick = { onOpenSection(ConfigSection.Hosts) })
            SettingsRow("URL 重写", value = "${cfg.mitm.urlRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.UrlRewrite) })
            SettingsRow("头部重写", value = "${cfg.mitm.headerRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.HeaderRewrite) })
            SettingsRow("正文重写", value = "${cfg.mitm.bodyRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.BodyRewrite) })
            SettingsRow("脚本", value = "${cfg.mitm.scripts.size}", chevron = true, showDivider = false, onClick = { onOpenSection(ConfigSection.Scripts) })
        }
        Spacer(Modifier.height(16.dp))
        GroupCard {
            SettingsRow(
                "规则集 URL",
                value = "${ruleSets.count { it.enabled }}/${ruleSets.size}",
                chevron = true,
                showDivider = false,
                onClick = { onOpenSection(ConfigSection.Sources) },
            )
        }
        Spacer(Modifier.height(16.dp))
        GroupCard {
            SettingsRow("编辑纯文本", chevron = true, onClick = onOpenRaw)
            SettingsRow("校验配置", onClick = { container.messages.show(container.config.validate(cfg) ?: "配置校验通过") })
            SettingsRow("导出配置", showDivider = false, onClick = { scope.launch { exportProfile(name) } })
        }
        Spacer(Modifier.height(16.dp))
        GroupCard {
            SettingsRow("测试规则", chevron = true, onClick = { showTest = true })
            SettingsRow("恢复快照", valueColor = NamuColors.Orange, onClick = { showRestoreSnapshot = true })
            SettingsRow("恢复默认配置", valueColor = NamuColors.Orange, showDivider = false, onClick = { showResetDefault = true })
        }
        Spacer(Modifier.height(24.dp))
    }
    if (showResetDefault) {
        NamuDialog(
            title = "恢复默认配置",
            message = "将当前配置的解析、路由、拦截与 MITM 参数恢复为默认值。节点库、订阅、策略组选择、模块与全局规则保持不变，当前版本自动快照。",
            confirmText = "恢复",
            confirmColor = NamuColors.Orange,
            onConfirm = {
                showResetDefault = false
                if (editor.update { current ->
                    AppConfig.freshDefaults().copy(
                        nodes = current.nodes,
                        selected = current.selected,
                        groupSelections = current.groupSelections,
                        selectionIds = current.selectionIds,
                        proxyGroups = current.proxyGroups,
                        subscription = current.subscription,
                        subscriptionSources = current.subscriptionSources,
                        ruleSources = current.ruleSources,
                        customAds = current.customAds,
                    )
                }) {
                    container.messages.show("已恢复默认配置")
                } else {
                    container.messages.show("恢复失败，已保留原配置")
                }
            },
            onDismiss = { showResetDefault = false },
        )
    }
    if (showTest) RuleTestDialog(config = cfg, useRuntimeAssets = editor.isActive, onDismiss = { showTest = false })
    if (showRestoreSnapshot) {
        val safeProfile = ConfigFileStore.sanitize(name).removeSuffix(".conf")
        val snapshot = remember(name, cfg) {
            ConfigSnapshotStore.list(context).firstOrNull { it.file.name.startsWith("$safeProfile-") }
        }
        NamuDialog(
            title = "恢复最近快照？",
            message = snapshot?.let {
                "恢复 ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it.createdAt))} 的配置。当前版本会先自动快照，节点库与各组选择不变。"
            } ?: "暂无可用快照",
            confirmText = "恢复",
            onDismiss = { showRestoreSnapshot = false },
            onConfirm = {
                showRestoreSnapshot = false
                val text = snapshot?.let(ConfigSnapshotStore::read)
                val parsed = text?.let { ConfigFile.fromExternal(it, cfg) }
                if (parsed != null && container.config.saveCurrent { parsed.toAppConfig(cfg) } != null) {
                    container.messages.show("已恢复快照")
                } else {
                    container.messages.show("恢复快照失败，当前配置未变更")
                }
            },
        )
    }
}

@Composable
fun ConfigSectionScreen(
    section: ConfigSection,
    name: String,
    onOpenCertificate: () -> Unit,
    onBack: () -> Unit,
) {
    val editor = rememberProfileEditor(name)
    when (section) {
        ConfigSection.General -> ConfigGeneralScreen(editor, onBack)
        ConfigSection.Rules -> LocalRulesDetailScreen()
        ConfigSection.Sources -> ConfigSourcesScreen(editor)
        ConfigSection.Hosts -> ConfigHostsScreen(editor)
        ConfigSection.UrlRewrite -> ConfigRewriteScreen(editor, "URL 重写")
        ConfigSection.HeaderRewrite -> ConfigRewriteScreen(editor, "头部重写")
        ConfigSection.BodyRewrite -> ConfigRewriteScreen(editor, "正文重写")
        ConfigSection.Scripts -> ConfigScriptsScreen(editor)
        ConfigSection.Https -> HttpsScopeSection(onOpenCertificate)
    }
}

/** 通用页条目计数：DNS/备用/按域名策略/跳过代理/真实 IP 名单的列表项之和。 */
internal fun generalEntryCount(cfg: AppConfig): Int {
    fun entries(raw: String) = raw.ifBlank { "system" }.split(',', '\n').count { it.trim().isNotEmpty() }
    return entries(cfg.dnsUpstream) + entries(cfg.dnsFallback) + cfg.dnsPolicies.size +
        cfg.skipProxyHosts.size + cfg.alwaysRealIp.size
}

@Composable
internal fun LocalRulesDetailScreen() {
    val container = LocalAppContainer.current
    val scope = rememberCoroutineScope()
    val rules = GlobalRuleStore.state.localRules
    val groups = container.settings.current().proxyGroups.map { it.name }
    var showAddRule by remember { mutableStateOf(false) }
    var editRuleIndex by remember { mutableStateOf<Int?>(null) }
    var ruleQuery by remember { mutableStateOf("") }
    var manageMode by remember { mutableStateOf(false) }
    var manageMenu by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf(setOf<Int>()) }
    var showAds by remember { mutableStateOf(false) }

    DetailList {
        SectionHeader("本地规则")
        GroupCard {
            SwitchRow("启用本地规则", subtitle = "全局共享；置顶只影响显示，匹配顺序保持迁移前", checked = GlobalRuleStore.state.localRulesEnabled) { on ->
                scope.launch { Actions.setLocalRulesEnabled(on) }
            }
            SettingsRow(
                "本地拦截域名",
                subtitle = "每行一个域名，写入 DNS 过滤",
                value = "${GlobalRuleStore.state.localAds.size} 条",
                chevron = true,
                showDivider = false,
                onClick = { showAds = true },
            )
        }
        SectionHeader(
            "分流规则",
            trailing = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (manageMode) {
                        TextAction("完成") { manageMode = false; selected = emptySet() }
                    } else {
                        TextAction("＋") { showAddRule = true }
                        Box {
                            IconButton(onClick = { manageMenu = true }) { NamuIcon(Icons.Outlined.MoreVert, "管理规则") }
                            FloatingMenu(expanded = manageMenu, onDismissRequest = { manageMenu = false }) {
                                DropdownMenuItem(text = { Text("选择规则") }, onClick = {
                                    manageMenu = false; manageMode = true; selected = emptySet()
                                })
                                DropdownMenuItem(text = { Text("全选") }, onClick = {
                                    manageMenu = false; manageMode = true; selected = rules.indices.toSet()
                                })
                            }
                        }
                    }
                }
            },
        )
        NamuTextField(
            value = ruleQuery,
            onChange = { ruleQuery = it },
            placeholder = "搜索规则",
            singleLine = true,
            modifier = Modifier.padding(horizontal = 12.dp),
        )
        Spacer(Modifier.height(8.dp))
        GroupCard {
            val visibleRules = rules.withIndex().filter { (_, rule) ->
                ruleQuery.isBlank() || rule.type.contains(ruleQuery, true) ||
                    rule.value.contains(ruleQuery, true) || rule.action.contains(ruleQuery, true)
            }
            if (visibleRules.isEmpty()) {
                SettingsRow(title = if (rules.isEmpty()) "暂无规则" else "没有匹配的规则", showDivider = false)
            }
            visibleRules.forEachIndexed { index, (position, rule) ->
                ConfigRuleRow(
                    rule = rule,
                    selected = position in selected,
                    managing = manageMode,
                    showDivider = index != visibleRules.lastIndex,
                    onClick = {
                        if (manageMode) {
                            selected = if (position in selected) selected - position else selected + position
                        } else editRuleIndex = position
                    },
                )
            }
        }
        if (manageMode) {
            Spacer(Modifier.height(12.dp))
            GroupCard {
                SettingsRow(
                    "删除所选",
                    value = "${selected.size} 条",
                    valueColor = NamuColors.Red,
                    showDivider = false,
                    onClick = {
                        if (selected.isNotEmpty()) {
                            val sel = selected
                            scope.launch { Actions.updateLocalRules { list -> list.filterIndexed { i, _ -> i !in sel } } }
                            selected = emptySet()
                            manageMode = false
                        }
                    },
                )
            }
        }
        Spacer(Modifier.height(24.dp))
    }

    if (showAds) {
        StringListDialog(
            title = "本地拦截域名",
            message = "每行一个域名；与远端规则集相互独立。",
            initial = GlobalRuleStore.state.localAds,
            onDismiss = { showAds = false },
            onConfirm = { list ->
                scope.launch { Actions.updateLocalAds { list.mapNotNull { normalizeAdsDomain(it) }.distinct() } }
                showAds = false
            },
        )
    }

    if (showAddRule || editRuleIndex != null) {
        val targetIndex = editRuleIndex
        AddRuleDialog(
            groups = groups,
            initial = targetIndex?.let(rules::getOrNull),
            onDismiss = { showAddRule = false; editRuleIndex = null },
            onAdd = { item ->
                scope.launch {
                    if ((item.type == "RULE-SET" || item.type == "DOMAIN-SET") && item.value.startsWith("http")) {
                        // 3.8.8：集合类导入归规则集页管理，不再落本地规则行。
                        try {
                            val summary = Actions.importRuleSetTyped(item.type, item.value, item.action)
                            if (targetIndex != null) {
                                Actions.updateLocalRules { list -> list.filterIndexed { i, _ -> i != targetIndex } }
                            }
                            container.messages.show("${summary.message()}，归规则集页管理")
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            container.messages.show("规则集导入失败：${e.message ?: "网络错误"}")
                            return@launch
                        }
                        showAddRule = false
                        editRuleIndex = null
                        return@launch
                    }
                    Actions.updateLocalRules { list ->
                        if (targetIndex == null) list + item
                        else list.mapIndexed { index, old -> if (index == targetIndex) item else old }
                    }
                    showAddRule = false
                    editRuleIndex = null
                }
            },
        )
    }
}

@Composable
private fun ConfigRuleRow(
    rule: RuleItem,
    selected: Boolean,
    managing: Boolean,
    showDivider: Boolean,
    onClick: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 54.dp).clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                rule.value,
                color = if (rule.enabled) NamuColors.TextMain else NamuColors.TextSub,
                style = NamuTokens.Type.Body.copy(lineHeight = 20.sp),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                rule.type + (if (rule.extendedMatch) " · 扩展匹配" else "") + (if (rule.preMatch) " · 预匹配" else "") +
                    (if (rule.type == "URL-REGEX" || rule.type == "USER-AGENT") {
                        if (com.namu.dns.GlobalRuleStore.state.scope.enabled) " · 需MITM" else " · MITM未开"
                    } else ""),
                color = NamuColors.TextSub,
                fontSize = 12.sp,
            )
        }
        if (managing) Text(if (selected) "✓" else "○", color = if (selected) NamuColors.Blue else NamuColors.TextSub, fontSize = 20.sp)
        else {
            Text(
                rule.action.uppercase(),
                modifier = Modifier.widthIn(max = 100.dp).padding(end = 8.dp),
                style = NamuTokens.Type.Caption,
                color = NamuColors.TextSub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Chevron()
        }
    }
    if (showDivider) RowDivider()
}

@Composable
private fun ConfigSourcesScreen(settings: ProfileEditor) {
    val cfg = settings.current()
    val container = LocalAppContainer.current
    val messages = container.messages
    val scope = rememberCoroutineScope()
    var field by remember { mutableStateOf<String?>(null) }
    var editingSource by remember { mutableStateOf<RuleSource?>(null) }
    var address by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var lastResult by remember { mutableStateOf<String?>(null) }
    // 左滑删除的展开槽位；规则集只有这一个列表，不需要页面级互斥以外的逻辑。
    var swipedId by remember { mutableStateOf<String?>(null) }
    // 3.8.6：规则集单一事实源 = GlobalRuleStore；增删改/开关/排序全走 Actions。
    val sources = GlobalRuleStore.state.ruleSets

    fun edit(title: String, initial: String, source: RuleSource? = null) {
        field = title
        address = initial
        editingSource = source
    }

    fun runUpdate(task: suspend () -> String) {
        if (busy) return
        scope.launch {
            busy = true
            try {
                lastResult = task()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                lastResult = e.message ?: "同步失败"
            } finally {
                settings.refresh()
                busy = false
            }
        }
    }

    DetailList {
        SectionHeader("规则集")
        GroupCard {
            if (sources.isEmpty()) {
                SettingsRow(
                    title = "还没有规则集",
                    subtitle = "到「规则」页添加规则：类型选规则集/域名集，填 URL 导入",
                    showDivider = false,
                )
            } else {
                sources.forEachIndexed { index, source ->
                    val (topRadius, bottomRadius) = rowCornerRadius(index == 0, index == sources.lastIndex)
                    SwipeToDeleteRow(
                        rowId = source.id,
                        openId = swipedId,
                        onOpenChange = { swipedId = it },
                        onDelete = {
                            swipedId = null
                            scope.launch {
                                Actions.deleteRuleSet(source.id)
                                messages.show("已删除规则集")
                                settings.refresh()
                            }
                        },
                        topRadius = topRadius,
                        bottomRadius = bottomRadius,
                    ) {
                    RuleSourceRow(
                        source = source,
                        badge = if (source.routingOnly) {
                            cfg.rules.firstOrNull {
                                it.source == com.namu.dns.core.config.REMOTE_RULE_SOURCE &&
                                    (it.value == source.url || it.value == source.id)
                            }?.let { actionLabel(it.action) } ?: "分流"
                        } else {
                            "DNS 过滤"
                        },
                        showDivider = index != sources.lastIndex,
                        canMoveUp = index > 0,
                        canMoveDown = index < sources.lastIndex,
                        onToggle = { on -> scope.launch { Actions.setRuleSetEnabled(source.id, on) } },
                        onMove = { delta -> scope.launch { Actions.moveRuleSource(source.id, delta) } },
                        onEdit = { edit("规则集 URL", source.url, source) },
                    )
                    }
                }
            }
        }
        lastResult?.let { result ->
            Text(result, modifier = Modifier.padding(18.dp), color = NamuColors.TextSub, fontSize = 13.sp)
        }
    }

    field?.let { title ->
        val source = editingSource
        val input = address.trim()
        val uri = runCatching { java.net.URI(input) }.getOrNull()
        val valid = (input.isEmpty() && title != "规则集 URL") ||
            (uri?.scheme in setOf("http", "https") && !uri?.host.isNullOrBlank())
        var enabled by remember(title, source?.id) { mutableStateOf(source?.enabled ?: true) }
        NamuDialog(
            title = title,
            confirmText = "保存",
            confirmEnabled = valid,
            onDismiss = { field = null },
            onConfirm = {
                field = null
                runUpdate {
                    val src = source
                    when {
                        src == null -> "来源已不存在"
                        input != src.url -> {
                            val summary = Actions.replaceRuleSetUrl(src.id, input)
                            if (!enabled) Actions.setRuleSetEnabled(Actions.ruleSetIdForUrl(input), false)
                            "已换源并导入 ${summary.lines} 行"
                        }
                        else -> {
                            Actions.setRuleSetEnabled(src.id, enabled)
                            "已保存"
                        }
                    }
                }
            },
        ) {
            NamuTextField(address, { address = it }, "https://…", singleLine = true)
            if (title == "规则集 URL") {
                SwitchRow("启用规则集", checked = enabled) { enabled = it }
            }
        }
    }
}

/** 3.8.6：规则集页右上角同步动作（原分流页「立即同步规则源」行收敛到此）。 */
@Composable
internal fun SyncRuleSourcesAction() {
    val container = LocalAppContainer.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    // 顶栏右侧只有 44dp 的空间，两字「同步」会被折成竖排；改用图标，
    // 同步中就地换成小转圈，不再挤动标题。
    Box(
        Modifier
            .size(44.dp)
            .clip(CircleShape)
            .clickable(enabled = !busy) {
                scope.launch {
                    busy = true
                    try {
                        val result = Actions.syncRuleSources()
                        container.messages.show(
                            "已更新 ${result.updated} 个规则集" +
                                result.errors.firstOrNull()?.let { " · $it" }.orEmpty(),
                        )
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        container.messages.show(e.message ?: "同步失败")
                    } finally {
                        busy = false
                    }
                }
            }
            .semantics { contentDescription = if (busy) "正在同步规则集" else "同步规则集" },
        contentAlignment = Alignment.Center,
    ) {
        if (busy) {
            CircularProgressIndicator(
                Modifier.size(19.dp),
                strokeWidth = 2.dp,
                color = NamuColors.Blue,
            )
        } else {
            Icon(
                Icons.Rounded.Sync,
                contentDescription = null,
                tint = NamuColors.TextMain,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

@Composable
private fun RuleImportDialog(
    urlMode: Boolean,
    onImport: (List<RuleItem>) -> Unit,
    onDismiss: () -> Unit,
) {
    var url by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            reading = true
            error = null
            try {
                text = withContext(Dispatchers.IO) {
                    val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: throw RuntimeException("无法读取该文件")
                    if (bytes.size > 2 * 1024 * 1024) throw RuntimeException("规则文件超过 2MB")
                    Actions.decodeUtf8(bytes, strict = true).removePrefix("\uFEFF")
                }
            } catch (e: Exception) {
                error = e.message ?: "读取规则文件失败"
            } finally {
                reading = false
            }
        }
    }
    val parsed = remember(text) {
        val rules = mutableListOf<RuleItem>()
        var invalid = 0
        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//") || line.startsWith(";")) {
                return@forEach
            }
            val item = RuleLineParser.split(line)?.let { parsedLine ->
                val action = when (val value = parsedLine.action.trim().uppercase()) {
                    "DIRECT" -> "direct"
                    "PROXY" -> "proxy"
                    "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", "BLOCK" -> "block"
                    else -> parsedLine.action.trim().takeIf { value.isNotEmpty() }
                }
                action?.let { RuleItem(parsedLine.type, parsedLine.value, it) }
            }
            if (item == null) invalid++ else rules += item
        }
        rules.distinctBy { Triple(it.type, it.value, it.action) } to invalid
    }

    NamuDialog(
        title = if (urlMode) "URL 导入规则" else "本地导入规则",
        confirmText = "导入",
        loading = reading,
        confirmEnabled = parsed.first.isNotEmpty() && parsed.second == 0,
        onConfirm = { onImport(parsed.first) },
        onDismiss = onDismiss,
    ) {
        if (urlMode) {
            NamuTextField(url, { url = it; error = null }, "https://example.com/rules.list", maxLines = 3)
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Start) {
                MiniTextAction("下载") {
                    scope.launch {
                        reading = true
                        error = null
                        try {
                            text = Actions.fetchText(url.trim(), maxBytes = 2 * 1024 * 1024, strictUtf8 = true).removePrefix("\uFEFF")
                        } catch (e: Exception) {
                            error = e.message ?: "下载失败"
                        } finally {
                            reading = false
                        }
                    }
                }
            }
        } else {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Start) {
                MiniTextAction("选择规则文件") {
                    error = null
                    filePicker.launch(arrayOf("*/*"))
                }
            }
        }
        if (text.isNotBlank()) {
            Text(
                if (parsed.second == 0) "可导入 ${parsed.first.size} 条规则" else "${parsed.second} 行无法解析",
                fontSize = 13.sp,
                color = if (parsed.second == 0) NamuColors.Green else NamuColors.Red,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            )
        }
        error?.let {
            Text(it, fontSize = 12.sp, color = NamuColors.Red, modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        }
    }
}

@Composable
private fun RuleRow(
    rule: RuleItem,
    showDivider: Boolean,
    onEdit: () -> Unit,
    onToggle: () -> Unit,
    onDelete: () -> Unit,
    onMove: (Int) -> Unit,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
) {
    var menu by remember { mutableStateOf(false) }
    SettingsRow(
        title = rule.value,
        subtitle = ruleTypeLabel(rule.type) + if (!rule.enabled) " · 已禁用" else "",
        minHeight = 52.dp,
        showDivider = showDivider,
        chevron = true,
        onClick = onEdit,
        rightContent = {
            Text(actionLabel(rule.action), fontSize = 13.sp, color = if (rule.enabled) actionColor(rule.action) else NamuColors.TextTertiary)
            Box {
                IconButton(onClick = { menu = true }) { NamuIcon(Icons.Outlined.MoreVert, "规则操作") }
                FloatingMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text(if (rule.enabled) "停用" else "启用") }, onClick = { menu = false; onToggle() })
                    DropdownMenuItem(text = { Text("上移") }, enabled = canMoveUp, onClick = { menu = false; onMove(-1) })
                    DropdownMenuItem(text = { Text("下移") }, enabled = canMoveDown, onClick = { menu = false; onMove(1) })
                    DropdownMenuItem(text = { Text("删除") }, onClick = { menu = false; onDelete() })
                }
            }
        },
    )
}

private fun ruleTypeLabel(type: String): String = when (type) {
    "DOMAIN-SUFFIX" -> "域名后缀"
    "DOMAIN" -> "完整域名"
    "DOMAIN-KEYWORD" -> "关键词"
    "DOMAIN-REGEX" -> "正则"
    "IP-CIDR", "IP-CIDR6" -> "IP 段"
    "PORT" -> "端口"
    "APP", "PROCESS-NAME", "APP-NAME" -> "按应用"
    "UID" -> "UID"
    "AND" -> "逻辑与"
    "OR" -> "逻辑或"
    "NOT" -> "逻辑非"
    "SCRIPT" -> "脚本判定"
    "FINAL", "MATCH" -> "最终规则"
    else -> type
}

private fun actionLabel(action: String): String = when (action) {
    "proxy" -> "代理"
    "direct" -> "直连"
    "block" -> "拦截"
    else -> if (action.startsWith("node:")) "节点" else action
}

private fun actionColor(action: String): Color = when (action) {
    "proxy" -> NamuColors.Blue
    "direct" -> NamuColors.Green
    "block" -> NamuColors.Red
    else -> NamuColors.Teal
}

internal fun configDnsLabel(url: String): String = when {
    url == "system" -> "系统默认"
    url.startsWith("https://") -> "DoH · ${hostOf(url)}"
    url.startsWith("tls://") -> "DoT · ${url.removePrefix("tls://")}"
    url.startsWith("udp://") -> "UDP · ${url.removePrefix("udp://")}"
    url.isBlank() -> "未设置"
    else -> url
}
