package com.namu.dns.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.ArrowDropDown
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.namu.dns.Actions
import com.namu.dns.AppConfig
import com.namu.dns.ConfigFileStore
import com.namu.dns.ConfigSnapshotStore
import com.namu.dns.GlobalRuleStore
import com.namu.dns.PresetStore
import com.namu.dns.RuleSource
import com.namu.dns.core.ConfigSection
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.LocalDockClearance
import com.namu.dns.core.config.ConfigFile
import com.namu.dns.core.config.RoutingMode
import kotlinx.coroutines.launch

/**
 * 3.9.8：原「分流」tab 改名「配置」，合并配置详情（通用/规则/Hosts/重写/脚本/代理分组/
 * 编辑/校验/导出/导入/测试/快照/恢复默认）与路由要素（规则集/FINAL）。
 * 方案收进右上角胶囊下拉；分流模式只留首页；广告过滤总闸删除（行为全由规则/模块定义）。
 */
@Composable
fun RoutingScreen(
    onRestart: () -> Unit,
    onOpenSection: (ConfigSection, String) -> Unit,
    onOpenRaw: (String) -> Unit,
) {
    val container = LocalAppContainer.current
    val settings = container.settings
    val cfg by settings.config.collectAsStateWithLifecycle()
    val activeName by settings.activeProfile.collectAsStateWithLifecycle()
    val messages = container.messages
    val scope = rememberCoroutineScope()
    val context = container.context
    val editor = rememberProfileEditor(activeName)
    var showFinal by remember { mutableStateOf(false) }
    var showPresets by remember { mutableStateOf(false) }
    var presetRev by remember { mutableStateOf(0) }
    var presetMenu by remember { mutableStateOf(false) }
    var showTest by remember { mutableStateOf(false) }
    var showRestoreSnapshot by remember { mutableStateOf(false) }
    var showResetDefault by remember { mutableStateOf(false) }
    var importMenu by remember { mutableStateOf(false) }
    var showImportLocal by remember { mutableStateOf(false) }
    var showImportUrl by remember { mutableStateOf(false) }
    val global = GlobalRuleStore.state
    val localRules = global.localRules
    val localAds = global.localAds
    val ruleSources = global.ruleSets
    val activePreset = remember(cfg, global, presetRev) {
        PresetStore.activePreset(
            PresetStore.state,
            PresetStore.snapshot(),
            PresetStore.Routing(cfg.mode, cfg.dnsOnlyFullRoute, cfg.finalPolicy, global.localRulesEnabled),
            PresetStore.activeId,
        )
    }
    // 4.0.6：偏离已应用方案时在名字后加「·改」，方案名本身 sticky 不丢。
    val presetDrifted = remember(cfg, global, presetRev) {
        activePreset?.let {
            PresetStore.drifted(
                it,
                PresetStore.snapshot(),
                PresetStore.Routing(cfg.mode, cfg.dnsOnlyFullRoute, cfg.finalPolicy, global.localRulesEnabled),
            )
        } ?: false
    }

    MainPageChrome(
        title = "配置",
        trailing = {
            Box {
                Row(
                    Modifier
                        .clip(RoundedCornerShape(50))
                        .background(NamuColors.TextMain.copy(alpha = 0.06f))
                        .clickable { presetMenu = true }
                        .padding(horizontal = 12.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Rounded.AutoAwesome, null, tint = NamuColors.Blue, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text(
                        (activePreset?.name ?: "自定义") + if (presetDrifted) " ·改" else "",
                        fontSize = 13.sp,
                        color = NamuColors.TextMain,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.width(88.dp),
                    )
                    Icon(Icons.Rounded.ArrowDropDown, null, tint = NamuColors.TextSub, modifier = Modifier.size(18.dp))
                }
                FloatingMenu(
                    expanded = presetMenu,
                    onDismissRequest = { presetMenu = false },
                    modifier = Modifier.width(180.dp),
                ) {
                    PresetStore.state.forEach { p ->
                        DropdownMenuItem(
                            text = {
                                Text(
                                    p.name + if (p.id == activePreset?.id) "  ✓" else "",
                                    fontSize = 14.sp,
                                )
                            },
                            onClick = {
                                presetMenu = false
                                scope.launch {
                                    val restart = runCatching { Actions.applyStatePreset(p.id) }
                                        .onFailure { messages.show(it.message ?: "应用失败") }
                                        .getOrDefault(false)
                                    presetRev++
                                    if (restart && container.runtime.current().connected) onRestart()
                                }
                            },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text("存为方案…", fontSize = 14.sp) },
                        onClick = { presetMenu = false; showPresets = true },
                    )
                    DropdownMenuItem(
                        text = { Text("管理方案", fontSize = 14.sp) },
                        onClick = { presetMenu = false; showPresets = true },
                    )
                }
            }
        },
    ) {
        SectionHeader("路由")
        GroupCard {
            SettingsRow(
                title = "通用",
                subtitle = "DNS、IPv6、嗅探、跳过代理",
                chevron = true,
                onClick = { onOpenSection(ConfigSection.General, activeName) },
            )
            SettingsRow(
                title = "规则",
                subtitle = "本地分流规则 · 本地拦截域名 · 自定义编辑",
                value = "${localRules.size + localAds.size} 条",
                chevron = true,
                onClick = { onOpenSection(ConfigSection.Rules, activeName) },
            )
            SettingsRow(
                title = "规则集",
                subtitle = "DNS 过滤与分流规则源 · 按顺序匹配",
                value = "${ruleSources.size} 个",
                chevron = true,
                onClick = { onOpenSection(ConfigSection.Sources, activeName) },
            )
            SettingsRow(
                title = "FINAL",
                subtitle = "所有规则未命中时的兜底去向",
                value = finalLabel(cfg.finalPolicy),
                chevron = true,
                showDivider = false,
                onClick = { showFinal = true },
            )
        }
        val localMitm = global.localMitm
        SectionHeader("重写与脚本")
        GroupCard {
            SettingsRow("Hosts", value = "${cfg.mitm.hostMappings.size}", chevron = true, onClick = { onOpenSection(ConfigSection.Hosts, activeName) })
            SettingsRow("URL 重写", value = "${localMitm.urlRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.UrlRewrite, activeName) })
            SettingsRow("头部重写", value = "${localMitm.headerRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.HeaderRewrite, activeName) })
            SettingsRow("正文重写", value = "${localMitm.bodyRewrites.size}", chevron = true, onClick = { onOpenSection(ConfigSection.BodyRewrite, activeName) })
            SettingsRow("脚本", value = "${localMitm.scripts.size}", chevron = true, showDivider = false, onClick = { onOpenSection(ConfigSection.Scripts, activeName) })
        }
        SectionHeader("配置管理")
        GroupCard {
            SettingsRow("编辑纯文本", chevron = true, onClick = { onOpenRaw(activeName) })
            SettingsRow("校验配置", onClick = { messages.show(container.config.validate(cfg) ?: "配置校验通过") })
            SettingsRow("导出配置", onClick = { scope.launch { exportProfile(activeName) } })
            Box {
                SettingsRow("导入配置", chevron = true, showDivider = false, onClick = { importMenu = true })
                FloatingMenu(expanded = importMenu, onDismissRequest = { importMenu = false }, modifier = Modifier.width(148.dp)) {
                    DropdownMenuItem(
                        text = { Text("本地导入", fontSize = 14.sp) },
                        onClick = { importMenu = false; showImportLocal = true },
                    )
                    DropdownMenuItem(
                        text = { Text("URL 导入", fontSize = 14.sp) },
                        onClick = { importMenu = false; showImportUrl = true },
                    )
                }
            }
        }
        SectionHeader("诊断与恢复")
        GroupCard {
            SettingsRow("测试规则", chevron = true, onClick = { showTest = true })
            SettingsRow("恢复快照", valueColor = NamuColors.Orange, onClick = { showRestoreSnapshot = true })
            SettingsRow("恢复默认配置", valueColor = NamuColors.Orange, showDivider = false, onClick = { showResetDefault = true })
        }
        Spacer(Modifier.height(LocalDockClearance.current + 24.dp))
    }

    if (showFinal) {
        OptionDialog(
            title = "FINAL 兜底",
            options = listOf(
                "proxy" to "走当前节点",
                "direct" to "直连",
                "block" to "拦截",
            ),
            selected = cfg.finalPolicy,
            onSelect = { selected ->
                showFinal = false
                settings.update { it.copy(finalPolicy = selected, finalPolicySource = "") }
            },
            onDismiss = { showFinal = false },
        )
    }
    if (showPresets) {
        StatePresetsDialog(onDismiss = { showPresets = false; presetRev++ }) { onRestart() }
    }
    if (showTest) RuleTestDialog(config = cfg, useRuntimeAssets = editor.isActive, onDismiss = { showTest = false })
    if (showRestoreSnapshot) {
        val safeProfile = ConfigFileStore.sanitize(activeName).removeSuffix(".conf")
        val snapshot = remember(activeName, cfg) {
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
                    messages.show("已恢复快照")
                } else {
                    messages.show("恢复快照失败，当前配置未变更")
                }
            },
        )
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
                    messages.show("已恢复默认配置")
                } else {
                    messages.show("恢复失败，已保留原配置")
                }
            },
            onDismiss = { showResetDefault = false },
        )
    }
    if (showImportLocal || showImportUrl) {
        ConfigImportDialog(
            urlMode = showImportUrl,
            onDone = {
                showImportLocal = false
                showImportUrl = false
                messages.show("已应用到当前配置")
            },
            onDismiss = {
                showImportLocal = false
                showImportUrl = false
            },
        )
    }
}

internal fun finalLabel(policy: String): String = when (policy) {
    "proxy" -> "节点"
    "direct" -> "直连"
    "block" -> "拦截"
    else -> policy.ifBlank { "直连" }
}

@Composable
internal fun RuleSourceRow(
    source: RuleSource,
    showDivider: Boolean,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onToggle: (Boolean) -> Unit,
    onMove: (Int) -> Unit,
    onEdit: () -> Unit,
    badge: String? = null,
) {
    var menu by remember(source.id) { mutableStateOf(false) }
    SettingsRow(
        title = source.displayName,
        subtitle = listOfNotNull(badge, source.error.ifBlank { source.url }).joinToString(" · "),
        value = when {
            !source.enabled -> "已停用"
            source.stale -> "下载 ${source.lines} 条 · 旧缓存"
            source.loadedLines >= 0 -> "下载 ${source.lines} 条 · 加载 ${source.loadedLines} 条"
            source.lines > 0 -> "下载 ${source.lines} 条 · ${formatAgo(source.updatedAt)}"
            else -> "待同步"
        },
        chevron = false,
        showDivider = showDivider,
        onClick = onEdit,
        rightContent = {
            IosSwitch(checked = source.enabled, onCheckedChange = onToggle)
            Box {
                IconButton(onClick = { menu = true }) {
                    NamuIcon(Icons.Rounded.MoreVert, "规则来源操作")
                }
                FloatingMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text("编辑来源") }, onClick = { menu = false; onEdit() })
                    DropdownMenuItem(
                        text = { Text("上移") },
                        enabled = canMoveUp,
                        onClick = { menu = false; onMove(-1) },
                    )
                    DropdownMenuItem(
                        text = { Text("下移") },
                        enabled = canMoveDown,
                        onClick = { menu = false; onMove(1) },
                    )
                }
            }
        },
    )
}

@Composable
internal fun <T> OptionDialog(
    title: String,
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    onDismiss: () -> Unit,
) {
    NamuDialog(
        title = title,
        confirmText = "关闭",
        showDismiss = false,
        onConfirm = onDismiss,
        onDismiss = onDismiss,
        scrollContent = true,
    ) {
        options.forEachIndexed { index, (value, subtitle) ->
            val isSelected = value == selected
            Row(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(NamuTokens.RadiusRow))
                    .clickable { onSelect(value) }
                    .padding(horizontal = 14.dp, vertical = 13.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(friendlyOptionTitle(value), fontSize = 15.sp, color = NamuColors.TextMain)
                    Text(subtitle, fontSize = 12.sp, color = NamuColors.TextSub)
                }
                if (isSelected) {
                    Text("已选", fontSize = 12.sp, color = NamuColors.Blue)
                }
            }
            if (index != options.lastIndex) RowDivider()
        }
    }
}

internal fun friendlyOptionTitle(value: Any?): String = when (value) {
    is RoutingMode -> value.title
    "proxy" -> "节点"
    "direct" -> "直连"
    "block" -> "拦截"
    else -> value.toString()
}