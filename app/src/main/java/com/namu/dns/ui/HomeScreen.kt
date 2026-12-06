package com.namu.dns.ui

import android.content.Context
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.namu.dns.Actions
import com.namu.dns.NamuVpnService
import com.namu.dns.NodeInfo
import com.namu.dns.PrivateDnsController
import com.namu.dns.RestoreGate
import com.namu.dns.UiPrefs
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.LocalDockClearance
import com.namu.dns.core.config.RoutingMode
import com.namu.dns.testIdentity
import com.namu.dns.ui.viewmodel.HomeViewModel
import com.namu.dns.ui.viewmodel.NodesViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 3.8.4 合并首页（格局参考 Shadowrocket）：
 * 三行一卡（当前节点+开关 / 分流模式 / 连通性测试）+ 订阅分组可折叠节点列表 + 策略组；
 * 节点页退役，导入/订阅管理/测速/多选删除全部收敛到本页，去掉重复入口。
 */
@Composable
fun HomeScreen(
    onToggle: () -> Unit,
    onRestart: () -> Unit,
    onOpenScan: () -> Unit = {},
) {
    val container = LocalAppContainer.current
    val vm: HomeViewModel = viewModel(factory = HomeViewModel.factory(container))
    val nodesVm: NodesViewModel = viewModel(factory = NodesViewModel.factory(container))
    val state by vm.state.collectAsStateWithLifecycle()
    val cfg = state.config
    val connected = state.runtime.connected
    val stopping = state.runtime.stopping
    val starting = state.runtime.starting
    val stats = state.stats.stats
    val testing by nodesVm.testing.collectAsStateWithLifecycle()
    val failed by nodesVm.failed.collectAsStateWithLifecycle()
    val settings = container.settings
    val runtime = container.runtime
    val messages = container.messages
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val privateDnsBypass = remember(connected) { PrivateDnsController.bypassing(context) }
    val selectedNode = remember(cfg.nodes, cfg.selected) {
        cfg.nodes.firstOrNull { it.name == cfg.selected } ?: cfg.nodes.firstOrNull()
    }
    val mode = RoutingMode.fromConfig(cfg.mode)
    val activeName by settings.activeProfile.collectAsStateWithLifecycle()
    val editor = rememberProfileEditor(activeName)

    var showSub by remember { mutableStateOf(false) }
    var showAddNode by remember { mutableStateOf(false) }
    var showGroups by remember { mutableStateOf(false) }
    var showSources by remember { mutableStateOf(false) }
    var showMode by remember { mutableStateOf(false) }
    var sourceId by remember { mutableStateOf<String?>(null) }
    var query by remember { mutableStateOf("") }
    var refreshing by remember { mutableStateOf(false) }
    var selectionMode by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var detailNode by remember { mutableStateOf<NodeInfo?>(null) }
    val selected = remember { mutableStateMapOf<String, Boolean>() }

    fun reloadIfUsingProxy() {
        if (runtime.current().connected && RoutingMode.fromConfig(settings.current().mode) != RoutingMode.Direct) {
            onRestart()
        }
    }

    fun selectNode(name: String) {
        if (settings.current().selected == name) return
        // 只替换运行出口，不重启 VPN、不重载规则或配置。
        container.nodes.select(name)
    }

    fun refreshSource(id: String?) {
        if (refreshing) return
        scope.launch {
            refreshing = true
            try {
                if (id == null) {
                    val results = Actions.refreshAllSubscriptions()
                    val failedCount = results.count { !it.ok }
                    messages.show(
                        if (results.isEmpty()) "没有启用自动刷新的订阅"
                        else "订阅已刷新 ${results.size - failedCount} 个，失败 $failedCount 个",
                    )
                } else {
                    messages.show(Actions.subscriptionRefreshMessage(Actions.refreshSubscription(id)))
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                messages.show(e.message ?: "订阅刷新失败")
            } finally {
                refreshing = false
            }
        }
    }

    val prefs = remember { context.getSharedPreferences("namu_nodes", Context.MODE_PRIVATE) }
    var collapsed by remember {
        mutableStateOf(prefs.getStringSet("collapsed_groups", emptySet())?.toSet() ?: emptySet())
    }
    fun toggleGroup(group: String) {
        val next = if (group in collapsed) collapsed - group else collapsed + group
        collapsed = next
        prefs.edit().putStringSet("collapsed_groups", next).apply()
    }
    fun clearSelection() {
        selected.clear()
        selectionMode = false
    }
    fun deleteSelected() {
        val ids = selected.keys.toSet()
        if (ids.isEmpty()) return
        settings.update { current ->
            val deletedNames = current.nodes.filter { it.nodeId in ids }.mapTo(HashSet()) { it.name }
            val rest = current.nodes.filterNot { it.nodeId in ids }
            val stillHasSelected = current.selected != null && rest.any { it.name == current.selected }
            current.copy(
                nodes = rest,
                selected = if (current.selected in deletedNames && !stillHasSelected) rest.firstOrNull()?.name else current.selected,
            )
        }
        clearSelection()
        showDeleteConfirm = false
        reloadIfUsingProxy()
    }

    val sortMode = if (UiPrefs.nodeSort == "latency") "latency" else "default"
    val filtered = remember(cfg.nodes, query, sortMode) { sortNodes(filterNodes(cfg.nodes, query), sortMode) }
    val duplicateNames = remember(cfg.nodes) {
        cfg.nodes.groupingBy { it.name }.eachCount().filterValues { it > 1 }.keys
    }
    val sources = Actions.subscriptionSourceRows(cfg)
    val sourceIds = remember(sources) { sources.mapTo(HashSet()) { it.id } }
    val localNodes = remember(filtered, sourceIds) { filtered.filter { it.source !in sourceIds } }
    val sessionActive = connected && state.stats.sessionActive
    val uptime = if (sessionActive) {
        val seconds = stats.uptime / 1000
        "%02d:%02d:%02d".format(seconds / 3600, seconds / 60 % 60, seconds % 60)
    } else null
    val status = when {
        stopping -> "正在停止"
        starting -> "正在启动"
        !connected -> "未连接"
        !state.stats.sessionActive || stats.dnsQueries == 0L -> "等待 DNS 查询"
        else -> "过滤运行中"
    }

    MainPageChrome(
        title = "南门 DNS",
        trailing = {
            Row(Modifier.padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                MainPageIconButton(
                    icon = Icons.Rounded.QrCode2,
                    contentDescription = "扫码导入",
                    onClick = onOpenScan,
                )
                MainPageIconButton(
                    icon = Icons.Rounded.Add,
                    contentDescription = "添加订阅或节点",
                    onClick = { showSub = true },
                )
            }
        },
    ) {
        // 三行一卡：开关在当前节点行上（小火箭格局），模式与测速各占一行。
        SoftCard {
            SettingsRow(
                title = selectedNode?.name ?: "未添加节点",
                subtitle = if (uptime != null) "$status · $uptime" else status,
                titleFontWeight = FontWeight.SemiBold,
                showDivider = true,
                rightContent = {
                    IosSwitch(
                        checked = connected,
                        onCheckedChange = { onToggle() },
                        enabled = !stopping,
                        pendingLabel = when {
                            stopping -> "正在停止"
                            starting -> "正在启动"
                            else -> null
                        },
                    )
                },
            )
            SettingsRow(
                title = "分流模式",
                subtitle = when (mode) {
                    RoutingMode.Rules -> "按规则源与本地规则分流"
                    RoutingMode.Proxy -> "全部流量走当前节点"
                    RoutingMode.Direct -> "全局直连，仅保留过滤"
                },
                value = mode.homeLabel,
                valueColor = homeAccent,
                chevron = true,
                onClick = { showMode = true },
            )
            SettingsRow(
                title = "连通性测试",
                subtitle = when {
                    testing.isNotEmpty() -> "测速中 · 剩 ${testing.size}"
                    sessionActive -> "↑ ${formatBytes(state.stats.upRate)}/s · ↓ ${formatBytes(state.stats.downRate)}/s"
                    else -> "测试全部节点延迟"
                },
                showDivider = false,
                rightContent = {
                    if (testing.isNotEmpty()) {
                        CircularProgressIndicator(Modifier.size(17.dp), color = NamuColors.TextSub, strokeWidth = 2.dp)
                    } else {
                        IconButton(onClick = { nodesVm.testAll() }, enabled = cfg.nodes.isNotEmpty() && !refreshing) {
                            Icon(Icons.Rounded.Refresh, "连通性测试", tint = NamuColors.Blue, modifier = Modifier.size(19.dp))
                        }
                    }
                },
            )
        }

        if (RestoreGate.blocked) {
            Spacer(Modifier.height(12.dp))
            GroupCard {
                SettingsRow(
                    title = "上次恢复未完成",
                    subtitle = RestoreGate.message.ifBlank { "旧文件尚未全部还原，自动连接和后台更新已暂停。" },
                    showDivider = false,
                    rightContent = {
                        TextAction("重试恢复", color = NamuColors.Blue) {
                            scope.launch {
                                val ok = withContext(Dispatchers.IO) { RestoreGate.retry(context) }
                                messages.show(if (ok) "旧文件已全部还原" else "仍未还原，请检查日志后重试")
                            }
                        }
                    },
                )
            }
        }

        if (connected && privateDnsBypass && stats.dnsQueries == 0L && stats.uptime > 30_000) {
            Spacer(Modifier.height(12.dp))
            GroupCard {
                SettingsRow(
                    title = "私人 DNS 正在绕过内核",
                    subtitle = "30 秒内未收到 DNS 查询，点此处理。",
                    chevron = true,
                    showDivider = false,
                    onClick = {
                        // 统一交给运行中的服务接管：服务登记 privateDnsOwner，
                        // 断开时恢复；UI 不再直接改系统设置。
                        NamuVpnService.takeOverPrivateDns(context.applicationContext)
                        vm.showMessage("正在关闭私人 DNS…")
                    },
                )
            }
        }

        if (cfg.identityWarnings.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            GroupCard {
                Text(
                    cfg.identityWarnings.joinToString("\n"),
                    fontSize = 12.sp,
                    color = NamuColors.Orange,
                    modifier = Modifier.padding(14.dp),
                )
            }
        }

        if (cfg.nodes.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Row(
                Modifier.fillMaxWidth().padding(horizontal = NamuTokens.Space16, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                NamuTextField(
                    value = query,
                    onChange = { query = it },
                    placeholder = "搜索节点",
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                if (cfg.nodes.size > 1) {
                    Spacer(Modifier.width(8.dp))
                    MiniTextAction(
                        if (sortMode == "latency") "恢复默认" else "按延迟排序",
                    ) {
                        UiPrefs.setNodeSort(if (sortMode == "latency") "default" else "latency")
                    }
                }
            }
        }
        if (selectionMode) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = NamuTokens.Space16, vertical = 4.dp)
                    .clip(RoundedCornerShape(NamuTokens.RadiusCard))
                    .background(NamuColors.Card)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("已选 ${selected.size} 个", fontSize = 13.sp, color = NamuColors.TextMain)
                Spacer(Modifier.weight(1f))
                TextAction("删除", color = NamuColors.Red) {
                    if (selected.isNotEmpty()) showDeleteConfirm = true
                }
                Spacer(Modifier.width(10.dp))
                TextAction("取消") { clearSelection() }
            }
        }

        if (filtered.isEmpty()) {
            EmptyState(
                title = if (cfg.nodes.isEmpty()) "还没有服务器" else "没有匹配的服务器",
                subtitle = if (cfg.nodes.isEmpty()) "点右上角加号导入订阅或节点。" else "换个关键词试试。",
                icon = if (cfg.nodes.isEmpty()) Icons.Rounded.CloudOff else Icons.Rounded.SearchOff,
            )
        } else {
            sources.forEach { source ->
                val list = remember(filtered, source.id) { filtered.filter { it.source == source.id } }
                val open = query.isNotBlank() || source.id !in collapsed
                SourceGroupHeader(
                    title = source.displayName,
                    count = list.size,
                    subtitle = when {
                        !source.enabled -> "已暂停自动刷新"
                        source.lastError.isNotBlank() -> "刷新失败 · ${source.lastError}"
                        else -> formatAgo(source.lastSuccessAt)
                    },
                    expanded = open,
                    busy = refreshing,
                    onToggle = { toggleGroup(source.id) },
                    onRefresh = { refreshSource(source.id) },
                    onInfo = { sourceId = source.id },
                )
                if (open && list.isNotEmpty()) {
                    GroupCard {
                        list.forEachIndexed { index, node ->
                            HomeNodeRow(
                                node = node,
                                selected = node.name == cfg.selected,
                                testing = node.name in testing,
                                testFailed = node.testIdentity() in failed,
                                canTest = testing.isEmpty() && !refreshing,
                                selectionMode = selectionMode,
                                checked = selected[node.nodeId] == true,
                                showDivider = index != list.lastIndex,
                                duplicateKey = if (node.name in duplicateNames) "legacy:${source.id}:$index" else null,
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    if (selectionMode) {
                                        if (selected[node.nodeId] == true) selected.remove(node.nodeId)
                                        else selected[node.nodeId] = true
                                    } else selectNode(node.name)
                                },
                                onLongPress = {
                                    selectionMode = true
                                    selected[node.nodeId] = true
                                },
                                onTest = { nodesVm.test(node) },
                                onInfo = { detailNode = node },
                            )
                        }
                    }
                }
            }
            if (localNodes.isNotEmpty()) {
                val open = query.isNotBlank() || "local" !in collapsed
                SourceGroupHeader(
                    title = "本地节点",
                    count = localNodes.size,
                    subtitle = "手动添加与单条链接导入",
                    expanded = open,
                    busy = false,
                    onToggle = { toggleGroup("local") },
                    onRefresh = null,
                    onInfo = null,
                )
                if (open) {
                    GroupCard {
                        localNodes.forEachIndexed { index, node ->
                            HomeNodeRow(
                                node = node,
                                selected = node.name == cfg.selected,
                                testing = node.name in testing,
                                testFailed = node.testIdentity() in failed,
                                canTest = testing.isEmpty() && !refreshing,
                                selectionMode = selectionMode,
                                checked = selected[node.nodeId] == true,
                                showDivider = index != localNodes.lastIndex,
                                duplicateKey = if (node.name in duplicateNames) "legacy:local:$index" else null,
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    if (selectionMode) {
                                        if (selected[node.nodeId] == true) selected.remove(node.nodeId)
                                        else selected[node.nodeId] = true
                                    } else selectNode(node.name)
                                },
                                onLongPress = {
                                    selectionMode = true
                                    selected[node.nodeId] = true
                                },
                                onTest = { nodesVm.test(node) },
                                onInfo = { detailNode = node },
                            )
                        }
                    }
                }
            }
        }

        SectionHeader("策略组")
        GroupCard {
            if (cfg.proxyGroups.isEmpty()) {
                SettingsRow(
                    title = "暂无策略组",
                    subtitle = "订阅带策略组时在此选择各组出口",
                    chevron = true,
                    showDivider = false,
                    onClick = { showGroups = true },
                )
            } else {
                cfg.proxyGroups.forEachIndexed { index, group ->
                    SettingsRow(
                        title = group.name,
                        value = cfg.groupSelections[group.name] ?: "自动",
                        chevron = true,
                        showDivider = index != cfg.proxyGroups.lastIndex,
                        onClick = { showGroups = true },
                    )
                }
            }
        }
        Text(
            "点击订阅可折叠和展开节点，蓝点代表当前出口。",
            fontSize = 11.sp,
            color = NamuColors.TextTertiary,
            modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
        Spacer(Modifier.height(LocalDockClearance.current + 20.dp))
    }

    if (showMode) {
        OptionDialog(
            title = "分流模式",
            options = listOf(
                RoutingMode.Rules to "按规则分流，未命中按 FINAL",
                RoutingMode.Proxy to "全部走节点，忽略规则",
                RoutingMode.Direct to "全局直连，仅保留过滤能力",
            ),
            selected = mode,
            onSelect = { selectedMode ->
                showMode = false
                val current = settings.current()
                val changed = settings.applyRouting(
                    selectedMode.modeFor(current.mode),
                    if (selectedMode == RoutingMode.Direct) true else current.dnsOnlyFullRoute,
                )
                if (changed && runtime.current().connected) onRestart()
            },
            onDismiss = { showMode = false },
        )
    }
    if (showGroups) {
        ProxyGroupsDialog(
            groups = cfg.proxyGroups,
            nodes = cfg.nodes.map { it.name },
            selections = cfg.groupSelections,
            observeRuntime = editor.isActive,
            onChange = { groups, selections ->
                val applied = editor.update { it.copy(proxyGroups = groups) }
                if (applied) {
                    selections.forEach { (group, selectedName) ->
                        if (groups.any { it.name == group && it.type == "select" && it.members.contains(selectedName) }) {
                            container.nodes.selectGroup(group, selectedName)
                        }
                    }
                }
                applied
            },
            onDismiss = { showGroups = false },
        )
    }
    if (showSub) {
        SubscriptionDialog(
            onDismiss = { showSub = false },
            onDone = { showSub = false },
            onManageSources = if (sources.isEmpty()) null else ({
                showSub = false
                showSources = true
            }),
            onManualAdd = {
                showSub = false
                showAddNode = true
            },
        )
    }
    if (showSources && sourceId == null) {
        NamuDialog(
            title = "管理订阅",
            confirmText = "关闭",
            showDismiss = false,
            onConfirm = { showSources = false },
            onDismiss = { showSources = false },
            scrollContent = true,
        ) {
            sources.forEachIndexed { index, source ->
                val statusText = when {
                    !source.enabled -> "已暂停自动刷新"
                    source.lastError.isNotBlank() -> "刷新失败"
                    else -> null
                }
                SettingsRow(
                    title = source.displayName,
                    subtitle = statusText,
                    chevron = true,
                    showDivider = index != sources.lastIndex,
                    onClick = { sourceId = source.id },
                )
            }
        }
    }
    sources.firstOrNull { it.id == sourceId }?.let { source ->
        SubscriptionSourceDialog(
            source = source,
            onDismiss = { sourceId = null },
            onRefresh = { refreshSource(source.id) },
            onToggle = { enabled -> Actions.setSubscriptionSourceEnabled(source.id, enabled) },
            onSaveRules = { filter, rename ->
                Actions.setSubscriptionSourceRules(source.id, filter, rename)
                messages.show("已保存，刷新该来源后生效")
            },
            onRemove = {
                try {
                    Actions.removeSubscriptionSource(source.id)
                    sourceId = null
                    messages.show("已移除 ${source.displayName}")
                } catch (e: IllegalStateException) {
                    messages.show(e.message ?: "移除失败")
                }
            },
        )
    }
    if (showAddNode) {
        AddNodeDialog(
            onDismiss = { showAddNode = false },
            onDone = { node ->
                val saved = settings.update { current ->
                    val existing = current.nodes.mapTo(HashSet()) { it.name }
                    val unique = Actions.nameSubscriptionNodes(listOf(node.copy(source = "local://manual")), existing).single()
                    current.copy(
                        nodes = current.nodes + unique,
                        selected = current.selected ?: unique.name,
                    )
                }
                showAddNode = false
                messages.show("已添加 ${saved.nodes.last().name}")
                reloadIfUsingProxy()
            },
        )
    }
    if (showDeleteConfirm) {
        NamuDialog(
            title = "删除 ${selected.size} 个服务器？",
            message = "只会删除当前配置里的节点，订阅地址和规则不受影响。",
            confirmText = "删除",
            confirmColor = NamuColors.Red,
            onConfirm = { deleteSelected() },
            onDismiss = { showDeleteConfirm = false },
        ) {}
    }
    detailNode?.let { node ->
        NodeInfoDialog(
            node = node,
            selected = cfg.selected == node.name,
            onDelete = {
                detailNode = null
                settings.update { current ->
                    val remaining = current.nodes.filterNot { it.name == node.name }
                    current.copy(
                        nodes = remaining,
                        selected = if (current.selected == node.name) remaining.firstOrNull()?.name else current.selected,
                    )
                }
                reloadIfUsingProxy()
            },
            onDismiss = { detailNode = null },
        )
    }
}

private val RoutingMode.homeLabel: String
    get() = when (this) {
        RoutingMode.Direct -> "仅过滤"
        RoutingMode.Rules -> "规则分流"
        RoutingMode.Proxy -> "全局代理"
    }

private val homeAccent: Color
    get() = if (NamuColors.isDark) Color(0xFF9BBFFF) else NamuColors.Blue

@Composable
private fun SourceGroupHeader(
    title: String,
    count: Int,
    subtitle: String,
    expanded: Boolean,
    busy: Boolean,
    onToggle: () -> Unit,
    onRefresh: (() -> Unit)?,
    onInfo: (() -> Unit)?,
) {
    val angle by animateFloatAsState(if (expanded) 0f else -90f, tween(200), label = "source-group-chevron")
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .padding(start = 20.dp, end = 8.dp, top = 14.dp, bottom = 6.dp)
            .clickable(onClick = onToggle),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            Icons.Rounded.KeyboardArrowDown,
            contentDescription = if (expanded) "收起" else "展开",
            tint = NamuColors.TextTertiary,
            modifier = Modifier.size(18.dp).rotate(angle),
        )
        Spacer(Modifier.width(6.dp))
        Column(Modifier.weight(1f)) {
            Text(
                title,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = NamuColors.TextSub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "$count 个节点 · $subtitle",
                fontSize = 12.sp,
                color = NamuColors.TextTertiary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (onRefresh != null) {
            IconButton(onClick = onRefresh, enabled = !busy) {
                if (busy) {
                    CircularProgressIndicator(Modifier.size(15.dp), color = NamuColors.TextSub, strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.Refresh, "刷新订阅", tint = NamuColors.TextSub, modifier = Modifier.size(17.dp))
                }
            }
        }
        if (onInfo != null) {
            IconButton(onClick = onInfo) {
                Icon(Icons.Rounded.Info, "订阅详情", tint = NamuColors.TextSub, modifier = Modifier.size(17.dp))
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun HomeNodeRow(
    node: NodeInfo,
    selected: Boolean,
    testing: Boolean,
    testFailed: Boolean,
    canTest: Boolean,
    selectionMode: Boolean,
    checked: Boolean,
    showDivider: Boolean,
    duplicateKey: String?,
    onClick: () -> Unit,
    onLongPress: () -> Unit,
    onTest: () -> Unit,
    onInfo: () -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val pressBg by animateColorAsState(
        if (pressed) NamuColors.CardPressed else Color.Transparent,
        tween(120),
        label = "node-press",
    )
    val color = when (node.type) {
        "ss" -> NamuColors.Teal
        "trojan" -> NamuColors.Blue
        "vless" -> NamuColors.Green
        "vmess" -> NamuColors.Blue
        "socks5" -> NamuColors.Orange
        else -> NamuColors.TextSub
    }
    val protocol = buildString {
        append(node.typeLabel)
        when {
            !node.realityPublicKey.isNullOrBlank() -> append(" / Reality")
            !node.wsPath.isNullOrBlank() -> append(" / WS")
            node.tls -> append(" / TLS")
        }
    }
    Column(
        Modifier
            .fillMaxWidth()
            .background(pressBg)
            .combinedClickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick,
                onLongClick = onLongPress,
            ),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 60.dp)
                .padding(horizontal = 16.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (selectionMode) {
                Box(
                    Modifier
                        .size(20.dp)
                        .clip(CircleShape)
                        .border(1.dp, if (checked) NamuColors.Blue else NamuColors.TextTertiary, CircleShape)
                        .background(if (checked) NamuColors.Blue else Color.Transparent),
                    contentAlignment = Alignment.Center,
                ) {
                    if (checked) {
                        Icon(Icons.Rounded.Check, null, tint = Color.White, modifier = Modifier.size(14.dp))
                    }
                }
                Spacer(Modifier.width(10.dp))
            } else {
                // 小火箭格局：蓝点代表当前出口，不再重复放尾部对勾。
                Box(
                    Modifier.size(8.dp).background(if (selected) NamuColors.Blue else Color.Transparent, CircleShape),
                )
                Spacer(Modifier.width(8.dp))
            }
            Box(
                Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(NamuTokens.RadiusControl))
                    .background(color.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Text(node.typeLabel, color = color, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    node.name,
                    fontSize = 15.sp,
                    color = NamuColors.TextMain,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    protocol,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    color = NamuColors.TextSub,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (!selectionMode) {
                val latency = node.latency
                val label = when {
                    latency != null -> "$latency ms"
                    testFailed -> Actions.probeFailLabel(Actions.probeFailReason[node.name])
                    else -> "—"
                }
                val latencyColor = when {
                    testFailed -> NamuColors.Red
                    latency == null -> NamuColors.TextTertiary
                    latency < 150 -> NamuColors.Green
                    latency < 400 -> NamuColors.Orange
                    else -> NamuColors.Red
                }
                Box(
                    Modifier
                        .heightIn(min = 48.dp)
                        .widthIn(min = 48.dp)
                        .clickable(enabled = canTest, onClickLabel = "测试节点延迟", onClick = onTest)
                        .padding(horizontal = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    if (testing) {
                        CircularProgressIndicator(Modifier.size(17.dp), color = NamuColors.TextSub, strokeWidth = 2.dp)
                    } else {
                        Text(label, fontSize = 12.sp, color = latencyColor)
                    }
                }
                IconButton(onClick = onInfo) {
                    Icon(Icons.Rounded.Info, "节点详情", tint = NamuColors.TextSub, modifier = Modifier.size(17.dp))
                }
            }
        }
        if (showDivider) RowDivider(66.dp)
    }
}