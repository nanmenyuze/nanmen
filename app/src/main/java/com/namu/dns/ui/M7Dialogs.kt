package com.namu.dns.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.namu.dns.ApplyCoordinator
import com.namu.dns.App
import com.namu.dns.AppConfig
import com.namu.dns.CrashGuard
import com.namu.dns.LiveConn
import com.namu.dns.LiveConnStore
import com.namu.dns.LogEntry
import com.namu.dns.M7Backup
import com.namu.dns.MitmManager
import com.namu.dns.MigrationReportStore
import com.namu.dns.NamuVpnService
import com.namu.dns.RootCaManager
import com.namu.dns.NetworkStatus
import com.namu.dns.StatsData
import com.namu.dns.UidTablePublisher
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.runtime.RuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun BackupRestoreDialog(onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val container = LocalAppContainer.current
    val scope = rememberCoroutineScope()
    var loading by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var includeScriptStore by remember { mutableStateOf(false) }
    var pendingText by remember { mutableStateOf<String?>(null) }
    var pendingSummary by remember { mutableStateOf("") }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            loading = true
            status = null
            try {
                val (text, info) = withContext(Dispatchers.IO) {
                    val t = M7Backup.read(ctx, uri)
                    t to M7Backup.inspect(t)
                }
                pendingSummary = "当前配置 ${info.activeConfig} · " +
                    "${info.files.size} 个配置 · ${info.config.nodes.size} 个节点 · " +
                    "应用版本 ${info.appVersion}"
                pendingText = text
            } catch (e: Exception) {
                status = e.message ?: "读取备份失败"
            } finally {
                loading = false
            }
        }
    }

    pendingText?.let { text ->
        NamuDialog(
            title = "恢复这份备份？",
            message = "会覆盖当前应用配置和本地 .conf。恢复前建议先导出一份当前备份。",
            confirmText = "恢复",
            confirmColor = NamuColors.Red,
            loading = loading,
            onDismiss = { pendingText = null },
            onConfirm = {
                scope.launch {
                    loading = true
                    try {
                        // A1：先记下恢复前的 CA 指纹。备份不带私钥；同一台机器且 CA 文件未丢时，
                        // 下面的 export 会复用原证书，只有文件丢了/指纹变了才需要系统 CA 联动。
                        val (r, caNote) = withContext(Dispatchers.IO) {
                            val beforeFingerprint = MitmManager.caFingerprint(ctx)
                            val restored = M7Backup.restore(ctx, text)
                            restored to ensureCaAfterRestore(ctx, beforeFingerprint)
                        }
                        val warn = if (r.warnings.isEmpty()) "" else "；${r.warnings.joinToString("；")}"
                        container.messages.show(
                            "已恢复 ${r.files} 个配置/资源、${r.nodes} 个节点、${r.modules} 个模块，当前配置 ${r.activeConfig}$warn$caNote",
                        )
                        ApplyCoordinator.requestApply(ctx, "设置变更")
                        pendingText = null
                        onDismiss()
                    } catch (e: Exception) {
                        status = "恢复失败：${e.message ?: "未知错误"}"
                        pendingText = null
                    } finally {
                        loading = false
                    }
                }
            },
        ) {
            Text(pendingSummary, fontSize = 12.sp, color = NamuColors.TextSub, lineHeight = 17.sp)
        }
        return
    }

    NamuDialog(
        title = "备份与恢复",
        message = "备份包含节点密码/UUID、订阅地址、策略组、模块清单和全部本地配置，只保存到本地，不上传。",
        confirmText = "导出备份",
        loading = loading,
        onDismiss = onDismiss,
        onConfirm = {
            scope.launch {
                loading = true
                status = null
                try {
                    val where = M7Backup.export(ctx, includeScriptStore)
                    status = "已导出：$where"
                } catch (e: Exception) {
                    status = e.message ?: "导出失败"
                } finally {
                    loading = false
                }
            }
        },
    ) {
        SettingsRow(
            title = "同时迁移脚本持久数据",
            subtitle = "包含 \$persistentStore 的 store.json；默认不导出，避免覆盖目标机脚本状态。",
            showDivider = false,
            rightContent = {
                IosSwitch(checked = includeScriptStore, onCheckedChange = { includeScriptStore = it })
            },
        )
        TextButton(
            onClick = { filePicker.launch(arrayOf("application/json", "text/plain", "*/*")) },
            enabled = !loading,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("选择备份文件恢复", fontSize = 14.sp, color = NamuColors.Blue)
        }
        status?.let {
            Text(
                it,
                fontSize = 11.sp,
                color = if (it.startsWith("已导出")) NamuColors.Green else NamuColors.Red,
                lineHeight = 16.sp,
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
            )
        }
        Text(
            "恢复会替换当前配置；备份里的规则、模块和 MITM 域名会一起回来。",
            fontSize = 11.sp,
            color = NamuColors.TextSub,
            lineHeight = 16.sp,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
fun MigrationReportDialog(onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val migration = MigrationReportStore.read(ctx)
    val crash = CrashGuard.lastCrash(ctx)
    NamuDialog(
        title = "版本迁移与崩溃恢复",
        confirmText = "关闭",
        showDismiss = false,
        onConfirm = onDismiss,
        onDismiss = onDismiss,
    ) {
        Column(
            Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
        ) {
            Text(
                "配置版本：v${migration?.optInt("configVersion") ?: 3}",
                fontSize = 13.sp,
                color = NamuColors.TextMain,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                migration?.let {
                    "扫描 ${it.optInt("scanned")} · 迁移 ${it.optInt("migrated")} · " +
                        "跳过 ${it.optInt("skipped")} · 失败 ${it.optInt("failed")}\n" +
                        "启动恢复：清理 ${it.optInt("recovered")} · 回退 ${it.optInt("restored")}"
                } ?: "尚未记录启动迁移。",
                fontSize = 12.sp,
                color = NamuColors.TextSub,
                lineHeight = 17.sp,
            )
            Spacer(Modifier.height(10.dp))
            Text("最近崩溃留痕", fontSize = 13.sp, color = NamuColors.TextMain, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(4.dp))
            Text(
                CrashGuard.summary(ctx),
                fontSize = 12.sp,
                color = if (crash == null) NamuColors.TextSub else NamuColors.Orange,
                lineHeight = 17.sp,
            )
            if (crash != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    crash.optString("stack").lineSequence().take(8).joinToString("\n"),
                    fontSize = 10.sp,
                    color = NamuColors.TextSub,
                    lineHeight = 14.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(NamuColors.Fill, RoundedCornerShape(8.dp))
                        .padding(8.dp),
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "迁移只升级 .conf 格式并保留 .legacy.bak；启动恢复会清掉未完成的 .tmp，" +
                    "目标损坏且备份可用时自动回退。这里只记录计数，不读取节点密码或规则正文。",
                fontSize = 11.sp,
                color = NamuColors.TextSub,
                lineHeight = 16.sp,
            )
        }
    }
}

@Composable
fun PrivacyAndLimitsDialog(onDismiss: () -> Unit, onOpenMitm: (() -> Unit)? = null) {
    NamuDialog(
        title = "隐私与系统限制",
        confirmText = "关闭",
        showDismiss = false,
        onConfirm = onDismiss,
        onDismiss = onDismiss,
    ) {
        Column(
            Modifier.fillMaxWidth().heightIn(max = 380.dp).verticalScroll(rememberScrollState()),
        ) {
            Text("数据留在本机", fontSize = 13.sp, color = NamuColors.TextMain, fontWeight = FontWeight.Medium)
            Text(
                "诊断报告、运行日志、DNS 查询、备份都只写入本地文件或应用私有目录；没有遥测上报，" +
                    "没有账号系统。导出文件由你选择保存位置。",
                fontSize = 12.sp, color = NamuColors.TextSub, lineHeight = 17.sp,
            )
            Spacer(Modifier.height(10.dp))
            Text("证书与 MITM", fontSize = 13.sp, color = NamuColors.TextMain, fontWeight = FontWeight.Medium)
            Text(
                "只有启用 MITM 并安装本机 CA 后才会解密命中域名的 HTTPS。银行、支付、证券类应用请加入跳过列表，" +
                    "或直接关闭 MITM；卸载应用前先到「MITM 去广告 → 证书安装 → 移除系统 CA」卸载证书层，再卸载应用。",
                fontSize = 12.sp, color = NamuColors.TextSub, lineHeight = 17.sp,
            )
            Spacer(Modifier.height(10.dp))
            Text("Android 系统限制", fontSize = 13.sp, color = NamuColors.TextMain, fontWeight = FontWeight.Medium)
            Text(
                "VPN 同一时间只能有一个；部分 ROM 会在后台清理服务，需要允许自启动/后台运行。" +
                    "Private DNS 的 strict 模式可能绕过本地过滤，建议关闭或设为自动；Root 只用于可选证书区，" +
                    "未 Root 设备仍可用 VpnService + 用户 CA。",
                fontSize = 12.sp, color = NamuColors.TextSub, lineHeight = 17.sp,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                "本机没有 Android 真机/模拟器，M7 的 VPN 授权、前后台、重启、网络切换和真实代理矩阵未实测；" +
                    "发布报告会明确列出未验证项，不编造性能数字。",
                fontSize = 11.sp, color = NamuColors.Orange, lineHeight = 16.sp,
            )
            if (onOpenMitm != null) {
                TextButton(onClick = { onDismiss(); onOpenMitm() }, modifier = Modifier.fillMaxWidth()) {
                    Text("打开 MITM 证书设置", fontSize = 14.sp, color = NamuColors.Blue)
                }
            }
        }
    }
}

@Composable
fun LiveConnectionsDialog(
    stats: StatsData,
    cfg: AppConfig,
    runtimeState: RuntimeState,
    logs: List<LogEntry>,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    var net by remember { mutableStateOf(NetworkStatus.current(ctx)) }
    val store = remember { LiveConnStore() }
    var rows by remember { mutableStateOf<List<LiveConn>>(emptyList()) }
    var total by remember { mutableIntStateOf(0) }

    // 连接页是 UID 表的临时消费者：打开才读配置侧未覆盖的归属，关闭立即释放。
    DisposableEffect(Unit) {
        UidTablePublisher.setUiDemand(true)
        onDispose { UidTablePublisher.setUiDemand(false) }
    }

    // 只在已连接时轮询；对话框关闭后 LaunchedEffect 随组合取消，不会留后台协程。
    LaunchedEffect(runtimeState.connected) {
        if (!runtimeState.connected) {
            store.clear()
            rows = emptyList()
            total = 0
            return@LaunchedEffect
        }
        while (true) {
            val next = withContext(Dispatchers.IO) { store.refresh() }
            net = withContext(Dispatchers.IO) { NetworkStatus.current(ctx) }
            rows = next
            total = store.total
            kotlinx.coroutines.delay(1000)
        }
    }

    NamuDialog(
        title = "实时连接",
        confirmText = "关闭",
        showDismiss = false,
        onConfirm = onDismiss,
        onDismiss = onDismiss,
    ) {
        Column(
            Modifier.fillMaxWidth().heightIn(max = 430.dp).verticalScroll(rememberScrollState()),
        ) {
            MiniInfo("状态", when {
                runtimeState.stopping -> "正在关闭"
                runtimeState.connected -> "已连接"
                runtimeState.starting -> "正在连接"
                else -> "未连接"
            })
            MiniInfo("当前节点", cfg.nodes.firstOrNull { it.name == cfg.selected }?.name ?: cfg.selected ?: "未选择")
            MiniInfo("活跃 / 累计连接", "${stats.activeConns} / ${stats.totalConns}")
            MiniInfo("运行时长", liveUptime(stats.uptime))
            MiniInfo("底层网络", "${net.label} · ${net.detail}")
            MiniInfo("MITM 解密 / 改写", "${stats.mitmConns} / ${stats.mitmRewritten}")
            Spacer(Modifier.height(8.dp))
            when {
                !runtimeState.connected -> Text(
                    "内核未运行，没有可展示的连接。连接建立后这里会显示每一条连接的应用、目标、动作和命中规则。",
                    fontSize = 11.sp, color = NamuColors.TextSub, lineHeight = 16.sp,
                )
                rows.isEmpty() -> Text(
                    "暂无活跃连接。新连接会在 1 秒内出现在这里。",
                    fontSize = 11.sp, color = NamuColors.TextSub, lineHeight = 16.sp,
                )
                else -> {
                    Text(
                        "按建立时间倒序，显示前 ${rows.take(60).size} 条（内核共 $total 条，TCP 与 UDP/QUIC 会话）。" +
                            "「实际出站」来自拨号成功后的真实出口，和首选策略链可能因健康状态不同而不同；" +
                            "解析失败/回退原因会一并显示。",
                        fontSize = 11.sp, color = NamuColors.TextSub, lineHeight = 16.sp,
                    )
                    Spacer(Modifier.height(6.dp))
                    rows.take(60).forEach { c -> LiveConnRow(ctx, c) }
                }
            }
            if (logs.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    "最近连接日志",
                    fontSize = 11.sp, color = NamuColors.TextSub, fontWeight = FontWeight.Medium,
                )
                logs.asReversed().filter {
                    it.tag.contains("conn", true) || it.msg.contains("连接", true)
                }.take(5).forEach { e ->
                    Text(
                        "${liveTime(e.ts)} [${e.level}] ${e.msg}",
                        fontSize = 10.sp, color = NamuColors.TextSub, lineHeight = 14.sp,
                        maxLines = 2, overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

@Composable
private fun LiveConnRow(ctx: android.content.Context, c: LiveConn) {
    val actionColor = when {
        c.action.contains("BLOCK") || c.action.contains("拦截") || c.action.contains("拒绝") -> NamuColors.Red
        c.action == "DIRECT" -> NamuColors.TextSub
        c.action.contains("节点") || c.action.contains("代理") || c.action.contains("全局") ||
            c.node.isNotBlank() -> NamuColors.Blue
        else -> NamuColors.TextSub
    }
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                c.appLabel(ctx),
                fontSize = 12.sp,
                color = NamuColors.TextMain,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text(
                if (c.mitm) "${c.action} · MITM" else c.action,
                fontSize = 11.sp,
                color = actionColor,
                maxLines = 1,
            )
            Spacer(Modifier.width(8.dp))
            Text(liveUptime(c.ageNow()), fontSize = 10.sp, color = NamuColors.TextSub)
        }
        Text(
            "#${c.id} · " + (if (c.proto == "udp") "UDP/QUIC · " else "TCP · ") + c.endpoint,
            fontSize = 12.sp,
            color = NamuColors.TextMain,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
        )
        if (c.upBps > 0L || c.downBps > 0L) {
            Text(
                "速度 ↑ ${formatBytes(c.upBps)}/s  ↓ ${formatBytes(c.downBps)}/s",
                fontSize = 10.sp,
                color = NamuColors.TextSub,
                maxLines = 1,
                modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
            )
        }
        if (c.rule.isNotEmpty()) {
            Text(
                "命中：${c.rule}",
                fontSize = 10.sp,
                color = NamuColors.TextSub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
            )
        }
        if (c.node.isNotBlank() || c.chain.isNotBlank()) {
            Text(
                buildString {
                    val actual = c.node.ifBlank { c.action }
                    val preferred = c.preferredNode.ifBlank { actual }
                    if (preferred != actual) {
                        append("出站：首选 ").append(preferred)
                        append(" → 实际 ").append(actual)
                    } else {
                        append("实际出站：").append(actual)
                    }
                    if (c.chain.isNotBlank()) append("　策略链：").append(c.chain)
                },
                fontSize = 10.sp,
                color = NamuColors.TextSub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
            )
        }
        if (c.note.isNotBlank()) {
            Text(
                "选路：${c.note}",
                fontSize = 10.sp,
                color = NamuColors.TextSub,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
            )
        }
    }
}

@Composable
private fun MiniInfo(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, fontSize = 12.sp, color = NamuColors.TextSub)
        Spacer(Modifier.weight(1f))
        Text(value, fontSize = 12.sp, color = NamuColors.TextMain, maxLines = 1)
    }
}

private fun liveUptime(ms: Long): String {
    if (ms <= 0L) return "-"
    val sec = ms / 1000
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return if (h > 0) "${h}h ${m}m" else if (m > 0) "${m}m ${s}s" else "${s}s"
}

private fun liveTime(ts: Long): String =
    java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(ts))

/**
 * A1：恢复成功后只做 CA 复用/核对，不在 restore 内部碰 Root。
 * - 未启用 MITM：完全不生成 CA。
 * - 同机恢复且指纹未变、证书区/模块已匹配：静默返回，不打扰。
 * - 指纹变了，或系统库和模块都没有这张证书：才提示用 Magisk 更新。
 */
private suspend fun ensureCaAfterRestore(ctx: android.content.Context, beforeFingerprint: String?): String {
    if (!com.namu.dns.GlobalRuleStore.state.scope.enabled) return ""
    val exported = MitmManager.export(ctx)
    if (!exported.ok) return "；CA 检查失败：${exported.error}"
    val afterFingerprint = MitmManager.caFingerprint(ctx)
    val regenerated = beforeFingerprint == null || afterFingerprint == null || beforeFingerprint != afterFingerprint
    val trust = RootCaManager.inspect(ctx, exported.systemName)
    if (!RootCaManager.caNeedsRefresh(regenerated, trust)) return ""
    return "；CA 需要更新，请在证书页导出模块，在 Magisk 中安装后完整重启"
}
