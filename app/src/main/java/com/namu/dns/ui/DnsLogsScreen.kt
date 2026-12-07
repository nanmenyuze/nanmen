package com.namu.dns.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.SearchOff
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.Actions
import com.namu.dns.core.repository.NativeLogSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.namu.dns.DnsLogEntry
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DnsLogsScreen() {
    var autoScroll by remember { mutableStateOf(true) }
    val container = LocalAppContainer.current
    val logState by container.logs.state.collectAsStateWithLifecycle()
    val messages = container.messages
    val logs = logState.dns
    var actionFilter by remember { mutableStateOf("all") }
    var query by remember { mutableStateOf("") }
    val filtered = filterDnsLogs(logs, actionFilter, query)
    val clipboard = LocalClipboardManager.current
    val listState = rememberLazyListState()
    // 用户手动上滑看历史时自动暂停跟随，避免被新日志拽回底部（A3）。
    // Compose 1.7 的 LazyColumn 不暴露 interactionSource，用滚动状态区分手势与程序滚动。
    var programmaticScroll by remember { mutableStateOf(false) }
    LaunchedEffect(listState) {
        snapshotFlow { listState.isScrollInProgress }
            .collect { scrolling ->
                if (scrolling && !programmaticScroll) autoScroll = false
            }
    }
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    val newestId = filtered.lastOrNull()?.id ?: 0L
    // 列表满 300 条后新日志会挤掉最旧一条，size 不变；只用 size 触发
    // 会让自动跟随永久停住。最新一条的 id 变化才是「有新日志」的可靠信号。
    LaunchedEffect(newestId, autoScroll) {
        if (autoScroll && filtered.isNotEmpty()) {
            programmaticScroll = true
            try {
                listState.animateScrollToItem(filtered.size - 1)
            } finally {
                programmaticScroll = false
            }
        }
    }

    Column(Modifier.fillMaxSize().background(NamuColors.Bg)) {
        // 与配置/数据页统一：操作条做成卡片，不再是浮在背景上的裸文字。
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = NamuTokens.Space16, vertical = 6.dp)
                .clip(RoundedCornerShape(NamuTokens.RadiusCard))
                .background(NamuColors.Card)
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("显示 ${filtered.size} / ${logs.size} 条查询", fontSize = 12.sp, color = NamuColors.TextSub)
            Spacer(Modifier.weight(1f))
            MiniTextAction(
                "导出",
                enabled = logs.isNotEmpty(),
            ) {
                scope.launch {
                    try {
                        val ts = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US).format(java.util.Date())
                        // 和诊断报告共用同一个只读快照：页面列表来自增量游标，
                        // 5 秒合并窗口里的刚发生查询不在其中，不能拿来导出。
                        // 快照复制、排序和整段文本拼装都在后台；主线程只负责发起导出。
                        val body = withContext(Dispatchers.Default) {
                            NativeLogSource.dnsSnapshot().joinToString("\n") {
                                "${timeFmt.format(Date(it.ts))} ${it.domain} ${it.qtype} ${it.action} ${it.detail} " +
                                    "x${it.count} ${it.ms}ms" +
                                    if (it.maxMs > it.ms) "（最大 ${it.maxMs}ms）" else ""
                            }
                        }
                        val where = Actions.exportText(ctx, "namu_dns_log_$ts.txt", body)
                        messages.show("已导出：$where")
                    } catch (e: Exception) {
                        messages.show(e.message ?: "导出失败")
                    }
                }
            }
            Spacer(Modifier.width(6.dp))
            MiniTextAction(if (autoScroll) "暂停滚动" else "回到最新") { autoScroll = !autoScroll }
        }

        LogFilterBar(
            chips = listOf(
                "all" to "全部",
                "拦截" to "拦截",
                "放行" to "放行",
                "失败" to "失败",
                "过滤" to "过滤",
            ),
            selected = actionFilter,
            onSelect = { actionFilter = it },
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索域名",
        )

        if (filtered.isEmpty()) {
            EmptyState(
                title = if (logs.isEmpty()) "暂无 DNS 查询" else "没有匹配的查询",
                subtitle = if (logs.isEmpty()) {
                    "连接 VPN 后，这里会显示域名、类型、本地拦截/放行和上游结果。"
                } else {
                    "调整动作或域名后重试。点按条目展开全文，长按复制单条。"
                },
                icon = if (logs.isEmpty()) Icons.Rounded.Dns else Icons.Rounded.SearchOff,
            )
        } else {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = NamuTokens.Space16)
                    .clip(RoundedCornerShape(NamuTokens.RadiusCard))
                    .background(NamuColors.Card),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                items(filtered, key = { it.id }) { entry ->
                    Column(Modifier.animateItem()) {
                        DnsLogRow(entry, timeFmt) {
                            val text = buildString {
                                append(timeFmt.format(Date(entry.ts))).append(' ')
                                append(entry.domain).append(' ').append(entry.qtype).append(' ')
                                append(entry.action).append(' ').append(entry.detail)
                                if (entry.count > 1) append(" · 5 秒 ").append(entry.count).append(" 次")
                                if (entry.ms > 0) {
                                    append(' ').append(entry.ms).append("ms")
                                    if (entry.maxMs > entry.ms) append("（最大 ").append(entry.maxMs).append("ms）")
                                }
                            }
                            clipboard.setText(AnnotatedString(text))
                            messages.show("已复制单条查询")
                        }
                        Box(
                            Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(NamuColors.Separator),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DnsLogRow(entry: DnsLogEntry, timeFmt: SimpleDateFormat, onCopy: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val actionColor = when (entry.action) {
        "拦截" -> NamuColors.Red
        "失败", "过滤" -> NamuColors.Orange
        else -> NamuColors.Green
    }
    Row(
        Modifier
            .fillMaxWidth()
            .pointerInput(entry.id) {
                detectTapGestures(
                    onTap = { expanded = !expanded },
                    onLongPress = { onCopy() },
                )
            }
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(timeFmt.format(Date(entry.ts)), fontSize = 11.sp, color = NamuColors.TextSub, fontFamily = FontFamily.Monospace)
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Text(
                entry.domain,
                fontSize = 13.sp,
                color = NamuColors.TextMain,
                fontFamily = FontFamily.Monospace,
                maxLines = if (expanded) Int.MAX_VALUE else 2,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(entry.qtype, fontSize = 10.sp, color = NamuColors.TextTertiary, fontFamily = FontFamily.Monospace)
                Spacer(Modifier.width(6.dp))
                Text(
                    entry.detail + if (entry.count > 1) " · 5 秒 ${entry.count} 次" else "",
                    fontSize = 10.sp,
                    color = NamuColors.TextSub,
                    maxLines = if (expanded) Int.MAX_VALUE else 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (entry.ms > 0) {
                    Spacer(Modifier.width(6.dp))
                    // 平均值 + 最大值并列：8×10ms 加 1×1530ms 不能只显示 178ms。
                    val timing = if (entry.maxMs > entry.ms) {
                        "${entry.ms}/${entry.maxMs}ms"
                    } else {
                        "${entry.ms}ms"
                    }
                    Text(timing, fontSize = 10.sp, color = NamuColors.TextTertiary)
                }
            }
        }
        Spacer(Modifier.width(8.dp))
        Text(entry.action, fontSize = 12.sp, color = actionColor, fontWeight = FontWeight.Medium)
    }
}
