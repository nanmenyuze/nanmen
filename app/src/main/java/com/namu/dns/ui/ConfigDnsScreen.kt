package com.namu.dns.ui

import android.net.InetAddresses
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.filled.AddCircle
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.RemoveCircle
import androidx.compose.material3.IconButton
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.namu.dns.AppConfig
import com.namu.dns.core.LocalAppContainer
import com.namu.dns.core.config.ConfigDnsInput
import com.namu.dns.core.config.DnsPolicyRule

/**
 * 3.8.7：通用页（定稿效果图格局）。原 DNS 页 + 原「连接与路由」合并：
 * IPv6 / Fake-IP / DNS 覆写 / 备用 DNS / 跳过代理 / 嗅探 在前，
 * 解析策略、按域名 DNS、高级 DNS 保留在后，功能不丢。
 */
@Composable
internal fun ConfigGeneralScreen(editor: ProfileEditor, onBack: () -> Unit) {
    val messages = LocalAppContainer.current.messages
    val original = remember(editor) {
        val saved = editor.current()
        saved.copy(dnsUpstream = saved.dnsUpstream.ifBlank { "system" })
    }
    var draft by remember(editor) { mutableStateOf(original) }
    var confirmExit by rememberSaveable { mutableStateOf(false) }
    var editAddress by remember { mutableStateOf<DnsAddressEdit?>(null) }
    var editPolicy by remember { mutableStateOf<Int?>(null) }
    var showBootstrap by remember { mutableStateOf(false) }
    var showHeader by remember { mutableStateOf(false) }
    var showRealIp by remember { mutableStateOf(false) }
    val dirty = draft != original
    val primaryIssue = ConfigDnsInput.error(draft.dnsUpstream)
    val fallbackIssue = draft.dnsFallback
        .takeIf { it.isNotBlank() && (draft.allowDnsFallback || it != original.dnsFallback) }
        ?.let(ConfigDnsInput::error)
    val canSave = dirty && editAddress == null && primaryIssue == null && fallbackIssue == null

    fun leave() {
        if (dirty || editAddress != null) confirmExit = true else onBack()
    }

    BackHandler(enabled = dirty || editAddress != null) { leave() }
    Column(Modifier.fillMaxSize().background(NamuColors.Bg)) {
        ShadowTopBar(
            title = "通用",
            left = {
                IconButton(onClick = ::leave) {
                    NamuIcon(Icons.AutoMirrored.Rounded.ArrowBack, "返回")
                }
            },
            right = {
                IconButton(
                    enabled = canSave,
                    onClick = {
                        if (editor.update { it.applyGeneralDraft(original, draft) }) {
                            messages.show("通用配置已保存")
                            onBack()
                        }
                    },
                ) {
                    NamuIcon(Icons.Filled.Check, "保存通用配置", tint = if (canSave) {
                        NamuColors.Brand
                    } else {
                        NamuColors.TextTertiary
                    })
                }
            },
        )
        DetailList(Modifier.imePadding()) {
            GroupCard {
                SwitchRow("启用 IPv6", checked = draft.ipv6 ?: true) { draft = draft.copy(ipv6 = it) }
                SwitchRow("首选 IPv6", checked = draft.preferIpv6 ?: false, showDivider = false) {
                    draft = draft.copy(preferIpv6 = it)
                }
            }
            Footnote("开启后 IPv6 流量由 VPN 接管；关闭后不接管 IPv6，应用直连物理网络的 IPv6（AAAA 由内核拦回）。")
            Spacer(Modifier.height(16.dp))
            GroupCard {
                SwitchRow("Fake-IP 应答", checked = draft.fakeIp, showDivider = false) { draft = draft.copy(fakeIp = it) }
            }
            Footnote("关闭后域名解析返回真实 IP，直连规则按真实 IP 匹配。")
            SectionLabel("DNS 覆写")
            GroupCard {
                DnsAddressRows(
                    label = "DNS 地址",
                    raw = draft.dnsUpstream,
                    editIndex = editAddress?.takeUnless { it.fallback }?.index,
                    onEdit = { editAddress = it?.let { index -> DnsAddressEdit(false, index) } },
                    onChange = { draft = draft.copy(dnsUpstream = it) },
                )
            }
            SectionLabel("备用 DNS")
            GroupCard {
                SwitchRow("启用回退", checked = draft.allowDnsFallback) {
                    draft = draft.copy(allowDnsFallback = it)
                }
                DnsAddressRows(
                    label = "备用 DNS",
                    raw = draft.dnsFallback,
                    editIndex = editAddress?.takeIf { it.fallback }?.index,
                    onEdit = { editAddress = it?.let { index -> DnsAddressEdit(true, index) } },
                    onChange = { draft = draft.copy(dnsFallback = it) },
                )
            }
            SectionLabel("跳过代理")
            GroupCard {
                SuffixRows(
                    entries = draft.skipProxyHosts,
                    onChange = { draft = draft.copy(skipProxyHosts = it) },
                )
            }
            SectionLabel("连接")
            GroupCard {
                SwitchRow("TLS / HTTP 域名嗅探", checked = draft.sniff, showDivider = false) {
                    draft = draft.copy(sniff = it)
                }
            }
            SectionLabel("解析策略")
            GroupCard {
                SwitchRow("劫持 DNS", checked = draft.dnsHijack ?: true) { draft = draft.copy(dnsHijack = it) }
                SwitchRow("关闭 AAAA", checked = draft.blockAaaa) { draft = draft.copy(blockAaaa = it) }
                SwitchRow("DNS 查询日志", checked = draft.dnsQueryLog, showDivider = false) {
                    draft = draft.copy(dnsQueryLog = it)
                }
            }
            SectionLabel("按域名 DNS")
            GroupCard {
                draft.dnsPolicies.forEachIndexed { index, policy ->
                    EditableDnsRow(
                        title = policy.pattern,
                        subtitle = policy.servers,
                        onEdit = { editPolicy = index },
                        onRemove = { draft = draft.copy(dnsPolicies = draft.dnsPolicies.without(index)) },
                    )
                }
                AddCircleRow("添加域名策略", showDivider = false, hint = "添加域名策略") { editPolicy = draft.dnsPolicies.size }
            }

            SectionLabel("高级 DNS")
            GroupCard {
                SettingsRow(
                    "Bootstrap IP",
                    value = draft.dnsBootstrap.ifBlank { "未设置" },
                    chevron = true,
                    onClick = { showBootstrap = true },
                )
                SettingsRow(
                    "DoH 请求头",
                    value = draft.dnsHeaderName.ifBlank { "未设置" },
                    chevron = true,
                    onClick = { showHeader = true },
                )
                SwitchRow("异常应答复核", checked = draft.fallbackFilter) { draft = draft.copy(fallbackFilter = it) }
                SwitchRow("非 CN IP 复核", checked = draft.fallbackGeoCheck) { draft = draft.copy(fallbackGeoCheck = it) }
                SettingsRow(
                    "真实 IP 名单",
                    value = "${draft.alwaysRealIp.size} 项",
                    chevron = true,
                    showDivider = false,
                    onClick = { showRealIp = true },
                )
            }
            val issue = primaryIssue ?: fallbackIssue
            if (issue != null) {
                Text(issue, color = NamuColors.Red, fontSize = 13.sp, modifier = Modifier.padding(16.dp))
            }
            Spacer(Modifier.height(24.dp))
        }
    }
    if (confirmExit) {
        NamuDialog(
            title = "放弃未保存的更改？",
            confirmText = "放弃",
            dismissText = "继续编辑",
            confirmColor = NamuColors.Red,
            onConfirm = onBack,
            onDismiss = { confirmExit = false },
        )
    }
    editPolicy?.let { index ->
        val policy = draft.dnsPolicies.getOrNull(index)
        var pattern by remember(index) { mutableStateOf(policy?.pattern.orEmpty()) }
        var servers by remember(index) { mutableStateOf(policy?.servers.orEmpty()) }
        val normalized = pattern.trim().removePrefix("*.").trim('.').lowercase()
        val repeated = draft.dnsPolicies.withIndex().any { (i, rule) ->
            i != index && rule.pattern.trim().removePrefix("*.").trim('.').equals(normalized, ignoreCase = true)
        }
        val issue = when {
            pattern.isBlank() || servers.isBlank() -> null
            !normalized.matches(Regex("[a-z0-9_-]+(?:[.][a-z0-9_-]+)*")) -> "请输入域名或域名后缀"
            repeated -> "此域名策略已存在"
            else -> ConfigDnsInput.error(servers)
        }
        NamuDialog(
            title = "按域名 DNS",
            confirmText = "完成",
            confirmEnabled = pattern.isNotBlank() && servers.isNotBlank() && issue == null,
            onDismiss = { editPolicy = null },
            onConfirm = {
                val next = DnsPolicyRule(pattern.trim(), servers.trim())
                draft = draft.copy(dnsPolicies = draft.dnsPolicies.replacing(index, next))
                editPolicy = null
            },
        ) {
            NamuTextField(pattern, { pattern = it }, "域名或后缀", singleLine = true)
            Spacer(Modifier.height(8.dp))
            NamuTextField(servers, { servers = it }, "DNS 地址，多个用逗号隔开", singleLine = true)
            if (issue != null) Text(issue, color = NamuColors.Red, fontSize = 12.sp)
        }
    }
    if (showBootstrap) {
        var ip by remember { mutableStateOf(draft.dnsBootstrap) }
        val valid = ip.isBlank() || InetAddresses.isNumericAddress(ip.trim())
        NamuDialog(
            title = "Bootstrap IP",
            confirmText = "完成",
            confirmEnabled = valid,
            onDismiss = { showBootstrap = false },
            onConfirm = { draft = draft.copy(dnsBootstrap = ip.trim()); showBootstrap = false },
        ) {
            NamuTextField(ip, { ip = it }, "IPv4 或 IPv6 地址", singleLine = true)
            if (!valid) Text("请输入合法的 IP 地址", color = NamuColors.Red, fontSize = 12.sp)
        }
    }
    if (showHeader) {
        var name by remember { mutableStateOf(draft.dnsHeaderName) }
        var value by remember { mutableStateOf(draft.dnsHeaderValue) }
        val valid = (name.isBlank() && value.isBlank()) ||
            (name.trim().matches(Regex("[a-zA-Z0-9!#$%&'*+.^_`|~-]+")) &&
                value.isNotBlank() && value.none { it.code < 32 && it != '\t' || it.code == 127 })
        NamuDialog(
            title = "DoH 请求头",
            confirmText = "完成",
            confirmEnabled = valid,
            onDismiss = { showHeader = false },
            onConfirm = {
                draft = draft.copy(dnsHeaderName = name.trim(), dnsHeaderValue = value.trim())
                showHeader = false
            },
        ) {
            NamuTextField(name, { name = it }, "请求头名称", singleLine = true)
            Spacer(Modifier.height(8.dp))
            NamuTextField(value, { value = it }, "请求头值", singleLine = true)
            if (!valid) Text("请同时填写有效的名称和值", color = NamuColors.Red, fontSize = 12.sp)
        }
    }
    if (showRealIp) {
        StringListDialog(
            title = "真实 IP 名单",
            message = "每行一个域名后缀，支持 * 和 ?。",
            initial = draft.alwaysRealIp,
            onDismiss = { showRealIp = false },
            onConfirm = { draft = draft.copy(alwaysRealIp = it); showRealIp = false },
        )
    }
}

@Composable
private fun Footnote(text: String) {
    Text(
        text,
        fontSize = 12.sp,
        color = NamuColors.TextSub,
        lineHeight = 16.sp,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
    )
}

/** 红减绿加列表：跳过代理等域名后缀清单，行内增删改。 */
@Composable
private fun SuffixRows(entries: List<String>, onChange: (List<String>) -> Unit) {
    var editIndex by remember { mutableStateOf<Int?>(null) }
    Column(Modifier.fillMaxWidth().animateContentSize()) {
        entries.forEachIndexed { index, entry ->
            EditableDnsRow(
                title = entry,
                onEdit = { editIndex = index },
                onRemove = { onChange(entries.without(index)) },
            )
        }
        AddCircleRow("添加域名后缀", showDivider = false, hint = "添加域名后缀") { editIndex = entries.size }
    }
    editIndex?.let { index ->
        var value by remember(index) { mutableStateOf(entries.getOrNull(index).orEmpty()) }
        val trimmed = value.trim()
        val repeated = entries.withIndex().any { (i, old) -> i != index && old.equals(trimmed, ignoreCase = true) }
        NamuDialog(
            title = "跳过代理",
            confirmText = "完成",
            confirmEnabled = trimmed.isNotEmpty() && !repeated,
            onDismiss = { editIndex = null },
            onConfirm = {
                onChange(entries.replacing(index, trimmed))
                editIndex = null
            },
        ) {
            NamuTextField(value, { value = it }, "域名后缀，支持 * 和 ?", singleLine = true)
            if (repeated) Text("此条目已存在", color = NamuColors.Red, fontSize = 12.sp)
        }
    }
}

/** 绿加行：圆形加号 + 灰色占位文案（小火箭写法）。 */
@Composable
private fun AddCircleRow(
    label: String,
    showDivider: Boolean = true,
    hint: String = "以逗号分隔",
    onClick: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable(onClickLabel = label, onClick = onClick)
            .padding(start = 16.dp, end = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        androidx.compose.material3.Icon(
            Icons.Filled.AddCircle,
            contentDescription = label,
            tint = NamuColors.Green,
            modifier = Modifier.size(22.dp),
        )
        Text(
            hint,
            style = NamuTokens.Type.Body,
            color = NamuColors.TextTertiary,
            modifier = Modifier.padding(start = 10.dp),
        )
    }
    if (showDivider) RowDivider()
}

private data class DnsAddressEdit(val fallback: Boolean, val index: Int)

@Composable
private fun DnsAddressRows(
    label: String,
    raw: String,
    editIndex: Int?,
    onEdit: (Int?) -> Unit,
    onChange: (String) -> Unit,
) {
    val entries = raw.split(',', '\n').map(String::trim).filter(String::isNotEmpty)

    @Composable
    fun EditorAt(index: Int) {
        AnimatedVisibility(
            visible = editIndex == index,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            InlineDnsAddressEditor(entries, index, onCancel = { onEdit(null) }) {
                onChange(it)
                onEdit(null)
            }
        }
    }

    Column(Modifier.fillMaxWidth().animateContentSize()) {
        entries.forEachIndexed { index, address ->
            EditableDnsRow(
                title = if (address.equals("system", ignoreCase = true)) "系统 DNS" else address,
                onEdit = { onEdit(index) },
                onRemove = {
                    onEdit(null)
                    onChange(entries.without(index).joinToString(","))
                },
            )
            EditorAt(index)
        }
        AddCircleRow("添加$label", showDivider = editIndex == entries.size) { onEdit(entries.size) }
        EditorAt(entries.size)
    }
}

@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
private fun InlineDnsAddressEditor(
    entries: List<String>,
    index: Int,
    onCancel: () -> Unit,
    onApply: (String) -> Unit,
) {
    var value by rememberSaveable(index) { mutableStateOf(entries.getOrNull(index).orEmpty()) }
    val next = entries.replacing(index, value.trim()).joinToString(",")
    val error = when {
        value.isBlank() -> null
        value.any { it == ',' || it == '\n' || it == '\r' } -> "一次请输入一条 DNS 地址"
        else -> ConfigDnsInput.error(next)
    }
    val focus = remember { FocusRequester() }
    val bringIntoView = remember { BringIntoViewRequester() }
    val keyboard = LocalSoftwareKeyboardController.current
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    LaunchedEffect(Unit) {
        focus.requestFocus()
        keyboard?.show()
    }
    LaunchedEffect(imeVisible) {
        if (imeVisible) bringIntoView.bringIntoView()
    }
    Column(Modifier.fillMaxWidth().bringIntoViewRequester(bringIntoView).padding(horizontal = 16.dp, vertical = 6.dp)) {
        NamuTextField(value, { value = it }, "输入 DNS 地址", modifier = Modifier.focusRequester(focus), singleLine = true)
        if (error != null) {
            Text(error, color = NamuColors.Red, fontSize = 12.sp, modifier = Modifier.padding(top = 5.dp))
        }
        Row(Modifier.align(Alignment.End)) {
            TextButton(onClick = { keyboard?.hide(); onCancel() }) { Text("取消") }
            TextButton(
                onClick = { keyboard?.hide(); onApply(next) },
                enabled = value.isNotBlank() && error == null,
            ) { Text("完成") }
        }
    }
    RowDivider()
}

@Composable
private fun EditableDnsRow(title: String, subtitle: String? = null, onEdit: () -> Unit, onRemove: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(start = 16.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            Modifier.weight(1f).clickable(onClickLabel = "编辑 $title", onClick = onEdit).padding(vertical = 10.dp),
        ) {
            Text(title, style = NamuTokens.Type.Body, color = NamuColors.TextMain)
            if (subtitle != null) Text(subtitle, style = NamuTokens.Type.Caption, color = NamuColors.TextSub)
        }
        IconButton(onClick = onRemove) {
            androidx.compose.material3.Icon(
                Icons.Filled.RemoveCircle,
                contentDescription = "移除 $title",
                tint = NamuColors.Red,
            )
        }
    }
    RowDivider()
}

private fun <T> List<T>.without(index: Int): List<T> = if (index !in indices) this else toMutableList().apply { removeAt(index) }
private fun <T> List<T>.replacing(index: Int, value: T): List<T> = toMutableList().apply {
    if (index == size) add(value) else set(index, value)
}

private fun AppConfig.applyGeneralDraft(original: AppConfig, draft: AppConfig): AppConfig {
    fun <T> value(before: T, after: T, current: T) = if (before != after) after else current
    return copy(
        dnsUpstream = value(original.dnsUpstream, draft.dnsUpstream, dnsUpstream),
        dnsFallback = value(original.dnsFallback, draft.dnsFallback, dnsFallback),
        allowDnsFallback = value(original.allowDnsFallback, draft.allowDnsFallback, allowDnsFallback),
        dnsPolicies = value(original.dnsPolicies, draft.dnsPolicies, dnsPolicies),
        dnsHijack = value(original.dnsHijack, draft.dnsHijack, dnsHijack),
        blockAaaa = value(original.blockAaaa, draft.blockAaaa, blockAaaa),
        dnsQueryLog = value(original.dnsQueryLog, draft.dnsQueryLog, dnsQueryLog),
        dnsBootstrap = value(original.dnsBootstrap, draft.dnsBootstrap, dnsBootstrap),
        dnsHeaderName = value(original.dnsHeaderName, draft.dnsHeaderName, dnsHeaderName),
        dnsHeaderValue = value(original.dnsHeaderValue, draft.dnsHeaderValue, dnsHeaderValue),
        fallbackFilter = value(original.fallbackFilter, draft.fallbackFilter, fallbackFilter),
        fallbackGeoCheck = value(original.fallbackGeoCheck, draft.fallbackGeoCheck, fallbackGeoCheck),
        fakeIp = value(original.fakeIp, draft.fakeIp, fakeIp),
        alwaysRealIp = value(original.alwaysRealIp, draft.alwaysRealIp, alwaysRealIp),
        ipv6 = value(original.ipv6, draft.ipv6, ipv6),
        preferIpv6 = value(original.preferIpv6, draft.preferIpv6, preferIpv6),
        sniff = value(original.sniff, draft.sniff, sniff),
        skipProxyHosts = value(original.skipProxyHosts, draft.skipProxyHosts, skipProxyHosts),
    )
}