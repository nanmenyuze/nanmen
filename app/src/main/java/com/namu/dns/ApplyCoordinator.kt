package com.namu.dns

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONObject

/**
 * 3.0.18 统一应用入口：DNS 配置切换、模块启停/排序/同步结果都走这里。
 *
 * - 服务确认前显示「应用中」；
 * - 运行状态反映内核确认的配置，结果提示只属于最新提交；
 * - 服务负责回退运行中的配置，用户保存的版本保留以便修改后再次应用。
 */
object ApplyCoordinator {
    data class ApplyResult(val ok: Boolean, val message: String, val at: Long)

    var applying by mutableStateOf(false)
        private set
    var lastResult by mutableStateOf<ApplyResult?>(null)
        private set

    /** 内核最近一次确认生效的完整配置 JSON；诊断据此显示实际状态。 */
    var lastAppliedJson by mutableStateOf<String?>(null)
        private set

    private val lock = Any()
    private var revision = 0L

    internal fun currentRevision(): Long = synchronized(lock) { revision }

    /** 已保存的更改单独编号，过期结果不会清掉新请求的「应用中」。 */
    fun requestApply(context: Context, reason: String) {
        if (NamuVpnService.registerApply(reason)) NamuVpnService.reload(context)
    }

    internal fun registerRequest(queued: Boolean, reason: String) = synchronized(lock) {
        revision++
        applying = queued
        if (!queued) {
            lastResult = ApplyResult(true, "已保存（$reason），连接后生效", System.currentTimeMillis())
        }
    }

    internal fun onServiceResult(
        attempt: Long,
        ok: Boolean,
        message: String,
        appliedJson: String?,
        appliedSnapshot: Boolean = ok,
    ): Boolean =
        synchronized(lock) {
            // 回退/恢复场景虽然结果是失败，但内核确实启动了一份快照；诊断必须
            // 展示这份实际生效的 JSON，不能因为 ok=false 就保留旧值或显示候选。
            if (appliedSnapshot && appliedJson != null) lastAppliedJson = appliedJson
            if (attempt != revision) return@synchronized false

            applying = false
            lastResult = ApplyResult(ok, message, System.currentTimeMillis())
            true
        }

    internal fun onServiceStopped() = synchronized(lock) {
        applying = false
        lastAppliedJson = null
    }

    /**
     * 离线时保存了需要重建 TUN 的变更：请求没有失败，只是没有底层网络。
     * 保持版本号不变，等网络恢复后服务补跑；界面明确显示「等待网络」。
     */
    internal fun onWaitingForNetwork(attempt: Long? = null) = synchronized(lock) {
        // 离线收尾可能晚于下一次保存：旧请求不能把新请求的「应用中」改成等待网络。
        if (attempt != null && attempt != revision) return
        applying = false
        lastResult = ApplyResult(false, "等待网络", System.currentTimeMillis())
    }

    /** 诊断摘要：内核实际生效的 DNS 配置 / 已加载模块与规则数 / 最近应用结果。 */
    fun kernelStateSummary(context: Context): List<String> {
        val out = mutableListOf<String>()
        val json = runCatching { JSONObject(lastAppliedJson ?: "") }.getOrNull()
        if (json != null && json.length() > 0) {
            val dns = json.optJSONObject("dns")
            val appliedUpstream = dns?.optString("upstream").orEmpty()
            val appliedFallback = dns?.optString("fallback").orEmpty()
            out.add(
                "生效 DNS 上游：" +
                    if (appliedUpstream.isBlank()) "（未连接）" else Diagnostics.redactEndpoint(appliedUpstream),
            )
            out.add(
                "生效 fallback：" +
                    if (appliedFallback.isBlank()) "关闭" else Diagnostics.redactEndpoint(appliedFallback),
            )
            out.add("生效 hijack：${dns?.optBoolean("hijack", true)}，block_aaaa：${dns?.optBoolean("block_aaaa", false)}")
            out.add("生效 ipv6：${json.optBoolean("ipv6", true)}，prefer_ipv6：${json.optBoolean("prefer_ipv6", false)}")
            out.add("生效 Fake-IP 排除：${dns?.optJSONArray("fake_ip_filter")?.length() ?: 0} 条，按域名策略：${dns?.optJSONArray("policies")?.length() ?: 0} 条")
            // 顶层 cfg.rules 只有十几行（RULE-SET 是引用行），直接报它的条数会误导成
            // 「规则没加载」。真实条数以内核 ruleSources 展开统计为准，两项都给出。
            val top = json.optJSONArray("rules")?.length() ?: 0
            val expanded = runCatching {
                val st = JSONObject(if (NativeCore.available) NativeCore.nativeStats() else "{}")
                val rs = st.optJSONObject("ruleSources")
                if (rs == null) -1 else {
                    var total = 0
                    val keys = rs.keys()
                    while (keys.hasNext()) total += rs.optInt(keys.next())
                    total
                }
            }.getOrDefault(-1)
            out.add(
                if (expanded > 0) "内核已加载分流规则：$expanded 条（展开后，含规则集；顶层引用行 $top 条）"
                else "内核已加载分流规则：$top 条（顶层引用行，展开统计不可用）",
            )
        } else {
            out.add("内核生效配置：尚未连接或尚未应用")
        }
        val g = GlobalRuleStore.state
        out.add("启用模块：${GlobalRuleStore.enabledModules().size} 个，启用规则集：${GlobalRuleStore.enabledRuleSets().size} 个")
        out.add("本地规则：${g.localRules.size} 条（启用=${g.localRulesEnabled}），本地拦截域名：${g.localAds.size} 条")
        out.add("本地重写与脚本：${GlobalRuleStore.mitmCount(g.localMitm)} 条（启用=${g.localMitmEnabled}），来源方案重写项：${g.extraMitm.size} 个")
        val r = lastResult
        out.add(
            if (r == null) "最近应用：无记录"
            else "最近应用：${if (r.ok) "成功" else "失败"} · ${r.message} · ${java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(r.at))}",
        )
        if (applying) out.add("当前状态：应用中")
        return out
    }
}