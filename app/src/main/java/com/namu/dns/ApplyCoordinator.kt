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

    /** 内核计数归属校验：只认 URL 和内容版本都等于已应用快照的来源。 */
    internal fun appliedRuleSetBinding(src: RuleSource): Boolean {
        val a = appliedRuleSetEntry(src.id) ?: return false
        return a.optString("url") == src.url &&
            a.has("updated_at") &&
            a.optLong("updated_at", -1L) == src.updatedAt
    }

    /** 诊断用完整内容版本校验；正文摘要能识别同 updatedAt 的原地改写。 */
    internal fun appliedRuleSetVersion(context: Context, src: RuleSource): Boolean {
        val a = appliedRuleSetEntry(src.id) ?: return false
        return a.optString("url") == src.url &&
            a.has("updated_at") &&
            a.optLong("updated_at", -1L) == src.updatedAt &&
            a.optString("digest") == ConfigStore.ruleSetDigest(context, src.url)
    }

    private fun appliedRuleSetEntry(id: String): JSONObject? {
        val root = runCatching { JSONObject(lastAppliedJson ?: "") }.getOrNull() ?: return null
        val arr = root.optJSONArray("applied_rule_sets") ?: return null
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("id") == id) return o
        }
        return null
    }

    /** 诊断摘要：内核实际生效的 DNS 配置 / 已加载模块与规则数 / 最近应用结果。 */
    fun kernelStateSummary(context: Context): List<String> {
        val out = mutableListOf<String>()
        val json = runCatching { JSONObject(lastAppliedJson ?: "") }.getOrNull()
        val appliedModuleIds = linkedSetOf<String>()
        val appliedRuleSetIds = linkedSetOf<String>()
        val hasModuleMeta = json?.optJSONObject("applied_modules") != null
        val hasRuleSetMeta = json?.optJSONArray("applied_rule_sets") != null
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
            // 规则集从 4.9.5 起是文件引用，顶层 rules 只是引用行；真实编译条数
            // 必须取内核统计。否则十万级规则集只显示成几千条，排障会误判规模。
            val snapshotRules = json.optJSONArray("rules")?.length() ?: 0
            val kernelRules = App.container.stats.current().stats.routeRules
            if (kernelRules > 0L) {
                out.add(
                    "内核已加载分流规则：$kernelRules 条" +
                        "（快照下发 $snapshotRules 条，其余为规则集直读/内置 CN 域名）",
                )
            } else {
                out.add("内核已加载分流规则：$snapshotRules 条（快照下发，规则集直读尚未上报）")
            }
            val am = json.optJSONObject("applied_modules")
            if (am != null) {
                am.optJSONArray("ids")?.let { a ->
                    for (i in 0 until a.length()) a.optString(i).takeIf { it.isNotBlank() }?.let { appliedModuleIds.add(it) }
                }
                val names = mutableListOf<String>()
                am.optJSONArray("names")?.let { a ->
                    for (i in 0 until a.length()) a.optString(i).takeIf { it.isNotBlank() }?.let { names.add(it) }
                }
                val version = am.optString("version").ifBlank { "未知版本" }
                out.add(
                    if (am.optBoolean("enabled", appliedModuleIds.isNotEmpty())) {
                        "生效模块：${appliedModuleIds.size} 个（版本 $version）" +
                            if (names.isNotEmpty()) "：${names.joinToString("、")}" else ""
                    } else {
                        "生效模块：已停用（版本 $version）"
                    },
                )
            } else {
                out.add("生效模块：未记录（旧快照）")
            }
            json.optJSONArray("applied_rule_sets")?.let { a ->
                for (i in 0 until a.length()) {
                    a.optJSONObject(i)?.optString("id")?.takeIf { it.isNotBlank() }?.let { appliedRuleSetIds.add(it) }
                }
                out.add("生效规则集：${a.length()} 个")
            } ?: out.add("生效规则集：未记录（旧快照）")
        } else {
            out.add("内核生效配置：尚未连接或尚未应用")
        }

        // 当前保存值只作为「待应用」展示，不能与上面的已生效快照混在一起。
        val currentModuleIds = GlobalRuleStore.enabledModules().map { it.id }.toSet()
        val currentRuleSets = GlobalRuleStore.enabledRuleSets()
        val currentRuleSetIds = currentRuleSets.map { it.id }.toSet()
        val appliedModuleVersion = json?.optJSONObject("applied_modules")?.optString("version").orEmpty()
        val currentModuleVersion = ConfigStore.moduleSnapshot(context).version?.name.orEmpty()
        val moduleSame = hasModuleMeta &&
            currentModuleIds == appliedModuleIds &&
            currentModuleVersion == appliedModuleVersion
        val ruleSetMetaComplete = hasRuleSetMeta && json?.optJSONArray("applied_rule_sets")?.let { a ->
            (0 until a.length()).all { i ->
                val o = a.optJSONObject(i) ?: return@all false
                o.has("updated_at") && o.has("digest")
            }
        } == true
        val ruleSetSame = hasRuleSetMeta && ruleSetMetaComplete &&
            currentRuleSets.all { appliedRuleSetVersion(context, it) } &&
            currentRuleSetIds == appliedRuleSetIds
        out.add(
            "待应用模块：${currentModuleIds.size} 个" +
                if (json != null && json.length() > 0) {
                    if (!hasModuleMeta) "（旧快照未记录）"
                    else if (moduleSame) "（与生效一致）"
                    else "（与生效不一致，等待应用）"
                } else "",
        )
        out.add(
            "待应用规则集：${currentRuleSetIds.size} 个" +
                if (json != null && json.length() > 0) {
                    if (!hasRuleSetMeta) "（旧快照未记录）"
                    else if (!ruleSetMetaComplete) "（旧快照未记录内容版本）"
                    else if (ruleSetSame) "（与生效一致）"
                    else "（与生效不一致，等待应用）"
                } else "",
        )
        val g = GlobalRuleStore.state
        out.add("本地规则：${g.localRules.size} 条（启用=${g.localRulesEnabled}），本地拦截域名：${g.localAds.size} 条")
        out.add("本地重写与脚本：${GlobalRuleStore.mitmCount(g.localMitm)} 条（启用=${g.localMitmEnabled}），来源方案重写项：${g.extraMitm.size} 个")
        val r = lastResult
        if (r != null && !r.ok && lastAppliedJson != null) {
            out.add("最近一次新版本应用失败，继续运行已生效的旧版本")
        }
        out.add(
            if (r == null) "最近应用：无记录"
            else "最近应用：${if (r.ok) "成功" else "失败"} · ${r.message} · ${java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(r.at))}",
        )
        if (applying) out.add("当前状态：应用中")
        return out
    }
}