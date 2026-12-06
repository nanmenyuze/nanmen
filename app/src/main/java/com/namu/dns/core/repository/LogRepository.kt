package com.namu.dns.core.repository

import com.namu.dns.DnsLogEntry
import com.namu.dns.LogEntry
import com.namu.dns.NativeCore
import com.namu.dns.core.runtime.RuntimeRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import java.util.Locale

data class LogsUiState(
    val runtime: List<LogEntry> = emptyList(),
    val dns: List<DnsLogEntry> = emptyList(),
)

interface LogRepository {
    val state: StateFlow<LogsUiState>
    fun current(): LogsUiState
    fun poll()
    fun clearRuntime()
    fun clearDns()
}

interface LogSource {
    fun logs(sinceId: Long): List<LogEntry>
    fun dnsLogs(sinceId: Long): List<DnsLogEntry>
    /** 含 5 秒待合并记录的只读快照，导出必须与诊断报告同口径。 */
    fun dnsSnapshot(): List<DnsLogEntry>
    fun clearLogs()
    fun clearDnsLogs()
}

object NativeLogSource : LogSource {
    override fun logs(sinceId: Long): List<LogEntry> {
        val arr = JSONArray(NativeCore.nativeLogs(sinceId))
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    LogEntry(
                        id = o.optLong("id"),
                        ts = o.optLong("ts"),
                        level = o.optString("level", "I"),
                        tag = o.optString("tag"),
                        msg = o.optString("msg"),
                    ),
                )
            }
        }
    }

    override fun dnsLogs(sinceId: Long): List<DnsLogEntry> =
        parseDnsLogJson(NativeCore.nativeDnsLogs(sinceId))

    override fun dnsSnapshot(): List<DnsLogEntry> =
        parseDnsLogJson(NativeCore.nativeDnsLogsSnapshot())

    override fun clearLogs() = NativeCore.nativeClearLogs()
    override fun clearDnsLogs() = NativeCore.nativeClearDnsLogs()
}

/** 页面轮询与导出共用同一解析口径；max_ms 缺省时回落平均值。 */
internal fun parseDnsLogJson(json: String): List<DnsLogEntry> {
    val arr = JSONArray(json)
    return buildList {
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            add(
                DnsLogEntry(
                    id = o.optLong("id"),
                    ts = o.optLong("ts"),
                    domain = o.optString("domain"),
                    qtype = o.optString("qtype"),
                    action = o.optString("action"),
                    detail = o.optString("detail"),
                    ms = o.optLong("ms"),
                    maxMs = o.optLong("max_ms", o.optLong("ms")),
                    count = o.optLong("count", 1),
                ),
            )
        }
    }
}

class DefaultLogRepository(
    private val runtime: RuntimeRepository,
    private val source: LogSource = NativeLogSource,
    private val pollIntervalMs: Long = 1000L,
    /** 退后台完全停轮询：日志只在有人看时才有意义，回前台由 AppForeground 补首帧。 */
    private val backgroundPollIntervalMs: Long = 0L,
    private val maxEntries: Int = 300,
    /**
     * MITM 独立桶。内核环 600 条里 mitm 行在 400+ 连接下会只剩个位数，
     * 再和普通日志一起 takeLast(300) 就被彻底挤掉；分桶后与普通日志合并输出。
     */
    private val maxMitmEntries: Int = 100,
    autoPoll: Boolean = true,
) : LogRepository {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()
    private val _state = MutableStateFlow(LogsUiState())
    override val state: StateFlow<LogsUiState> = _state.asStateFlow()

    private var lastRuntimeId = 0L
    private var lastDnsId = 0L
    /** 普通日志与 mitm 日志各自成桶；`runtime` 是二者按 id 合并后的视图。 */
    private var generalEntries: List<LogEntry> = emptyList()
    private var mitmEntries: List<LogEntry> = emptyList()

    private fun LogEntry.isMitm(): Boolean = tag.lowercase(Locale.US).startsWith("mitm")

    init {
        if (autoPoll) {
            scope.launch {
                while (isActive) {
                    if (AppForeground.state.value) {
                        if (runtime.current().connected) poll()
                        delay(pollIntervalMs)
                    } else {
                        // 后台挂起，等回前台的信号再继续；不占定时器、不拉 JNI。
                        AppForeground.state.first { it }
                    }
                }
            }
            scope.launch {
                AppForeground.state.collect { fg -> if (fg) poll() }
            }
        }
    }

    override fun current(): LogsUiState = _state.value

    /** 合并两桶并按 id 升序；同一 id 只出现一次（mitm 行不进普通桶，天然无重叠）。 */
    private fun mergeRuntime(): List<LogEntry> =
        (generalEntries + mitmEntries).sortedBy { it.id }

    override fun poll() {
        synchronized(lock) {
            runCatching {
                val newRuntime = source.logs(lastRuntimeId)
                    .filter { it.id > lastRuntimeId }
                if (newRuntime.isNotEmpty()) {
                    lastRuntimeId = maxOf(lastRuntimeId, newRuntime.maxOf { it.id })
                    val (mitm, plain) = newRuntime.partition { it.isMitm() }
                    if (plain.isNotEmpty()) generalEntries = (generalEntries + plain).takeLast(maxEntries)
                    if (mitm.isNotEmpty()) mitmEntries = (mitmEntries + mitm).takeLast(maxMitmEntries)
                    _state.value = _state.value.copy(runtime = mergeRuntime())
                }
            }
            runCatching {
                val newDns = source.dnsLogs(lastDnsId)
                    .filter { it.id > lastDnsId }
                if (newDns.isNotEmpty()) {
                    lastDnsId = maxOf(lastDnsId, newDns.maxOf { it.id })
                    _state.value = _state.value.copy(
                        dns = (_state.value.dns + newDns).takeLast(maxEntries),
                    )
                }
            }
        }
    }

    override fun clearRuntime() {
        synchronized(lock) {
            // native clear 与游标/StateFlow 同一把锁：避免清空后立刻 poll 又把旧缓冲读回来。
            runCatching { source.clearLogs() }
            lastRuntimeId = 0L
            generalEntries = emptyList()
            mitmEntries = emptyList()
            _state.value = _state.value.copy(runtime = emptyList())
        }
    }

    override fun clearDns() {
        synchronized(lock) {
            runCatching { source.clearDnsLogs() }
            lastDnsId = 0L
            _state.value = _state.value.copy(dns = emptyList())
        }
    }
}
