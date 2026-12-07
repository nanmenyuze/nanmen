package com.namu.dns

import android.content.Context
import android.provider.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.atomic.AtomicLong

/**
 * Root 设备上的私人 DNS 临时接管。
 *
 * Android 的 Private DNS（DoT）会绕过 VpnService 的 53 端口，DNS 规则就永远命中不了。
 * 这里只在用户显式开启时，把全局 private_dns_mode 临时设为 off，断开 VPN 后恢复原值。
 * 所有命令都是固定字符串，不拼接用户输入。
 */
object PrivateDnsController {

    /** AOSP 未显式设置 private_dns_mode 时的实际默认行为。 */
    private const val DEFAULT_MODE = "opportunistic"
    private const val SNAPSHOT_WAIT_MS = 1_500L
    private const val RESTORE_RETRY_ATTEMPTS = 3

    private val retryScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val retryLock = Any()
    @Volatile private var retryJob: Job? = null

    /**
     * 私人 DNS 操作代次：新的接管/恢复一旦开始，旧的补试协程必须立刻失效。
     * 否则断开后 4.5 秒内重新连接，旧补试可能把新接管写下的 off 又恢复成旧值。
     */
    private val operationEpoch = AtomicLong(0)

    enum class RestoreResult {
        /** 原本就没有待恢复快照。 */
        NOT_PENDING,

        /** 已写回原值并清除待恢复标记。 */
        RESTORED,

        /** 检测到接管期间用户改过设置；保留用户新值，结束接管。 */
        USER_MODIFIED,

        /** 恢复命令或回读校验失败；pending 保留，等待补试。 */
        FAILED,
    }

    fun hasRoot(): Boolean = Regex("""\buid=0\b""").containsMatchIn(suResult("id").output)

    /** 诊断与“是否会绕过内核”使用同一个默认值：缺省键按 opportunistic 处理。 */
    fun currentMode(context: Context): String =
        Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: DEFAULT_MODE

    fun specifier(context: Context): String =
        Settings.Global.getString(context.contentResolver, "private_dns_specifier") ?: ""

    fun bypassing(context: Context): Boolean = currentMode(context) != "off"

    /**
     * 返回 true 表示本次接管已生效（或系统本来就不需要接管）。
     *
     * 备份必须先真正落盘再改系统设置：否则进程被回收后，全局 Private DNS
     * 会永久停在 off。这里用事务编号确认“这一次”快照已落盘，超时就不动系统设置。
     * 只在后台线程调用（服务启动线程 / Dispatchers.IO）。
     */
    @Synchronized
    fun disable(context: Context): Boolean {
        // 新接管优先：取消上一轮恢复补试，并让已经在排队的补试代次失效。
        operationEpoch.incrementAndGet()
        retryJob?.cancel()
        val cr = context.contentResolver
        val rawMode = Settings.Global.getString(cr, "private_dns_mode")
        val rawHost = Settings.Global.getString(cr, "private_dns_specifier")
        val modePresent = rawMode != null
        val specifierPresent = rawHost != null
        val effectiveMode = rawMode ?: DEFAULT_MODE
        val host = rawHost.orEmpty()
        val settings = App.container.settings

        // 系统本来就是 off，且没有上次遗留的待恢复快照：无需备份，也无需重复执行 su。
        if (effectiveMode == "off" && !settings.privateDnsPending()) return true

        // 只有当前系统值仍是上次接管后的状态（mode=off、specifier 未变）才复用旧快照。
        // 用户换过服务商后再接管，旧快照里的原值已经失效；先保存当前新值，再执行接管。
        val reusePending = settings.privateDnsPending() && reuseSnapshot(
            pending = true,
            snapshotHost = settings.privateDnsHost(),
            currentMode = rawMode,
            currentHost = rawHost,
        )
        val snapshotMode: String
        val snapshotHost: String
        val snapshotModePresent: Boolean
        val snapshotSpecifierPresent: Boolean
        if (reusePending) {
            snapshotMode = settings.privateDnsMode()
            snapshotHost = settings.privateDnsHost()
            snapshotModePresent = settings.privateDnsModePresent()
            snapshotSpecifierPresent = settings.privateDnsSpecifierPresent()
        } else {
            snapshotMode = rawMode.orEmpty()
            snapshotHost = host
            snapshotModePresent = modePresent
            snapshotSpecifierPresent = specifierPresent
        }

        val transaction = settings.setPrivateDnsSnapshot(
            mode = snapshotMode,
            host = snapshotHost,
            modePresent = snapshotModePresent,
            specifierPresent = snapshotSpecifierPresent,
            pending = true,
        )
        val persisted = runCatching {
            runBlocking {
                withTimeout(SNAPSHOT_WAIT_MS) { settings.awaitPrivateDnsSnapshot(transaction) }
            }
        }.getOrDefault(false)
        if (!persisted) return false

        // 系统已经是 off（且本次快照已确认落盘）：无需重复执行 su。
        if (effectiveMode == "off") return true
        // su 失败也不清 pending：快照已经落盘，保留它最多多一次无害的恢复尝试。
        return su("settings put global private_dns_mode off") == 0
    }

    /**
     * 恢复全局 Private DNS。只有恢复命令和回读校验都成功才清 pending；
     * 失败时保留 pending，由本进程补试或下次启动继续重试，避免设置永久停在 off。
     */
    fun restore(context: Context): RestoreResult = restore(context, operationEpoch.get())

    @Synchronized
    private fun restore(context: Context, expectedEpoch: Long): RestoreResult {
        if (operationEpoch.get() != expectedEpoch) return RestoreResult.NOT_PENDING
        val settings = App.container.settings
        if (!settings.privateDnsPending()) return RestoreResult.NOT_PENDING

        val originalMode = settings.privateDnsMode()
        val originalHost = settings.privateDnsHost()
        val modePresent = settings.privateDnsModePresent()
        val specifierPresent = settings.privateDnsSpecifierPresent()
        val cr = context.contentResolver
        val currentMode = Settings.Global.getString(cr, "private_dns_mode")
        val currentHost = Settings.Global.getString(cr, "private_dns_specifier").orEmpty()

        // 接管期间用户手动换了服务商/模式：当前值已不是本次接管写入的 off，
        // 保留用户新设置，只结束接管，不能把接管前的旧值写回去。
        if (currentMode != "off") {
            val untouched = currentMode == originalMode.orNullIfAbsent(modePresent) &&
                currentHost == originalHost
            settings.setPrivateDnsPending(false)
            return if (untouched) RestoreResult.NOT_PENDING else RestoreResult.USER_MODIFIED
        }
        // 模式仍是 off，但 specifier 被改过：同样视为用户修改。
        if (currentHost != originalHost) {
            settings.setPrivateDnsPending(false)
            return RestoreResult.USER_MODIFIED
        }

        val mode = originalMode.takeIf {
            it == "off" || it == "opportunistic" || it == "hostname"
        } ?: DEFAULT_MODE
        val host = originalHost
        val safeHost = host.all { it.isLetterOrDigit() || it == '.' || it == '-' }

        var ok = true
        if (modePresent) {
            ok = su("settings put global private_dns_mode $mode") == 0 && ok
        } else {
            ok = su("settings delete global private_dns_mode") == 0 && ok
        }
        if (specifierPresent) {
            // 宿主命令不拼接未校验输入；原值异常时保留 pending 并在诊断里暴露失败。
            if (!safeHost) return RestoreResult.FAILED
            val arg = if (host.isEmpty()) "\"\"" else host
            ok = su("settings put global private_dns_specifier $arg") == 0 && ok
        } else {
            ok = su("settings delete global private_dns_specifier") == 0 && ok
        }
        if (!ok) return RestoreResult.FAILED

        // 回读确认：settings 命令返回 0 仍可能被系统策略拒绝，不能只看 exitCode。
        val actualMode = Settings.Global.getString(cr, "private_dns_mode")
        val actualHost = Settings.Global.getString(cr, "private_dns_specifier")
        val modeOk = if (modePresent) actualMode == mode else actualMode == null
        val hostOk = if (specifierPresent) actualHost == host else actualHost == null
        if (!modeOk || !hostOk) return RestoreResult.FAILED

        settings.setPrivateDnsPending(false)
        return RestoreResult.RESTORED
    }

    /**
     * 停止流程入口：当场恢复一次；失败时提示“恢复中”并安排有次数限制的本进程补试。
     * 返回本次立即恢复的结果，调用方可据此决定是否保留 owner 标记。
     */
    @Synchronized
    fun restoreWithRetry(context: Context): RestoreResult {
        val app = context.applicationContext
        val token = operationEpoch.incrementAndGet()
        retryJob?.cancel()
        val result = restore(app, token)
        when (result) {
            RestoreResult.FAILED -> {
                message("私人 DNS 恢复失败，正在重试（1/$RESTORE_RETRY_ATTEMPTS）")
                scheduleRetry(app, token)
            }
            RestoreResult.USER_MODIFIED ->
                message("检测到私人 DNS 已被手动修改，已保留当前设置")
            else -> Unit
        }
        return result
    }

    private fun scheduleRetry(app: Context, token: Long) {
        synchronized(retryLock) {
            if (retryJob?.isActive == true) return
            retryJob = retryScope.launch {
                if (operationEpoch.get() != token) return@launch
                for (attempt in 1..RESTORE_RETRY_ATTEMPTS) {
                    delay(1_500L * attempt)
                    if (operationEpoch.get() != token) return@launch
                    when (restore(app, token)) {
                        RestoreResult.FAILED ->
                            message("私人 DNS 仍在恢复（$attempt/$RESTORE_RETRY_ATTEMPTS）")
                        RestoreResult.NOT_PENDING,
                        RestoreResult.RESTORED,
                        RestoreResult.USER_MODIFIED,
                        -> return@launch
                    }
                }
                message("私人 DNS 恢复失败，请手动检查系统设置")
            }
        }
    }

    private fun message(text: String) {
        runCatching { App.container.messages.show(text) }
    }

    /**
     * 再次接管时旧快照是否仍可信：只有系统还停在上次接管写入的状态
     * （mode=off、specifier 保持原值）才复用；任何一项被用户改过都重新取快照。
     */
    internal fun reuseSnapshot(
        pending: Boolean,
        snapshotHost: String,
        currentMode: String?,
        currentHost: String?,
    ): Boolean = pending && currentMode == "off" && currentHost.orEmpty() == snapshotHost

    private fun String?.orNullIfAbsent(present: Boolean): String? = if (present) this else null

    private data class SuResult(val exitCode: Int, val output: String)

    private fun suResult(command: String): SuResult = try {
        val result = ProcessRunner.run(listOf("su", "-c", command), timeoutMs = 5_000)
        SuResult(result.exitCode, result.output)
    } catch (_: Exception) {
        SuResult(-1, "")
    }

    private fun su(command: String): Int = suResult(command).exitCode
}
