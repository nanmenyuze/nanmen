package com.namu.dns

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.namu.dns.core.config.SsidTrigger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * 按需连接：开机广播和默认网络恢复时，在用户开启「自动连接」且 VPN 已授权的情况下
 * 尝试拉起前台服务。未授权时不从后台弹 Activity，只发通知让用户回到 App 处理。
 */
object AutoConnect {
    private const val CHANNEL_ID = "namu_auto_connect"
    private const val NOTIF_ID = 1002
    private const val MIN_ATTEMPT_GAP_MS = 5_000L
    private const val NETWORK_DEBOUNCE_MS = 2_500L
    private const val BOOT_DECISION_DELAY_MS = 1_500L
    /** 冷却结束后的补试误差：宁可晚 50ms，也不要在边界上又被判进冷却。 */
    private const val COOLDOWN_SLACK_MS = 50L

    /** 自动启动请求的发出时刻，服务用它拒绝「停止之前发出、停止之后才到」的请求。 */
    const val EXTRA_AUTO_ISSUED_AT = "com.namu.dns.extra.AUTO_ISSUED_AT"
    /** 与发出时刻同批冻结的代次；服务启动时两者必须是同一份请求的值。 */
    const val EXTRA_AUTO_GENERATION = "com.namu.dns.extra.AUTO_GENERATION"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    @Volatile private var installed = false
    @Volatile private var pending: Job? = null
    @Volatile private var retry: Job? = null
    @Volatile private var bootJob: Job? = null
    @Volatile private var lastAttemptAt = 0L
    /** 广播/延迟启动意图代次：手动停止后旧协程不得再发出启动请求。 */
    private val intentGeneration = java.util.concurrent.atomic.AtomicLong(0L)

    fun install(context: Context) {
        val app = context.applicationContext
        if (installed) return
        installed = true
        ensureChannel(app)
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                schedule(app, NETWORK_DEBOUNCE_MS)
            }
        }
        // 部分精简 ROM 会拒绝注册默认网络回调；失败时仍保留开机广播入口。
        runCatching { cm.registerDefaultNetworkCallback(callback) }
    }

    fun onBoot(context: Context) {
        schedule(context.applicationContext, BOOT_DECISION_DELAY_MS)
    }

    fun isGenerationCurrent(generation: Long): Boolean = generation == intentGeneration.get()

    /**
     * 服务真正启动前的二次校验。请求发出后用户可能已经离开匹配 Wi-Fi、
     * 撤销 VPN 授权或关掉触发开关；只在入队时检查一次不够。
     */
    fun revalidate(context: Context, generation: Long): Boolean {
        if (!isGenerationCurrent(generation)) return false
        val app = context.applicationContext
        val cfg = runCatching { App.container.settings.current() }.getOrNull() ?: return false
        if (!cfg.autoConnect && !cfg.ssidTriggerEnabled) return false
        if (VpnService.prepare(app) != null) return false
        if (!cfg.autoConnect) {
            val names = runCatching { ConfigStore.effectiveSsidTriggers(app, cfg) }
                .getOrDefault(cfg.ssidTriggerNames)
            if (!SsidTrigger.active(app, cfg, names)) return false
        }
        return cfg.canRunWithoutNodes()
    }

    /**
     * 开机 / 覆盖安装：广播接收器必须等启动决策真正做完再返回。
     * Android 允许在 onReceive 返回后回收进程；之前把启动丢给 1.5 秒后的协程，
     * 接收器先 return，进程可能已经被回收，自动连接就再也不会发生。
     */
    fun onBootAsync(context: Context, result: BroadcastReceiver.PendingResult) {
        val app = context.applicationContext
        // 广播到达时就固定「启动意图」时刻与代次：延迟期间用户手动停止后，
        // 不能把停止之后才生成的时刻当成新请求再拉起。
        val issuedAt = SystemClock.elapsedRealtime()
        val generation = intentGeneration.get()
        bootJob?.cancel()
        bootJob = scope.launch {
            try {
                delay(BOOT_DECISION_DELAY_MS)
                if (generation != intentGeneration.get()) return@launch
                attempt(app, issuedAt, generation)
            } finally {
                runCatching { result.finish() }
            }
        }
    }

    /** 用户手动停止：已排队的自动连接与冷却补试全部作废。 */
    fun cancelPending() {
        intentGeneration.incrementAndGet()
        pending?.cancel()
        pending = null
        retry?.cancel()
        retry = null
        bootJob?.cancel()
        bootJob = null
    }

    private fun schedule(context: Context, delayMs: Long) {
        if (RestoreGate.blocked) return
        val cfg = runCatching { App.container.settings.current() }.getOrNull() ?: return
        // S6 运行时接线：自动连接或 SSID 触发任一开启都要监听网络变化。
        if (!cfg.autoConnect && !cfg.ssidTriggerEnabled) return
        // 事件到达时就冻结本次自动连接的“发出时刻”和代次。网络回调本身有
        // 2.5s 去抖，若等延迟结束才取时刻，用户在这段时间手动停止后，旧事件
        // 会带着“停止之后”的新时刻再次拉起 VPN。
        val issuedAt = SystemClock.elapsedRealtime()
        val generation = intentGeneration.get()
        pending?.cancel()
        retry?.cancel()
        pending = scope.launch {
            delay(delayMs)
            if (generation != intentGeneration.get()) return@launch
            attempt(context, issuedAt, generation)
        }
    }

    /** 满足条件才启动；任何异常都降级为通知，不让广播接收器崩溃。 */
    fun attempt(
        context: Context,
        issuedAt: Long = SystemClock.elapsedRealtime(),
        generation: Long = intentGeneration.get(),
    ) {
        if (generation != intentGeneration.get()) return
        if (RestoreGate.blocked) return
        val app = context.applicationContext
        val cfg = runCatching { App.container.settings.current() }.getOrNull() ?: return
        if (!cfg.autoConnect && !cfg.ssidTriggerEnabled) return
        if (NamuVpnService.isRunning()) return
        if (runCatching { App.container.runtime.current().starting }.getOrDefault(false)) return
        if (!cfg.autoConnect) {
            // SSID 触发：名单取 Profile + 模块 [General] 合并结果，本地 opt-in 与
            // 双权限仍由 SsidTrigger.state 校验；不命中就保持原状态，不弹通知。
            val names = runCatching { ConfigStore.effectiveSsidTriggers(app, cfg) }
                .getOrDefault(cfg.ssidTriggerNames)
            if (!SsidTrigger.active(app, cfg, names)) return
        }
        val now = SystemClock.elapsedRealtime()
        val remaining = MIN_ATTEMPT_GAP_MS - (now - lastAttemptAt)
        if (remaining > 0) {
            // 首次启动失败后 1 秒网络就恢复：2.5 秒的去抖执行时仍在 5 秒冷却内，
            // 直接 return 会把这次机会彻底丢掉（网络稳定后不会再有回调）。
            // 冷却结束时补一次重试，到时重新检查开关、网络与手动停止状态。
            retry?.cancel()
            retry = scope.launch {
                delay(remaining + COOLDOWN_SLACK_MS)
                if (generation != intentGeneration.get()) return@launch
                // 补试沿用原事件时刻与代次：不能把冷却结束时间当成新的
                // 自动启动请求，否则手动停止后仍可能被拉起。
                attempt(context, issuedAt, generation)
            }
            return
        }
        lastAttemptAt = now

        if (VpnService.prepare(app) != null) {
            notify(
                app,
                "自动连接需要 VPN 授权",
                "点此打开南门DNS，在系统弹窗中允许 VPN 后即可自动连接。",
            )
            return
        }
        // 与手动启动共用同一配置判定：纯过滤、仅 DNS、以及 FINAL=DIRECT
        // 的零节点直连分流都应允许自动连接，不能只按模式和节点数量拒绝。
        if (!cfg.canRunWithoutNodes()) {
            notify(
                app,
                "自动连接暂不可用",
                "当前配置没有可用节点；请先导入节点，或切换为仅 DNS/直连分流。",
            )
            return
        }
        try {
            ContextCompat.startForegroundService(
                app,
                Intent(app, NamuVpnService::class.java)
                    .setAction(NamuVpnService.ACTION_START)
                    .putExtra(EXTRA_AUTO_ISSUED_AT, issuedAt)
                    .putExtra(EXTRA_AUTO_GENERATION, generation),
            )
        } catch (t: Throwable) {
            notify(app, "自动连接失败", t.message ?: "系统限制了后台启动，请手动打开 App 连接。")
        }
    }

    private fun ensureChannel(app: Context) {
        val manager = app.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "自动连接",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "开机或网络恢复时的 VPN 自动连接状态"
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun notify(app: Context, title: String, text: String) {
        ensureChannel(app)
        val open = PendingIntent.getActivity(
            app,
            3,
            Intent(app, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(app, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        try {
            NotificationManagerCompat.from(app).notify(NOTIF_ID, notification)
        } catch (_: SecurityException) {
            // Android 13+ 未授予通知权限：自动连接仍不会崩溃，用户下次打开 App 可看到开关状态。
        }
    }
}
