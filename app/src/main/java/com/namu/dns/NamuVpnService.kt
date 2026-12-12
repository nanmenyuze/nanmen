package com.namu.dns

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.File

/**
 * 实际已应用到系统 TUN 的参数。MTU 和路由范围只在建立 TUN 时生效，
 * 热重载不会改变它们；任何一项变化都必须重建隧道，不能只比 mode。
 */
private const val PACKAGE_RELOAD_DELAY_MS = 1200L

internal data class TunnelSpec(
    val mode: String,
    val mtu: Int,
    val fullRoute: Boolean,
    val ipv6: Boolean = true,
)

internal fun tunnelSpec(
    cfg: AppConfig,
    appliedMtu: Int = cfg.mtu.coerceIn(1280, 9000),
    ipv6: Boolean = cfg.ipv6 ?: true,
) =
    TunnelSpec(
        mode = cfg.mode,
        mtu = appliedMtu,
        ipv6 = ipv6,
        // MITM 需要 HTTPS 连接进 TUN；仅扩展隧道路由，仍按当前模式决定如何转发。
        fullRoute = cfg.mode != "dns_only" || cfg.dnsOnlyFullRoute || GlobalRuleStore.state.scope.enabled,
    )

/** 服务内版本：IPv6 取同一份模块快照，与 buildNative 下发值一致。 */
internal fun tunnelSpec(
    cfg: AppConfig,
    appliedMtu: Int = cfg.mtu.coerceIn(1280, 9000),
    module: ConfigStore.ModuleSnapshot,
) = tunnelSpec(cfg, appliedMtu, module.effectiveIpv6(cfg))

private data class ConfigAttempt(
    val revision: Long,
    val profileName: String,
    val config: AppConfig,
    /** 本次应用固定使用的模块版本与 modules_mitm.json 快照。 */
    val module: ConfigStore.ModuleSnapshot,
)

private data class EstablishedTun(
    val pfd: ParcelFileDescriptor,
    val spec: TunnelSpec,
    /** 本次建 TUN 时实际绑定的网络；提交只能用它，不能读最新的 targetNetwork。 */
    val network: Network?,
)

/** 一次系统 DNS 观察：签名必须和网络身份、单调序号一起比较。 */
internal data class DnsObservation(
    val signature: String,
    val networkKey: String,
    val seq: Long,
)

/** 候选配置采样时的 DNS 状态；只有同一网络、晚于采样的变化才值得补跑。 */
internal data class DnsConfigSample(
    val signature: String,
    val networkKey: String,
    val seq: Long,
)

class NamuVpnService : VpnService() {

    /** 切网纯决策结果，与 Android 框架解耦以便单测。 */
    enum class NetSwitchDecision { NONE, REBUILD_NOW, CONFIRM_LATER }

    companion object {
        const val ACTION_START = "com.namu.dns.START"
        const val ACTION_STOP = "com.namu.dns.STOP"
        const val ACTION_RELOAD = "com.namu.dns.RELOAD"
        /** 首页/数据页的「关闭私人 DNS」入口统一交给服务接管，停止时由服务恢复。 */
        const val ACTION_PRIVATE_DNS_OFF = "com.namu.dns.PRIVATE_DNS_OFF"

        /**
         * 用户手动停止 / 系统撤销 / 重建失败停止的时刻。
         * 自动连接请求会带上发出时刻，早于这个时刻的请求一律不执行，
         * 避免「手动断开后，2.5 秒前排队的那次自动连接又把 VPN 拉起来」。
         */
        @Volatile private var lastStopAt = 0L

        /** 纯函数：自动启动请求是否已经过期，或开关已被关闭。 */
        fun shouldRejectAutoStart(
            autoIssuedAt: Long,
            lastStopAt: Long,
            autoConnect: Boolean,
            ssidTriggerEnabled: Boolean,
        ): Boolean = autoIssuedAt <= lastStopAt || (!autoConnect && !ssidTriggerEnabled)

        /**
         * 只有当前网络、且晚于候选配置采样的 DNS 变化才需要补跑。
         * 切网后旧网络的观察值仍可能留在内存里，若只比签名会让每次重载成功
         * 都再排一次，直到系统上报新网络；这里用网络标识和序号直接排掉。
         */
        internal fun shouldReloadForDnsObservation(
            applied: DnsConfigSample?,
            observed: DnsObservation?,
        ): Boolean {
            if (applied == null || observed == null) return false
            if (observed.networkKey != applied.networkKey) return false
            if (observed.seq <= applied.seq) return false
            return observed.signature != applied.signature
        }

        // Android 可在同一进程创建新的 Service 实例，JNI 引擎和外壳状态仍然共用。
        // 持 nativeLock 时可以再取 lifecycleLock，反向禁止。
        private val lifecycleLock = Any()
        private val nativeLock = Any()
        private val privateDnsLock = Any()
        @Volatile private var owner: NamuVpnService? = null
        private var nativeOwner: NamuVpnService? = null
        private var privateDnsOwner: NamuVpnService? = null
        @Volatile private var alive = false

        fun isRunning(): Boolean = alive

        internal fun registerApply(reason: String): Boolean = synchronized(lifecycleLock) {
            val queued = owner?.let { !it.stopping && (it.starting || it.running) } == true
            ApplyCoordinator.registerRequest(queued, reason)
            queued
        }

        internal fun restoreStalePrivateDns(context: android.content.Context) = synchronized(privateDnsLock) {
            if (privateDnsOwner == null) PrivateDnsController.restoreWithRetry(context)
        }

        fun reload(context: android.content.Context) {
            try {
                context.startService(
                    Intent(context, NamuVpnService::class.java).setAction(ACTION_RELOAD),
                )
            } catch (_: Exception) {
            }
        }

        fun stop(context: android.content.Context) {
            // 手动停止：先取消已排队的自动连接，再让服务停止。
            AutoConnect.cancelPending()
            // 用显式 ACTION_STOP 而不是只 stopService：即使 Activity 被重建、
            // App.connected 状态丢失，也一定能走到 stopVpn() 清理 TUN。
            try {
                context.startService(
                    Intent(context, NamuVpnService::class.java).setAction(ACTION_STOP),
                )
            } catch (_: Exception) {
                try {
                    context.stopService(Intent(context, NamuVpnService::class.java))
                } catch (_: Exception) {
                }
            }
        }

        /**
         * 首页 / 数据页的「关闭私人 DNS」：不在 UI 里直接改系统设置，
         * 而是交给运行中的服务登记为本次 VPN 会话的接管，断开时统一恢复。
         */
        fun takeOverPrivateDns(context: android.content.Context) {
            try {
                context.startService(
                    Intent(context, NamuVpnService::class.java).setAction(ACTION_PRIVATE_DNS_OFF),
                )
            } catch (_: Exception) {
            }
        }
        /** 供 QS 磁贴等外壳入口复用：与 MainActivity.startVpnService 行为一致。 */
        fun start(context: android.content.Context) {
            if (App.container.settings.current().autoClearLogs) {
                App.container.logs.clearRuntime()
                App.container.logs.clearDns()
            }
            App.container.runtime.markStarting()
            val intent = Intent(context, NamuVpnService::class.java).setAction(ACTION_START)
            try {
                androidx.core.content.ContextCompat.startForegroundService(context, intent)
            } catch (e: Exception) {
                // Android 12+ 后台启动限制、权限撤销等都会在这里抛出，不能留下“启动中”。
                App.container.runtime.markStartFailed()
                App.container.messages.show("启动失败：${e.message ?: "无法启动 VPN 服务"}")
            }
        }

        private const val CHANNEL_ID = "namu_vpn_status"
        private const val NOTIF_ID = 1001
        private const val SCRIPT_CHANNEL_ID = "namu_script_alerts"
        private const val SCRIPT_NOTIF_ID = 2000

        /**
         * 切网确认窗口。Wi-Fi 的 VALIDATED 位会抖（门户复验/息屏/ROM 周期重验），
         * 每抖一次就整隧道重建会让所有连接瞬断（随机全断）。
         * 当前网络仍可用时，"更优"网络必须稳定存在这么久才真正切换；
         * 当前网络真正丢失（onLost）则立即重建，不受窗口限制。
         */
        const val NETWORK_SWITCH_CONFIRM_MS = 5000L
        /** 重建失败后的自动重试延迟：切网瞬间 establish 偶发失败，重试一次通常即成。 */
        const val REBUILD_RETRY_DELAY_MS = 3000L

        fun decideNetworkSwitch(
            pickedIsNull: Boolean,
            pickedIsCurrent: Boolean,
            currentUsable: Boolean,
            queuedTargetConfirmed: Boolean = false,
        ): NetSwitchDecision = when {
            pickedIsNull || pickedIsCurrent -> NetSwitchDecision.NONE
            !currentUsable || queuedTargetConfirmed -> NetSwitchDecision.REBUILD_NOW
            else -> NetSwitchDecision.CONFIRM_LATER
        }
    }

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    @Volatile private var stopping = false
    /// 启动进行中：running 要到后台线程末尾才置位，中间这段窗口里
    /// 第二条启动指令会再建一份 TUN、再启一次内核。用它把整段启动串起来。
    @Volatile private var starting = false
    /// 启动/停止的代际号。每次 startVpn 与 stopVpn 都自增；
    /// 启动线程在提交 TUN 与发布「已连接」前必须核对，否则一次 stop
    /// 落在 nativeStart 返回与提交之间时，会出现「停止已清空 TUN、启动又把
    /// running 翻回 true 并开始监听」，TUN 描述符也再没人关。
    @Volatile private var vpnGen = 0
    @Volatile private var rebuilding = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    /** 网络稳定后再触发脚本，3–5 秒去抖；与 cron 共用内核串行闸。
     *  只有新底层网络成功提交后才调度，按实际出口去重，onAvailable 抖动不再误跑。 */
    private var lastScriptedNetwork: Network? = null
    private val networkTriggerRunnable = Runnable {
        if (running && !stopping) {
            // started=-1 = JNI/运行时上下文失败；不能静默吞掉，否则切网脚本永远不跑也无从诊断。
            val raw = NativeCore.nativeTriggerScripts("network-changed")
            val started = runCatching { JSONObject(raw).optInt("started", -1) }.getOrDefault(-1)
            if (started < 0) {
                android.util.Log.w("NamuVpn", "network-changed 脚本触发失败（native 返回 $raw）")
            }
        }
    }

    private fun scheduleNetworkScript(network: Network?) {
        if (network == null || network == lastScriptedNetwork) return
        lastScriptedNetwork = network
        mainHandler.removeCallbacks(networkTriggerRunnable)
        mainHandler.postDelayed(networkTriggerRunnable, 4000)
    }
    @Volatile private var currentNetwork: Network? = null
    /** 最近一次从系统观察到的 DNS（含网络身份与序号，可能尚未应用成功）。 */
    @Volatile private var lastObservedDns: DnsObservation? = null
    /** 内核实际已应用的 DNS。只有提交成功才推进，失败保持待应用。 */
    @Volatile private var lastAppliedDnsSignature: String? = null

    /** 已决定切换、但尚未被某次重建真正承接的网络。
     *  重建中途再次切网时不能提前改写 currentNetwork：否则第一次重建完成后
     *  「目标 == 记录」会直接跳过第二次重建（旧逻辑的漏重建）。 */
    @Volatile private var targetNetwork: Network? = null
    @Volatile private var pendingNetworkRebuild = false
    private var rebuildAfterReload = false
    @Volatile private var activeTunnel: TunnelSpec? = null
    /** 最后一次成功下发给内核的 JSON，用于重载失败回滚。 */
    @Volatile private var lastGoodJson: String? = null
    /** 与 lastGoodJson 对应的用户配置；恢复时可重新解析跟随系统的 DNS/重建 TUN。 */
    @Volatile private var lastGoodConfig: AppConfig? = null
    @Volatile private var lastGoodProfile: String? = null
    /** 与 lastGoodJson 一起冻结的实际 TUN 规格；切网恢复时不再按当前全局配置重算。 */
    @Volatile private var lastGoodTunnelSpec: TunnelSpec? = null
    /** 离线时保存的 MTU/接管范围变更：网络恢复后必须补跑，不能停在「应用中」。 */
    @Volatile private var pendingApplyAttempt: ConfigAttempt? = null
    @Volatile private var reloading = false
    /** 重载进行中又来了新请求：结束后要再跑一遍，否则「保存了但内核还用旧设置」。 */
    @Volatile private var pendingReload = false

    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }

    /** 安装/卸载/更新应用会改变包名→UID 映射，需要重新展开包名规则并热重载。 */
    private var packageReceiver: BroadcastReceiver? = null
    private val packageReload = Runnable {
        if (running && !stopping) reloadConfig()
    }
    private val rebuildRunnable = Runnable { rebuildTunnel() }
    /** 协议栈非停机退出检测：TUN 已失效时界面不能继续显示「已连接」。 */
    @Volatile private var lastStackRecoveryAt = 0L
    /** 亮屏才算「用户看得见」：息屏时没人盯着状态，没必要每秒醒主线程。 */
    @Volatile private var screenOn = true
    private var screenReceiver: BroadcastReceiver? = null
    private val stackWatch = object : Runnable {
        override fun run() {
            if (!running || stopping) return
            if (NativeCore.available &&
                runCatching { NativeCore.nativeStackFailed() }.getOrDefault(false)
            ) {
                runtime.markStartFailed()
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - lastStackRecoveryAt >= 5_000L) {
                    lastStackRecoveryAt = now
                    messages.show("协议栈已退出，正在重建 TUN…")
                    rebuildTunnel()
                }
            }
            mainHandler.postDelayed(this, stackWatchIntervalMs())
        }
    }

    // 前台/亮屏 1s 保证状态与重建及时；息屏退到 10s。协议栈死了没人看，晚 9 秒发现不影响体验，
    // 但省掉的是整天 8.6 万次主线程唤醒 + JNI 调用。
    private fun stackWatchIntervalMs(): Long = if (screenOn) 1_000L else 10_000L

    private fun startStackWatch() {
        mainHandler.removeCallbacks(stackWatch)
        registerScreenReceiver()
        if (running && !stopping) mainHandler.postDelayed(stackWatch, stackWatchIntervalMs())
    }

    private fun registerScreenReceiver() {
        if (screenReceiver != null) return
        screenOn = (getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager)
            ?.isInteractive ?: true
        val r = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                screenOn = intent?.action == Intent.ACTION_SCREEN_ON
                // 状态切换立即按新档位重排，别等旧的 10s 到期。
                if (running && !stopping) {
                    mainHandler.removeCallbacks(stackWatch)
                    mainHandler.postDelayed(stackWatch, stackWatchIntervalMs())
                }
            }
        }
        runCatching {
            registerReceiver(
                r,
                IntentFilter().apply {
                    addAction(Intent.ACTION_SCREEN_ON)
                    addAction(Intent.ACTION_SCREEN_OFF)
                },
            )
            screenReceiver = r
        }
    }

    private fun stopStackWatch() {
        mainHandler.removeCallbacks(stackWatch)
        screenReceiver?.let { runCatching { unregisterReceiver(it) } }
        screenReceiver = null
    }
    private val confirmSwitchRunnable = Runnable { confirmNetworkSwitch(confirmSwitchGen) }
    /** 投递确认回调时的会话代际：停止后重启，旧回调不能去改新会话的网络选择。 */
    @Volatile private var confirmSwitchGen = -1
    /** 重建失败已自动重试过一次：再失败就干净停止，不留半死状态。 */
    @Volatile private var rebuildRetried = false
    /** 重试预算绑定的目标网络：目标换代后必须重新拥有一次重试机会。 */
    @Volatile private var rebuildRetryTarget: Network? = null
    private fun isCurrent(gen: Int): Boolean = owner === this && gen == vpnGen && !stopping

    private fun publishIfLive(gen: Int, block: () -> Unit): Boolean =
        synchronized(lifecycleLock) {
            if (!isCurrent(gen) || !running) return@synchronized false
            block()
            true
        }

    private fun configAttempt(): ConfigAttempt {
        val revision = ApplyCoordinator.currentRevision()
        val (name, cfg) = settings.activeSnapshot()
        // 模块指针与 modules_mitm.json 只读一次：建 TUN、重载判断、生成内核
        // JSON 都从 attempt.module 取值，避免中途升级模块导致两处 IPv6 不一致。
        return ConfigAttempt(revision, name, cfg, ConfigStore.moduleSnapshot(this))
    }

    private fun reportApplyFailure(gen: Int, revision: Long, reason: String): Boolean {
        var accepted = false
        publishIfLive(gen) {
            accepted = ApplyCoordinator.onServiceResult(revision, false, reason, null)
            if (accepted) messages.show(reason)
        }
        return accepted
    }

    /** 只在 nativeLock 内调用。先结束旧实例的引擎，再移交所有权。 */
    private fun startNative(pfd: ParcelFileDescriptor, json: String): Boolean {
        // 新实例接管旧实例不是用户主动断开：保留 cron 待补跑，交给这次 nativeStart。
        if (nativeOwner != null && nativeOwner !== this) NativeCore.nativeStopForRebuild()
        nativeOwner = this
        val ok = NativeCore.nativeStart(pfd.fd, json)
        // 每次 nativeStart 都会换内核会话号：UID 采集线程必须换号重来，
        // 否则旧线程的整表会被 -2 拒收并退出，新会话再没人查归属。
        if (ok) UidTablePublisher.restartSession()
        return ok
    }

    private fun stopNativeIfOwned(transient: Boolean = false) {
        if (nativeOwner !== this) return
        try {
            if (NativeCore.available) {
                // 停止前再取一次：最后一次运行里确认的通道不能丢，否则下次冷启又要重来。
                MitmPinnedStore.syncFromKernel(this)
                if (transient) NativeCore.nativeStopForRebuild() else NativeCore.nativeStop()
            }
        } finally {
            nativeOwner = null
        }
    }

    private fun configurePrivateDns(cfg: AppConfig, gen: Int) = synchronized(privateDnsLock) {
        if (!isCurrent(gen)) return@synchronized
        if (cfg.autoDisablePrivateDns) {
            if (PrivateDnsController.disable(this)) privateDnsOwner = this
            else messages.show("关闭私人 DNS 失败：需要 Root 授权或备份未能落盘")
        } else if (privateDnsOwner !== this) {
            // 没开「私人 DNS 接管」，且本会话也没有显式接管：恢复系统原值。
            // 若用户刚在首页/数据页点过「关闭私人 DNS」，privateDnsOwner 已是本会话，
            // 这里必须保持接管，否则一次重载就把刚关掉的 DoT 又打开。
            PrivateDnsController.restoreWithRetry(this)
            privateDnsOwner = null
            if (PrivateDnsController.bypassing(this)) messages.show("系统私人 DNS 已开启，DNS 会被 DoT 绕过")
        }
    }

    private val settings get() = App.container.settings
    private val runtime get() = App.container.runtime
    private val messages get() = App.container.messages

    override fun onCreate() {
        super.onCreate()
        createChannel()
        // 无 root 时按连接反查归属要借 ConnectivityManager，这里拿到应用上下文。
        UidTablePublisher.configure(this)
        registerPackageWatcher()
    }

    /**
     * 监听包变化：运行中的包名映射（PROCESS-NAME/APP 规则、按 App MITM、金融保护）
     * 只在构建配置时展开。安装/卸载/更新后若不主动重算，新装的 App 要等用户
     * 下次保存设置才被识别。这里合并 1.2 秒内的连续事件，只触发一次热重载。
     */
    private fun registerPackageWatcher() {
        if (packageReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_PACKAGE_ADDED,
                    Intent.ACTION_PACKAGE_REMOVED,
                    Intent.ACTION_PACKAGE_REPLACED,
                    Intent.ACTION_PACKAGE_CHANGED -> {
                        mainHandler.removeCallbacks(packageReload)
                        mainHandler.postDelayed(packageReload, PACKAGE_RELOAD_DELAY_MS)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addDataScheme("package")
        }
        try {
            ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            packageReceiver = receiver
        } catch (t: Throwable) {
            android.util.Log.w("NamuVpn", "注册包变化监听失败", t)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                AutoConnect.cancelPending()
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (owner === this) reloadConfig() else stopSelf(startId)
                return START_STICKY
            }
            ACTION_PRIVATE_DNS_OFF -> {
                takeOverPrivateDnsNow()
                return START_STICKY
            }
        }
        // Android 12+ 经由 startForegroundService 启动后，无论后续是否提前退出都必须先调用 startForeground。
        startForegroundNow()
        val autoIssuedAt = intent?.getLongExtra(AutoConnect.EXTRA_AUTO_ISSUED_AT, 0L) ?: 0L
        val autoGeneration = intent?.getLongExtra(AutoConnect.EXTRA_AUTO_GENERATION, -1L) ?: -1L
        if (autoIssuedAt > 0L) {
            val cfg = settings.current()
            val stale = shouldRejectAutoStart(
                autoIssuedAt,
                lastStopAt,
                cfg.autoConnect,
                cfg.ssidTriggerEnabled,
            ) || !AutoConnect.revalidate(this, autoGeneration)
            if (stale) {
                if (!running && !starting) {
                    ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
        }
        if (stopping) {
            if (!running && !starting) {
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            return START_NOT_STICKY
        }
        startVpn()
        return START_STICKY
    }

    private fun takeOverPrivateDnsNow() {
        if (owner !== this || !running || stopping) {
            stopSelf()
            return
        }
        Thread {
            val ok = synchronized(privateDnsLock) {
                if (!running || stopping) return@synchronized false
                val taken = PrivateDnsController.disable(this)
                if (taken) privateDnsOwner = this
                taken
            }
            mainHandler.post {
                if (!ok) messages.show("关闭私人 DNS 失败：Root 授权失败或备份未能落盘")
                else messages.show("已接管私人 DNS，断开 VPN 后自动恢复")
            }
        }.start()
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "DNS 过滤与分流运行状态"
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
        manager.createNotificationChannel(
            NotificationChannel(
                SCRIPT_CHANNEL_ID,
                "脚本通知",
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = "模块脚本通过 \$notification.post 发出的提醒"
                setShowBadge(true)
            },
        )
    }

    /** 上一次真正发出去的通知正文，用于「内容没变就不重建」。 */
    private var announcedNotifContent: String? = null
    /** buildNotification() 顺带算出本次正文，避免为了比较再拼一遍字符串。 */
    private var builtNotifContent: String? = null

    // B1 通知刷新：前台 2s 带实时速率；退后台 30s 且只在正文变化时才 notify，
    // 避免息屏后反复重建通知与跨进程更新（纯耗电）。
    private var lastPinnedSyncAt = 0L

    private val notifTick = object : Runnable {
        override fun run() {
            if (!running || stopping) return
            val fg = com.namu.dns.core.repository.AppForeground.state.value
            val n = buildNotification()
            val content = builtNotifContent
            if (fg || content != announcedNotifContent) {
                try {
                    NotificationManagerCompat.from(this@NamuVpnService).notify(NOTIF_ID, n)
                    announcedNotifContent = content
                } catch (_: SecurityException) {
                }
            }
            // 放行通道落盘：内核只知道本次运行的窗口，壳层负责把它带到下一次启动。
            // 30s 一次足够，写盘只在集合变化时发生。
            val nowMs = System.currentTimeMillis()
            if (nowMs - lastPinnedSyncAt >= 30_000L) {
                lastPinnedSyncAt = nowMs
                MitmPinnedStore.syncFromKernel(this@NamuVpnService)
            }
            // 前台 2s 保速率实时；后台正文本身不含速率，30s 只为尽快反映节点/状态变化。
            mainHandler.postDelayed(this, if (fg) 2000 else 30_000)
        }
    }

    // 脚本通知投递独立于 VPN 状态通知：状态通知降到 30s 不能拖慢脚本 notify。
    // 4.5 仍按 5s 检查队列（与 4.4.8 持平），避免引入新的高频轮询。
    private val scriptDraining = java.util.concurrent.atomic.AtomicBoolean(false)
    /** 单条常驻线程跑投递；不再每 5s new 一个线程（线程创建/销毁本身就是耗电项）。 */
    @Volatile private var scriptExecutor: java.util.concurrent.ExecutorService? = null
    /** 当前配置里有没有脚本。没有脚本时队列文件永远是空的，没必要 5s 去看一次。 */
    @Volatile private var scriptNotifyActive = false
    private val scriptTick = object : Runnable {
        override fun run() {
            if (!running || stopping) return
            val exec = scriptExecutor
            if (exec != null && scriptDraining.compareAndSet(false, true)) {
                runCatching {
                    exec.execute {
                        try {
                            drainScriptNotifications()
                        } finally {
                            scriptDraining.set(false)
                        }
                    }
                }.onFailure { scriptDraining.set(false) }
            }
            // 有脚本 5s 一轮（脚本 notify 要及时）；没有脚本 60s 兜底，
            // 覆盖「脚本被删但队列里还有残留」的情况。
            mainHandler.postDelayed(this, if (scriptNotifyActive) 5_000L else 60_000L)
        }
    }

    private fun startNotifUpdates(hasScripts: Boolean) {
        if (!running || stopping) return
        scriptNotifyActive = hasScripts
        if (scriptExecutor == null) {
            scriptExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
                Thread(r, "namu-script-notif").apply { isDaemon = true }
            }
        }
        mainHandler.removeCallbacks(notifTick)
        mainHandler.postDelayed(notifTick, 2000)
        mainHandler.removeCallbacks(scriptTick)
        mainHandler.postDelayed(scriptTick, 2000)
    }

    private fun stopNotifUpdates() {
        mainHandler.removeCallbacks(notifTick)
        mainHandler.removeCallbacks(scriptTick)
        scriptExecutor?.shutdownNow()
        scriptExecutor = null
    }

    /** 读取内核脚本写出的 JSONL 队列，转成真实系统通知。
     *  队列文件只负责「收」，drain 文件负责「待投递 backlog」：投递成功后才从
     *  drain 移除。中途退出、权限未授予或 notify 抛错时 backlog 保留，下一轮补投；
     *  不再「先删副本再逐条通知」，也不会让同一批通知共用八个固定 ID。
     */
    private fun drainScriptNotifications() {
        if (!NativeCore.available) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            // 没有通知权限时不要动队列；授予后仍能补投，不能静默丢弃。
            return
        }
        val queue = File(filesDir, "script_notifications.jsonl")
        val drain = File(filesDir, "script_notifications.drain")
        val lines = ArrayList<String>()
        NativeCore.nativeLockScriptNotifications()
        try {
            if (queue.exists() && queue.length() > 0L) {
                val incoming = runCatching { queue.readText() }.getOrNull()
                if (incoming != null) {
                    val appended = runCatching {
                        if (drain.exists() && drain.length() > 0L) drain.appendText("\n")
                        drain.appendText(incoming)
                    }.isSuccess
                    // 只有成功并入 backlog 才删源；删除失败最多下一轮重复，
                    // 不会出现「源已删、目标没写成」的丢失。
                    if (appended) runCatching { queue.delete() }
                }
            }
            if (drain.exists()) {
                runCatching { drain.forEachLine { if (it.isNotBlank()) lines.add(it) } }
            }
        } finally {
            NativeCore.nativeUnlockScriptNotifications()
        }
        if (lines.isEmpty()) return

        // 每条通知入队时分配并持久化唯一 ID。不能拿正文 hash 当通知 ID：
        // 两条内容相同的脚本通知会互相覆盖，用户只能看到后一条。
        // 这里在移入 drain 时补 ID，并在投递前先写回，重试沿用同一个 ID。
        val rows = ArrayList<String>(lines.size)
        val seenIds = HashSet<String>()
        var normalized = false
        for (line in lines) {
            val o = runCatching { JSONObject(line) }.getOrNull()
            if (o == null) {
                normalized = true
                continue // 坏行丢弃，避免堵住后面的 backlog
            }
            var id = o.optString("id").trim()
            if (id.isEmpty() || !seenIds.add(id)) {
                id = java.util.UUID.randomUUID().toString()
                o.put("id", id)
                seenIds.add(id)
                normalized = true
            }
            rows.add(o.toString())
        }
        if (rows.isEmpty()) {
            // 没有可投递记录：只清理坏行，保留空 drain。
            writeScriptDrain(emptyList())
            return
        }
        // 必须先持久化补好的 ID 再通知；否则崩溃后重试会生成新 ID，
        // 同一个队列项可能变成两条系统通知。
        if (normalized && !writeScriptDrain(rows)) return

        val remaining = ArrayList<String>()
        val nm = NotificationManagerCompat.from(this)
        for (line in rows) {
            val o = runCatching { JSONObject(line) }.getOrNull() ?: continue
            val id = o.optString("id")
            val ok = runCatching {
                val title = o.optString("title").ifBlank { "脚本通知" }
                val subtitle = o.optString("subtitle")
                val body = o.optString("body")
                val script = o.optString("script")
                val text = listOf(subtitle, body).filter { it.isNotBlank() }.joinToString(" · ")
                val notif = NotificationCompat.Builder(this, SCRIPT_CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentTitle(title.take(80))
                    .setContentText(text.take(200))
                    .setStyle(NotificationCompat.BigTextStyle().bigText(text.take(1000)))
                    .setContentIntent(this@NamuVpnService.openIntent)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                    .setSubText(script.ifBlank { "南门DNS 脚本" })
                    .build()
                // 唯一 ID 决定系统通知槽：重试覆盖自己，不同条各自独立。
                nm.notify(SCRIPT_NOTIF_ID + (id.hashCode() and 0x0FFFFFFF), notif)
            }.isSuccess
            if (!ok) remaining.add(line)
        }

        // 只移除已成功投递的行；写临时文件再原子替换，崩溃时最多重复、不丢。
        writeScriptDrain(remaining)
    }

    /** 原子写 drain；返回 false 时保留旧文件，调用方不得当作已投递。 */
    private fun writeScriptDrain(rows: List<String>): Boolean = runCatching {
        val drain = File(filesDir, "script_notifications.drain")
        val tmp = File(filesDir, "script_notifications.drain.tmp")
        tmp.writeText(if (rows.isEmpty()) "" else rows.joinToString("\n", postfix = "\n"))
        java.nio.file.Files.move(
            tmp.toPath(),
            drain.toPath(),
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
        )
        true
    }.getOrDefault(false)

    // 三个 PendingIntent 内容固定：缓存复用，避免每次刷新通知都做三次跨进程 Binder 调用。
    private val openIntent: PendingIntent by lazy {
        PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
    private val stopIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            1,
            Intent(this, NamuVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
    private val nodesIntent: PendingIntent by lazy {
        PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java).putExtra("open_nodes", true),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun buildNotification(): Notification {
        // 后台不显示速率：既省一次 stats 读取，也让正文稳定下来，
        // 配合 notifTick 的「内容没变就不 notify」真正停机。
        val speedText = if (!stopping && running && com.namu.dns.core.repository.AppForeground.state.value) {
            val s = App.container.stats.state.value.speedSamples.lastOrNull()
            if (s != null) " · ↑${com.namu.dns.ui.formatBytes(s.up)}/s ↓${com.namu.dns.ui.formatBytes(s.down)}/s" else ""
        } else ""
        val content = if (stopping) "正在关闭，释放内核与 TUN…" else "${modeLabel()} · ${App.container.nodeLabel()}$speedText"
        builtNotifContent = content
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.vpn_title))
            .setContentText(content)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setShowWhen(false)
            .addAction(0, "切换节点", nodesIntent)
            .addAction(0, getString(R.string.vpn_stop), stopIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun startForegroundNow() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
        try {
            NotificationManagerCompat.from(this).notify(NOTIF_ID, notification)
            announcedNotifContent = builtNotifContent
        } catch (_: SecurityException) {
        }
    }

    private fun modeLabel(): String = when (settings.current().mode) {
        "global" -> "全局代理"
        "dns_only" -> "仅 DNS 过滤"
        "filter_only" -> "纯过滤（不代理）"
        else -> "规则分流"
    }

    private fun startVpn() {
        val myGen = synchronized(lifecycleLock) {
            if (running || stopping || starting) return
            if (!NativeCore.available) {
                messages.show("内核加载失败（native 库缺失）")
                runtime.markStartFailed()
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }
            owner = this
            alive = false
            starting = true
            val gen = ++vpnGen
            runtime.markStarting()
            gen
        }
        val startedAt = android.os.SystemClock.elapsedRealtime()
        startForegroundNow()
        Thread {
            var uncommitted: ParcelFileDescriptor? = null
            var revision = ApplyCoordinator.currentRevision()
            try {
                val attempt = configAttempt()
                revision = attempt.revision
                val cfg = attempt.config
                currentNetwork = pickUnderlyingNetwork()
                configurePrivateDns(cfg, myGen)
                val applied = synchronized(nativeLock) {
                    if (isCurrent(myGen)) establishTun(attempt) else null
                }
                if (applied == null) {
                    startFailed(myGen, attempt.revision, "VPN 建立失败，请检查是否有其他 VPN 正在运行")
                    return@Thread
                }
                var appliedTun = applied
                var pfd = appliedTun.pfd
                uncommitted = pfd
                val tBuild0 = android.os.SystemClock.elapsedRealtime()
                // 候选配置生成失败也要走下面的「上次成功快照」分支；不能在这里直接
                // startFailed 返回，否则一份写坏的当前配置会把可用回滚点一起跳过。
                // 全程用 JSONObject：MTU 回填、冻结快照都在这份对象上做，
                // 只在真正要下发给内核时序列化一次。旧链路是
                // 序列化 → 解析 → 序列化 → 解析 来回倒 1.9 MB。
                val candidate = runCatching {
                    ConfigStore.buildNativeObject(
                        this,
                        cfg,
                        attempt.profileName,
                        applied.network,
                        attempt.module,
                    )
                }.getOrNull()
                if (candidate != null &&
                    applied.spec.mtu != tunnelSpec(cfg, module = attempt.module).mtu
                ) {
                    candidate.put("mtu", applied.spec.mtu)
                }
                // 回滚必须绑定「当时的规则内容」：只存路径时，规则文件被新版覆盖后
                // 重放旧 JSON 实际加载的是新规则。快照写失败仍可尝试旧快照。
                val tFreeze0 = android.os.SystemClock.elapsedRealtime()
                val frozen = candidate?.let { ConfigStore.freezeRollbackRules(this, it) }
                val freezeMs = android.os.SystemClock.elapsedRealtime() - tFreeze0
                val tJson0 = android.os.SystemClock.elapsedRealtime()
                val json = frozen?.toString()
                val jsonMs = android.os.SystemClock.elapsedRealtime() - tJson0
                val buildDetail = buildString {
                    if (candidate != null) {
                        append(ConfigStore.lastBuildDetail)
                        append(" · 序列化 ").append(jsonMs).append(" ms")
                    }
                    if (ConfigStore.lastFreezeDetail.isNotBlank()) {
                        if (isNotEmpty()) append("｜")
                        append("回滚快照 ").append(ConfigStore.lastFreezeDetail)
                    }
                }
                val tBuild1 = android.os.SystemClock.elapsedRealtime()

                // 冷启动恢复：先按用户当前配置起（上面已经试过），起不来才回退到
                // 同一方案上次成功落盘的配置。顺序不能反——先回退等于新配置永不生效。
                var liveJson: String? = json
                var rolledBackAtBoot = false
                var nativeStartMs = 0L
                // 「其他」段的主要开销：回滚快照落盘与 DNS 生效记录（都要再摸一遍 1.9 MB）
                var commitMs = 0L
                var dnsRecordMs = 0L
                val nativeStartBegin = android.os.SystemClock.elapsedRealtime()
                val ok = synchronized(nativeLock) {
                    // 内核加载的就是这次冻结的内容：实际生效规则 == 回滚快照。
                    if (!isCurrent(myGen)) return@synchronized false
                    var started = liveJson?.let { startNative(pfd, it) } ?: false
                    if (!started) {
                        val snapshot = ConfigStore.loadRollbackSnapshot(
                            this@NamuVpnService,
                            attempt.profileName,
                        )
                        val recoverable = snapshot?.takeIf {
                            it.optString("mode").equals(cfg.mode, ignoreCase = true)
                        }
                        if (recoverable != null) {
                            // 先把上一层成功提交时的 TUN 规格恢复出来。只改 JSON 的
                            // MTU 不够：IPv6、接管范围不同会让系统实际接管的流量
                            // 与内核配置不一致，必须按旧规格重建 TUN 再启动旧内核。
                            val recoveredSpec = ConfigStore.loadRollbackTunnelSpec(
                                this@NamuVpnService,
                                attempt.profileName,
                            )
                            if (recoveredSpec != null && recoveredSpec != appliedTun.spec) {
                                val rebuilt = establishTun(
                                    attempt,
                                    appliedTun.network,
                                    recoveredSpec,
                                )
                                if (rebuilt == null) {
                                    android.util.Log.w(
                                        "NamuVpn",
                                        "回退时按旧 TunnelSpec 重建 TUN 失败，放弃本次回退",
                                    )
                                    return@synchronized false
                                }
                                runCatching { pfd.close() }
                                appliedTun = rebuilt
                                pfd = rebuilt.pfd
                                uncommitted = rebuilt.pfd
                            }
                            // 旧快照里的 mtu 属于上一次连接；重建后必须用本次
                            // TUN 的实际 MTU，否则内核按错的报文体切分。
                            val recovered = ConfigStore.refreshFollowedDns(
                                this@NamuVpnService,
                                JSONObject(recoverable.toString())
                                    .put("mtu", appliedTun.spec.mtu)
                                    .toString(),
                                appliedTun.network,
                            )
                            if (recovered != null && startNative(pfd, recovered)) {
                                started = true
                                liveJson = recovered
                                rolledBackAtBoot = true
                                android.util.Log.w(
                                    "NamuVpn",
                                    "当前配置启动失败，已回退到上次成功配置（方案 ${attempt.profileName}）",
                                )
                            }
                        }
                    }
                    if (!started) return@synchronized false
                    nativeStartMs = android.os.SystemClock.elapsedRealtime() - nativeStartBegin
                    val commitJson = liveJson ?: return@synchronized false
                    synchronized(lifecycleLock) commit@{
                        if (!isCurrent(myGen)) return@commit false
                        tun = pfd
                        uncommitted = null
                        activeTunnel = appliedTun.spec
                        val tCommit = android.os.SystemClock.elapsedRealtime()
                        ConfigStore.commitRollback(
                            this,
                            commitJson,
                            attempt.profileName,
                            appliedTun.spec,
                        )
                        commitMs = android.os.SystemClock.elapsedRealtime() - tCommit
                        lastGoodJson = commitJson
                        // 冷启动回退到的是快照 JSON，不是当前 cfg；这里保留 null
                        // 让下次切网优先走“上一份成功 JSON + 重新解析 DNS”的分支。
                        lastGoodConfig = if (rolledBackAtBoot) null else cfg
                        lastGoodProfile = attempt.profileName
                        lastGoodTunnelSpec = appliedTun.spec
                        running = true
                        starting = false
                        currentNetwork = appliedTun.network ?: currentNetwork
                        val tDns = android.os.SystemClock.elapsedRealtime()
                        recordDnsApplied(commitJson)
                        dnsRecordMs = android.os.SystemClock.elapsedRealtime() - tDns
                        if (rolledBackAtBoot) {
                            messages.show("当前配置无法启动，已回退到上次成功配置")
                            ApplyCoordinator.onServiceResult(
                                attempt.revision,
                                false,
                                "新配置启动失败，已回退到上次成功配置",
                                // 诊断必须显示内核实际启动成功的配置；回滚后仍是候选 JSON
                                // 会把失败配置里的 DNS 当成生效值，误导排障。
                                commitJson,
                                appliedSnapshot = true,
                            )
                        } else {
                            ApplyCoordinator.onServiceResult(
                                attempt.revision,
                                true,
                                "连接成功",
                                commitJson,
                            )
                        }
                        alive = true
                        rebuildRetried = false
                        runtime.markConnected(android.os.SystemClock.elapsedRealtime() - startedAt)
                        App.container.refreshRuntime()
                        startNetworkMonitor()
                        startNotifUpdates(cfg?.mitm?.scripts?.isNotEmpty() == true)
                        startStackWatch()
                        scheduleNetworkScript(appliedTun.network)
                        UidTablePublisher.setVpnRunning(true)
                        UidTablePublisher.setServiceDemand(needsUidMap(cfg))
                        true
                    }
                }
                val tNative1 = android.os.SystemClock.elapsedRealtime()
                val detail = buildString {
                    append(buildDetail)
                    if (commitMs > 0L || dnsRecordMs > 0L) {
                        if (isNotEmpty()) append("｜")
                        append("收尾 落盘 ").append(commitMs).append(" ms · DNS 记录 ")
                            .append(dnsRecordMs).append(" ms")
                    }
                }
                val startupTiming = com.namu.dns.core.runtime.StartupTiming(
                    tunMs = tBuild0 - startedAt,
                    buildNativeMs = tBuild1 - tBuild0,
                    nativeStartMs = nativeStartMs,
                    totalMs = tNative1 - startedAt,
                    configKb = (json?.length ?: lastGoodJson?.length ?: 0) / 1024,
                    buildDetail = detail,
                    freezeMs = freezeMs,
                )
                android.util.Log.i(
                    "NamuStart",
                    "TUN=${startupTiming.tunMs}ms buildNative=${startupTiming.buildNativeMs}ms " +
                        "json=${startupTiming.configKb}KB nativeStart=${startupTiming.nativeStartMs}ms " +
                        "total=${startupTiming.totalMs}ms",
                )
                if (ok) runtime.recordStartupTiming(startupTiming)
                if (!ok) {
                    App.container.logs.poll()
                    val detail = runCatching { NativeCore.nativeStartError() }.getOrDefault("")
                    startFailed(
                        myGen,
                        attempt.revision,
                        detail.ifBlank { "内核启动失败，请查看运行日志" },
                    )
                } else {
                    schedulePendingReload(myGen)
                }
            } catch (t: Throwable) {
                startFailed(myGen, revision, "启动失败: ${t.message}")
            } finally {
                runCatching { uncommitted?.close() }
            }
        }.start()
    }

    private fun startFailed(gen: Int, revision: Long, message: String) = synchronized(lifecycleLock) {
        if (!isCurrent(gen)) return@synchronized
        starting = false
        messages.show(message)
        runtime.markStartFailed()
        ApplyCoordinator.onServiceResult(revision, false, message, null)
        mainHandler.post {
            synchronized(lifecycleLock) {
                if (isCurrent(gen)) stopSelf()
            }
        }
    }

    private fun schedulePendingReload(gen: Int) = synchronized(lifecycleLock) {
        if (isCurrent(gen) && running && pendingReload) {
            pendingReload = false
            mainHandler.post { reloadConfig() }
        }
    }

    private fun reloadConfig() {
        val (pfd, attempt, gen) = synchronized(lifecycleLock) {
            if (owner !== this || stopping) return
            if (starting || reloading || rebuilding) {
                pendingReload = true
                return
            }
            if (!running) return
            val descriptor = tun
            if (descriptor == null) {
                // 重建失败过、或 TUN 被系统回收：此时静默 return 会让服务永远停在
                // 「running=true 但没有 TUN」的假连接态，之后保存任何配置都不生效。
                // 带上本次候选，离线时才能把它记为「等待网络」而不是反复丢请求。
                rebuildTunnel(configAttempt())
                return
            }
            val candidate = configAttempt()
            if (activeTunnel != tunnelSpec(candidate.config, module = candidate.module)) {
                // MTU、接管范围或模式变化，需要重建系统 TUN。
                rebuildTunnel(candidate)
                return
            }
            reloading = true
            Triple(descriptor, candidate, vpnGen)
        }
        val cfg = attempt.config
        Thread {
            try {
                val json = ConfigStore.buildNative(
                    this,
                    cfg,
                    attempt.profileName,
                    currentNetwork,
                    attempt.module,
                )
                val rollbackJson = ConfigStore.freezeRollbackRules(this, json)
                if (rollbackJson == null) {
                    reportApplyFailure(gen, attempt.revision, "规则快照写入失败，仍在使用上一版配置（请检查存储空间）")
                    return@Thread
                }
                // 内核热重载现在会一并更新运行配置/节点/选中线路，
                // 优先热重载（连接不中断）；失败才回退整核重启。
                val result = synchronized(nativeLock) {
                    if (!isCurrent(gen) || !running || nativeOwner !== this) 0
                    else try {
                        when (val status = NativeCore.nativeReloadRules(rollbackJson)) {
                            0 -> if (startNative(pfd, rollbackJson)) NativeCore.RELOAD_OK else 0
                            else -> status
                        }
                    } catch (_: Throwable) {
                        0
                    }
                }
                val stale = !isCurrent(gen) || !running
                if (stale) {
                    // 「因停止而取消」不是失败：失败分支会回滚内核并恢复旧壳快照，
                    // 把用户刚保存的配置写回去，停止后还可能发布状态。
                    android.util.Log.i("NamuVpn", "热重载期间已停止或进入新会话，跳过回滚与结果发布")
                } else if (result == NativeCore.RELOAD_INVALID_CONFIG) {
                    val detail = runCatching { NativeCore.nativeStartError() }.getOrDefault("")
                    reportApplyFailure(
                        gen,
                        attempt.revision,
                        detail.ifBlank { "新配置校验失败，仍在使用上一版配置" },
                    )
                } else if (result == NativeCore.RELOAD_CA_UNAVAILABLE) {
                    reportApplyFailure(gen, attempt.revision, "MITM 证书加载失败，仍在使用上一版配置")
                } else if (result == NativeCore.RELOAD_NEEDS_REBUILD) {
                    // 配置本身有效，但旧 TUN 已死：不回滚配置，直接让内核按
                    // 新配置重建隧道；buildNative/重建成功后才提交版本。
                    runtime.markStartFailed()
                    messages.show("TUN 协议栈已失效，正在按新配置重建…")
                    synchronized(lifecycleLock) { rebuildAfterReload = true }
                } else if (result == NativeCore.RELOAD_OK) {
                    publishIfLive(gen) {
                        ConfigStore.commitRollback(
                            this,
                            rollbackJson,
                            attempt.profileName,
                            activeTunnel,
                        )
                        lastGoodJson = rollbackJson
                        lastGoodConfig = cfg
                        lastGoodProfile = attempt.profileName
                        // 热重载不重建 TUN，规格仍是当前已提交的 activeTunnel。
                        lastGoodTunnelSpec = activeTunnel
                        if (pendingApplyAttempt != null &&
                            pendingApplyAttempt!!.revision <= attempt.revision
                        ) {
                            // 新的热重载已经成功，旧的离线待应用版本不再需要补跑。
                            pendingApplyAttempt = null
                        }
                        recordDnsApplied(rollbackJson)
                        UidTablePublisher.setServiceDemand(needsUidMap(cfg))
                        // 规则里新加了脚本要回到 5s 档，删光了退到 60s 兜底。
                        scriptNotifyActive = cfg.mitm.scripts.isNotEmpty()
                        // 热重载实际提交的是 rollbackJson（含规则快照后的路径），
                        // 诊断不能用未提交的候选 json。
                        ApplyCoordinator.onServiceResult(attempt.revision, true, "应用成功", rollbackJson)
                        App.container.stats.resetSession()
                        runtime.markConnected(0L)
                        App.container.refreshRuntime()
                    }
                } else {
                    // 新配置没有生效：尽量把上一版成功配置重新下发，避免内核停在半套规则。
                    val rolledBack = rollbackToLastGood(pfd, cfg.mode, gen)
                    val detail = runCatching { NativeCore.nativeStartError() }.getOrDefault("")
                    reportApplyFailure(
                        gen,
                        attempt.revision,
                        if (rolledBack) "新设置未生效，已回滚到上一版配置"
                        else "设置应用失败：${detail.ifBlank { "请手动重连" }}",
                    )
                }
            } catch (t: Throwable) {
                val stale = !isCurrent(gen) || !running
                if (stale) {
                    android.util.Log.i("NamuVpn", "热重载异常时服务已停止/换代，跳过回滚：${t.message}")
                } else {
                    val rolledBack = rollbackToLastGood(pfd, cfg.mode, gen)
                    reportApplyFailure(
                        gen,
                        attempt.revision,
                        if (rolledBack) "配置生成失败，已回滚到上一版配置"
                        else "配置生成失败：${t.message ?: "未知错误"}，请手动重连",
                    )
                }
            } finally {
                synchronized(lifecycleLock) {
                    reloading = false
                    schedulePendingReload(gen)
                    if (isCurrent(gen) && rebuildAfterReload) {
                        rebuildAfterReload = false
                        mainHandler.post(rebuildRunnable)
                    }
                }
            }
        }.start()
    }

    /** 在 nativeLock 内把上一版成功 JSON 重新下发；模式已变化时交给 rebuildTunnel。 */
    private fun rollbackToLastGood(pfd: ParcelFileDescriptor, failedMode: String, gen: Int): Boolean {
        val prevRaw = lastGoodJson ?: return false
        // 回滚到的旧配置可能仍在「跟随系统 DNS」：切网后必须按当前底层网络
        // 重新解析，否则内核会继续用上一张网络的地址。
        val prev = ConfigStore.refreshFollowedDns(this, prevRaw, currentNetwork)
            ?: return false
        if (activeTunnel?.mode != failedMode) return false
        return synchronized(nativeLock) {
            if (!isCurrent(gen) || !running || nativeOwner !== this) return@synchronized false
            try {
                when (NativeCore.nativeReloadRules(prev)) {
                    NativeCore.RELOAD_OK -> true
                    NativeCore.RELOAD_CA_UNAVAILABLE, NativeCore.RELOAD_INVALID_CONFIG -> false
                    else -> startNative(pfd, prev)
                }
            } catch (_: Throwable) {
                false
            }
        }.also { ok ->
            if (ok) {
                publishIfLive(gen) {
                    lastGoodJson = prev
                    lastGoodTunnelSpec = activeTunnel
                    recordDnsApplied(prev)
                    App.container.stats.resetSession()
                    runtime.markConnected(0L)
                    App.container.refreshRuntime()
                }
            }
        }
    }

    private fun establishTun(
        attempt: ConfigAttempt,
        picked: Network? = currentNetwork,
        forcedSpec: TunnelSpec? = null,
    ): EstablishedTun? {
        val cfg = attempt.config
        // 切网恢复必须沿用上次实际成功的规格；正常启动/重建才按当前配置计算。
        val spec = forcedSpec ?: tunnelSpec(cfg, module = attempt.module)
        // establish() 返回 null = 授权未就绪/被撤销，重试 MTU 没有意义；
        // 参数被系统拒绝时才会抛 IllegalArgumentException，只有这一类
        // 才值得回退 MTU 1500。旧实现把两者混在一起，授权失败也会白试一次。
        try {
            val pfd = buildTun(spec, picked)
            if (pfd != null) return EstablishedTun(pfd, spec, picked)
            return null
        } catch (e: IllegalArgumentException) {
            android.util.Log.w(
                "NamuVpn",
                "TUN 参数被系统拒绝（mtu=${spec.mtu}），尝试回退 1500",
                e,
            )
        } catch (e: SecurityException) {
            android.util.Log.w("NamuVpn", "TUN 授权失败，不重试 MTU", e)
            return null
        } catch (e: IllegalStateException) {
            android.util.Log.w("NamuVpn", "TUN 建立状态异常，不重试 MTU", e)
            return null
        }
        if (spec.mtu == 1500) return null
        // 个别 TUN 驱动不支持巨帧：回退 1500 并写回配置。
        val fallbackSpec = spec.copy(mtu = 1500)
        val fallback = try {
            buildTun(fallbackSpec, picked)
        } catch (e: IllegalArgumentException) {
            android.util.Log.w("NamuVpn", "MTU 1500 仍被系统拒绝", e)
            null
        } ?: return null
        runCatching {
            settings.update {
                if (it === cfg && settings.activeConfigName() == attempt.profileName) it.copy(mtu = 1500) else it
            }
        }
        return EstablishedTun(fallback, fallbackSpec, picked)
    }

    /**
     * 候选配置已经拆掉旧隧道、但新 TUN/内核启动失败时，用上一版已生效快照
     * 恢复连接。不能只重试候选：用户改的是 MTU/接管范围，候选连续失败时
     * 旧连接已经没了，继续重试只会把整个 VPN 停掉。
     */
    private fun restorePreviousTunnel(
        gen: Int,
        revision: Long,
        snapshot: String?,
        profile: String?,
        spec: TunnelSpec?,
        network: Network?,
    ): String? {
        if (snapshot == null || spec == null) return null
        // 规则集原文无法重建时 refresh 返回 null：必须中止这次恢复，
        // 不能退回到仍带旧 UID 的快照。
        val json = ConfigStore.refreshFollowedDns(this, snapshot, network) ?: return null
        if (!NativeCore.nativeValidateConfig(json)) return null
        val pfd = try {
            buildTun(spec, network)
        } catch (e: Throwable) {
            android.util.Log.w("NamuVpn", "恢复上一版 TUN 失败", e)
            null
        } ?: return null
        var transferred = false
        try {
            if (!isCurrent(gen) || !running) return null
            if (!startNative(pfd, json)) return null
            val published = publishIfLive(gen) {
                tun = pfd
                transferred = true
                activeTunnel = spec
                currentNetwork = network
                lastGoodJson = json
                lastGoodTunnelSpec = spec
                ConfigStore.commitRollback(this, json, profile ?: "", spec)
                recordDnsApplied(json)
            }
            return if (published && transferred) json else null
        } finally {
            if (!transferred) {
                runCatching { stopNativeIfOwned(transient = true) }
                runCatching { pfd.close() }
            }
        }
    }

    private fun buildTun(spec: TunnelSpec, network: Network?): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("NamuDNS")
            .setMtu(spec.mtu)
            .addAddress("10.10.10.1", 24)
            .addRoute("10.10.10.53", 32)
            .addDnsServer("10.10.10.53")
            .setBlocking(false)

        // 无论 IPv6 开关如何，TUN 都必须声明 v6 地址族：Android 只给
        // 「有 IPv6 地址的 VPN 网络」放行应用 IPv6。没有地址时系统会直接
        // 阻断被接管应用的全部 IPv6，与「关闭后走物理网络」的说明相反。
        builder.addAddress("fd00:1::1", 64)
        if (spec.ipv6) {
            builder.addRoute("fd00:1::53", 128)
            builder.addDnsServer("fd00:1::53")
        }
        if (spec.fullRoute) {
            builder.addRoute("0.0.0.0", 0)
            // 关闭 IPv6 = 本 VPN 不接管 v6：不添加 ::/0，应用按物理网络的
            // IPv6 直连。若仍加 ::/0，v6 会被拉进 TUN 交给内核丢弃，
            // 变成「全阻断」——那是另一个语义，页面说明也已按前者统一。
            if (spec.ipv6) {
                builder.addRoute("::", 0)
            }
        }
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            android.util.Log.e("NamuVpn", "addDisallowedApplication failed", e)
        }
        // 绑定调用方固定的网络，而不是再读一次 targetNetwork。
        network?.let { network ->
            try {
                builder.setUnderlyingNetworks(arrayOf(network))
            } catch (_: Exception) {
            }
        }
        val fd = builder.establish()
        if (fd != null) {
            // 记录真正传给系统的底层网络，供网络状态页读取；UI 不再自行
            // 从 allNetworks 另挑一个，避免切网后显示与实际绑定不一致。
            NetworkStatus.recordUnderlying(network)
        }
        return fd
    }

    @Suppress("DEPRECATION")
    private fun pickUnderlyingNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        // 声明的底层网络必须与内核实际出口一致。setUnderlyingNetworks() 只是告知
        // 系统「VPN 用了哪些网络」，并不会把上游 TCP/UDP/DNS 套接字绑过去；
        // native 侧走的是系统默认网络，所以这里优先返回 activeNetwork。
        cm.activeNetwork?.let { if (isUnderlyingUsable(cm, it)) return it }
        val candidates = cm.allNetworks.mapNotNull { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            val rank = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 0
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                else -> 2
            }
            // 可用性优先于介质类型：已验证的蜂窝必须压过未验证（连上但没网）的 Wi-Fi，
            // 否则酒店/机场 Wi-Fi 门户页会把可用网络顶掉。
            val validated = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 0 else 1
            Triple(network, validated, rank)
        }.sortedWith(compareBy<Triple<Network, Int, Int>> { it.second }.thenBy { it.third })
        return candidates.firstOrNull()?.first
    }

    private fun isUnderlyingUsable(cm: ConnectivityManager, network: Network): Boolean {
        val caps = cm.getNetworkCapabilities(network) ?: return false
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return false
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false
        return true
    }

    private fun startNetworkMonitor() {
        // 提交成功到真正注册之间仍可能被 stop 收走；不看运行态就会留下
        // 一个没人注销的 NetworkCallback，后续每次切网都触发一次 evaluate。
        if (!running || stopping) return
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // 脚本不在回调里排队：必须等新底层网络真正提交到 TUN 后再触发，
                // 否则同一出口的能力抖动会重复跑 network-changed。
                evaluateNetworks()
            }
            override fun onLost(network: Network) = evaluateNetworks()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = evaluateNetworks()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                if (!running || stopping) return
                val cfg = settings.current()
                val needsNetworkScope = SystemDns.usesSystem(cfg.dnsUpstream) ||
                    SystemDns.usesSystem(cfg.dnsFallback) ||
                    SystemDns.usesLanResolver(cfg.dnsUpstream, cfg.dnsFallback)
                if (!needsNetworkScope) return
                // 主用或备用任一跟随系统都要复核。按当前隧道实际使用的底层网络
                // 重新组装，只有实际 DNS 地址变化才重载；不能只看 primary 且
                // 不能按回调网络过滤，否则备用跟随变化永远不触发。
                val selection = SystemDns.selection(this@NamuVpnService, currentNetwork)
                // 两台路由器的 DNS 可能同为 192.168.1.1，只比地址会漏掉切网；
                // 签名必须包含实际承接网络，才能触发重载并换掉旧网络缓存作用域。
                val signature = SystemDns.signature(selection)
                lastObservedDns = DnsObservation(signature, selection.networkKey, selection.observationSeq)
                // 只处理当前/待切换网络的回调；切换成功后旧网络迟到的
                // LinkProperties 还可能带着旧 DNS，不能让它把新配置打回去。
                val relevant = network == null || currentNetwork == null ||
                    network == currentNetwork || network == targetNetwork
                // 比较对象必须是「内核已应用」而不是「上次观察到」：上次重载
                // 失败时系统再次上报同一个地址，仍要重试，不能被去重吞掉。
                if (relevant && signature != lastAppliedDnsSignature) {
                    reloadConfig()
                }
            }
        }
        networkCallback = callback
        try {
            cm.registerNetworkCallback(request, callback)
        } catch (_: Exception) {
            try {
                cm.registerDefaultNetworkCallback(callback)
            } catch (_: Exception) {
                networkCallback = null
            }
        }
    }

    private fun stopNetworkMonitor() {
        // 先摘回调再判空：启动失败（还没注册 callback）时，confirmSwitch/rebuild
        // 可能已经投递，提前 return 会把它们留到下一次会话里执行。
        mainHandler.removeCallbacks(rebuildRunnable)
        mainHandler.removeCallbacks(confirmSwitchRunnable)
        mainHandler.removeCallbacks(networkTriggerRunnable)
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun evaluateNetworks(consumeQueued: Boolean = false): Unit = synchronized(lifecycleLock) {
        if (owner !== this || !running || stopping) return@synchronized
        val picked = pickUnderlyingNetwork()
        val current = currentNetwork
        if (consumeQueued && picked != targetNetwork) targetNetwork = null
        // 离线保存的 TUN 变更：网络恢复后即使底层网络对象没换，也要补跑。
        // 不能只依赖 decideNetworkSwitch（它会判定 NONE），否则一直停在「应用中」。
        val pending = pendingApplyAttempt
        // 离线收尾可能晚于下一次保存：不能把旧候选当成最新待应用版本，
        // 也不能让旧请求把新请求的「应用中」改成「等待网络」。
        // 用最新 revision 重新取一次候选，再按它是否需要重建 TUN 决定路径。
        if (pending != null && pending.revision != ApplyCoordinator.currentRevision()) {
            val latest = configAttempt()
            pendingApplyAttempt = latest
            if (picked != null && !rebuilding) {
                mainHandler.removeCallbacks(rebuildRunnable)
                mainHandler.post { reloadConfig() }
                return@synchronized
            }
        } else if (pending != null && picked != null && !rebuilding) {
            if (tun == null || activeTunnel != tunnelSpec(pending.config, module = pending.module)) {
                pendingApplyAttempt = pending
                mainHandler.removeCallbacks(rebuildRunnable)
                rebuildTunnel(pending)
            } else {
                // 第二次保存只改 DNS/规则：不需要为它白拆一次 TUN。
                pendingApplyAttempt = null
                mainHandler.post { reloadConfig() }
            }
            return@synchronized
        }
        when (decideNetworkSwitch(
            pickedIsNull = picked == null,
            pickedIsCurrent = picked == current,
            currentUsable = isNetworkUsable(current),
            queuedTargetConfirmed = consumeQueued && picked == targetNetwork,
        )) {
            NetSwitchDecision.NONE -> {
                // 无变化或抖动已还原：撤销待确认的切换。
                mainHandler.removeCallbacks(confirmSwitchRunnable)
                if (picked == null && targetNetwork != null) {
                    // 已排队的重建指向一张已经消失的网络：撤销它，别去拆还能用的旧隧道。
                    // 等网络恢复（onAvailable）后再重新评估。
                    targetNetwork = null
                    pendingNetworkRebuild = false
                    mainHandler.removeCallbacks(rebuildRunnable)
                }
            }
            NetSwitchDecision.REBUILD_NOW -> {
                // 当前网络真正丢失：立即切换，不等确认窗口。
                // 只登记目标网络，真正提交发生在 TUN 重建成功时。
                mainHandler.removeCallbacks(confirmSwitchRunnable)
                if (picked != null) requestNetworkRebuild(picked)
            }
            NetSwitchDecision.CONFIRM_LATER -> {
                // 当前仍可用但出现"更优"网络：可能是验证位抖动，稳定一个窗口后再切。
                mainHandler.removeCallbacks(confirmSwitchRunnable)
                confirmSwitchGen = vpnGen
                mainHandler.postDelayed(confirmSwitchRunnable, NETWORK_SWITCH_CONFIRM_MS)
            }
        }
    }

    /** 确认窗口到期复核：仍然翻转才真正切换，抖动还原则什么都不做。 */
    private fun confirmNetworkSwitch(gen: Int): Unit = synchronized(lifecycleLock) {
        if (owner !== this || !running || stopping || gen != vpnGen) return@synchronized
        val picked = pickUnderlyingNetwork() ?: return@synchronized
        if (picked != currentNetwork) requestNetworkRebuild(picked)
    }

    /** 仅在 lifecycleLock 内调用。同一已排队目标不延后已有的重建。 */
    private fun requestNetworkRebuild(picked: Network) {
        if (targetNetwork != picked) {
            // 目标网络变了就是一次新的重建请求：不能沿用上一张网络失败后的
            // rebuildRetried，否则新网络首次失败会被直接判死并停 VPN。
            rebuildRetried = false
            rebuildRetryTarget = null
        }
        if (targetNetwork == picked && mainHandler.hasCallbacks(rebuildRunnable)) return
        // 旧网络上的 QUIC 假活结论随链路切换作废。
        if (NativeCore.available) runCatching { NativeCore.nativeClearQuicBlackhole() }
        targetNetwork = picked
        scheduleRebuild()
    }

    /** 候选配置生成时随配置携带的 DNS 采样；没有跟随系统 DNS 时返回 null。 */
    private fun dnsSampleOfConfig(json: String?): DnsConfigSample? = runCatching {
        val root = org.json.JSONObject(json ?: return null)
        val signature = root.optString("_dns_signature", "").takeIf { it.isNotBlank() }
            ?: return null
        DnsConfigSample(
            signature = signature,
            networkKey = root.optString("_dns_sample_network", signature.substringBefore('|')),
            seq = root.optLong("_dns_sample_seq", 0L),
        )
    }.getOrNull()

    /**
     * 提交成功后只记录“随这份配置一起生成”的采样，不能再读一次系统 DNS：
     * 生成时读到 A、提交时系统已切到 B 时，内核实际用 A，服务不能把 B 记为已应用。
     * 旧网络的观察值即使更晚返回，也不能触发新配置反复重载。
     */
    private fun recordDnsApplied(json: String?) {
        val applied = dnsSampleOfConfig(json)
        lastAppliedDnsSignature = applied?.signature
        if (applied == null) return
        if (!shouldReloadForDnsObservation(applied, lastObservedDns)) return
        mainHandler.post {
            if (running && !stopping &&
                shouldReloadForDnsObservation(applied, lastObservedDns)
            ) {
                reloadConfig()
            }
        }
    }

    private fun isNetworkUsable(network: Network?): Boolean {
        if (network == null) return false
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun scheduleRebuild() {
        if (rebuilding) {
            // 重建期间又切网：记一笔，等本次重建结束后再评估，避免连续重建互相打断。
            pendingNetworkRebuild = true
            return
        }
        mainHandler.removeCallbacks(rebuildRunnable)
        mainHandler.postDelayed(rebuildRunnable, 500)
    }

    private fun rejectInvalidConfig(gen: Int, revision: Long): Boolean {
        App.container.logs.poll()
        return reportApplyFailure(gen, revision, "新配置校验失败，仍在使用上一版配置")
    }

    /** Wi-Fi/蜂窝切换后重建 TUN，避免旧会话被内核挂死。 */
    private fun rebuildTunnel(prepared: ConfigAttempt? = null) {
        val (gen, attempt, requestedNetwork) = synchronized(lifecycleLock) {
            if (owner !== this || stopping || !running || rebuilding) return
            if (reloading) {
                rebuildAfterReload = true
                return
            }
            rebuilding = true
            Triple(vpnGen, prepared ?: configAttempt(), targetNetwork)
        }
        Thread {
            var success = false
            var restoredPrevious = false
            var configRejected = false
            var abortMessage: String? = null
            /** 排队的目标网络已经消失且当前没有任何可用网络：保留旧隧道，等网络恢复再重建。 */
            var noNetworkAbort = false
            var target = requestedNetwork
            // 拆除前冻结上一版已生效快照。候选 TUN 或内核启动失败后必须能回到它，
            // 不能被“重试候选→连续失败→停止 VPN”吞掉一条本来可用的连接。
            var previousJson: String? = null
            var previousProfile: String? = null
            var previousSpec: TunnelSpec? = null
            var establishNetworkUsed: Network? = null
            try {
                synchronized(nativeLock) {
                    if (!isCurrent(gen) || !running) return@synchronized
                    previousJson = lastGoodJson
                    previousProfile = lastGoodProfile
                    previousSpec = lastGoodTunnelSpec
                    val cfg = attempt.config
                    // 现有 TUN 是否真的健康：只有健康隧道才允许被迟到的切网
                    // 请求撤销；故障恢复中的隧道必须保留重建/重试资格。
                    val currentTunHealthy = tun != null &&
                        activeTunnel != null &&
                        (!NativeCore.available ||
                            !runCatching { NativeCore.nativeStackFailed() }.getOrDefault(false))
                    // 配置里的「跟随系统 DNS」必须来自本次确定的目标底层网络；
                    // 先构建再复核网络会把旧网络的 DNS 写进新隧道。
                    // 目标网络复核见下，候选配置在 target 确定后再生成。
                    // 拆旧隧道前重新读取系统当前选择：排队 500ms 里网络可能
                    // 已经切回 A。若当前网络仍是 A 且可用，这次只是迟到的
                    // B 重建请求，直接撤销，不能把 A 的正常隧道拆去连 B。
                    if (prepared == null) {
                        val livePick = pickUnderlyingNetwork()
                        // 只有「现有 TUN 确认健康 + 确实排队过别的目标网络」才是
                        // 可撤销的迟到切网。第一次 establish 失败后 tun 已是 null，
                        // 这时同一 Wi-Fi 的重试不能被「目标==当前」误撤销，否则
                        // 恢复任务会自己吃掉唯一的重试预算。
                        if (requestedNetwork != null && currentTunHealthy && livePick != null &&
                            livePick == currentNetwork && isNetworkUsable(currentNetwork)
                        ) {
                            noNetworkAbort = true
                            // 只撤销本次迟到的目标；回调期间刚登记的新网络必须保留。
                            if (targetNetwork == requestedNetwork) {
                                targetNetwork = null
                            } else {
                                pendingNetworkRebuild = true
                            }
                            return@synchronized
                        }
                        if (livePick != null && livePick != target) {
                            target = livePick
                            targetNetwork = livePick
                        }
                    }
                    // 拆旧隧道前再核对一次目标网络：500ms 排队窗口里 Wi-Fi 可能已经掉线。
                    // 目标失效就改用当前可用网络；一个都没有则放弃本次重建，
                    // 绝不能先拆掉还能用的旧隧道。
                    if (!isNetworkUsable(target)) {
                        val repicked = pickUnderlyingNetwork()
                        if (repicked == null) {
                            noNetworkAbort = true
                            return@synchronized
                        }
                        target = repicked
                        targetNetwork = repicked
                    }
                    // 纯切网任务：重新选中的就是当前仍在用的网络（例如 Wi-Fi 消失后
                    // 回到蜂窝），说明没有切换必要，直接取消，别白拆一次正常隧道。
                    // MTU/路由范围变化（prepared != null）仍按需重建。
                    if (prepared == null && requestedNetwork != null && currentTunHealthy &&
                        target == currentNetwork && isNetworkUsable(currentNetwork)
                    ) {
                        noNetworkAbort = true
                        return@synchronized
                    }
                    var buildCfg = cfg
                    var buildProfile = attempt.profileName
                    var recoveryFallback = false
                    var recoverySpec: TunnelSpec? = null
                    var candidate: String? = null
                    var frozenJson: String? = null
                    fun prepare(c: AppConfig, profile: String): Boolean {
                        val raw = runCatching {
                            ConfigStore.buildNative(this, c, profile, target, attempt.module)
                        }.getOrNull() ?: return false
                        val frozen = ConfigStore.freezeRollbackRules(this, raw) ?: return false
                        if (!NativeCore.nativeValidateConfig(frozen)) return false
                        candidate = raw
                        frozenJson = frozen
                        return true
                    }
                    if (!prepare(cfg, attempt.profileName)) {
                        // 切网恢复不是「应用用户新设置」：最新保存的配置坏了，
                        // 不能拿它反复重试到把 VPN 停掉。优先复用上次实际成功
                        // 的冻结 JSON 与 TUN 规格，只按新网络刷新跟随系统的 DNS；
                        // 不再从当前全局规则/模块版本重新生成配置。
                        if (prepared == null) {
                            val prevJson = lastGoodJson?.let {
                                ConfigStore.refreshFollowedDns(this, it, target)
                            }
                            if (prevJson != null) {
                                if (NativeCore.nativeValidateConfig(prevJson)) {
                                    val old = JSONObject(prevJson)
                                    buildProfile = lastGoodProfile ?: buildProfile
                                    // MTU/IPv6/mode 与旧 JSON 对齐，TUN 规格则直接用
                                    // 上次成功提交时的 TunnelSpec，避免全局 scope 变化
                                    // 把恢复后的路由范围改掉。
                                    buildCfg = buildCfg.copy(
                                        mode = old.optString("mode", buildCfg.mode),
                                        mtu = old.optInt("mtu", buildCfg.mtu)
                                            .coerceIn(1280, 9000),
                                        ipv6 = old.optBoolean("ipv6", buildCfg.ipv6 ?: true),
                                    )
                                    candidate = prevJson
                                    frozenJson = prevJson
                                    recoveryFallback = true
                                    recoverySpec = lastGoodTunnelSpec
                                } else {
                                    configRejected = true
                                    return@synchronized
                                }
                            } else {
                                val prevCfg = lastGoodConfig
                                val prevProfile = lastGoodProfile ?: attempt.profileName
                                if (prevCfg != null && prepare(prevCfg, prevProfile)) {
                                    buildCfg = prevCfg
                                    buildProfile = prevProfile
                                    recoveryFallback = true
                                    recoverySpec = lastGoodTunnelSpec
                                } else {
                                    configRejected = true
                                    return@synchronized
                                }
                            }
                        } else {
                            configRejected = true
                            return@synchronized
                        }
                    }
                    val frozen = frozenJson ?: run {
                        configRejected = true
                        return@synchronized
                    }
                    if (!isCurrent(gen) || !running) return@synchronized
                    try {
                        // 切网不是用户主动断开：保留已到点/休眠中的 Cron 补跑记录，
                        // 新内核启动后由 cron 线程按会话接管。
                        stopNativeIfOwned(transient = true)
                    } catch (_: Throwable) {
                    }
                    try {
                        tun?.close()
                    } catch (_: Exception) {
                    }
                    tun = null
                    App.container.stats.resetSession()
                    Thread.sleep(120)
                    if (!isCurrent(gen) || !running) return@synchronized
                    val buildAttempt =
                        ConfigAttempt(attempt.revision, buildProfile, buildCfg, attempt.module)
                    // 记账必须用最终交给 establishTun 的网络。复核阶段可能把目标
                    // 从 B 改成 C；若仍按入队时的 B 记账，C 首次失败就会消耗 B 的预算。
                    val establishNetwork = target ?: currentNetwork
                    establishNetworkUsed = establishNetwork
                    val applied = establishTun(buildAttempt, establishNetwork, recoverySpec)
                    if (applied == null) {
                        // 旧 TUN 已在上面拆掉。这里不能直接 return：跳过后面的
                        // restorePreviousTunnel 会留下 running=true 但没有 TUN 的半死态，
                        // 界面显示已连接、实际流量无人接管，只能靠用户手动重连。
                        android.util.Log.i("NamuVpn", "候选 TUN 建立失败，转入上一版恢复")
                    } else {
                        val pfd = applied.pfd
                        var transferred = false
                        try {
                            val fallback =
                                applied.spec.mtu != tunnelSpec(buildCfg, module = attempt.module).mtu
                            val rebuiltJson = if (fallback) {
                                JSONObject(candidate ?: frozen).put("mtu", applied.spec.mtu).toString()
                            } else candidate ?: frozen
                            // 只更新已冻结的 JSON，回退 MTU 时不再写入规则快照。
                            val rollbackJson = if (fallback) {
                                JSONObject(frozen).put("mtu", applied.spec.mtu).toString()
                            } else frozen
                            val ok = isCurrent(gen) && running && startNative(pfd, rollbackJson)
                            // TUN 所有权与代际核对同处一个临界区。
                            if (ok) {
                            publishIfLive(gen) {
                                tun = pfd
                                transferred = true
                                success = true
                                activeTunnel = applied.spec
                                ConfigStore.commitRollback(
                                    this,
                                    rollbackJson,
                                    buildProfile,
                                    applied.spec,
                                )
                                lastGoodJson = rollbackJson
                                lastGoodConfig = buildCfg
                                lastGoodProfile = buildProfile
                                lastGoodTunnelSpec = applied.spec
                                currentNetwork = applied.network
                                recordDnsApplied(rollbackJson)
                                if (pendingApplyAttempt?.revision == attempt.revision) {
                                    pendingApplyAttempt = null
                                } else if (pendingApplyAttempt != null &&
                                    pendingApplyAttempt!!.revision < attempt.revision
                                ) {
                                    // 旧离线待应用版本已被这次更新的成功提交覆盖。
                                    pendingApplyAttempt = null
                                }
                                scheduleNetworkScript(applied.network)
                                if (targetNetwork != null && targetNetwork != applied.network) {
                                    pendingNetworkRebuild = true
                                } else {
                                    targetNetwork = null
                                }
                                ApplyCoordinator.onServiceResult(
                                    attempt.revision,
                                    !recoveryFallback,
                                    if (recoveryFallback) {
                                        "新配置启动失败，已用上一版配置恢复连接"
                                    } else {
                                        "隧道重建成功"
                                    },
                                    rebuiltJson,
                                    appliedSnapshot = true,
                                )
                                UidTablePublisher.setServiceDemand(needsUidMap(buildCfg))
                            }
                            }
                        } finally {
                            if (!transferred) {
                                runCatching { stopNativeIfOwned(transient = true) }
                                runCatching { pfd.close() }
                            }
                        }
                    }
                    // 候选建 TUN 或内核启动失败：旧隧道已被拆掉，先恢复上一版
                    // 已生效快照，而不是连续重试候选直到把整个 VPN 停掉。
                    if (!success && !configRejected && !noNetworkAbort &&
                        running && isCurrent(gen)
                    ) {
                        val restored = restorePreviousTunnel(
                            gen,
                            attempt.revision,
                            previousJson,
                            previousProfile ?: attempt.profileName,
                            previousSpec,
                            establishNetworkUsed ?: currentNetwork,
                        )
                        if (restored != null) {
                            restoredPrevious = true
                            rebuildRetried = false
                            rebuildRetryTarget = null
                            ApplyCoordinator.onServiceResult(
                                attempt.revision,
                                false,
                                "新配置启动失败，已恢复上一版连接",
                                restored,
                                appliedSnapshot = true,
                            )
                            runtime.markConnected(0L)
                            App.container.refreshRuntime()
                            startStackWatch()
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            val rejectedMessage = abortMessage
            if (rejectedMessage != null) {
                val accepted = reportApplyFailure(gen, attempt.revision, rejectedMessage)
                if (!accepted) {
                    // 结果属于过期版本：新配置请求已经排队，不能因旧失败停机。
                    synchronized(lifecycleLock) { pendingReload = true }
                    schedulePendingReload(gen)
                } else if (tun == null) {
                    stopVpn()
                }
            } else if (configRejected) {
                val accepted = rejectInvalidConfig(gen, attempt.revision)
                if (!accepted) {
                    synchronized(lifecycleLock) { pendingReload = true }
                    schedulePendingReload(gen)
                } else if (tun == null && isCurrent(gen)) {
                    // 拆掉旧 TUN 后才发现配置不可用：没有任何可用 TUN 时不能保持
                    // running=true 的「已连接」外观，走停止流程。
                    stopVpn()
                }
            } else if (success) {
                if (!publishIfLive(gen) {
                        rebuildRetried = false
                        rebuildRetryTarget = null
                        runtime.markConnected(0L)
                        App.container.refreshRuntime()
                        startStackWatch()
                    }
                ) {
                    // 重建成功但期间已经停止：只保留内核状态，不再发布「已连接」。
                    android.util.Log.i("NamuVpn", "重建完成前已停止，跳过状态发布")
                }
            } else if (!restoredPrevious && !noNetworkAbort && running && isCurrent(gen)) {
                val newerConfigPending = attempt.revision != ApplyCoordinator.currentRevision()
                if (newerConfigPending) {
                    // 旧重建失败时已经有更新版本：优先让新配置跑，不能拿旧失败
                    // 去停机，更不能清掉刚排队的 pendingReload。
                    synchronized(lifecycleLock) { pendingReload = true }
                    schedulePendingReload(gen)
                } else if (!rebuildRetried || rebuildRetryTarget != establishNetworkUsed) {
                    // 自动重试一次：切网瞬间 establish 偶发失败，第二次通常即成。
                    // 重试预算绑定最终交给 establishTun 的网络，换网必须重新拥有一次机会。
                    rebuildRetried = true
                    rebuildRetryTarget = establishNetworkUsed
                    mainHandler.removeCallbacks(rebuildRunnable)
                    mainHandler.postDelayed(rebuildRunnable, REBUILD_RETRY_DELAY_MS)
                } else {
                    // 同一目标网络连续两次失败：干净停止。旧逻辑留 running=true/tun=null
                    // 的半死态，界面显示失败但服务自认在跑，后续重载/切网全部静默失效。
                    if (reportApplyFailure(gen, attempt.revision, "网络已切换，但隧道重建连续失败，已自动停止，请重新连接")) {
                        stopVpn()
                    }
                }
            }
            synchronized(lifecycleLock) {
                // 代际不符 = 这条线程属于已经停止的会话：它只许放弃自己的收尾，
                // 不能把新会话的 rebuilding 清掉、也不能把 pendingNetworkRebuild
                // 或 retry 意图写进新会话。stopVpn 已在同一把锁里清过这些字段。
                if (gen != vpnGen) {
                    android.util.Log.i("NamuVpn", "重建线程收尾时代际已推进，跳过状态写回")
                } else {
                    rebuilding = false
                    val rejected = configRejected || rejectedMessage != null
                    if (noNetworkAbort) {
                        // 没有可用网络：旧隧道仍在，等 onAvailable 重新评估。
                        // 但重建期间回调可能已经登记了新的网络事件；收尾只能
                        // 撤销本次持有的目标，不能把刚收到的事件一起清掉。
                        val queuedTarget = targetNetwork
                        val newerNetworkQueued = pendingNetworkRebuild ||
                            (queuedTarget != null && queuedTarget != requestedNetwork)
                        // 若本次是用户保存的 MTU/接管范围变更，必须保留待应用版本，
                        // 否则 ApplyCoordinator 会一直停在「应用中」而没人补跑。
                        if (prepared != null) {
                            val latest = configAttempt()
                            pendingApplyAttempt = latest
                            if (latest.revision == attempt.revision) {
                                ApplyCoordinator.onWaitingForNetwork(attempt.revision)
                            } else {
                                // 重建期间又保存了一次：收尾必须接续最新请求，
                                // 不能让旧版本覆盖 pending 并把界面改回等待网络。
                                pendingReload = true
                            }
                            // 网络可能在重建这段时间里已经恢复：主动复核一次，
                            // 不能只等下一次 onAvailable（它可能已经错过了）。
                            if (!newerNetworkQueued) mainHandler.post { evaluateNetworks() }
                        }
                        if (newerNetworkQueued) {
                            // 新目标/待重建标记属于回调刚收到的事件，保留并立即重评。
                            pendingNetworkRebuild = false
                            if (isCurrent(gen) && running) {
                                mainHandler.post { evaluateNetworks(consumeQueued = true) }
                            }
                        } else {
                            targetNetwork = null
                            pendingNetworkRebuild = false
                        }
                    } else if (rejected && targetNetwork == requestedNetwork) {
                        targetNetwork = null
                    }
                    if (success || rejected || pendingReload) schedulePendingReload(gen)
                    if (pendingNetworkRebuild) {
                        pendingNetworkRebuild = false
                        if (isCurrent(gen) && running) mainHandler.post { evaluateNetworks(consumeQueued = true) }
                    }
                }
            }
        }.start()
    }

    private fun stopVpn() {
        // 任何一次停止（手动、系统撤销、重建失败）都让「停止前发出」的自动启动请求作废，
        // 并取消还在排队的自动连接，避免刚断开就自己连回去。
        lastStopAt = android.os.SystemClock.elapsedRealtime()
        AutoConnect.cancelPending()
        val stopGen = synchronized(lifecycleLock) {
            if (stopping) return
            if (owner !== this && !running && !starting) {
                stopSelf()
                return
            }
            val gen = ++vpnGen
            stopping = true
            running = false
            starting = false
            pendingReload = false
            // 会话代际已推进：上一轮的切网/重建意图全部作废。只清零不校验代际
            // 仍有竞态——已经在跑的旧线程收尾时会把这些字段写回新会话
            // （rebuildRetried=true 会让重启后的首次重建失败直接停止）。
            targetNetwork = null
            pendingNetworkRebuild = false
            rebuilding = false
            rebuildRetried = false
            rebuildRetryTarget = null
            pendingApplyAttempt = null
            lastScriptedNetwork = null
            lastObservedDns = null
            lastAppliedDnsSignature = null
            rebuildAfterReload = false
            confirmSwitchGen = -1
            stopNetworkMonitor()
            stopNotifUpdates()
            stopStackWatch()
            // 停止后不再有 VPN 实际绑定的底层网络；清掉记录，状态页回退到
            // 系统当前网络，避免下次看 Wi-Fi/移动数据时显示上一个会话的旧网络。
            NetworkStatus.recordUnderlying(null)
            mainHandler.removeCallbacks(rebuildRunnable)
            if (owner === this) {
                UidTablePublisher.setVpnRunning(false)
                UidTablePublisher.setServiceDemand(false)
                runtime.markStopping()
            }
            gen
        }
        Thread {
            val oldTun = synchronized(nativeLock) {
                runCatching { stopNativeIfOwned() }
                tun.also { tun = null }
            }
            runCatching { oldTun?.close() }
            synchronized(privateDnsLock) {
                if (privateDnsOwner === this) {
                    runCatching { PrivateDnsController.restoreWithRetry(this) }
                    privateDnsOwner = null
                }
            }
            mainHandler.post {
                synchronized(lifecycleLock) {
                    if (owner !== this || vpnGen != stopGen) return@synchronized
                    activeTunnel = null
                    alive = false
                    stopping = false
                    owner = null
                    ApplyCoordinator.onServiceStopped()
                    runtime.markStopped()
                    App.container.refreshRuntime()
                    ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }.start()
    }

    override fun onRevoke() {
        // 默认 onRevoke 会立即 stopSelf。由同一个停止流程关闭 TUN 和服务。
        stopVpn()
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(packageReload)
        stopStackWatch()
        packageReceiver?.let {
            runCatching { unregisterReceiver(it) }
            packageReceiver = null
        }
        if (!stopping) stopVpn()
        super.onDestroy()
    }
}
