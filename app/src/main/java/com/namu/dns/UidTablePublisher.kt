package com.namu.dns

import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import org.json.JSONArray

/**
 * 把「五元组 → 归属 UID」表按需下发给内核。
 *
 * 为什么是轮询而不是事件驱动：Android 没有给 VpnService 提供「新连接出现」的
 * 回调，socket 表也只能主动去读。但轮询不是无条件启动——
 * - 只有**编译后的规则真的需要 UID** 才启动（由内核 [NativeCore.nativeUidRulesNeeded]
 *   报告，覆盖模块规则与 AND/NOT 嵌套条件；壳层不再用「本地规则里有没有 App 规则」猜）；
 * - 连接页打开时临时加一份 UI 需求，关闭即释放；
 * - VPN 未运行时一律不跑，避免纯 DNS 场景息屏后仍周期 su。
 *
 * 两条采集路径并行：
 * - 有 root：读 `/proc/net/{tcp,tcp6,udp,udp6}` 整表，按协议分开下发；
 * - 无 root：内核把「查不到归属的新连接」排进待解析清单，这里逐条调用
 *   `ConnectivityManager.getConnectionOwnerUid()`，结果作为**覆盖层**下发。
 *   覆盖层与整表分开，root 轮询整表替换时不会把它冲掉。
 *
 * 耗电控制：
 * - service/UI 引用计数，最后一个消费者离开就退出线程；
 * - 一次 su 调用读四张表，避免每轮四次 fork/exec；
 * - 连续失败时退避到 10 秒一次，无 root 的设备不会每 2 秒白跑一次 su；
 * - 每次下发都带内核会话号：内核停止/重启后号变了，旧线程迟到的表会被拒收（-2）。
 */
internal object UidTablePublisher {
    private const val TAG = "NamuUid"
    private const val INTERVAL_MS = 2000L
    private const val BACKOFF_MS = 10000L
    /** 待查询队列的轮询节拍：内核新流只等 200–260ms，慢于此就白等。 */
    private const val PENDING_TICK_MS = 200L
    /** 只有连接页在看归属、内核并不等待 UID 时，退到 1s 一次，省掉息屏空转。 */
    private const val IDLE_TICK_MS = 1000L
    /** 整表线程的检查节拍；真正的阻塞在 su 自己的超时里。 */
    private const val FULL_TICK_MS = 200L
    /** 覆盖层条目有效期：连接结束/端口复用后旧归属必须自己消失，宁可短暂未知。 */
    private const val OVERLAY_TTL_MS = 120_000L
    private const val OVERLAY_CAP = 256

    @Volatile private var thread: Thread? = null
    /** 整表读取独立线程：su 最长 3 秒，不能把 200ms 的快车道一起卡住。 */
    @Volatile private var fullThread: Thread? = null
    @Volatile private var running = false
    @Volatile private var generation = 0
    @Volatile private var vpnRunning = false
    @Volatile private var serviceNeeded = false
    @Volatile private var uiNeeded = false
    @Volatile private var appContext: Context? = null

    /** 最近一次成功下发的条目数；0 表示空表，-1 表示从未成功。 */
    @Volatile var lastCount: Int = -1
        private set

    /** 最近一次失败原因，供界面提示「为什么按 App 分流没生效」。 */
    @Volatile var lastError: String? = null
        private set

    /** 最近一次按连接反查（getConnectionOwnerUid）成功解析的条数，供诊断区分来源。 */
    @Volatile var lastOverlayCount: Int = 0
        private set

    /** 上一轮真正下发的覆盖层 JSON：内容没变就不重复跨 JNI。 */
    @Volatile private var lastOverlayJson: String? = null
    /** 上一轮内核待查询队列长度：大于 0 时保持 200ms 快车道。 */
    @Volatile private var lastPendingSeen = 0
    /** 整表下发被内核以 -2 拒收：本轮会话已换代，需要换线程重新取会话号。 */
    @Volatile private var staleSession = false

    /** 应用上下文：无 root 时要用它拿 ConnectivityManager 反查归属。 */
    fun configure(context: Context) {
        appContext = context.applicationContext
    }

    fun setVpnRunning(value: Boolean) = synchronized(this) {
        // 新一轮会话开始时重探一次 root：用户可能刚授权。
        if (value && !vpnRunning) UidResolver.resetRootProbe()
        vpnRunning = value
        if (!value) pushDemand(false)
        else pushDemand(serviceNeeded || uiNeeded)
        reconcileLocked()
    }

    /** 配置侧是否有真实消费者（内核编译结果需要 UID / 按 App MITM / 金融保护）。 */
    fun setServiceDemand(value: Boolean) = synchronized(this) {
        serviceNeeded = value
        pushDemand(value || uiNeeded)
        reconcileLocked()
    }

    /**
     * 把「当前是否真的需要归属」告诉内核：内核据此决定要不要为新流排队反查。
     * 只在 VPN 运行时生效，停止后清零，避免下一个会话凭旧标志空排队。
     */
    private fun pushDemand(@Suppress("UNUSED_PARAMETER") needed: Boolean) {
        if (!NativeCore.available) return
        // 选路需求与页面展示需求分开下发：打开连接页只增加异步补填，
        // 不让内核把「归属未知」当成必须等待首包的理由。
        runCatching {
            NativeCore.nativeSetUidDemand(serviceNeeded && vpnRunning)
            NativeCore.nativeSetUidUiDemand(uiNeeded && vpnRunning)
        }.onFailure { Log.w(TAG, "nativeSetUidDemand 失败", it) }
    }

    /** 连接页是否正在展示归属；对话框关闭必须释放。 */
    /**
     * 内核重建（切网/热重载）会换会话号：旧线程手里的号已失效。
     * 必须主动换一条线程重新读取会话，否则旧线程整表下发收到 -2 后退出，
     * 新流程再也没人查询，按 App 规则会一直「归属未知」。
     */
    fun restartSession() = synchronized(this) {
        if (!vpnRunning || (!serviceNeeded && !uiNeeded)) return
        running = false
        generation++
        thread?.interrupt()
        fullThread?.interrupt()
        thread = null
        fullThread = null
        startLocked()
    }

    fun setUiDemand(value: Boolean) = synchronized(this) {
        uiNeeded = value
        pushDemand(serviceNeeded || value)
        reconcileLocked()
    }

    private fun reconcileLocked() {
        if (vpnRunning && (serviceNeeded || uiNeeded)) startLocked() else stopLocked()
    }

    private fun startLocked() {
        if (running) return
        running = true
        staleSession = false
        lastOverlayJson = null
        lastPendingSeen = 0
        pushDemand(serviceNeeded || uiNeeded)
        val token = ++generation
        val fast = Thread({ fastLoop(token) }, "namu-uid-fast")
        fast.isDaemon = true
        val full = Thread({ fullLoop(token) }, "namu-uid-full")
        full.isDaemon = true
        thread = fast
        fullThread = full
        fast.start()
        full.start()
    }

    /**
     * 快车道：只处理内核排队的新连接，查到就立刻回传，不等整表 su。
     * 整表读取放在 [fullLoop]，两条线程各有自己的失败计数与退避。
     */
    private fun fastLoop(token: Int) {
        // 覆盖层：key → (uid, 采集时间)。只把本轮新增/更新的条目下发给内核，
        // 整表纠正过的旧归属不会再被下一次全量推送写回来。
        val overlay = LinkedHashMap<String, Pair<Int, Long>>()
        val dirty = LinkedHashSet<String>()
        val session = uidSession()
        while (running && generation == token) {
            try {
                // 快车道：内核把「查不到归属的新流」排进队列，这里逐条反查。
                // 无 root 时这是唯一的归属来源，必须一直跑，不能因为 su 不可用就退出。
                // 每查完一小批就立刻回传，后面的慢查询不再拖住前面已成功的结果。
                val resolved = resolvePending(overlay, dirty, session) {
                    pushOverlay(overlay, dirty, session, token)
                    currentGeneration(token)
                }
                if (resolved > 0) {
                    lastError = null
                }
                // 过期淘汰每轮都做：不能等下一次查询成功才顺带清理，
                // 否则旧归属会一直压住新表。
                pruneOverlay(overlay)
                // 覆盖层只有内容变化才下发：空队列时不再每 200ms 跨一次 JNI。
                pushOverlay(overlay, dirty, session, token)
            } catch (t: Throwable) {
                // 这里任何异常都不能让线程死掉：一旦死掉，按 App 分流会静默失效。
                lastError = t.message
                Log.w(TAG, "UID 快车道异常", t)
            }
            // 内核确实在等 UID（有 UID 规则/按 App MITM）时保持 200ms；
            // 只有连接页在看归属时退到 1s，避免息屏后台固定 5Hz 空转。
            val tick = if (serviceNeeded || lastPendingSeen > 0) PENDING_TICK_MS else IDLE_TICK_MS
            try {
                Thread.sleep(tick)
            } catch (_: InterruptedException) {
                break
            }
        }
        requestRestartIfStale(token)
    }

    /**
     * 慢车道：按间隔读整表（root）。超时和退避只影响这里，
     * 快车道在此期间仍能按连接反查，不会被 3 秒的 su 卡住。
     */
    private fun fullLoop(token: Int) {
        var failures = 0
        var pushedEmpty = false
        var lastFullAt = 0L
        var fullEvery = INTERVAL_MS
        val session = uidSession()
        while (running && generation == token) {
            try {
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - lastFullAt >= fullEvery) {
                    lastFullAt = now
                    val entries = UidResolver.readAll()
                    if (entries == null) {
                        failures++
                        lastError = if (UidResolver.suUnavailable) {
                            "无 Root：按新连接反查归属（系统接口）"
                        } else {
                            "读取系统 socket 归属表失败"
                        }
                        if (failures >= 3) fullEvery = BACKOFF_MS
                        if (failures >= 3 && !pushedEmpty) {
                            pushFull("[]", session, token)
                            pushedEmpty = true
                            lastCount = 0
                        }
                    } else {
                        failures = 0
                        pushedEmpty = false
                        lastError = null
                        fullEvery = INTERVAL_MS
                        val json = UidResolver.toJson(entries)
                        if (pushFull(json, session, token)) lastCount = entries.size
                    }
                }
            } catch (t: Throwable) {
                lastError = t.message
                failures++
                if (failures >= 3) fullEvery = BACKOFF_MS
                Log.w(TAG, "UID 整表读取异常", t)
            }
            // 只等一个短节拍，保证 2s 到期能及时执行；阻塞发生在 su 自己身上。
            try {
                Thread.sleep(FULL_TICK_MS)
            } catch (_: InterruptedException) {
                break
            }
        }
        requestRestartIfStale(token)
    }

    private fun uidSession(): Long = if (NativeCore.available) {
        runCatching { NativeCore.nativeUidSession() }.getOrDefault(0L)
    } else {
        0L
    }

    /**
     * 任一线程收到 -2 都说明内核会话已换代：只允许当前代次的那一条线程
     * 发起重启，另一条线程的退出不会把刚起来的新线程再拆一次。
     */
    private fun requestRestartIfStale(token: Int) = synchronized(this) {
        if (!staleSession || generation != token || !vpnRunning || (!serviceNeeded && !uiNeeded)) {
            return
        }
        staleSession = false
        running = false
        generation++
        thread?.interrupt()
        fullThread?.interrupt()
        thread = null
        fullThread = null
        startLocked()
    }

    private fun stopLocked() {
        if (!running) return
        running = false
        generation++
        thread?.interrupt()
        fullThread?.interrupt()
        thread = null
        fullThread = null
        lastCount = -1
        lastOverlayCount = 0
        lastOverlayJson = null
        lastPendingSeen = 0
        lastError = null
    }

    /**
     * 取走内核记录的「查不到归属」的新连接，逐条反查。
     * 每条连接只查一次：查不到就保持未知，不做周期重试（避免给系统服务打高频 binder）。
     */
    private fun resolvePending(
        overlay: LinkedHashMap<String, Pair<Int, Long>>,
        dirty: MutableSet<String>,
        session: Long,
        flush: () -> Boolean,
    ): Int {
        val cm = appContext?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return 0
        if (!NativeCore.available) return 0
        // 带上会话号：内核换代后旧线程只能拿到空队列，不能把新会话的查询取走。
        val raw = runCatching { NativeCore.nativeUidPendingFlows(session) }.getOrNull() ?: return 0
        if (raw.isBlank() || raw == "[]") {
            lastPendingSeen = 0
            return 0
        }
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return 0
        lastPendingSeen = arr.length()
        var resolved = 0
        var sinceFlush = 0
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val proto = o.optString("proto", "tcp")
            val lip = o.optString("lip", "")
            val lp = o.optInt("lp", 0)
            val rip = o.optString("rip", "")
            val rp = o.optInt("rp", 0)
            if (lip.isEmpty() || rip.isEmpty() || lp <= 0 || rp <= 0) continue
            val uid = UidResolver.ownerUid(cm, proto, lip, lp, rip, rp) ?: continue
            val key = "$proto|$lip|$lp|$rip|$rp"
            overlay[key] = uid to System.currentTimeMillis()
            dirty.add(key)
            resolved++
            sinceFlush++
            // 队列已由内核按「仍在等首包」排序：先回传前几条，可能就直接放行
            // 正在阻塞的连接；剩下较慢的查询继续跑，不再攒完整批。
            if (sinceFlush >= 4) {
                sinceFlush = 0
                if (!flush()) return resolved
            }
        }
        if (sinceFlush > 0) flush()
        return resolved
    }

    private fun pruneOverlay(overlay: LinkedHashMap<String, Pair<Int, Long>>) {
        val now = System.currentTimeMillis()
        val it = overlay.entries.iterator()
        while (it.hasNext()) {
            if (now - it.next().value.second > OVERLAY_TTL_MS) it.remove()
        }
        while (overlay.size > OVERLAY_CAP) {
            val first = overlay.keys.iterator()
            if (!first.hasNext()) break
            overlay.remove(first.next())
        }
    }

    private fun pushOverlay(
        overlay: LinkedHashMap<String, Pair<Int, Long>>,
        dirty: MutableSet<String>,
        session: Long,
        token: Int,
    ) {
        if (!NativeCore.available) return
        lastOverlayCount = overlay.size
        if (dirty.isEmpty()) return
        val sb = StringBuilder(dirty.size * 64 + 4)
        sb.append('[')
        var first = true
        for (key in dirty) {
            val v = overlay[key] ?: continue
            val parts = key.split('|')
            if (parts.size != 5) continue
            if (!first) sb.append(',')
            first = false
            sb.append('[')
            sb.append('"').append(parts[1]).append("\",")
            sb.append(parts[2]).append(',')
            sb.append('"').append(parts[3]).append("\",")
            sb.append(parts[4]).append(',')
            sb.append(v.first).append(',')
            sb.append('"').append(parts[0]).append("\",")
            // 第 7 列：实际采集时间。内核按它判断 TTL，并拒收整表纠正前的旧结果。
            sb.append(v.second)
            sb.append(']')
        }
        sb.append(']')
        if (first) return
        val json = sb.toString()
        runCatching { NativeCore.nativeSetUidOverlay(json, session) }
            .onSuccess { r ->
                if (r == SESSION_STALE) {
                    Log.i(TAG, "UID 覆盖层会话已换代，换线程重新采集")
                    markStaleIfCurrent(token)
                } else if (r >= 0) {
                    // 只清已提交的键：发送失败时下一轮还会重试，不会悄悄丢归属。
                    // 代次已变时旧线程不再碰共享状态，交给新线程自己的 dirty 集合。
                    if (currentGeneration(token)) dirty.clear()
                }
            }
            .onFailure { Log.w(TAG, "nativeSetUidOverlay 失败", it) }
    }

    private fun pushFull(json: String, session: Long, token: Int): Boolean {
        if (!NativeCore.available) return false
        return runCatching {
            val r = NativeCore.nativeSetUidMap(json, session)
            // -2：内核已换代。旧线程立即退出，由新一轮会话重新拉起。
            if (r == SESSION_STALE) {
                Log.i(TAG, "UID 表会话已换代，换线程重新采集")
                markStaleIfCurrent(token)
            }
            r >= 0
        }.getOrElse {
            Log.w(TAG, "nativeSetUidMap 失败", it)
            false
        }
    }

    /**
     * 代次检查必须和状态修改在同一把锁里。旧实现先在锁外看到 generation==token，
     * 进锁前新代次已经启动，进锁后仍把 running 置 false，会把新线程一起停掉。
     */
    private fun markStaleIfCurrent(token: Int) = synchronized(this) {
        if (generation != token) return
        staleSession = true
        running = false
    }

    private fun currentGeneration(token: Int): Boolean = synchronized(this) {
        generation == token
    }

    private const val SESSION_STALE = -2
}

/**
 * UID 表的配置侧需求：没有这些消费者就不要启动 su 轮询。
 *
 * 判定分两层：
 * 1. 内核编译结果（[NativeCore.nativeUidRulesNeeded]）是**权威**——它知道模块规则
 *    与 AND/NOT 里的嵌套 UID 条件，壳层解析不到这些；
 * 2. 壳层启发式只作为内核未运行时的兜底（内核没起来就无从问）。
 *    金融保护里的整包排除依赖静态 UID，但微信/支付宝这类 mixed 包的关键字排除
 *    仍要动态 client_uid，所以 MITM 开启且金融保护开启时也算真实消费者。
 */
internal fun needsUidMap(cfg: AppConfig, global: GlobalRuleStore.State = GlobalRuleStore.state): Boolean {
    val scope = global.scope
    val appRules = global.localRulesEnabled && global.localRules.any {
        it.enabled && AppUidResolver.isAppRule(it)
    }
    val perAppMitm = scope.enabled &&
        com.namu.dns.core.config.normalizeMitmAppMode(scope.appMode) != "all" &&
        scope.apps.isNotEmpty()
    val financeUid = scope.enabled && cfg.financeProtect
    val heuristic = appRules ||
        ConfigStore.profileRoutingRules(cfg).any(AppUidResolver::isAppRule) ||
        perAppMitm || financeUid
    if (heuristic) return true
    // 内核已编译出「需要 UID」时（例如模块里写了 UID 规则），必须采集。
    return runCatching { NativeCore.available && NativeCore.nativeUidRulesNeeded() }
        .getOrDefault(false)
}
