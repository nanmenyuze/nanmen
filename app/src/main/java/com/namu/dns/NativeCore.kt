package com.namu.dns

object NativeCore {
    val available: Boolean = try {
        System.loadLibrary("nanmen_core")
        true
    } catch (_: Throwable) {
        false
    }

    @JvmStatic external fun nativeStart(tunFd: Int, configJson: String): Boolean
    const val RELOAD_OK = 1
    const val RELOAD_CA_UNAVAILABLE = -1
    const val RELOAD_INVALID_CONFIG = -2
    /** TUN 协议栈已因致命读写错误退出：不是配置问题，必须重建隧道。 */
    const val RELOAD_NEEDS_REBUILD = -3
    @JvmStatic external fun nativeProbeNodes(payloadJson: String): String
    /**
     * 按内核 DNS 过滤器同一套解析口径，返回这份文本真正能装进拦截表的条数。
     * 导入 / 换源 / 日常同步都以它为准，避免 Kotlin 手工计数与 Rust 语义
     * 不一致导致的「显示成功、实际装入 0 条」。兼容 sing-box source JSON。
     */
    @JvmStatic external fun nativeCountDnsRules(text: String): Int
    /** 按内核分流编译路径预检：返回真正能装入的条数，-1 表示 native 不可用。 */
    @JvmStatic external fun nativeCountRouteRules(text: String, domainSet: Boolean): Int
    @JvmStatic external fun nativeValidateConfig(configJson: String): Boolean

    /** 只编译不执行：返回 null 表示语法通过，否则为错误文本。 */
    @JvmStatic external fun nativeValidateScript(source: String): String?

    /** 上一次启动失败的具体原因（MITM CA / 协议栈），空串表示无。 */
    @JvmStatic external fun nativeStartError(): String
    @JvmStatic external fun nativeReloadRules(configJson: String): Int
    /** 仅替换一个策略组的运行出口；不重载规则、不重建 TUN。 */
    @JvmStatic external fun nativeSelectNode(group: String, nodeId: String, revision: Long): Boolean
    /** 当前引擎实际选择；JNI 拒绝切换后壳层据此回滚界面。 */
    @JvmStatic external fun nativeSelection(group: String): String
    /** 运行期修改脚本参数（只换 $argument 注入值，不重编译脚本）。 */
    @JvmStatic external fun nativeSetScriptArguments(payloadJson: String): Boolean
    /** 手动/网络事件触发：network-changed / generic；返回 {"started":n,"queued":m}。 */
    @JvmStatic external fun nativeTriggerScripts(kind: String): String
    /**
     * 整表下发「五元组 → 归属 UID」（第 6 项为 tcp/udp）。
     * [session] 为 [nativeUidSession] 取到的会话号：内核停止/重启后号会变，
     * 旧轮询线程迟到的表会被拒收（返回 -2），不会把旧归属灌进新会话。
     */
    @JvmStatic external fun nativeSetUidMap(tableJson: String, session: Long): Int
    /** 当前 UID 会话号；轮询线程启动时取一次。 */
    @JvmStatic external fun nativeUidSession(): Long
    /** 声明当前配置是否需要归属 UID（分流 / 按 App MITM / 金融保护）。 */
    @JvmStatic external fun nativeSetUidDemand(needed: Boolean)

    /** 连接页展示归属：只做异步补填，内核不会因此等待新流首包。 */
    @JvmStatic external fun nativeSetUidUiDemand(needed: Boolean)

    /** 恢复备份覆盖 scripts/store.json 后重载共享内存。 */
    @JvmStatic external fun nativeReloadScriptStore(path: String): Boolean
    /** 编译后的规则（含模块与嵌套条件）是否真的需要 UID。 */
    @JvmStatic external fun nativeUidRulesNeeded(): Boolean
    /** 取走「查不到归属」的新连接清单，供 getConnectionOwnerUid 逐条反查。 */
    @JvmStatic external fun nativeUidPendingFlows(session: Long): String
    /** 无 root 时按连接查到的精确归属（覆盖层），整表替换。 */
    @JvmStatic external fun nativeSetUidOverlay(tableJson: String, session: Long): Int
    @JvmStatic external fun nativeStop()
    /** 切网重建专用：只结束 runtime，不把本次停止记成用户手动断开。 */
    @JvmStatic external fun nativeStopForRebuild()
    @JvmStatic external fun nativeStats(): String
    /** 轻量统计：不生成策略组健康表（一次约 119 KiB）。常驻轮询用它。 */
    @JvmStatic external fun nativeStatsLight(): String
    /** 已确认的证书绑定通道（JSON 数组，元素 `host|ip`），供壳层落盘做冷启继承。 */
    @JvmStatic external fun nativeMitmPinned(): String
    /** D1-D3 命中摘要快照；`since` 为 ring 增量游标，首次传 0。 */
    @JvmStatic external fun nativeHits(since: Long): String
    /** 历史文件损坏后重建（保留可读部分，失败时返回 false）。 */
    @JvmStatic external fun nativeSetHitHistoryEnabled(enabled: Boolean): Boolean
    @JvmStatic external fun nativeHitsRepair(): Boolean
    /** 清空内存与持久化命中摘要。 */
    @JvmStatic external fun nativeClearHits(): Boolean

    /** 活跃连接增量快照；`since` 是上次的游标，首次传 0。 */
    @JvmStatic external fun nativeConnections(since: Long): String
    /** 切网后调用：作废旧网络上的 QUIC 假活判定。 */
    @JvmStatic external fun nativeClearQuicBlackhole()
    @JvmStatic external fun nativeLogs(sinceId: Long): String
    @JvmStatic external fun nativeClearLogs()
    @JvmStatic external fun nativeDnsLogs(sinceId: Long): String

    /** 导出专用：含 5 秒合并窗口内待写条目，不推进页面游标、不改合并周期。 */
    @JvmStatic external fun nativeDnsLogsSnapshot(): String
    @JvmStatic external fun nativeClearDnsLogs()
    @JvmStatic external fun nativeParseSubscription(text: String): String
    @JvmStatic external fun nativeTestRule(configJson: String, input: String): String
    /** 生成/加载 MITM CA 并导出 PEM+DER，返回 JSON（ok/pem/der/system_name/error）。 */
    @JvmStatic external fun nativeMitmExportCa(caFilePath: String, outDir: String): String
    @JvmStatic external fun nativeVersion(): String
    /** 协议栈在非停机状态下退出：必须重建 TUN，不能继续显示已连接。 */
    @JvmStatic external fun nativeStackFailed(): Boolean

    /** 脚本通知队列：与内核写端共用一把锁，取出期间禁止追加。 */
    @JvmStatic external fun nativeLockScriptNotifications()
    @JvmStatic external fun nativeUnlockScriptNotifications()
}
