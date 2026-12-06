package com.namu.dns

import android.app.Application
import androidx.work.WorkManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class NamuApp : Application() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        CrashGuard.install(this)
        // 必须先于 App.init：恢复事务可能把全局规则/方案/模块文件回滚到旧版，
        // 先加载内存再回滚会留下「磁盘旧、内存新」的错位。
        val recoveryOk = runCatching { M7Backup.recoverPending(this) }
            .onFailure {
                android.util.Log.e("NamuBackup", "未完成恢复检查失败：${it.message}")
                RestoreGate.markBlocked(it.message ?: "旧文件尚未还原")
            }
            .isSuccess
        if (recoveryOk) RestoreGate.clear()
        App.init(this)
        if (recoveryOk) {
            AutoConnect.install(this)
            SubscriptionUpdateWorker.schedule(this)
            RuleUpdateWorker.schedule(this)
            ModuleUpdateWorker.schedule(this)
        } else {
            // 事务未完成时配置可能是半套：禁止自动连接和会覆盖配置的后台任务。
            AutoConnect.cancelPending()
            WorkManager.getInstance(this).cancelUniqueWork("namu_module_update")
            WorkManager.getInstance(this).cancelUniqueWork("namu_subscription_update")
            WorkManager.getInstance(this).cancelUniqueWork("namu_rule_update")
        }
        WorkManager.getInstance(this).cancelUniqueWork("namu_node_test")
        scope.launch { NamuVpnService.restoreStalePrivateDns(this@NamuApp) }
    }
}
