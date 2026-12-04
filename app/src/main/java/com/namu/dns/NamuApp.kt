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
        runCatching { M7Backup.recoverPending(this) }
            .onFailure { android.util.Log.e("NamuBackup", "未完成恢复检查失败：${it.message}") }
        App.init(this)
        AutoConnect.install(this)
        SubscriptionUpdateWorker.schedule(this)
        RuleUpdateWorker.schedule(this)
        ModuleUpdateWorker.schedule(this)
        WorkManager.getInstance(this).cancelUniqueWork("namu_node_test")
        scope.launch { NamuVpnService.restoreStalePrivateDns(this@NamuApp) }
    }
}
