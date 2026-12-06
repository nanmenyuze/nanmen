package com.namu.dns

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * 启动恢复门禁：上次恢复事务没有完整回滚时，配置可能处于「新旧混合」状态。
 * 在用户重试成功前，禁止自动连接和会覆盖配置的后台任务，避免把半套状态
 * 当成正常配置加载/回写。
 */
object RestoreGate {
    var blocked by mutableStateOf(false)
        private set
    var message by mutableStateOf("")
        private set

    fun markBlocked(reason: String) {
        message = reason
        blocked = true
    }

    fun clear() {
        blocked = false
        message = ""
    }

    /** 用户点「重试恢复」：重跑启动回滚；成功后恢复自动连接与后台任务。 */
    fun retry(context: Context): Boolean {
        val app = context.applicationContext
        return runCatching {
            M7Backup.recoverPending(app)
            // 回滚改的是磁盘：重新加载全局规则/方案，避免内存继续用半套状态。
            GlobalRuleStore.load(app)
            PresetStore.load(app)
            clear()
            AutoConnect.install(app)
            SubscriptionUpdateWorker.schedule(app)
            RuleUpdateWorker.schedule(app)
            ModuleUpdateWorker.schedule(app)
            true
        }.getOrElse {
            markBlocked(it.message ?: "旧文件仍未还原")
            false
        }
    }
}
