package com.namu.dns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class AutoConnectReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            -> {
                // goAsync 让进程在启动决策完成前保持前台优先级；决策做完必须 finish()。
                // 旧的「立即返回 + 1.5 秒后协程」会被系统提前回收，自动连接不会发生。
                val pending = goAsync()
                AutoConnect.onBootAsync(context.applicationContext, pending)
            }
        }
    }
}
