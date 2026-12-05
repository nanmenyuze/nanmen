package com.namu.dns

import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.namu.dns.core.runtime.RuntimeState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * 快捷设置磁贴：下拉通知栏一键连接/断开 VPN（A1）。
 * 未授权 VPN 时打开 App 引导授权，不在磁贴里弹权限框。
 */
class NamuTileService : TileService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var stateJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        App.init(applicationContext)
    }

    override fun onStartListening() {
        super.onStartListening()
        App.init(applicationContext)
        // 面板可见期间订阅运行状态：启动失败、协议栈退出、断开中都能及时更新，
        // 不能只在打开面板/点击时取一次快照，否则会一直显示上一次的“已连接”。
        stateJob?.cancel()
        stateJob = scope.launch {
            App.container.runtime.state.collect { state -> updateTile(state) }
        }
    }

    override fun onStopListening() {
        stateJob?.cancel()
        stateJob = null
        super.onStopListening()
    }

    override fun onDestroy() {
        stateJob?.cancel()
        stateJob = null
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        App.init(applicationContext)
        val runtime = App.container.runtime.current()
        if (runtime.stopping) return
        if (runtime.connected || NamuVpnService.isRunning() || runtime.starting) {
            NamuVpnService.stop(this)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                // 需要 VPN 授权：打开 App，由用户在首页开关处授权。
                startActivity(
                    Intent(this, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            } else {
                NamuVpnService.start(this)
            }
        }
        updateTile(runtime)
    }

    private fun updateTile(runtime: RuntimeState = App.container.runtime.current()) {
        val tile = qsTile ?: return
        val label = when {
            runtime.stopping -> "断开中"
            runtime.starting -> "连接中"
            runtime.connected -> "已连接"
            else -> "未连接"
        }
        val active = runtime.stopping || runtime.starting || runtime.connected ||
            NamuVpnService.isRunning()
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "南门DNS"
        tile.contentDescription = "南门DNS $label，点击${if (active) "断开" else "连接"}"
        tile.updateTile()
    }
}
