package com.namu.dns

import android.content.Context
import org.json.JSONObject

/**
 * 已确认的证书绑定通道（`host|ip`）落盘。
 *
 * 放行窗口只活在本次运行的内存里，所以每次冷启、或隔几小时第一次打开某个 App，
 * 都要先把同一个通道握手失败两次才收敛——用户看到的就是「请检查网络，然后自己又好了」。
 * 证书绑定是 App 的稳定属性，这里把内核确认过的通道记下来，下次启动通过
 * `mitm.pinned_channels` 回传，第一条连接就直接透明转发。
 *
 * 保留 7 天：App 升级后可能不再 pin，到期后重新试探一次即可再续。
 */
object MitmPinnedStore {
    private const val PREFS = "namu_mitm_pinned"
    private const val KEY = "channels"
    private const val MAX_ENTRIES = 64
    private const val RETENTION_MS = 7L * 24 * 3600 * 1000

    // 每次读取都命中内存，只有集合变化时才写盘。
    private var cached: Map<String, Long>? = null

    @Synchronized
    fun channels(context: Context): List<String> {
        val now = System.currentTimeMillis()
        val map = load(context)
        val alive = map.filterValues { now - it in 0..RETENTION_MS }
        if (alive.size != map.size) save(context, alive)
        return alive.entries.sortedByDescending { it.value }.take(MAX_ENTRIES).map { it.key }
    }

    /** 把内核当前确认过的通道并入记录；集合没变化时不写盘。 */
    @Synchronized
    fun syncFromKernel(context: Context) {
        if (!NativeCore.available) return
        val raw = runCatching { NativeCore.nativeMitmPinned() }.getOrNull() ?: return
        val list = runCatching {
            val arr = org.json.JSONArray(raw)
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
        }.getOrNull() ?: return
        if (list.isEmpty()) return
        val now = System.currentTimeMillis()
        val map = load(context).toMutableMap()
        var changed = false
        list.forEach { key ->
            map[key] = now
            changed = true
        }
        val trimmed = map.entries.sortedByDescending { it.value }.take(MAX_ENTRIES).associate { it.key to it.value }
        if (changed || trimmed.size != map.size) save(context, trimmed)
    }

    /** 清空记录（换机导入、或用户重置 MITM 时用）。 */
    @Synchronized
    fun clear(context: Context) {
        cached = emptyMap()
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY).apply()
    }

    private fun load(context: Context): Map<String, Long> {
        cached?.let { return it }
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null)
        val map = runCatching {
            val obj = JSONObject(raw ?: "{}")
            obj.keys().asSequence().associateWith { obj.optLong(it) }
        }.getOrDefault(emptyMap())
        cached = map
        return map
    }

    private fun save(context: Context, map: Map<String, Long>) {
        cached = map
        val obj = JSONObject()
        map.forEach { (k, v) -> obj.put(k, v) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY, obj.toString()).apply()
    }
}