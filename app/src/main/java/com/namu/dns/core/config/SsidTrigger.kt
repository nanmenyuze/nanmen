package com.namu.dns.core.config

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import com.namu.dns.AppConfig
import androidx.core.content.ContextCompat

data class SsidState(
    val enabled: Boolean = false,
    val optedIn: Boolean = false,
    val hasPermission: Boolean = false,
    val currentSsid: String = "",
    val matched: Boolean = false,
    /** 需要 UI 展示授权入口；G2 不开 UI，只把状态交给后续壳层。 */
    val needsPermission: Boolean = false,
)

/**
 * S6：SSID 触发默认关，且只有用户主动 opt-in 后才申请定位权限。
 * 只读取当前 Wi-Fi SSID；不采集位置、不做地理围栏、不上报。
 * 服务端配置只提供 SSID 名单，最终是否启用仍由本地 opt-in 决定。
 */
object SsidTrigger {
    // 用字面量而不是 Manifest.permission 字段，避免 lint 把 API 33 常量标为 InlinedApi；
    // 运行时按 SDK_INT 分支，31/32 不会请求该权限。
    private const val NEARBY_WIFI_DEVICES = "android.permission.NEARBY_WIFI_DEVICES"

    fun state(
        context: Context,
        cfg: AppConfig,
        names: List<String> = cfg.ssidTriggerNames,
    ): SsidState {
        if (!cfg.ssidTriggerEnabled) return SsidState(enabled = false)
        val missing = requiredPermissions().filter {
            ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
        }
        val hasPermission = missing.isEmpty()
        if (!cfg.ssidLocationOptIn) {
            return SsidState(enabled = true, optedIn = false, hasPermission = hasPermission, needsPermission = true)
        }
        if (!hasPermission) {
            return SsidState(enabled = true, optedIn = true, hasPermission = false, needsPermission = true)
        }
        @Suppress("DEPRECATION")
        val ssid = runCatching {
            normalizeSsid(
                (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager)
                    .connectionInfo
                    ?.getSSID()
                    .orEmpty(),
            )
        }.getOrDefault("").takeUnless { it.equals("<unknown ssid>", ignoreCase = true) }.orEmpty()
        val matched = matches(ssid, names.map { normalizeSsid(it) })
        return SsidState(
            enabled = true,
            optedIn = true,
            hasPermission = true,
            currentSsid = ssid,
            matched = matched,
        )
    }

    /**
     * 运行时判定入口，供 AutoConnect 消费。名单可传
     * `ConfigStore.effectiveSsidTriggers`（Profile + 模块 [General] 合并结果）。
     */
    fun active(
        context: Context,
        cfg: AppConfig,
        names: List<String> = cfg.ssidTriggerNames,
    ): Boolean {
        val s = state(context, cfg, names)
        return s.enabled && s.optedIn && s.hasPermission && s.matched
    }

    /**
     * 只剥掉最外层的一对引号，其余字符原样保留：
     * Android 会给 SSID 加一层引号，但 SSID 本身允许大小写与首尾空格，
     * 不能再 trim 或反复去引号，否则 `Home` 与 ` Home ` 会被当成同一个。
     */
    fun normalizeSsid(raw: String): String =
        if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
            raw.substring(1, raw.length - 1)
        } else {
            raw
        }

    /**
     * 纯函数：空 SSID、占位符 `<unknown ssid>`、空名单一律不命中，按名称精确匹配。
     * 入参必须已在边界各规范化一次；这里不再剥引号，避免把带字面引号的 SSID
     * 二次规范化成另一个无引号网络。
     */
    fun matches(currentSsid: String, names: List<String>): Boolean {
        if (currentSsid.isEmpty() || currentSsid.equals("<unknown ssid>", ignoreCase = true)) return false
        return names.any { it == currentSsid }
    }

    /**
     * 名单输入：每行一个名称；行内逗号/分号仅在引号外作为分隔符。
     * 单行没有分隔符时整行原样保留（包括首尾空格），避免用户无法表达
     * 首尾带空格的 SSID；有分隔符时只去掉分隔用的外层空白。
     */
    fun parseNames(text: String): List<String> {
        val out = LinkedHashSet<String>()
        text.split('\n').forEach { rawLine ->
            val line = rawLine.removeSuffix("\r")
            if (line.isEmpty()) return@forEach
            val tokens = splitOutsideQuotes(line, ",;")
            if (tokens.size <= 1) {
                out.add(normalizeSsid(line))
            } else {
                tokens.forEach { token ->
                    val name = normalizeSsid(token.trim())
                    if (name.isNotEmpty()) out.add(name)
                }
            }
        }
        return out.filter { it.isNotEmpty() }.toList()
    }

    /**
     * 模块 [General] 的 ssid-trigger：逗号/分号分隔；带引号的值保留内部空格。
     * 没有分隔符且没有引号时兼容旧的空格分隔写法。
     */
    fun parseModuleNames(raw: String): List<String> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyList()
        val quoted = trimmed.contains('"')
        val tokens = splitOutsideQuotes(trimmed, ",;")
        if (tokens.size <= 1 && !quoted && trimmed.any { it.isWhitespace() }) {
            return trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
        }
        return tokens.map { normalizeSsid(it.trim()) }.filter { it.isNotEmpty() }.distinct()
    }

    private fun splitOutsideQuotes(text: String, delimiters: String): List<String> {
        val out = mutableListOf<String>()
        val current = StringBuilder()
        var quoted = false
        for (ch in text) {
            when {
                ch == '"' -> {
                    quoted = !quoted
                    current.append(ch)
                }
                !quoted && ch in delimiters -> {
                    out.add(current.toString())
                    current.clear()
                }
                else -> current.append(ch)
            }
        }
        out.add(current.toString())
        return out
    }

    /**
     * Android 13+ 的 Wi-Fi API 走 NEARBY_WIFI_DEVICES；但平台仍把当前 SSID 归为
     * location-sensitive（与 getScanResults 同权限），所以读取 SSID 时 FINE_LOCATION
     * 也要保留。这里只做“当前 SSID 是否等于本地名单”，不采集、不存、不上报位置。
     */
    fun permissionName(): String = permissionName(Build.VERSION.SDK_INT)

    fun permissionName(sdk: Int): String = if (sdk >= 33) {
        NEARBY_WIFI_DEVICES
    } else Manifest.permission.ACCESS_FINE_LOCATION

    fun requiredPermissions(sdk: Int = Build.VERSION.SDK_INT): List<String> =
        if (sdk >= 33) {
            listOf(NEARBY_WIFI_DEVICES, Manifest.permission.ACCESS_FINE_LOCATION)
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
}
