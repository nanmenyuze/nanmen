package com.namu.dns

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * 规则方案（3.9.0，原「状态预设」）：保存「分流模式 / FINAL / 广告过滤 / 本地规则开关」
 * 与「模块/规则集/额外 MITM」的启用状态及合并顺序，一键切换场景
 * （如 日常去广告 / 仅分流 / 全开调试）。只存 id+enabled+顺序与分流四项，不存规则内容与节点。
 *
 * 单配置下方案 = 全局库之上的一层差异快照：库只有一份，方案只记开关。
 */
object PresetStore {
    data class Item(val id: String, val enabled: Boolean)

    /** 3.9.0 新增；旧预设没有这一段，应用时保持当前值不动。 */
    data class Routing(
        val mode: String,
        val fullRoute: Boolean,
        val finalPolicy: String,
        val localRulesEnabled: Boolean,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("mode", mode)
            put("fullRoute", fullRoute)
            put("finalPolicy", finalPolicy)
            put("localRulesEnabled", localRulesEnabled)
        }

        companion object {
            fun fromJson(o: JSONObject?): Routing? {
                if (o == null || !o.has("mode")) return null
                return Routing(
                    mode = o.optString("mode"),
                    fullRoute = o.optBoolean("fullRoute", false),
                    finalPolicy = o.optString("finalPolicy", "direct"),
                    localRulesEnabled = o.optBoolean("localRulesEnabled", true),
                )
            }
        }
    }

    data class Preset(
        val id: String,
        val name: String,
        val createdAt: Long,
        val items: List<Item>,
        val routing: Routing? = null,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("id", id)
            put("name", name)
            put("createdAt", createdAt)
            put("items", JSONArray().apply {
                items.forEach { put(JSONObject().put("id", it.id).put("enabled", it.enabled)) }
            })
            routing?.let { put("routing", it.toJson()) }
        }

        companion object {
            fun fromJson(o: JSONObject): Preset {
                val arr = o.optJSONArray("items") ?: JSONArray()
                val items = (0 until arr.length()).mapNotNull { i ->
                    val it = arr.optJSONObject(i) ?: return@mapNotNull null
                    val id = it.optString("id")
                    if (id.isEmpty()) null else Item(id, it.optBoolean("enabled", true))
                }
                return Preset(
                    id = o.optString("id").ifEmpty { UUID.randomUUID().toString() },
                    name = o.optString("name"),
                    createdAt = o.optLong("createdAt"),
                    items = items,
                    routing = Routing.fromJson(o.optJSONObject("routing")),
                )
            }
        }
    }

    var state: List<Preset> = emptyList()
        private set

    /** 4.0.5：最近一次实际应用的方案 id。徽标只认它，杜绝结构匹配在多方案间自动跳。 */
    var activeId: String? = null
        private set

    fun file(context: Context): File = File(context.filesDir, "presets.json")

    private fun activeFile(context: Context): File = File(context.filesDir, "preset-active.txt")

    fun setActive(context: Context, id: String?): Boolean {
        activeId = id
        return runCatching {
            if (id == null) {
                val file = activeFile(context)
                file.delete()
                !file.exists()
            } else {
                ConfigStore.writeAtomicPublic(activeFile(context), id)
            }
        }.getOrDefault(false)
    }

    fun load(context: Context) {
        state = runCatching {
            val arr = JSONArray(file(context).readText())
            (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(Preset::fromJson) }
        }.getOrDefault(emptyList())
        activeId = runCatching { activeFile(context).readText().trim().ifEmpty { null } }.getOrNull()
            ?.takeIf { id -> state.any { it.id == id } }
    }

    fun persist(context: Context): Boolean = runCatching {
        ConfigStore.writeAtomicPublic(file(context), JSONArray().apply {
            state.forEach { put(it.toJson()) }
        }.toString())
    }.getOrDefault(false)

    fun update(context: Context, transform: (List<Preset>) -> List<Preset>): Boolean {
        state = transform(state)
        return persist(context)
    }

    /** 从当前管理页顺序快照（不含置顶的本地规则/本地重写；本地规则开关走 [Routing]）。 */
    fun snapshot(): List<Item> =
        GlobalRuleStore.displayEntries()
            .filter { it.id != GlobalRuleStore.ID_LOCAL_RULES && it.id != GlobalRuleStore.ID_LOCAL_MITM }
            .map { Item(it.id, it.enabled) }

    /**
     * 当前状态命中的方案：分流四项一致，且方案里仍存在的条目开关一致、相对顺序一致。
     * 方案里已不存在的条目（源被删）不参与比较；方案没记录的新条目可自由开关。
     * 4.0.6：方案徽标 sticky——应用了某方案就一直显示它（基于它的微调也保留名字，
     * 用 [drifted] 加「·改」标记），不再因为关一个源/改一项就跳「自定义」；
     * 只有主动应用别的方案才换。无应用记录的旧数据仅「唯一结构匹配」才认定。
     */
    fun activePreset(
        presets: List<Preset>,
        current: List<Item>,
        routing: Routing?,
        appliedId: String? = null,
    ): Preset? {
        // 有应用记录就直接认这份（sticky），是否偏离由 drifted 单独标注。
        if (appliedId != null) return presets.firstOrNull { it.id == appliedId }
        // 旧数据无应用记录：仅当唯一匹配时才认定，多方案歧义一律「自定义」。
        return presets.filter { matches(it, current, routing) }.singleOrNull()
    }

    /** 当前状态是否已偏离该方案（用于在方案名后加「·改」）。 */
    fun drifted(preset: Preset, current: List<Item>, routing: Routing?): Boolean =
        !matches(preset, current, routing)

    private fun matches(preset: Preset, current: List<Item>, routing: Routing?): Boolean {
        val orderOf = current.withIndex().associate { (i, item) -> item.id to i }
        val enabledOf = current.associate { it.id to it.enabled }
        val r = preset.routing
        return (r == null || (routing != null && r == routing)) && run {
            val live = preset.items.filter { enabledOf.containsKey(it.id) }
            live.all { enabledOf[it.id] == it.enabled } &&
                live.map { orderOf[it.id]!! }.zipWithNext().all { (a, b) -> a < b }
        }
    }

    /** 去掉指向已删除条目的记录，避免方案里残留悬空 id。 */
    fun prune(presets: List<Preset>, validIds: Set<String>): List<Preset> =
        presets.map { p -> p.copy(items = p.items.filter { it.id in validIds }) }
}

/**
 * 方案应用代际：应用方案会异步补下载规则集。若用户在 A 下载期间又应用 B，
 * A 完成后不得再写徽标、提示成功或触发重启。所有完成态副作用都先核对 token。
 */
object PresetApplyGate {
    private var generation: Long = 0L

    fun begin(): Long {
        generation += 1
        return generation
    }

    fun isCurrent(token: Long): Boolean = token == generation

    internal fun resetForTest() {
        generation = 0L
    }
}
