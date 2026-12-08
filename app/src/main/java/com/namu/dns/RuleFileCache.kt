package com.namu.dns

import java.io.File
import java.security.MessageDigest

/**
 * 规则集文件的启动期复用缓存。
 *
 * 一次启动里同一份规则集会被整表读多遍：`applied_rule_sets` 的内容摘要、
 * 分流展开前的 [AppRuleSetRewriter.prepareFile]、回滚冻结前的原文补齐、
 * [ConfigStore] 冻结副本时的字节快照。十几万条的分流表一份 3 MB，四遍读
 * 下来接近半秒，而这些读拿的是同一批字节。
 *
 * 这里按「绝对路径 + 长度 + mtime」缓存正文、SHA-256 与「是否含包名规则」，
 * 后几遍直接复用；文件被订阅更新覆盖（stat 变化）或我们回写（[put]）后
 * 自动失效。
 *
 * 正文缓存有总量上限：规则集再多也不能让几十 MB 常驻进程。
 */
internal object RuleFileCache {
    private class Entry(
        val length: Long,
        val mtime: Long,
        var text: String? = null,
        var digest: String? = null,
        var hasApp: Boolean? = null,
    )

    /** 正文缓存上限（字符数）。超出后淘汰最久未用的条目。 */
    private const val TEXT_BUDGET = 12_000_000L

    // accessOrder=true：读一次就提到队尾，淘汰时先掉最久没用的。
    private val entries = LinkedHashMap<String, Entry>(16, 0.75f, true)
    private var textChars = 0L
    /** 只存哈希的条目（长度、mtime、SHA-256），体积可忽略。 */
    private val hashCache = LinkedHashMap<String, Triple<Long, Long, String>>()

    /** 读正文；文件不可读返回 null（与 `File.readText` 失败同语义）。 */
    @Synchronized
    fun text(file: File): String? {
        fresh(file)?.text?.let { return it }
        val read = runCatching { file.readText() }.getOrNull() ?: return null
        store(file, read)
        return read
    }

    /** 正文 SHA-256（十六进制）；读不到文件返回 null。 */
    @Synchronized
    fun digest(file: File): String? {
        fresh(file)?.digest?.let { return it }
        val text = text(file) ?: return null
        val hash = MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray())
            .joinToString("") { "%02x".format(it) }
        entries[file.absolutePath]?.digest = hash
        return hash
    }

    /**
     * 只算摘要、不留正文。回滚快照的字节比对每次启动都要读一份 3 MB 的旧快照，
     * 连同一进程里的重连在内只该算一次。
     */
    @Synchronized
    fun digestOnly(file: File): String? {
        val key = file.absolutePath
        val length = file.length()
        val mtime = file.lastModified()
        hashCache[key]?.let { (l, m, d) -> if (l == length && m == mtime) return d }
        val digest = runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    md.update(buffer, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        }.getOrNull() ?: return null
        hashCache[key] = Triple(length, mtime, digest)
        return digest
    }

    /** 是否含可展开的包名规则（[AppRuleSetRewriter.hasAppRule] 的缓存结果）。 */
    @Synchronized
    fun hasAppRule(file: File): Boolean {
        fresh(file)?.hasApp?.let { return it }
        val text = text(file) ?: return false
        val result = AppRuleSetRewriter.hasAppRule(text)
        entries[file.absolutePath]?.hasApp = result
        return result
    }

    /**
     * 我们刚把 [text] 写进 [file]：按写后的 stat 直接更新，省掉再读一遍。
     * 摘要与包名判定一并作废（内容变了）。
     */
    @Synchronized
    fun put(file: File, text: String) {
        drop(file)
        store(file, text)
    }

    @Synchronized
    fun drop(file: File) {
        val key = file.absolutePath
        hashCache.remove(key)
        val removed = entries.remove(key) ?: return
        textChars -= removed.text?.length ?: 0
    }

    /** 只清除所有条目的正文，保留路径表（诊断/单测重置用）。 */
    @Synchronized
    fun clear() {
        entries.clear()
        hashCache.clear()
        textChars = 0L
    }

    private fun fresh(file: File): Entry? {
        val key = file.absolutePath
        val entry = entries[key] ?: return null
        if (entry.length == file.length() && entry.mtime == file.lastModified()) return entry
        entries.remove(key)
        textChars -= entry.text?.length ?: 0
        return null
    }

    private fun store(file: File, text: String) {
        if (!file.isFile) return
        entries[file.absolutePath] = Entry(file.length(), file.lastModified(), text)
        textChars += text.length
        trim()
    }

    private fun trim() {
        while (textChars > TEXT_BUDGET) {
            val eldest = entries.entries.firstOrNull() ?: return
            val text = eldest.value.text
            if (text == null) return
            entries.remove(eldest.key)
            textChars -= text.length
        }
    }
}