package com.namu.dns

import java.util.concurrent.atomic.AtomicLong

/**
 * 手动节点选择的逻辑时钟。配置 JSON 带上生成时的序号，内核热重载拿到
 * ENGINE 锁后只合并晚于该序号的选择，避免后台重载把刚切的 B 又切回 A。
 * 该值只在进程内单调递增，不需要持久化：重启后所有配置重新生成。
 */
object NodeSelectionRevision {
    private val seq = AtomicLong(0L)

    fun bump(): Long = seq.incrementAndGet()

    fun current(): Long = seq.get()
}
