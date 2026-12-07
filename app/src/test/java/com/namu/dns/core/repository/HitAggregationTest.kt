package com.namu.dns.core.repository

import org.junit.Assert.assertEquals
import org.junit.Test

class HitAggregationTest {
    @Test
    fun sevenDayTotalsAndChartUseTheSameTimeWindow() {
        val now = System.currentTimeMillis()
        val nowHour = now / 1000L / 3600L * 3600L
        // 180 个连续小时桶：旧实现固定取最近 168 个小时，再按本地自然日
        // 分组后 takeLast(7)，在当前时刻不是本地零点时会跨 8 个日期，
        // 图表被截掉一天，和总数/峰值对不上。
        val buckets = (0 until 180).map { i ->
            HourBucket(hourTs = nowHour - (179 - i) * 3600L, queries = 1, blocked = 1)
        }
        val snap = HitsSnapshot(available = true, serverNowMs = now, buckets = buckets)
        val win = aggregate(snap, 168)
        val chart = windowPoints(snap, win, days = true)
        assertEquals(win.queries, win.points.sumOf { it.queries })
        assertEquals(win.queries, chart.sumOf { it.queries })
        assertEquals(win.blocked, chart.sumOf { it.blocked })
    }
}
