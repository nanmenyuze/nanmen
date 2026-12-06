package com.namu.dns

import com.namu.dns.core.repository.parseDnsLogJson
import org.junit.Assert.assertEquals
import org.junit.Test

class DnsLogSnapshotTest {
    @Test
    fun parsesMergedAverageAndMax() {
        val rows = parseDnsLogJson(
            """[{"id":7,"ts":100,"domain":"a.example","qtype":"A",
                "action":"放行","detail":"上游 · NOERROR","ms":178,"max_ms":1530,"count":9}]""",
        )
        assertEquals(1, rows.size)
        assertEquals(178L, rows[0].ms)
        assertEquals(1530L, rows[0].maxMs)
        assertEquals(9L, rows[0].count)
    }

    @Test
    fun fallsBackToAverageWhenMaxMissing() {
        val rows = parseDnsLogJson(
            """[{"id":1,"ts":1,"domain":"b.example","qtype":"AAAA",
                "action":"拦截","detail":"规则","ms":42,"count":1}]""",
        )
        assertEquals(42L, rows[0].maxMs)
    }

}
