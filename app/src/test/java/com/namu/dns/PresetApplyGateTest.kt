package com.namu.dns

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PresetApplyGateTest {
    @Before
    fun reset() {
        PresetApplyGate.resetForTest()
    }

    @Test
    fun `only the latest preset application may finish`() {
        val first = PresetApplyGate.begin()
        assertTrue(PresetApplyGate.isCurrent(first))
        val second = PresetApplyGate.begin()
        assertFalse(PresetApplyGate.isCurrent(first))
        assertTrue(PresetApplyGate.isCurrent(second))
    }
}
