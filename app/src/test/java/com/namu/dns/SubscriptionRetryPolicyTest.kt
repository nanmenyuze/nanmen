package com.namu.dns

import java.net.SocketTimeoutException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionRetryPolicyTest {
    @Test
    fun transient_network_errors_are_retryable() {
        assertTrue(Actions.subscriptionFailureRetryable(SocketTimeoutException("timeout"), "读取超时"))
        assertTrue(Actions.subscriptionFailureRetryable(null, "HTTP 503 Service Unavailable"))
        assertTrue(Actions.subscriptionFailureRetryable(null, "HTTP 429 too many requests"))
    }

    @Test
    fun invalid_subscription_content_is_not_retryable() {
        assertFalse(Actions.subscriptionFailureRetryable(null, "订阅未解析到可用节点，已保留上次节点"))
        assertFalse(Actions.subscriptionFailureRetryable(null, "HTTP 404 Not Found"))
        assertFalse(Actions.subscriptionFailureRetryable(RuntimeException("订阅内容不是合法 YAML"), "订阅内容不是合法 YAML"))
    }
}
