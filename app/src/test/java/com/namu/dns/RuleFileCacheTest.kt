package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.MessageDigest

/**
 * 启动路径上同一份规则集被摘要、包名展开、回滚冻结各读一遍；
 * 缓存必须复用正文，同时在文件真被覆盖后失效，不能拿旧正文去冻结快照。
 */
class RuleFileCacheTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun rule(name: String, text: String): File =
        File(tmp.root, name).apply { writeText(text) }

    @Test
    fun textIsReusedUntilFileChanges() {
        val f = rule("route.rules", "a.com\n")
        assertEquals("a.com\n", RuleFileCache.text(f))
        assertEquals("a.com\n", RuleFileCache.text(f))

        // 订阅更新原地覆盖：stat 变了必须重新读
        f.writeText("b.com\n")
        f.setLastModified(System.currentTimeMillis() - 5_000)
        assertEquals("b.com\n", RuleFileCache.text(f))
        RuleFileCache.drop(f)
    }

    @Test
    fun digestMatchesFileBytesAndIsCached() {
        val f = rule("ads.rules", "||ads.example.com^\n")
        val expected = MessageDigest.getInstance("SHA-256")
            .digest(f.readBytes())
            .joinToString("") { "%02x".format(it) }
        assertEquals(expected, RuleFileCache.digest(f))
        assertEquals("同一份正文的摘要必须稳定", expected, RuleFileCache.digest(f))

        // 正文被覆盖后摘要必须跟着变（否则诊断会把「同 updatedAt 原地改写」判成一致）
        f.writeText("||other.example.com^\n")
        f.setLastModified(System.currentTimeMillis() - 5_000)
        assertTrue(expected != RuleFileCache.digest(f))
        RuleFileCache.drop(f)
    }

    @Test
    fun putPublishesOurOwnWriteEvenWhenStatIsUnchanged() {
        val f = rule("uid.rules", "aaaa")
        val mtime = f.lastModified()
        assertEquals("aaaa", RuleFileCache.text(f))

        // 同长度、同 mtime 的原地改写：stat 看不出变化
        f.writeText("bbbb")
        f.setLastModified(mtime)
        assertEquals("aaaa", RuleFileCache.text(f))

        // 我们自己写回时直接发布新正文，不依赖 stat
        RuleFileCache.put(f, "bbbb")
        assertEquals("bbbb", RuleFileCache.text(f))
        RuleFileCache.drop(f)
    }

    @Test
    fun hasAppRuleFollowsContent() {
        val f = rule("mixed.rules", "- PROCESS-NAME,com.example.app,DIRECT\n")
        assertTrue(RuleFileCache.hasAppRule(f))

        f.writeText("- DOMAIN-SUFFIX,example.com,DIRECT\n")
        f.setLastModified(System.currentTimeMillis() - 5_000)
        assertFalse(RuleFileCache.hasAppRule(f))
        RuleFileCache.drop(f)
    }
}