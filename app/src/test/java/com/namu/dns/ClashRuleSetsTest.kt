package com.namu.dns

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ClashRuleSetsTest {
    @Test
    fun nativeParserRuleFlagsAndFinalDefaultsSurviveAndroidRoundTrip() {
        val ipRule = RuleItem.fromJson(org.json.JSONObject(
            """{"type":"IP-CIDR","value":"192.0.2.0/24","action":"direct","no_resolve":true}""",
        ))
        assertTrue(ipRule.toJson().getBoolean("noResolve"))
        val final = RuleItem.fromJson(org.json.JSONObject("""{"type":"FINAL","action":null}"""))
        assertEquals("proxy", final.action)
    }

    private class MemoryCache : ClashRuleSets.Cache {
        val entries = HashMap<String, ClashRuleSets.CachedProvider>()
        var failWrites = false
        override fun read(url: String) = entries[url]
        override fun write(url: String, text: String, etag: String, lastModified: String): Boolean {
            if (failWrites) return false
            entries[url] = ClashRuleSets.CachedProvider(text, etag, lastModified)
            return true
        }
    }

    private fun def(
        name: String,
        behavior: String,
        url: String = "https://example.com/$name.txt",
        type: String = "http",
    ) = ClashRuleSets.ProviderDef(name, type, url, behavior, "", 86_400)

    private fun ref(name: String, action: String = "proxy", noResolve: Boolean = false) =
        RuleItem("RULE-SET", name, action, "订阅", noResolve = noResolve)

    @Test
    fun domainProviderExpandsSuffixAndWildcardAndOverridesAction() = runBlocking {
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads", "block")),
            defs = listOf(def("ads", "domain")),
            cache = MemoryCache(),
        ) { _, _ ->
            Actions.FetchResult("example.com\n+.foo.com\n*.bar.com\n# comment", emptyMap())
        }
        assertEquals(listOf("DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"),
            exp.rules.map { it.type })
        assertTrue(exp.rules.all { it.action == "block" })
        assertEquals("fresh", exp.statuses.single().state)
        assertEquals(3, exp.statuses.single().rules)
    }

    @Test
    fun ipProviderHonoursNoResolveAndBareIpBecomesHostPrefix() = runBlocking {
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("cnip", "direct", noResolve = true)),
            defs = listOf(def("cnip", "ipcidr")),
            cache = MemoryCache(),
        ) { _, _ ->
            Actions.FetchResult("1.2.3.0/24\n2001:db8::/32\n9.9.9.9", emptyMap())
        }
        assertEquals(listOf("IP-CIDR", "IP-CIDR6", "IP-CIDR"), exp.rules.map { it.type })
        assertEquals("9.9.9.9/32", exp.rules[2].value)
        assertTrue("引用行的 no-resolve 必须覆盖整份 provider", exp.rules.all { it.noResolve })
    }

    @Test
    fun cacheWriteFailureIsReportedInsteadOfSilentlyPretendingFresh() = runBlocking {
        val cache = MemoryCache().apply { failWrites = true }
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads", "block")),
            defs = listOf(def("ads", "domain")),
            cache = cache,
        ) { _, _ -> Actions.FetchResult("downloaded.example\n", emptyMap()) }
        assertEquals(listOf("downloaded.example"), exp.rules.map { it.value })
        assertEquals("fresh", exp.statuses.single().state)
        assertTrue(exp.statuses.single().message.contains("缓存写入失败"))
        assertTrue(exp.warnings.any { it.contains("未成对提交") })
        assertTrue(cache.entries.isEmpty())
    }

    @Test
    fun fetchFailureFallsBackToCacheWhenAvailable() = runBlocking {
        val cache = MemoryCache()
        cache.entries["https://example.com/ads.txt"] =
            ClashRuleSets.CachedProvider("cached.example", etag = "\"v1\"")
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads")),
            defs = listOf(def("ads", "domain")),
            cache = cache,
        ) { _, _ -> throw RuntimeException("offline") }
        assertEquals(1, exp.rules.size)
        assertEquals("cached.example", exp.rules.single().value)
        assertEquals("cached", exp.statuses.single().state)
        assertTrue(exp.warnings.any { it.contains("继续使用上一份缓存") })
    }

    @Test
    fun invalidResponseKeepsPreviousCacheAndRules() = runBlocking {
        val cache = MemoryCache()
        val url = "https://example.com/ads.txt"
        cache.entries[url] = ClashRuleSets.CachedProvider("cached.example", etag = "\"v1\"")
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads", "block")),
            defs = listOf(def("ads", "domain")),
            cache = cache,
        ) { _, _ -> Actions.FetchResult("# upstream error\n", emptyMap()) }
        assertEquals("cached", exp.statuses.single().state)
        assertEquals(listOf("cached.example"), exp.rules.map { it.value })
        assertEquals("cached.example", cache.entries[url]?.text)
        assertTrue(exp.warnings.any { it.contains("继续使用上一份缓存") })
    }

    @Test
    fun singleLineHtmlErrorPageNeverReplacesAValidDomainProviderCache() = runBlocking {
        val cache = MemoryCache()
        val url = "https://example.com/ads.txt"
        cache.entries[url] = ClashRuleSets.CachedProvider("cached.example", etag = "\"v1\"")
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads", "block")),
            defs = listOf(def("ads", "domain")),
            cache = cache,
        ) { _, _ ->
            // HTTP 200 的错误页：无空格单行 HTML，宽松域名解析会把它当成一条域名。
            Actions.FetchResult("<!DOCTYPE html><html><body>upstream error</body></html>", emptyMap())
        }
        assertEquals("cached", exp.statuses.single().state)
        assertEquals(listOf("cached.example"), exp.rules.map { it.value })
        assertEquals("cached.example", cache.entries[url]?.text)
        assertEquals("\"v1\"", cache.entries[url]?.etag)
    }

    @Test
    fun firstLoadFailureWithoutCacheIsPendingAndExplicit() = runBlocking {        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads")),
            defs = listOf(def("ads", "domain")),
            cache = MemoryCache(),
        ) { _, _ -> throw RuntimeException("offline") }
        assertTrue(exp.rules.isEmpty())
        assertEquals("pending", exp.statuses.single().state)
        assertTrue(exp.statuses.single().message.contains("无缓存"))
        assertTrue(exp.warnings.any { it.contains("首次加载失败且无缓存") })
    }

    @Test
    fun notModifiedReusesCacheAndReportsCachedState() = runBlocking {
        val cache = MemoryCache()
        cache.entries["https://example.com/ads.txt"] =
            ClashRuleSets.CachedProvider("cached.example", etag = "\"v1\"")
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads")),
            defs = listOf(def("ads", "domain")),
            cache = cache,
        ) { _, headers ->
            assertEquals("\"v1\"", headers["If-None-Match"])
            Actions.FetchResult("", emptyMap(), status = 304)
        }
        assertEquals("cached", exp.statuses.single().state)
        assertEquals(1, exp.rules.size)
    }

    @Test
    fun cachedDomainBodyIsPendingAfterBehaviorChangesToIpcidr() = runBlocking {
        val cache = MemoryCache()
        cache.entries["https://example.com/cnip.txt"] =
            ClashRuleSets.CachedProvider("cached.example\n", etag = "\"v1\"")
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("cnip")),
            defs = listOf(def("cnip", "ipcidr")),
            cache = cache,
        ) { _, headers ->
            // 旧缓存按新类型展开为 0 条，不能带条件请求冒充 cached。
            assertTrue(headers["If-None-Match"] == null)
            Actions.FetchResult("", emptyMap(), status = 304)
        }
        assertTrue(exp.rules.isEmpty())
        assertEquals("pending", exp.statuses.single().state)
        assertTrue(exp.warnings.any { it.contains("展开 0 条有效规则") })
    }

    @Test
    fun missingAndUnsupportedProvidersAreReportedWithoutCrashing() = runBlocking {
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("missing"), ref("bad")),
            defs = listOf(def("bad", "binary")),
            cache = MemoryCache(),
        ) { _, _ -> Actions.FetchResult("x", emptyMap()) }
        assertTrue(exp.rules.isEmpty())
        assertEquals(setOf("missing", "unsupported"), exp.statuses.map { it.state }.toSet())
    }

    @Test
    fun yamlPayloadStyleProviderIsSupported() = runBlocking {
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("ads", "block")),
            defs = listOf(def("ads", "domain")),
            cache = MemoryCache(),
        ) { _, _ ->
            Actions.FetchResult(
                "payload:\n  - '+.ads.example'\n  - '.tracker.example'\n  - '*.cdn-ad.example'\n",
                emptyMap(),
            )
        }
        assertEquals(3, exp.rules.size)
        assertEquals(listOf("ads.example", "tracker.example"), exp.rules.take(2).map { it.value })
        assertEquals("DOMAIN-WILDCARD", exp.rules[2].type)
    }

    @Test
    fun classicalPayloadKeepsLineNoResolveAndSkipsUnsupportedLines() = runBlocking {
        val exp = ClashRuleSets.expand(
            rules = listOf(ref("classic")),
            defs = listOf(def("classic", "classical")),
            cache = MemoryCache(),
        ) { _, _ ->
            Actions.FetchResult(
                "DOMAIN-SUFFIX,ads.example\nIP-CIDR,1.2.3.0/24,no-resolve\nPROCESS-NAME, chrome\n",
                emptyMap(),
            )
        }
        assertEquals(2, exp.rules.size)
        assertTrue(exp.rules.any { it.type == "IP-CIDR" && it.noResolve })
    }
}
