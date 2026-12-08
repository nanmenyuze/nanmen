package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleContentGuardTest {

    @Test
    fun `http 200 error json is rejected instead of parsed as a domain`() {
        // 评审 R4：错误正文能过「非空 + 行数」，还能被 expander 回落到文本解析成
        // 一条 DOMAIN，导致 items 非空、旧缓存被覆盖。守卫必须判 0 条。
        assertEquals(0, RuleContentGuard.count("""{"error":"upstream 500"}"""))
        assertEquals(0, RuleContentGuard.count("""{"code":-1,"message":"Rate limited"}"""))
        assertEquals(0, RuleContentGuard.count("""{"rules":[]}"""))
        // 带非域名条件整条跳过，也不计数。
        assertEquals(0, RuleContentGuard.count("""{"rules":[{"ip_cidr":["1.1.1.1/32"]}]}"""))
    }

    @Test
    fun `valid sing-box source json counts domain entries`() {
        val text = """{"rules":[{"domain_suffix":[".example.com",".foo.org"]},{"domain":["bar.com"]}]}"""
        assertEquals(3, RuleContentGuard.count(text))
    }

    @Test
    fun `html error page is rejected`() {
        assertEquals(0, RuleContentGuard.count("<html><body>502 Bad Gateway</body></html>"))
        assertEquals(0, RuleContentGuard.count("<!DOCTYPE html><html><head><title>404</title></head></html>"))
    }

    @Test
    fun `domain set and adguard text are accepted`() {
        // DOMAIN-SET 纯域名集（真实订阅格式：前导点后缀 + 裸域名 + 注释头）。
        val domainSet = """
            #!name=直连域名集
            .0.zone
            .00.net
            example.com
        """.trimIndent()
        assertEquals(3, RuleContentGuard.count(domainSet, "DOMAIN-SET"))

        // AdGuard 语法：|| 锚点、@@ 例外、$ 条件、元素隐藏。
        val adguard = """
            ||ads.example.com^
            @@||good.example.com^
            ||track.example.org^${'$'}third-party
            example.net##.banner
        """.trimIndent()
        val n = RuleContentGuard.count(adguard)
        assertTrue("AdGuard 规则应被识别，实际 $n", n >= 3)
    }

    @Test
    fun `surge style rule lines are accepted`() {
        val text = """
            DOMAIN-SUFFIX,google.com,PROXY
            DOMAIN,api.example.com,DIRECT
            IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
            GEOIP,CN,DIRECT
        """.trimIndent()
        assertEquals(4, RuleContentGuard.count(text))
    }

    @Test
    fun `hosts style list is accepted`() {
        // 内核 add_line 认这三个黑洞地址；同步校验不能把纯 hosts 列表拒掉。
        val hosts = """
            0.0.0.0 ads.example.com
            127.0.0.1 tracker.example.org
            ::1 metrics.example.net
        """.trimIndent()
        assertEquals(3, RuleContentGuard.count(hosts))
    }

    @Test
    fun `prose is not mistaken for rules`() {
        assertEquals(0, RuleContentGuard.count("Service Unavailable"))
        assertEquals(0, RuleContentGuard.count("{\"data\": null}"))
    }

    @Test
    fun `pure hosts rule set counts by dns filter not routing expander`() {
        // 评审：`0.0.0.0 ads.example` 能过分流守卫（hosts 行），却被分流解析器跳过，
        // 同步时报零条。DNS 侧必须按内核 add_line 口径计数。
        val hosts = """
            0.0.0.0 ads.example.com
            127.0.0.1 tracker.foo.net
            ::1 metrics.bar.org
        """.trimIndent()
        assertEquals(3, DnsRuleContent.count(hosts))
        assertEquals(0, RuleSetExpander.expandDetailed("RULE-SET", hosts, "REJECT", "hosts", null).items.size)
    }

    @Test
    fun `dns rule count skips what the kernel skips`() {
        val text = """
            # 注释
            ! adblock 注释
            [Adblock Plus 2.0]
            ||ads.example.com^
            @@||allow.example.com^
            0.0.0.0 ads.example.com
            /banner/
            *.wildcard.com
            ad-banner
            example.com
        """.trimIndent()
        // 计数：||ads、@@allow、hosts、裸通配、裸域名 = 5；正则/纯关键词跳过。
        assertEquals(5, DnsRuleContent.count(text))
    }

    @Test
    fun `dns rule count accepts loon rule lines`() {
        // 4.0.6：广告 MITM 补充表是 Loon 规则行格式，域名类计数、IP/URL 类跳过。
        val text = """
            # NAME: 广告拦截（MITM 补充）
            DOMAIN-KEYWORD,-logging.nextmedia.com
            DOMAIN-KEYWORD,adserv
            DOMAIN-SUFFIX,.tracker.net
            DOMAIN,exact.example.com
            DOMAIN-SUFFIX,policy.example.com,REJECT
            IP-CIDR,192.0.2.0/24,no-resolve
            URL-REGEX,^https://example\.com/ads/
        """.trimIndent()
        // 2 KEYWORD + 2 SUFFIX + 1 DOMAIN = 5；IP-CIDR/URL-REGEX 不计。
        assertEquals(5, DnsRuleContent.count(text))
    }

    @Test
    fun `dns rule count strips loon policy and keeps regex dollar`() {
        // 4.0.7：真实 Loon 行几乎都带第三段策略，必须剥掉再取值；
        // 正则里的 `$` 是行尾锚，不能被当成 adblock 修饰符截断；
        // DIRECT/PROXY 是白名单——域名类仍算可识别规则，keyword/regex 白名单不计拦截条数。
        val text = """
            #!name=广告拦截（MITM 补充）
            DOMAIN-KEYWORD,adserv,REJECT
            DOMAIN-SUFFIX,.tracker.net,REJECT
            DOMAIN,white.example.com,DIRECT
            DOMAIN-REGEX,^ad{1,3}s\.foo\.com$,REJECT
            DOMAIN-REGEX,^allow\.foo\.com$,DIRECT
            DOMAIN-KEYWORD,allowme,DIRECT
            IP-CIDR,192.0.2.0/24,no-resolve
            DOMAIN-SUFFIX,tail.example.com,REJECT,no-resolve
        """.trimIndent()
        // KEYWORD(adserv) + SUFFIX(tracker) + DOMAIN(white) + REGEX(ad{1,3}s) + SUFFIX(tail) = 5
        assertEquals(5, DnsRuleContent.count(text))
    }

    @Test
    fun `dns usable count matches kernel add_line`() {
        // 误拒：内核 add_line 认这三个黑洞地址的 hosts 行，校验器当成类型字符串丢掉了。
        assertEquals(1, RuleContentGuard.dnsUsableCount("0.0.0.0 ads.example"))
        assertEquals(1, RuleContentGuard.dnsUsableCount("127.0.0.1 tracker.example.com"))
        assertEquals(1, RuleContentGuard.dnsUsableCount("::1 metrics.example.org"))
        // 误收：`DOMAIN,invalid` 不含点，内核 valid_host 判否、skip_invalid，
        // 校验器只看「逗号后非空」就会报成功、实际装入 0 条。
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN,invalid"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-SUFFIX,localhost"))
        // 正常域名行照样计入
        assertEquals(1, RuleContentGuard.dnsUsableCount("DOMAIN,ok.example.com"))
        assertEquals(1, RuleContentGuard.dnsUsableCount("||ads.example.com^"))
        assertEquals(1, RuleContentGuard.dnsUsableCount("plain.example.net"))
        // 正则编不过 → 内核 skip，不能算
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,[unclosed"))
        assertEquals(1, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,^ad{1,3}s\\.foo\\.com$"))
        // JVM 认、Rust regex 不认：前瞻/后顾/反向引用。只看 JVM 会放行一份
        // 内核直接 skip 的列表，又回到「换源成功、装入 0 条」。
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,(?=ads).+"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,ads(?!x)"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,(?<=a)ds"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,(a)\\1"))
        // 命名分组两边都支持，不能误杀
        assertEquals(1, RuleContentGuard.dnsUsableCount("DOMAIN-REGEX,^(?<sub>ads)\\.example\\.com$"))
        // 纯 IP-CIDR / 端口这类共享 DNS 内核装不进去，必须保持 0
        assertEquals(0, RuleContentGuard.dnsUsableCount("IP-CIDR,192.0.2.0/24"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("PORT,8080"))
        // 混合：hosts 与域名行各自计入
        val mixed = """
            # comment
            0.0.0.0 ads.example
            DOMAIN-SUFFIX,.tracker.net
            DOMAIN,invalid
            IP-CIDR,10.0.0.0/8
        """.trimIndent()
        assertEquals(2, RuleContentGuard.dnsUsableCount(mixed))
    }

    @Test
    fun `hosts line counts every domain like kernel add_line`() {
        assertEquals(2, RuleContentGuard.dnsUsableCount("0.0.0.0 a.example b.example"))
        assertEquals(3, RuleContentGuard.dnsUsableCount("127.0.0.1 a.example b.example c.example # note"))
        assertEquals(2, RuleContentGuard.dnsUsableCount("::1 a.example b.example # c.example"))
        // 注释后的域名词不能被当成规则；无效域名不计。
        assertEquals(1, RuleContentGuard.dnsUsableCount("0.0.0.0 good.example bad"))
    }

    @Test
    fun `rust unsupported regex is rejected on sync and singbox entries too`() {
        // 评审 R5：4.1.5 只堵了导入/换源两个入口。日常同步走 DnsRuleContent，
        // sing-box JSON 的 domain_regex 只看 JVM —— 同一份 `(?=ads)` 仍能从
        // 这两个口子替换旧缓存，最后内核装入 0 条。
        val bad = "DOMAIN-REGEX,(?=ads)ads"
        assertEquals(0, RuleContentGuard.dnsUsableCount(bad))
        assertEquals(0, DnsRuleContent.count(bad))

        val json = """{"rules":[{"domain_regex":["(?=ads)ads"]}]}"""
        assertEquals(0, RuleContentGuard.count(json))
        assertEquals(0, RuleContentGuard.dnsUsableCount(json))

        // 正常正则（JVM 与 Rust 都认）不能被误杀。
        val good = """DOMAIN-REGEX,^ad[0-9]+s\.example\.com$"""
        assertEquals(1, DnsRuleContent.count(good))
        assertEquals(1, RuleContentGuard.dnsUsableCount(good))
        val okJson = """{"rules":[{"domain_regex":["^ad[0-9]+s\\.example\\.com$"]}]}"""
        assertEquals(1, RuleContentGuard.dnsUsableCount(okJson))

        // 混合源：不可用正则不计，同文件里的域名行照常计入（不能整份判 0）。
        val mixed = """
            DOMAIN-REGEX,(?=ads)ads
            DOMAIN-SUFFIX,.tracker.net
        """.trimIndent()
        assertEquals(1, DnsRuleContent.count(mixed))
    }

    @Test
    fun `conditional adblock rules are not counted as dns usable`() {
        // 内核只认 `@@`（放行）与 `$important`；`$third-party` 这类 DNS 判断不了，
        // 整条 skip。Kotlin 侧若照收就是「换源成功、实际装入 0 条」。
        assertEquals(0, RuleContentGuard.dnsUsableCount("||ads.example^\$third-party"))
        assertEquals(0, DnsRuleContent.count("||ads.example^\$third-party"))
        assertEquals(0, RuleContentGuard.dnsUsableCount("||ads.example^\$document,script"))
        // $important 内核接受，不能连带误杀。
        assertEquals(1, DnsRuleContent.count("||ads.example^\$important"))
        // 普通域名行不受影响。
        assertEquals(1, RuleContentGuard.dnsUsableCount("||ads.example^"))
    }

    @Test
    fun `java only regex and singbox json use the same guard on sync`() {
        // `\Q…\E` JVM 认、Rust regex 拒绝：两个入口都必须判 0。
        val quoted = """DOMAIN-REGEX,^ads\Q.example.com\E$"""
        assertEquals(0, RuleContentGuard.dnsUsableCount(quoted))
        assertEquals(0, DnsRuleContent.count(quoted))

        // 日常同步入口以前按纯文本计数，合法 sing-box JSON 会被误拒。
        val json = """{"rules":[{"domain":["ads.example"]}]}"""
        assertEquals(1, RuleContentGuard.count(json))
        assertEquals(1, DnsRuleContent.count(json))
        assertEquals(1, RuleContentGuard.dnsUsableCount(json))
    }

    @Test
    fun `single line html never counts as a domain rule`() {
        val html = "<!DOCTYPE html><html><body>upstream error</body></html>"
        org.junit.Assert.assertFalse(RuleContentGuard.validRuleValue("DOMAIN-SUFFIX", html))
        assertEquals(0, RuleContentGuard.validRuleCount(listOf(RuleItem("DOMAIN-SUFFIX", html, "reject"))))
    }

    @Test
    fun `cidr validation rejects hostnames and malformed prefixes`() {
        assertTrue(RuleContentGuard.validRuleValue("IP-CIDR", "1.2.3.0/24"))
        assertTrue(RuleContentGuard.validRuleValue("IP-CIDR6", "2001:db8::/32"))
        org.junit.Assert.assertFalse(RuleContentGuard.validRuleValue("IP-CIDR", "example.com/24"))
        org.junit.Assert.assertFalse(RuleContentGuard.validRuleValue("IP-CIDR", "999.2.3.0/24"))
        org.junit.Assert.assertFalse(RuleContentGuard.validRuleValue("IP-CIDR", "1.2.3.0/33"))
        org.junit.Assert.assertFalse(RuleContentGuard.validRuleValue("IP-CIDR6", "2001:db8::/129"))
    }

    @Test
    fun `mixed valid and invalid values only count the usable ones`() {
        val items = listOf(
            RuleItem("DOMAIN", "ads.example", "reject"),
            RuleItem("DOMAIN-SUFFIX", "<html>", "reject"),
            RuleItem("IP-CIDR", "10.0.0.0/8", "direct"),
        )
        assertEquals(2, RuleContentGuard.validRuleCount(items))
    }
}
