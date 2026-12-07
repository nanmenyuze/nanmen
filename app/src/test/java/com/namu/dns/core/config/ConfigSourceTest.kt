package com.namu.dns

import com.namu.dns.core.config.ConfigFormat
import com.namu.dns.core.config.ConfigSourceRegistry
import com.namu.dns.core.config.ConfigIssueLevel
import com.namu.dns.core.config.ConfigFile
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigSourceTest {
    @Test
    fun `clash logic rule keeps target policy after expressions with commas`() {
        val text = """
            mode: rule
            proxies:
              - name: n1
                type: ss
            proxy-groups:
              - name: g1
                type: select
                proxies:
                  - n1
            rules:
              - AND,((DOMAIN,a.example.com),(PROTOCOL,UDP)),DIRECT
              - OR,((DOMAIN,b.example.com),(PORT,443)),g1
              - NOT,((DOMAIN-SUFFIX,c.example.com)),REJECT
              - MATCH,DIRECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val rules = requireNotNull(result.config).rules
        assertEquals(listOf("direct", "g1", "block"), rules.map { it.action })
        assertEquals("((DOMAIN,a.example.com),(PROTOCOL,UDP))", rules[0].value)
        assertEquals("direct", result.config?.general?.finalPolicy)
    }

    @Test
    fun `clash group keeps load balance type and probe settings`() {
        val text = """
            mode: rule
            proxies:
              - name: n1
                type: ss
              - name: n2
                type: ss
            proxy-groups:
              - name: lb
                type: load-balance
                url: http://probe.example/generate_204
                interval: 120
                timeout: 3000
                tolerance: 80
                max-failed-times: 5
                strategy: round-robin
                lazy: true
                proxies:
                  - n1
                  - n2
            rules:
              - MATCH,lb
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val group = requireNotNull(result.config).proxyGroups.single()
        assertEquals("load-balance", group.type)
        assertEquals("http://probe.example/generate_204", group.testUrl)
        assertEquals(120, group.interval)
        assertEquals(3000, group.timeout)
        assertEquals(80, group.tolerance)
        assertEquals(5, group.failureThreshold)
        assertEquals("round-robin", group.lbMode)
        assertTrue(result.preview.issues.any { it.message.contains("lazy") })
        assertTrue(result.preview.partial.any { it.contains("lazy") })
    }

    @Test
    fun `loon pure ipv6 dns is bracketed and validated in preview`() {
        val text = """
            [General]
            dns-server = 2001:db8::53
            [Rule]
            FINAL,DIRECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        assertEquals("udp://[2001:db8::53]", result.config?.general?.dnsUpstream)

        val bad = ConfigSourceRegistry.parse(
            """
                [General]
                dns-server = 2001:db8::zz
                [Rule]
                FINAL,DIRECT
            """.trimIndent(),
        )
        assertFalse(bad.preview.canImport)
        assertTrue(bad.preview.issues.any {
            it.level == ConfigIssueLevel.ERROR && it.path.contains("line 2")
        })
    }

    @Test
    fun `saved source format reuses the same parser`() {
        val clash = """
            mode: rule
            proxies:
              - name: n1
                type: ss
            proxy-groups:
              - name: g1
                type: select
                proxies: [n1]
            rules:
              - MATCH,DIRECT
        """.trimIndent()
        assertFalse(ConfigSourceRegistry.parseAs(ConfigFormat.NATIVE, clash).preview.canImport)
        assertEquals(ConfigFormat.CLASH, ConfigSourceRegistry.parseAs(ConfigFormat.CLASH, clash).preview.format)
        assertTrue(ConfigSourceRegistry.looksLikeLegacyManifest("""{"version":1,"name":"old","dns":{"upstream":"system"}}"""))
        assertFalse(ConfigSourceRegistry.looksLikeLegacyManifest("""{"version":4,"general":{}}"""))
    }

    @Test
    fun `loon imports a direct only profile with ordered plugin references`() {
        val text = """
            [General]
            dns-server = system
            [Rule]
            FINAL,DIRECT
            [Plugin]
            https://example.test/first.lpx, enabled=true
            https://example.test/second.lpx, tag=Second, enabled=false
            https://example.test/first.lpx, enabled=false
            http://example.test/unsafe.lpx, enabled=true
            https://example.test/bad.lpx, enabled=maybe
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        assertEquals(0, result.preview.nodes)
        assertEquals(2, result.preview.modules)
        assertEquals(3, result.preview.warnings.size)
        assertEquals(listOf("first.lpx", "second.lpx"), result.plugins.map { it.url.substringAfterLast('/') })
        assertEquals(listOf(true, false), result.plugins.map { it.enabled })
        assertEquals("Second", result.plugins.last().name)
        assertEquals("direct", result.config?.general?.finalPolicy)
        assertEquals("system", result.config?.general?.dnsUpstream)
        assertFalse(ConfigSourceRegistry.preview(text.replace("FINAL,DIRECT", "FINAL,PROXY")).canImport)
    }

    @Test
    fun `loon imports port expressions and preserves IP rule options`() {
        val text = """
            [General]
            dns-server = system
            [Rule]
            DEST-PORT,80-443,DIRECT
            SRC-PORT,>=50000,REJECT
            IP-CIDR,192.0.2.0/24,REJECT,no-resolve,pre-matching
            IP-CIDR,192.0.2.0/24,REJECT
            FINAL,DIRECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertEquals(ConfigFormat.LOON, result.preview.format)
        assertTrue(result.preview.canImport)
        val rules = requireNotNull(result.config).rules
        assertEquals(listOf("DEST-PORT", "SRC-PORT", "IP-CIDR", "IP-CIDR"), rules.map { it.type })
        assertEquals(listOf("80-443", ">=50000"), rules.take(2).map { it.value })
        assertTrue(rules[2].noResolve)
        assertTrue(rules[2].preMatch)
        assertFalse(rules[3].noResolve)
        assertTrue(RuleLineParser.validPortExpression("<= 443"))
        assertFalse(RuleLineParser.validPortExpression("443-80"))
        assertEquals("SRC-PORT", RuleSetExpander.expand(
            "RULE-SET", "SRC-PORT,>=50000", "block", "Loon",
        ).single().type)
    }

    @Test
    fun `native json keeps unknown root and locates duplicate ids`() {
        val root = JSONObject(ConfigFile.fromAppConfig(AppConfig()).toJson())
        root.put("futureSection", JSONObject().put("enabled", true))
        root.put(
            "ruleSources",
            JSONArray()
                .put(JSONObject().put("id", "same").put("url", "https://a.example/ads.txt"))
                .put(JSONObject().put("id", "same").put("url", "https://b.example/ads.txt")),
        )
        val preview = ConfigSourceRegistry.preview(root.toString())
        assertEquals(ConfigFormat.NATIVE, preview.format)
        assertFalse(preview.canImport)
        assertTrue(preview.unknown.contains("futureSection"))
        assertTrue(preview.issues.any { it.level == ConfigIssueLevel.ERROR && it.path.contains("ruleSources") })
    }

    @Test
    fun `clash preview locates duplicate names and missing group member`() {
        val text = """
            mixed-port: 7890
            proxies:
              - name: n1
                type: ss
              - name: n1
                type: ss
            proxy-groups:
              - name: g1
                type: select
                proxies:
                  - n1
                  - missing
            rules:
              - DOMAIN,ad.example.com,REJECT
            script:
              - foo.js
        """.trimIndent()
        val preview = ConfigSourceRegistry.preview(text)
        assertEquals(ConfigFormat.CLASH, preview.format)
        assertFalse(preview.canImport)
        assertTrue(preview.issues.any { it.level == ConfigIssueLevel.ERROR && it.message.contains("重复节点名") })
        assertTrue(preview.issues.any { it.level == ConfigIssueLevel.ERROR && it.path.contains("proxy-groups") })
        assertTrue(preview.unknown.contains("script"))
    }


    @Test
    fun `valid clash rules can import but keep nodes out of config file`() {
        val text = """
            mode: rule
            mixed-port: 7890
            proxies:
              - name: n1
                type: ss
            proxy-groups:
              - name: g1
                type: select
                proxies:
                  - n1
            rules:
              - DOMAIN-SUFFIX,ad.example.com,REJECT
              - DOMAIN,ads.example.com,g1
              - MATCH,DIRECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertEquals(ConfigFormat.CLASH, result.preview.format)
        assertTrue(result.preview.canImport)
        assertEquals(2, result.preview.rules)
        assertEquals(2, result.config?.rules?.size)
        assertEquals("g1", result.config?.rules?.get(1)?.action)
        assertEquals("g1", result.config?.proxyGroups?.single()?.name)
        assertEquals("direct", result.config?.general?.finalPolicy)
        assertEquals(ConfigFile.SOURCE_CLASH, result.config?.sourceFormat)
    }

    @Test
    fun `loon imports nodes groups rules and dns`() {
        val text = """
            [General]
            dns-server = https://dns.alidns.com/dns-query
            dns-fallback = 223.5.5.5
            ipv6 = false
            [Proxy]
            node = ss, 1.2.3.4, 8388, aes-128-gcm, pass
            [Proxy Group]
            Proxy = select, node
            [Rule]
            DOMAIN,ad.example.com,REJECT
            DOMAIN,unknown.example.com,missing-policy
            DOMAIN-SUFFIX,bad.example.com,Proxy
            DOMAIN-WILDCARD,*.track.example.com,REJECT
            FINAL,Proxy
            [Script]
            script.js
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        val preview = result.preview
        assertEquals(ConfigFormat.LOON, preview.format)
        assertTrue(preview.canImport)
        assertEquals(1, preview.nodes)
        assertEquals(1, preview.groups)
        assertEquals(4, preview.rules)
        assertEquals(1, result.nodes.size)
        assertEquals("ss", result.nodes.single().type)
        assertEquals("Proxy", result.config?.proxyGroups?.single()?.name)
        assertEquals("Proxy", result.config?.general?.finalPolicy)
        assertEquals("https://dns.alidns.com/dns-query", result.config?.general?.dnsUpstream)
        assertEquals(true, result.config?.general?.blockAaaa)
        assertTrue(preview.issues.any { it.level == ConfigIssueLevel.WARNING && it.path.startsWith("[Rule] line") })
        assertTrue(preview.unknown.contains("Script"))
        assertTrue(result.config?.rules?.any { it.type == "DOMAIN-WILDCARD" } == true)
    }

    @Test
    fun `loon imports process and uid rules as app rules`() {
        val text = """
            [Proxy]
            node = ss, 1.2.3.4, 8388, aes-128-gcm, pass
            [Rule]
            PROCESS-NAME,com.example.app,REJECT
            UID,10001,REJECT
            DOMAIN,ad.example.com,REJECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        // 按 App 分流已支持：包名类规则保留包名，下发内核前由壳层解析成 UID。
        val types = result.config?.rules?.map { it.type } ?: emptyList()
        assertTrue(types.contains("PROCESS-NAME"))
        assertTrue(types.contains("UID"))
        assertEquals(
            "com.example.app",
            result.config?.rules?.first { it.type == "PROCESS-NAME" }?.value,
        )
    }

    @Test
    fun `non numeric uid value is rejected instead of silently kept`() {
        val text = """
            [Rule]
            UID,com.example.app,REJECT
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        // 包名写进 UID 字段是用户常见笔误，必须报错而不是下发一条永不命中的规则。
        assertTrue(result.preview.issues.any { it.level == ConfigIssueLevel.ERROR && it.message.contains("必须是数字") })
    }

    @Test
    fun `shadowrocket imports its supported subset`() {
        val text = """
            [General]
            dns-server = https://doh.pub/dns-query
            [Proxy]
            node = ss, 1.2.3.4, 8388, aes-128-gcm, pass
            [Rule]
            DOMAIN,ad.example.com,REJECT
            [URL Rewrite]
            ^http://example.com https://example.com
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertEquals(ConfigFormat.SHADOWROCKET, result.preview.format)
        assertTrue(result.preview.canImport)
        assertEquals(1, result.preview.nodes)
        assertEquals(1, result.nodes.size)
        assertEquals("https://doh.pub/dns-query", result.config?.general?.dnsUpstream)
        assertTrue(result.preview.partial.any { it.contains("URL Rewrite") })
        assertEquals(ConfigFile.SOURCE_SHADOWROCKET, result.config?.sourceFormat)
    }

    @Test
    fun `native json can import when no errors`() {
        val preview = ConfigSourceRegistry.preview(ConfigFile.fromAppConfig(AppConfig()).toJson())
        assertEquals(ConfigFormat.NATIVE, preview.format)
        assertTrue(preview.canImport)
    }

    @Test
    fun `loon hysteria2 node imports with password and sni`() {
        val text = """
            [Proxy]
            hy = Hysteria2, hy.example.com, 8443, "secret", sni=cdn.example.com, skip-cert-verify=true
            [Proxy Group]
            Proxy = select, hy
            [Rule]
            FINAL,Proxy
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val node = result.nodes.single()
        assertEquals("hysteria2", node.type)
        assertEquals("secret", node.password)
        assertEquals("cdn.example.com", node.sni)
        assertTrue(node.insecure)
        assertTrue(node.tls)
    }

    @Test
    fun `loon tuic node imports with uuid password and sni`() {
        val text = """
            [Proxy]
            tu = TUIC, tuic.example.com, 443, 11111111-1111-4111-8111-111111111111, demo-pass, sni=cdn.example.com, skip-cert-verify=true
            [Proxy Group]
            Proxy = select, tu
            [Rule]
            FINAL,Proxy
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val node = result.nodes.single()
        assertEquals("tuic", node.type)
        assertEquals("11111111-1111-4111-8111-111111111111", node.uuid)
        assertEquals("demo-pass", node.password)
        assertEquals("cdn.example.com", node.sni)
        assertTrue(node.insecure)
        assertTrue(node.tls)
        assertEquals(true, node.udp)
    }

    @Test
    fun `loon anytls node imports with password and sni`() {
        val text = """
            [Proxy]
            at = AnyTLS, anytls.example.com, 443, demo-pass, sni=cdn.example.com, skip-cert-verify=true
            [Proxy Group]
            Proxy = select, at
            [Rule]
            FINAL,Proxy
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val node = result.nodes.single()
        assertEquals("anytls", node.type)
        assertEquals("demo-pass", node.password)
        assertEquals("cdn.example.com", node.sni)
        assertTrue(node.insecure)
        assertTrue(node.tls)
    }

    @Test
    fun `loon hysteria2 salamander obfs imports password`() {
        val text = """
            [Proxy]
            hy = Hysteria2, hy.example.com, 8443, "secret", obfs=salamander, obfs-password=obfs-pass
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        val node = result.nodes.single()
        assertEquals("hysteria2", node.type)
        assertEquals("secret", node.password)
        assertEquals("salamander", node.method)
        assertEquals("obfs-pass", node.flow)
        assertTrue(result.preview.issues.isEmpty())
    }

    @Test
    fun `loon hysteria2 gecko obfs imports password`() {
        val text = """
            [Proxy]
            hy = Hysteria2, hy.example.com, 8443, "secret", obfs=gecko, obfs-password=obfs-pass
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        val node = result.nodes.single()
        assertEquals("hysteria2", node.type)
        assertEquals("gecko", node.method)
        assertEquals("obfs-pass", node.flow)
        assertTrue(result.preview.issues.isEmpty())
    }

    @Test
    fun `loon hysteria2 unknown obfs is rejected`() {
        val text = """
            [Proxy]
            hy = Hysteria2, hy.example.com, 8443, "secret", obfs=shadow, obfs-password=x
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.nodes.isEmpty())
        assertTrue(result.preview.issues.any { it.message.contains("Salamander/Gecko") })
    }

    @Test
    fun `loon vless reality node imports public key short id fingerprint and vision`() {
        val text = """
            [Proxy]
            rl = VLESS, reality.example.com, 443, 11111111-1111-4111-8111-111111111111, security=reality, public-key=YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY, short-id=abcd1234, client-fingerprint=chrome, flow=xtls-rprx-vision, sni=www.microsoft.com
            [Proxy Group]
            Proxy = select, rl
            [Rule]
            FINAL,Proxy
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.preview.canImport)
        val node = result.nodes.single()
        assertEquals("vless", node.type)
        assertEquals("YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY", node.realityPublicKey)
        assertEquals("abcd1234", node.realityShortId)
        assertEquals("chrome", node.clientFingerprint)
        assertEquals("xtls-rprx-vision", node.flow)
        assertTrue(node.tls)
        assertTrue(result.preview.issues.isEmpty())
    }

    @Test
    fun `loon reality without public key is rejected`() {
        val text = """
            [Proxy]
            rl = VLESS, reality.example.com, 443, 11111111-1111-4111-8111-111111111111, security=reality
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.nodes.isEmpty())
        assertTrue(result.preview.issues.any { it.message.contains("public-key") })
    }

    @Test
    fun `loon reality with ws is rejected`() {
        val text = """
            [Proxy]
            rl = VLESS, reality.example.com, 443, 11111111-1111-4111-8111-111111111111, security=reality, public-key=YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY, transport=ws, path=/ws
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.nodes.isEmpty())
        assertTrue(result.preview.issues.any { it.message.contains("TCP") })
    }

    @Test
    fun `loon vless unknown flow is rejected`() {
        val text = """
            [Proxy]
            rl = VLESS, reality.example.com, 443, 11111111-1111-4111-8111-111111111111, flow=xtls-rprx-direct
        """.trimIndent()
        val result = ConfigSourceRegistry.parse(text)
        assertTrue(result.nodes.isEmpty())
        assertTrue(result.preview.issues.any { it.message.contains("flow") })
    }
}
