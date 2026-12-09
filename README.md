# 南门 DNS 5.0（内核 1.4.0，versionCode 306）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v5.0/NanmenDNS-5.0-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v5.0/NanmenDNS-5.0-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v5.0/NanmenDNS-5.0-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v5.0)
> **历史版本**：[4.9.14](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.14) · [4.9.13](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.13) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-09 5.0 正式版。4.9.14 已经把「通道级放行」跑通了（`mitmBypassed 9`，`api.m.jd.com` 失败从 23 次降到 2 次），但放行窗口只活在本次运行的内存里：冷启、或者隔几小时第一次打开京东国补，还是要先把同一条通道撞两次墙，用户看到的就是**「请检查网络」，然后页面自己又好了**。证书绑定是 App 的稳定属性，不该每次重来。
>
> **修法**
> ① **通道跨启动继承**：内核新增 `mitm.pinned_channels`（`host|ip`），壳层 `MitmPinnedStore` 每 30 秒与停止前各取一次 `nativeMitmPinned()` 落盘（7 天保留、64 条上限），下次启动直接当它已在放行期——第一条连接就透明转发，不再先失败两次。
> ② **该记的记**：只有「确认过的通道级」条目才导出，域名级放行依赖具体连接形状，跨启动继承会把整域错误停掉，所以不导出。
> ③ **越界 authority 就地拦截**：h2 连接合并里，`:authority` 越界且本身判定为拦截的流直接按拦截应答（含 gRPC 三种形态），不再回 421 让客户端重连一次再被 BLOCK。4.9.14 报告里 21 次越界有 11 次是 `cm.bilibili.com`，这一轮全部省掉。
> ④ **失败计数表成功路径也清过期**：只在失败路径清理时，长时间只成功不失败的运行会让过期键留到下一次失败才回收。
>
> 保持不变：「每 stream 按 :authority 重新决策」仍是硬约束（规则按流取 host，IP authority 才回退连接域名）；上游池键首段是域名而非 IP；`decisionCache` 的 key 含 domain + ip + port + kind + uid + sniffed；后缀规则按标签边界匹配；放行粒度仍是 `host@ip`。
>
> 构建验证：内核 1.4.0（Rust 755 单测 + 122 MITM 集成测试全过）；Android 单测/lint/assembleRelease 通过；M0 清洁构建通过。

# 南门 DNS 4.9.14（内核 1.3.8，versionCode 305）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.14/NanmenDNS-4.9.14-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.14/NanmenDNS-4.9.14-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.14/NanmenDNS-4.9.14-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.14)
> **历史版本**：[4.9.13](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.13) · [4.9.12](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.12) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-09 4.9.14 正式版。4.9.13 的报告把每一环都打出来了：`api.m.jd.com` 15 次失败全是 `uid=None dst=240e:83:204:b::21 通道1…15次`，计数涨到 15 却一直「单条跳过」。病根是 4.9.13 里留的豁免——**通道成功过就永不封**。京东把主栈和 pinned 栈连到同一个 `(域名, IP)`，同一把键上成功与 CertificateUnknown 交替，有豁免就永远到不了阈值。
>
> **修法**
> ① **去掉豁免**：成功只清零计数，之后的失败重新连续攒；偶发失败攒不满，能攒满的只可能是连续被拒。
> ② 阈值不变：域名 5 分钟内成功过 → 同一通道连拒 2 次只放行该通道；从未成功 → 连拒 3 次。
> ③ `uid=None` 只做通道级，不做整域。
>
> 构建验证：内核 1.3.8（Rust 751 单测 + 121 MITM 集成测试全过）；Android 502 全过；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.13（内核 1.3.7，versionCode 304）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.13/NanmenDNS-4.9.13-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.13/NanmenDNS-4.9.13-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.13/NanmenDNS-4.9.13-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.13)
> **历史版本**：[4.9.12](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.12) · [4.9.11](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.11) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-09 4.9.13 正式版。4.9.12 的真机报告里，`api.m.jd.com` 23 次 CertificateUnknown、放行一次都没触发——判定要求「同一条通道连续失败 3 次」，而实际流量里 IPv6 连接常查不到归属 UID，计数在未知归属分支被丢掉了。
>
> **判定重做**
> ① **归属未知也记账**：用占位 UID 作键（诊断显示 `uid=?`），键里仍带域名+目的 IP，范围只有一条通道；未知归属只允许通道级，绝不整域。
> ② **有成功证据就快速收敛**：域名 5 分钟内成功过，说明它本来能解密，同一通道再失败一次即只放行这条通道。
> ③ **没有成功证据退回老行为**：近期从未成功过才连败 3 次整域放行。
> ④ **成功过的通道永不封**：通道自身成功过，之后的失败一律按偶发处理。
> ⑤ **日志带证据**：`单条跳过` 打印 `uid/dst/通道 N 次/域名 N 次`，下次报告能直接看出哪一环没收敛。
>
> 构建验证：内核 1.3.7（Rust 751 单测 + 121 MITM 集成测试全过）；Android 502 全过；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.12（内核 1.3.6，versionCode 303）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.12/NanmenDNS-4.9.12-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.12/NanmenDNS-4.9.12-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.12/NanmenDNS-4.9.12-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.12)
> **历史版本**：[4.9.11](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.11) · [4.9.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.10) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.12 正式版。安卓上的证书绑定有三类：硬编码 CertificatePinner、独立 TLS 栈（cronet / mars / 自研 boringssl）、Android 7+ 不信任用户 CA。最常见也最隐蔽的是第二类——主栈照常解密，只有某条接口单独 pin。旧逻辑按域名整条放行，于是「服务详情一直转圈」的同时，同域名的普通接口也一起失去去广告能力。
>
> **放行粒度从域名下沉到通道**
> ① **键改成 `(UID, 域名, 目的IP)`**（`core/src/mitm/rewrite.rs` 的 `BypassKey`）：哪条通道被 pin，就只放弃那条；同域名的其他目的地址、以及别的 App，继续解密改写。取不到目的 IP 时退回域名级（`None`），覆盖全部地址。
> ② **判定链下沉**（`core/src/mitm/mod.rs`、`core/src/netstack.rs`）：TCP 嗅探等待、TCP MITM 判定、UDP/QUIC 迫降三处都带上了目的地址，握手失败只标记当次连接的目标 IP。
> ③ **窗口按次数加长**：连续 3 次失败才放行，首次 1 分钟，同一通道再命中就翻倍，封顶 30 分钟。证书绑定是稳定属性，不再每分钟重试三遍。
> ④ **诊断可读**：`host@1.2.3.4(uid=…,剩…s)` 表示只放行该通道，`host(*)` 表示整域；「MITM 放行历史」补上次数与通道说明，MITM 页文案同步改成通道级。
>
> 构建验证：内核 1.3.6（Rust 749 项全过，新增通道隔离 / 域名级覆盖 / 窗口翻倍 3 个测试）；Android 单元测试全过；assembleRelease 通过。

# 南门 DNS 4.9.11（内核 1.3.5，versionCode 302）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.11/NanmenDNS-4.9.11-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.11/NanmenDNS-4.9.11-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.11/NanmenDNS-4.9.11-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.11)
> **历史版本**：[4.9.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.10) · [4.9.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.9) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.11 正式版。4.9.10 复测：buildNative 已降到 **374 ms**，配置只序列化/解析了一遍的假设被打破——壳层剩下的钱主要花在 1.9 MB JSON 的来回倒手上。
>
> **配置 JSON 只走一趟**
> ① **`buildNativeObject`**（`ConfigStore`）：构建直接产出 `JSONObject`，MTU 回填、冻结快照都在这份对象上做，只在真正下发给内核时 `toString()` 一次。旧链路是「序列化 → 解析 → 序列化 → 解析」来回倒 1.9 MB。
> ② **冻结接受对象**：`freezeRollbackRules(context, JSONObject)` 直接改写对象并返回，不再解析第二遍、也不再自己做一次 `toString()`。字符串入口保留给导出与旧调用方。
>
> **诊断**
> ③ **「其他」段分项**：新增「收尾 落盘 X ms · DNS 记录 Y ms」，覆盖回滚快照落盘（两代约 3.8 MB）与 DNS 生效记录这两处同样要摸 1.9 MB 的动作。
>
> 构建验证：Android 502 全过；内核沿用 1.3.5（未改 Rust）；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.10（内核 1.3.5，versionCode 301）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.10/NanmenDNS-4.9.10-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.10/NanmenDNS-4.9.10-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.10/NanmenDNS-4.9.10-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.10)
> **历史版本**：[4.9.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.9) · [4.9.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.8) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.10 正式版。4.9.9 复测：回滚快照 265 ms 里「哈希 0 · 比对 11 · 写入 0」，说明时间不在冻结本身，而在冻结前后的准备与 JSON 往返；这一版补上分项并顺手砍掉两处白干的活。
>
> **回滚快照**
> ① **伴生 `.src` 不再无条件重写**（`ConfigStore.freezeRollbackRules`）：原文没变时，10 万行的表每次启动还要写一遍 3 MB 的 `.src`。现在先比 SHA-256，一致就跳过写盘。
> ② **冻结分项补齐**：新增「原文补齐 / 解析 / 序列化」，与原有的冻结份数、哈希、比对、写入并列，下一份报告就能定位那 250 ms 花在哪一段。
>
> **分流展开**
> ③ **包名规则预筛换 token**：`PROCESS-NAME` / `APP-NAME` / `APP,` 三个 token 都不出现就整份跳过。旧写法查 `APP`、`PROCESS`，国内直连里一条 `apple.com` 就会让它逐行扫十万行。
>
> 构建验证：Android 502 全过；内核沿用 1.3.5（未改 Rust）；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.9（内核 1.3.5，versionCode 300）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.9/NanmenDNS-4.9.9-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.9/NanmenDNS-4.9.9-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.9/NanmenDNS-4.9.9-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.9)
> **历史版本**：[4.9.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.8) · [4.9.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.7) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.9 正式版。4.9.8 真机复测：启动 1742 → **1428 ms**，buildNative 984 → **655 ms**。这一版继续削剩下的两块：
>
> **分流展开（338 ms）**
> ① 包名规则判定不再重复扫描（`AppRuleSetRewriter`）：`prepareFile` 刚判过「有没有包名规则」，`rewrite` 又对同一份 3 MB 正文扫一遍；现在把判定结果传进去，一次启动每份规则集只扫一次。
> ② 判定前先做单词预筛：三种类型分别含 `APP` / `PROCESS`，正文里两个词都没有时直接返回，纯域名表不再逐行解析十万行。
>
> **回滚快照（267 ms）**
> ③ 摘要复用（`ConfigStore.freezeOneFile`）：快照文件名就是正文 SHA-256，这段摘要 `applied_rule_sets` 已算过，不再对同一批字节算第二遍。
> ④ 旧快照比对走摘要缓存（`RuleFileCache.digestOnly`）：比对改为「哈希相等即字节相等」，同一进程重连时旧快照没动过就直接命中，不再每次读 3 MB 回来逐字节比。
>
> **诊断**
> ⑤ `buildNative 分项` 细化到「规则集 / HTTP 下沉」与「冻结份数 · 哈希 · 比对 · 写入」，下一轮能直接看出钱花在读、算还是写。
>
> 构建验证：Android 502 全过；内核沿用 1.3.5（未改 Rust）；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.8（内核 1.3.5，versionCode 299）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.8/NanmenDNS-4.9.8-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.8/NanmenDNS-4.9.8-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.8/NanmenDNS-4.9.8-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.8)
> **历史版本**：[4.9.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.7) · [4.9.6](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.6) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.8 正式版。启动耗时的大头已从内核转到壳层，这一版把壳层对规则集的重复读取合并成一趟：
>
> **壳层规则集读取**
> ① **同一次启动只读一遍**（新增 `RuleFileCache.kt`）：内容摘要、分流展开前的包名展开、回滚冻结前的原文补齐、冻结副本的字节快照，过去各自整表读一遍。现在按「路径 + 长度 + mtime」复用正文、SHA-256 与「是否含包名规则」，文件被订阅更新覆盖或被我们回写后自动失效；缓存正文有总量上限，不会把几十 MB 常驻进程。
> ② **包名规则预筛不再复制全文**（`AppRuleSetRewriter.kt`）：旧实现为了判断「有没有包名规则」会把十万行正文整份转小写，现在改用与落盘判定同口径的单遍扫描，省掉一次 3 MB 字符串分配与随之而来的 GC。
> ③ **配置没变不再重写快照**（`ConfigStore.commitRollback`）：一次启动要写两代约 1.9 MB×2，切网重连时这份 JSON 常常一个字节都没变，现在内容一致直接跳过写盘。
> ④ **buildNative 分项计时**（`ConfigStore.kt`、`NamuVpnService.kt`、`Diagnostics.kt`）：诊断报告新增「buildNative 分项：规则集摘要 / 分流展开 / 序列化 · 回滚快照」，上一版只能看到 buildNative 一个总数。
>
> 构建验证：Android 503 全过；内核沿用 1.3.5（未改 Rust）；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.7（内核 1.3.5，versionCode 298）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.7/NanmenDNS-4.9.7-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.7/NanmenDNS-4.9.7-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.7/NanmenDNS-4.9.7-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.7)
> **历史版本**：[4.9.6](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.6) · [4.9.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.5) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.7 正式版。针对真机启动诊断的规则编译与计数修正：
>
> **启动链路**
> ① **同一规则集只展开一次**（`core/src/engine.rs`、`core/src/lib.rs`）：预检、DNS 过滤和分流共用 `expand_rule_sets` 的结果，DNS 与分流各自建索引；十万级分流的单次读取不再重复，坏规则集仍在停旧内核前拒绝。广告表也只在构建 DNS 过滤时读取一次，不再预检、正式加载各读一遍。
> ② **启动分段计时**（`NamuVpnService.kt`、`RuntimeRepository.kt`、`Diagnostics.kt`）：记录 TUN、buildNative（含回滚快照）、nativeStart 和总耗时，诊断报告输出分段与配置大小；内核日志同时给出展开 / DNS / 分流三段耗时，便于继续定位首条日志之前的约 1.4 秒。
>
> **诊断与规则语义**
> ③ **分流规则数低报**（`core/src/stats.rs`、`ApplyCoordinator.kt`）：统计新增真实 `routeRules`，诊断显示内核实际编译条数，并注明其中快照下发多少、规则集直读和内置 CN 域名多少，不再把顶层 `rules` 引用行当成加载规模。
> ④ **`GEOIP,LAN` / `GEOIP,TELEGRAM` 被丢弃**（`core/src/engine.rs`）：两者按 Clash/Meta 合法伪代码处理；`LAN` 覆盖 RFC1918、回环、链路本地、组播及 IPv6 ULA/LL，`TELEGRAM` 使用官方 IPv4/IPv6 段快照匹配；其他拼写错误仍告警拒绝。
>
> 构建验证：Rust 945、Android 497 全过；内核 1.3.5，JNI 40 符号 × 2 ABI；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.6（内核 1.3.4，versionCode 297）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.6/NanmenDNS-4.9.6-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.6/NanmenDNS-4.9.6-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.6/NanmenDNS-4.9.6-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.6)
> **历史版本**：[4.9.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.5) · [4.9.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.4) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-08 4.9.6 正式版。4.9.5 后 10 项审计：
>
> **规则解析与回滚**
> ① **Clash 行内列表递归导致内核退出**（`engine.rs`、`ruleset.rs`）：共用行内列表解析器，先识别 `payload:`、方括号列表和普通行，再逐项解析；解析不出的条目跳过并记录，移除把整行重新交给自身的递归。`[DOMAIN,a]`、`[DOMAIN,a,no-resolve]` 不再被拆坏。
> ② **规则集回滚失败后仍删除备份**（`Actions.kt`）：导入、换源和后台同步共用提交锁；新缓存先暂存并校验，再替换正式文件。回滚时校验旧文件已恢复，成功后才删备份；还原失败保留副本并明确报错。
> ③ **晚到的 304 写回旧同步状态**（`Actions.kt`）：下载开始时记录模块版本与校验元数据，提交时统一复核。正文更新、依赖更新、仅更新元数据的 304 走同一检查；期间发生重导入或换源就丢弃旧结果，保留新版本的 ETag 和状态。
> ④ **热重载失败仍显示「与生效一致」**（`ConfigStore.kt`、`ApplyCoordinator.kt`）：已应用快照记录模块版本、规则源地址、更新时间和正文摘要；诊断页按内容版本比较。应用失败时继续显示实际运行的旧版本，并标明新版本应用失败。
> ⑤ **规则集加载条数串到新版本**（`AppContainer.kt`、`Actions.kt`）：按规则源 ID 和已应用版本绑定内核计数；换源或改正文后显示「待应用」，停用后清掉旧计数，等对应版本确认加载后再显示条数。
>
> **导入与预览口径**
> ⑥ **整表 REJECT 的导入校验与加载口径不同**（`Actions.kt`、`RuleSetImport.kt`）：按最终策略分别统计 DNS 可拦条目和连接层规则。纯 IP、CIDR 表允许按 REJECT 导入分流，并提示仅 DNS 模式下无法执行；两层都没有有效规则时拒绝替换旧源。
> ⑦ **多域名 hosts 预览少计**（`RuleSetExpander.kt`）：预览复用内核计数口径，每行逐个统计有效域名，遇到注释停止；导入提示、换源校验和实际加载用同一组规则样例对照。
> ⑧ **回滚规则集仍可能用旧 UID**（`ConfigStore.kt`、`NamuVpnService.kt`）：回放时用快照里的包名原文重新解析 UID，确认新副本写盘成功后再应用。原文读不到或重写失败时，明确报出该规则集并中止该快照的应用；用户直接写入的数字 UID 保持原语义。
>
> **发布事务与通知**
> ⑨ **删除模块时导出可能缺正文**（`Actions.kt`）：把模块删除纳入和导入、同步相同的发布事务。导出从同一版本读取清单和正文，并在前后校验版本；检测到并发删除就重读整份快照。
> ⑩ **相同内容的脚本通知互相覆盖**（`NamuVpnService.kt`）：每条通知入队时生成并持久化唯一 ID。重试沿用该 ID，两条独立通知各有自己的 ID；投递成功后再移除队列记录。
>
> 构建验证：Rust 943、Android 497 全过；lintDebug / lintVitalRelease 0 errors / 0 warnings；内核 1.3.4，JNI 40 符号 × 2 ABI；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.5（内核 1.3.3，versionCode 296）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.5/NanmenDNS-4.9.5-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.5/NanmenDNS-4.9.5-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.5/NanmenDNS-4.9.5-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.5)
> **历史版本**：[4.9.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.4) · [4.9.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.3) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.5 正式版。4.9.4 后 14 项审计：
>
> **DNS 规则解析**
> ① **前导点被当精确域名，子域漏拦**（`engine.rs`）：`.example.org` 归一化前按后缀处理，父域、一级/多级子域都命中，`notexample.org` 放行；普通裸域名仍精确匹配。
> ② **裸通配与 Clash payload 在 DNS 入口整段跳过**（`engine.rs`、`ruleset.rs`）：识别 `payload:`、YAML `-` 列表、行内列表与引号；`*.example.org`、`+.example.org` 按后缀载入，混合表不再“整份导入成功、部分条目消失”。
> ③ **hosts 一行多个域名只拦第一个**（`engine.rs`）：逐个校验并载入同一行的域名，遇到注释停止；按实际成功域名数计数。
> ④ **有条件的 `@@` 白名单扩成整域放行**（`engine.rs`）：`$third-party`、`$domain` 等 DNS 无法判断的例外明确跳过；`$document`/`$all` 等无额外维度的例外仍按无条件白名单。
>
> **规则集来源与策略**
> ⑤ **换源后重新导入仍走旧策略**（`RuleSetImport.kt`、`Actions.kt`）：按稳定来源 ID 与 URL 共同识别同一来源，原位更新策略并删除重复引用，旧 DIRECT 引用不会再排在前面优先命中。
> ⑥ **整表 REJECT 仍可能放行**（`Actions.kt`、`engine.rs`、`ConfigStore.kt`、`Dialogs.kt`）：REJECT 导入保留分流引用；DNS 过滤以 `force_block` 载入，表内 DIRECT/PROXY/组名不再当白名单，IP-CIDR/GEOIP 等地址规则跳过并交给连接层。导入提示分别显示实际可用条数、例外数和跳过的地址规则数。
> ⑦ **规则集页一直显示下载行数**（`Models.kt`、`ConfigStore.kt`、`AppContainer.kt`、`RoutingScreen.kt`、`lib.rs`）：内核按 `ads_file_ids` 的稳定来源 ID 上报加载数；界面分别显示“下载 X 条 · 加载 Y 条”，旧缓存明确标注。
> ⑧ **IP 规则在 DNS 与连接层优先级不同**（`engine.rs`）：rule 模式下普通 IP-CIDR/IP-CIDR6/GEOIP 延后到域名规则之后登记，不再占位放行本应由后续域名规则拦截的查询；pre-matching 拦截仍保持优先。
> ⑨ **纯过滤模式把自动降级的直连当白名单**（`engine.rs`）：记录原始 DIRECT 标记；只有用户明确写下的本地 DIRECT 才获得广告过滤豁免，PROXY 降级来的直连不再跳过过滤。
>
> **连接层与别名**
> ⑩ **普通 REJECT 被嗅探域名额外触发**（`engine.rs`）：嗅探来源只查独立广告规则，不再重跑整张 DNS 顺序表；普通分流规则继续按真实上下文判定。
> ⑪ **CNAME 复查提前认定白名单已生效**（`engine.rs`）：别名复查沿用首次判定确认的放行结果；前面仍有端口/UID 等待判定规则时，本地 DIRECT 不能豁免整条链。
> ⑫ **`[Host]` 别名查上游少了 rebind 检查**（`dns.rs`）：别名分支复用标准上游应答校验，在构造回包和登记反查前执行重绑定拦截。
>
> **规则测试**
> ⑬ **「测试规则」拿 `0.0.0.0` 当目标 IP**（`lib.rs`、`NativeCore.kt`、`Dialogs.kt`）：未知 IP 作为独立状态；只有提供实际 IP 时才判 IP-CIDR/GEOIP，否则标记“待判定”并明确未参与匹配。
> ⑭ **热重载失败后仍用刚保存的规则测试**（`Dialogs.kt`）：提供“测试生效配置”和“预览已保存配置”两个入口；生效模式只读 `lastAppliedJson` 快照，已保存模式才重新构建配置。
>
> 构建验证：Rust 941、Android 492 全过；lintDebug / lintVitalRelease 0 issues；内核 1.3.3，JNI 40 符号 × 2 ABI；M0 清洁构建、assembleRelease 通过。

# 南门 DNS 4.9.4（内核 1.3.2，versionCode 295）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.4/NanmenDNS-4.9.4-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.4/NanmenDNS-4.9.4-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.4/NanmenDNS-4.9.4-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.4)
> **历史版本**：[4.9.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.3) · [4.9.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.2) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.4 正式版。4.9.3 后 14 项审计：
>
> **诊断、统计与日志**
> ① **诊断混用已生效与当前保存值**（`ConfigStore.kt`、`ApplyCoordinator.kt`、`DiagnosticsScreen.kt`）：配置快照记录模块版本/启用名单/规则集名单；诊断分别显示已生效与待应用，旧快照明确标注未记录，热重载失败不再把新模块显示成已生效。
> ② **诊断在主线程反复读取全量内核统计**（`ApplyCoordinator.kt`、`DiagnosticsScreen.kt`）：摘要改到 IO 计算并缓存，规则数直接取配置快照的展开数组，不再为一次重绘调用全量 JNI。
> ③ **ANY 合并耗时混入上游平均**（`dns.rs`、`stats.rs`）：上游只在实际发出查询时计样本；ANY 端到端耗时单独记录为 `dnsAnyAvgMs`。
> ④ **DNS 转 TCP 重试跨会话累加**（`dns.rs`、`stats.rs`）：`dnsTcpRetry` 收入当前 `Stats`，与其他计数同快照，断开重连后从零开始。
> ⑤ **导出 DNS 日志卡界面和日志写入**（`dns_log.rs`、`DnsLogsScreen.kt`）：锁内只复制快照，排序和序列化移到锁外；页面读取与格式化改到后台。
> ⑥ **日志满后「跟随最新」失效**（`DnsLogsScreen.kt`、`LogsScreen.kt`）：自动滚动改由最后一条可见日志 ID 触发，替换旧记录时列表长度不变也能继续跟随。
> ⑦ **同名导出可能两份都保不住**（`Actions.kt`）：MediaStore 先以 `IS_PENDING` 写入并发布新条目，成功后才删除同名旧文件；写入或发布失败清理新条目，保留原文件。
>
> **调度与脚本**
> ⑧ **手动断开后重新连接补跑旧任务**（`cron.rs`）：手动停止同步清空待执行记录，并递增调度与事件代次；切网重建仍保留有效期内的任务。
> ⑨ **已入队脚本在旧会话停止后仍执行**（`cron.rs`、`lib.rs`）：延迟任务捕获内核会话，进入脚本线程前与最终 `validate` 双重校验，旧会话任务直接失效。
> ⑩ **函数式 Cron 导入静默丢参数**（`ModuleParser.kt`）：保留并解析 `script("...", {...})` 的参数对象与尾部 `enable`/`timeout`/`tag` 等选项；无法识别的内容在导入预览标出。
> ⑪ **同一会话过期 Cron 无补跑时限**（`cron.rs`）：普通调度与切网接手共用 120 秒窗口，超窗只计算下一次触发。
> ⑫ **脚本已超时仍发布排队通知**（`script.rs`）：通知入队前复用截止时间与取消检查，已判超时或调用方放弃的任务不再产生通知。
> ⑬ **通知先删队列副本且 ID 撞号**（`NamuVpnService.kt`）：改为持久 backlog，投递成功后才移除；临时失败/中途退出保留补投，每条独立通知使用独立 ID。
> ⑭ **「已触发 0 条 generic」实际已排队**（`cron.rs`、`lib.rs`、`NativeCore.kt`、`ProfileEditor.kt`）：触发接口分别返回已启动/已排队数量，界面按真实结果提示。
>
> 构建验证：Rust 930、Android 489 全过；lintDebug / lintVitalRelease 0 issues；内核 1.3.2，JNI 40 符号 × 2 ABI；M0 清洁构建、assembleRelease 通过。
>
# 南门 DNS 4.9.3（内核 1.3.1，versionCode 294）

> **4.9.3 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.3/NanmenDNS-4.9.3-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.3/NanmenDNS-4.9.3-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.3/NanmenDNS-4.9.3-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.3)
> **历史版本**：[4.9.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.2) · [4.9.1](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.1) · [4.9.0](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.0) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.3 正式版。4.9.2 后 11 项审计：
>
> **配置导入与订阅刷新**
> ① **URL 导入成功后后台刷新失败**（`ConfigSource.kt`、`ConfigRepository.kt`、`Actions.kt`）：配置保存首次识别的来源类型；首次导入与后台刷新复用对应解析器，旧版 JSON manifest 保留独立入口。刷新解析或应用失败时保留已生效配置。
> ② **Clash 逻辑规则读错目标策略**（`ConfigSource.kt`）：AND/OR/NOT 复用顶层逗号分割器，先剥整条引号和尾部修饰符，再分别解析表达式、目标策略与 `no-resolve` 等参数；表达式内逗号不再被固定取第三段。
> ③ **Loon、小火箭导入同名节点继续用旧地址**（`NodeIdentity.kt`、`ConfigRepository.kt`）：同名且连接参数不同生成唯一名称，同步改写导入配置的策略组成员、`node:` 规则与 FINAL；基础配置的已选节点不跟着改名。
> ④ **URL 地址与已下载正文错配**（`Dialogs.kt`）：下载结果绑定当时地址；编辑地址或开始新下载立即清空旧预览，确认时只接受当前地址对应的正文。
> ⑤ **Clash 文件导入改写策略组类型和探测参数**（`ConfigSource.kt`）：与订阅入口共用策略组字段解析，保留 `load-balance`、`url-test`、`fallback` 及探测 URL、间隔、超时、容差和失败阈值；无法应用的字段在预览中明确提示。
> ⑥ **Loon、小火箭纯 IPv6 DNS 导致整份配置保存失败**（`ConfigSource.kt`）：纯 IPv6 地址加方括号后再生成 UDP URI；预览阶段调用与保存一致的 DNS 校验，并提示具体行。
> ⑨ **带引号的 Clash 应用规则丢失原始包名**（`AppRuleSetRewriter.kt`）：原文保留与规则改写共用同一解析器，识别整条引号包裹的 `APP-NAME,...`；原文 `.orig` 写入成功后才发布 UID 副本，重装或 304 后可重新解析。
>
> **回滚与 UID 快照**
> ⑦ **回滚后 MITM 应用名单和金融保护仍用旧 UID**（`ConfigStore.kt`、`FinanceProtect.kt`）：快照保留应用名单原始包名及模式；冷启动回退、热重载回退和切网恢复时重新解析 `app_uids` 与金融 UID，并重算解析失败状态。
> ⑧ **回滚中的外部 RULE-SET 沿用旧 UID**（`ConfigStore.kt`、`AppRuleSetRewriter.kt`）：冻结时保留对应版本的原始正文，回滚按当前 UID 重新生成运行副本，规则内容和顺序仍取快照版本；没有原文时拒绝冻结伪原文。
>
> **UID 等待与批量回传**
> ⑩ **开启按应用解密或金融保护后无关连接也等 UID**（`netstack.rs`、`mitm/rewrite.rs`、`finance.rs`）：UID 选路需求与 MITM 需求分开；只有归属可能改变选路或解密结果的连接阻塞等待，其余连接异步补归属，MITM 后置等待不再拖住主循环。
> ⑪ **UID 已查到仍要等整批查完才回传**（`UidTablePublisher.kt`、`netstack.rs`、`stats.rs`）：无 Root 路径每解析 4 条即分批回传并检查代次；待查队列扩容到 128，优先保留仍在等首包的连接，淘汰和超时分别计入 `uidQueueDropped`、`uidWaitTimeout`。
>
> 构建验证：Rust 929、Android 488 全过；lint 0 errors / 0 warnings；内核 1.3.1，JNI 40 符号 × 2 ABI；M0、lintVitalRelease、assembleRelease 通过。
>
> 4.9.2 及更早批次逐项明细见对应 Release。

# 南门 DNS 4.9.2（内核 1.3.0，versionCode 293）

> **4.9.2 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.2/NanmenDNS-4.9.2-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.2/NanmenDNS-4.9.2-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.2/NanmenDNS-4.9.2-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.2)
> **历史版本**：[4.9.1](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.1) · [4.9.0](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.0) · [4.8.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.10) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.2 正式版。4.9.1 后 13 项审计：
>
> **MITM 与长连接**
> ① **一次无关热重载让 WebSocket 持续空转**（`netstack.rs`、`mitm/mod.rs`）：新增 MITM 重载代次，WS 循环等待“下一次变化”而不是反复拿握手时的旧状态比较；只改无关 HTTP 规则时连接继续转发，当前 URL 的有效规则变化才安排关闭重连。
> ② **客户端取消 H2 响应后上游空闲流仍挂住**（`mitm/h2.rs`）：普通流式响应与 gRPC 逐帧转发在响应头发出后同时监听 `poll_reset`；收到下游 RST/CANCEL 立即停止读取上游并释放流租约，上传任务随响应转发结束一并 abort。
> ③ **H1 定长正文提前断流仍报成功**（`mitm/http1.rs`）：`pipe_n()` 比较实际复制字节数；少于声明长度返回提前 EOF 错误，本次响应结束且上游连接不再标记可复用。
> ④ **响应头改写把 SSE 实时推送变成缓冲**（`mitm/mod.rs`、`mitm/h2.rs`）：流式判定改用源站原始 `Content-Type`；改写后的头只用于下发，`text/event-stream` 被改成普通文本或 JSON 后正文仍逐块转发。
> ⑤ **H1 改写 chunked 正文后丢失有效尾字段**（`mitm/http1.rs`、`mitm/mod.rs`）：从原始组帧单独解析 trailer，正文变化后按单块重新组帧并保留有效字段；过滤因正文变化失效的 `Content-Digest`/`Digest`/`Content-MD5`，同步 `Trailer` 声明，转定长或 204/205/304 时删除声明。
> ⑥ **WebSocket 握手首批残留数据绕过关闭监听**（`mitm/ws.rs`、`mitm/mod.rs`）：新增 `PrefixedIo` 把握手已读字节放回读路径，首帧进入与后续数据相同的可取消转发循环；纯透传由 `copy_bidirectional` 统一搬运双向残留字节，客户端暂不读时热重载和关闭期限不再被预写拖住。
>
> **连接、统计与 DNS**
> ⑦ **实时连接增量漏掉关闭事件**（`conns.rs`）：先追加本轮变更，再判断游标是否落在有效窗口内；追加动作本身挤掉游标后的关闭记录时立即回全量快照，页面不会带着新游标永久漏行。
> ⑧ **命中历史落盘存在漏写窗口**（`hits.rs`）：新增最后成功写入序号；写盘成功后按当前序号与已保存序号决定 dirty，即使新命中落在“比较序号/清标记”两步之间，下一轮仍会补写。
> ⑨ **UID 补查成功不触发连接增量**（`conns.rs`）：增量基线同时记录上次下发的 UID；补查后即使流量与出口不变也重发该行，后续轮次不重复。
> ⑩ **切网重建把上一会话流量当新基线**（`stats.rs`、`lib.rs`、`StatsRepository.kt`）：统计快照新增会话号与运行状态；新内核启动分配新会话号，壳层用新会话首个有效快照建立采样基线，`running=false` 的冻结统计只清零速率、不参与差分。
> ⑪ **一次 DNS ANY 查询被计成两次拦截**（`dns.rs`）：拆分的 A/AAAA 子查询单独记录是否拦截及首个命中身份，仍保留内部统计；外层按合并后的最终结果只累加一次 `dns_blocked`、拦截总数和命中历史，ANY 日志显示“本地拆分·子查询拦截”。
> ⑫ **“近 7 天”图表与总数口径不一致**（`HitRepository.kt`）：7 天窗口改为从 6 天前的本地零点开始，总数、峰值和按本地自然日聚合的图表共用同一批小时桶，不再出现总数 168 条、图表只加 158 条。
> ⑬ **日志列表满后自动跟随停住**（`LogsScreen.kt`、`DnsLogsScreen.kt`）：DNS 日志与运行日志都用最新一条的 ID 触发滚动；列表满 300 条后新日志挤掉旧日志、长度不变时仍能跟随，手动暂停逻辑保留。
>
> 构建验证：Rust 928、Android 479 全过；lint 0 errors / 0 warnings；内核 1.3.0，JNI 42 符号 × 2 ABI；M0、lintVitalRelease、assembleRelease 通过。
>
> 4.9.1 及更早批次逐项明细见对应 Release。

# 南门 DNS 4.9.1（内核 1.3.0，versionCode 292）

> **4.9.1 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.1/NanmenDNS-4.9.1-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.1/NanmenDNS-4.9.1-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.1/NanmenDNS-4.9.1-mapping.zip) · [验收说明](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.1/NanmenDNS-4.9.1-acceptance.md) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.1)
> **历史版本**：[4.9.0](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.0) · [4.8.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.10) · [4.8.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.9) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.1 正式版。4.9.0 后两批 12 项审计：
>
> **切网、回滚与状态**
> ① **切网后旧 DNS 签名反复触发热重载**（`SystemDns.kt`、`ConfigStore.kt`、`NamuVpnService.kt`）：DNS 观察值增加网络身份与单调序号，配置同时保存 `_dns_sample_network`/`_dns_sample_seq`；只有同一网络、序号晚于采样且签名变化才补跑，旧网络迟到的回调不再反复重载。
> ② **自动重建退出时清掉刚收到的网络恢复事件**（`NamuVpnService.kt`）：收尾只撤销本次持有的目标网络；发现更新的 `targetNetwork`/`pendingNetworkRebuild` 时保留并立即重新评估，不再把回调刚登记的网络事件一起清空。
> ③ **新配置通过预检、实际建隧道失败后没有回滚**（`NamuVpnService.kt`）：拆旧前冻结上一版 JSON/配置/TUN 规格；候选建 TUN 或启动内核失败时用上一版快照按最终网络重建并提交回滚，不再连续重试候选直到停 VPN。
> ④ **切网重试预算记到错误的网络**（`NamuVpnService.kt`）：重试预算绑定最终交给 `establishTun()` 的网络；复核阶段从 B 改到 C 时，C 的首次失败不会消耗 B 的预算。
> ⑤ **切网重建沿用了手动断开的 Cron 停止语义**（`lib.rs`、`NamuVpnService.kt`）：新增 `nativeStopForRebuild` 走 `stop_engine(false)`，切网/候选失败收尾保留待补跑任务；只有手动停止才清 `PENDING_CRON` 和事件待处理队列。
> ⑥ **回退到旧配置恢复连接时，新配置仍记为“应用成功”**（`ApplyCoordinator.kt`、`NamuVpnService.kt`）：`onServiceResult` 增加 `appliedSnapshot`；冷启动回退、重建恢复、候选失败回滚都传 `ok=false`，但实际启动的旧快照仍能更新 `lastAppliedJson` 和诊断。
>
> **节点选择与策略组**
> ⑦ **刚手动切到 B，后台热重载可能把内核切回 A**（`NodeSelectionRevision.kt`、`NodeRepository.kt`、`lib.rs`）：新增进程内选择序号，随 JSON 下发；内核在热重载/冷启动拿到锁后合并晚于快照的手动选择，旧快照重放不会再覆盖 B。JNI 拒绝切换时按退避补发两次；仍失败则用内核实际选择回滚界面，不再显示 B 实际走 A。
> ⑧ **手动组可以选子策略组，但保存不下来**（`GlobalNodeStore.kt`、`lib.rs`）：选择值同时支持节点 ID/名称和子组引用；保存、重启加载、热切换都按父组成员校验，子组名不再被节点表预检查误拒或强转成节点。
> ⑨ **切到同名策略组的另一份方案，可能把整个组禁用**（`GlobalNodeStore.kt`）：方案切换和成员变更时按新方案当前组 `members` 复核旧选择；失效时按组内顺序恢复有效成员，不再仅凭全局节点仍存在就沿用旧值。
>
> **路由缓存与健康**
> ⑩ **自动组已切到 B，MITM 下游新请求仍走故障节点 A**（`HealthRegistry`、`MitmGroupRoute`、`netstack.rs`）：健康表增加修订号，MITM 路由缓存同时比较策略快照与健康修订；健康记录或代次变化后重新解析组出口，已在传输的请求继续完成。
> ⑪ **共享测速把后加入的组测得更快**（`outbound.rs`、`strategy.rs`）：共享探测返回 leader 统一计时的 `ProbeReport`，等待组复用真实拨号耗时；各组仍独立控制自己的等待超时，自动组不再据此选错节点。
> ⑫ **策略组已因拨号失败避开 A，页面仍给 A 打勾**（`strategy.rs`）：诊断合并改为实际连接健康优先；有 conn 记录时用其 `healthy`/失败计数，探测只补延迟和最近时间，页面状态与选路可用性同源。
>
> 构建验证：Rust 920、Android 476 全过；lint 0 errors / 0 warnings；内核 1.3.0，JNI 42 符号 × 2 ABI；M0、lintVitalRelease、assembleRelease 通过。
>
> 4.9.0 及更早批次逐项明细见对应 Release。

# 南门 DNS 4.9.0（内核 1.20.30，versionCode 291）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.0/NanmenDNS-4.9.0-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.0/NanmenDNS-4.9.0-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.0/NanmenDNS-4.9.0-mapping.zip) · [验收说明](https://github.com/nanmenyuze/nanmen/releases/download/v4.9.0/NanmenDNS-4.9.0-acceptance.md) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.9.0)
> **历史版本**：[4.8.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.10) · [4.8.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.9) · [4.8.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.4) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-07 4.9.0 正式版。第九批 12 项：
>
> **模块、规则集与备份**
> ① **模块聚合失败覆盖最新 `$persistentStore`**（`ConfigStore.kt`）：版本快照原先整体复制 `scripts/`，含 `scripts/store.json`；聚合失败回滚时旧副本覆盖聚合期间脚本写入的新存储。现在快照和回滚的 `scripts` 复制都排除 `store.json`，只还原本次事务修改的文件。
> ② **规则集导入/换源清单写入失败仍报成功**（`Actions.kt`）：备份失败直接中止；规则缓存写入校验 `writeAtomicPublic && readText()==text`，失败回滚；检查 `GlobalRuleStore.update()` 返回值，失败回滚缓存并抛错；换源改为先写清单成功再迁移引用。
> ③ **手动重导入把正在工作的脚本换没**（`Actions.kt`）：新增 `missingNewScripts()`，对比新正文声明的脚本、已下载脚本与旧模块脚本集合，只拦截“新出现且无正文”的依赖；缺正文时保留上一版模块。预览确认改为重新 `hydrateScripts(refresh=true)` 后再保存。
> ④ **慢到的后台同步覆盖较新的手动导入**（`Actions.kt`）：`StagedModule` 增加 `baseBodyHash`，提交前比对当前正文 SHA-256，不一致即放弃提交；正文变化时清空 `etag`/`lastModified`，强制下次全量下载。
> ⑤ **备份混入旧清单和新正文**（`M7Backup.kt`）：导出只接受读前读后相同且为偶数的模块发布代次，发布事务进行中的奇数代次不再放行。
> ⑥ **Clash 规则集换类型后零条旧缓存仍通过**（`ClashRuleSets.kt`）：缓存按当前 `behavior` 预展开并校验有效规则数，不匹配则丢弃缓存与条件请求头强制全量拉取；最终零条有效规则时状态改为 `pending`。
>
> **DNS 缓存与热重载**
> ⑦ **Fake-IP 定期保存误判路由变化**（`core/src/lib.rs`）：`external_rule_stamp()` 移除 `fake_ip_file`，状态落盘不再改变外部规则指纹；Fake-IP 开关与路径仍单独比较。
> ⑧ **CNAME 后无所查类型记录负缓存过长**（`core/src/dns.rs`）：`cache_and_reverse()` 增加 `qtype`，只有应答含所查类型记录才算正应答；仅 CNAME、末端无 AAAA 的 NoError 按 NODATA 处理，负缓存取 SOA 与 CNAME 链 TTL 的较小值。
> ⑨ **手动 LAN DNS 切网读上一张网缓存**（`ConfigStore.kt`、`SystemDns.kt`、`NamuVpnService.kt`）：新增 `usesLanResolver()`/`isLanResolver()` 识别本地主机名与私有地址；手动局域网解析器也纳入 `cache_network` 与 DNS 签名作用域，网络回调同步刷新。
> ⑩ **撤销 DNS 重绑定白名单后旧缓存仍返回**（`core/src/dns.rs`）：缓存恢复和命中路径都补做 `is_rebind()` 复查；命中旧的重绑定答案时计入 `dns_rebind`、删除缓存并跳过 IP 反查映射。
> ⑪ **定时保存和热重载并发写同一缓存临时文件**（`core/src/dns.rs`）：新增按目标路径的串行锁与独立临时文件 `<path>.<pid>.<seq>.tmp`；两处保存共用同一路径锁，保留脏序号校验，失败清理临时文件。
> ⑫ **缓存命中 TTL 长于内核剩余有效期**（`core/src/dns.rs`）：`Cache::get_for()` 计算条目剩余寿命，命中 TTL 收缩为 `min(原递减TTL, 剩余寿命)`，客户端不再拿到内核已过期的地址。
>
> 构建验证：Rust 918、Android 471 全过；lint 0 errors / 0 warnings；内核 1.20.30，JNI 38 符号 × 2 ABI；M0、lintVitalRelease、assembleRelease 通过。
>
> 4.8.5–4.8.10 为连续审计修复批次，逐项明细见对应 Release。

# 南门 DNS 4.8.4（内核 1.20.23，versionCode 284）

> **4.8.4 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.4/NanmenDNS-4.8.4-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.4/NanmenDNS-4.8.4-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.4/NanmenDNS-4.8.4-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.4)
> **历史版本**：[4.8.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.3) · [4.8.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.2) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

>
> 2026-12-06 4.8.4 正式版。4.8.3 两批实机审计共 14 项：
>
> **私人 DNS、自动连接与 SSID**
> ① **私人 DNS 备份超时后重试跳过落盘确认**（`SettingsRepository.kt`、`DataStoreSettingsRepository.kt`、`PrivateDnsController.kt`）：快照写入改为带回事务号的五参数接口，新增 mode/specifier 的 presence 标记和单调事务号；`awaitPrivateDnsSnapshot(txn)` 在写锁内循环回读磁盘，只有磁盘事务号等于本次且 pending 仍为 true 才认为落盘成功。`disable()` 每次重试都生成新事务并等待该事务，不再相信遗留内存 pending。
> ② **手动断开后旧网络回调仍能重启 VPN**（`AutoConnect.kt`、`NamuVpnService.kt`）：自动连接 Intent 同时携带 `issuedAt` 和 `generation`；服务 `onStartCommand` 在做完旧请求过滤后，再调用 `AutoConnect.revalidate()` 复核代次、开关、VPN 授权、SSID 命中和无节点直连条件，任何一项变化都拒绝启动。
> ③ **断开 VPN 覆盖用户后来改的私人 DNS**（`PrivateDnsController.kt`）：恢复改为返回 `RestoreResult`（NOT_PENDING/RESTORED/USER_MODIFIED/FAILED）；恢复前对比当前 mode 与 specifier，用户改成其他值或改了 specifier 时保留用户设置并清 pending，不再无条件写回旧快照。
> ④ **私人 DNS 恢复失败界面仍显示已断开**（`PrivateDnsController.kt`、`NamuVpnService.kt`）：新增 `restoreWithRetry()`，失败先提示“正在重试（1/3）”，后台按 1.5s/3s/4.5s 最多补试 3 次，每次更新进度，最终失败提示手动检查；服务启动、停止接管和断开 VPN 三处统一走该入口。新增 `operationEpoch` 同步失效旧补试，避免重连后旧补试覆盖新设置。
> ⑤ **仅启用 SSID 触发时切网后 VPN 仍可能启动**（`AutoConnect.kt`、`NamuVpnService.kt`）：服务启动前重新校验当前 SSID、授权状态和触发条件，不再只信入队时的快照。
> ⑥ **系统未显式设定私人 DNS 时显示/恢复默认值不一致**（`PrivateDnsController.kt`、`SettingsRepository.kt`）：界面缺省值改为 `opportunistic`，与接管保存口径一致；快照额外记录键是否存在，原本不存在的键恢复时执行 `settings delete`，并回读校验；存在但值为空时按空字符串恢复，不再拼接空参数。
> ⑦ **SSID 比较丢空格**（`SsidTrigger.kt`、`ModuleGeneral.kt`、`ConfigStore.kt`、`Models.kt`、`SettingsViewModel.kt`）：规范化只剥一层外层引号，不再 `trim()`；比较改为空串判断加原名精确比较；解析支持每行一个、引号外 `,;` 分隔，模块参数兼容旧空格分隔，同时保留名称首尾空格。
>
> **脚本、Cron 与模块**
> ⑧ **热重载可能丢掉已成功写入的脚本数据**（`script.rs`）：同一存储路径复用同一个 `Arc<ScriptStore>`，热重载前后的引擎共用内存状态和写入锁；空路径仍独立创建，避免测试互相污染。
> ⑨ **脚本超时后仍可能执行写入**（`script.rs`）：执行入口接收绝对截止时间和取消标记，排队时间计入预算，进入脚本时只使用剩余时间；`$persistentStore.write/remove/removeAll` 在真正写盘前再次检查截止时间和取消状态，调用方超时后置位取消，脚本不能再落盘。
> ⑩ **热重载已删除的脚本仍可能执行**（`cron.rs`）：真正执行前在 blocking 线程内重新读取当前规则表，核对 key/cron/trigger/source 和启用状态；事件触发同样在执行前复核，排队窗口内换掉规则不会跑旧脚本。
> ⑪ **同一脚本的第二个时间表可能被去掉**（`ConfigStore.kt`、`MitmConfigTest.kt`）：脚本稳定键和模块聚合 `stableId` 都纳入 cron 与触发类型；新增 4.8.3 旧键迁移，同名同路径不同时间表的规则不再互相去重。
> ⑫ **切网重建内核可能漏掉已经到点的 Cron**（`cron.rs`）：新增跨调度代次的 `PendingCron` 和代次校验；新循环接手上一代未完成任务，未到点按剩余延迟重排，到点 120 秒内补跑，超窗丢弃；执行前原子领取，旧循环退出不会清掉新循环的 pending。
> ⑬ **同一脚本排队期间，后来的切网事件会被丢掉**（`cron.rs`）：同一脚本维护 `running/pending` 状态，执行期间新事件只覆盖最新待处理事件；worker 结束后继续取 pending，直到没有新事件才释放状态，不再出现第二次事件返回 0 且无后续。
> ⑭ **generic 脚本能导入，但当前 Android 界面没有执行入口**（`ProfileEditor.kt`、`NamuVpnService.kt`）：脚本页新增“运行 generic”按钮；未连接 VPN 时提示先连接，运行中调用内核 `nativeTriggerScripts("generic")` 并回显触发条数。
>
> 构建验证：Rust 670、Android 449 全过；内核 1.20.23，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.8.3（内核 1.20.22，versionCode 283）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.3/NanmenDNS-4.8.3-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.3/NanmenDNS-4.8.3-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.3/NanmenDNS-4.8.3-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.3)
> **历史版本**：[4.8.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.2) · [4.8.1](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.1) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

>
> 2026-12-06 4.8.3 正式版。4.8.2 实机审计 13 项：
>
> **订阅、节点与存储**
> ① **规则集下载失败仍覆盖旧规则**（`Actions.kt`）：提交前检查订阅展开结果，pending/missing/unsupported 任一非空就中止，旧订阅和规则保持上一版。
> ② **节点和策略分开提交可能混版**（`GlobalNodeStore.kt`、`DataStoreSettingsRepository.kt`）：`nodes.json` 升 v2，单文件内嵌 nodes/selections/subscription/config/profile，一次原子 rename 提交；失败回滚内存字段，启动用内嵌快照回写活动 `.conf`。
> ③ **非法 UUID / 空 server 被当有效节点**（`subscribe.rs`）：Clash 节点先 trim 并拒绝空 server；VMess/VLESS 的 UUID 统一走 `parse_uuid`，非法直接返回诊断，不计入导入数量。
> ④ **导入绕过订阅刷新锁**（`Actions.kt`）：URL 导入新增 `lockHeld`，未持锁时按来源获取同一把 Mutex，覆盖下载到提交全过程；后台刷新传 `lockHeld=true` 避免重入死锁。
> ⑤ **部分解析成功就整源替换**（`Actions.kt`）：新增结构诊断筛选；后台刷新存在 `invalid` 节点时中止并保留上一版；手工导入允许提交但标记 partial。
> ⑥ **SID 忽略 TLS insecure**（`NodeIdentity.kt`）：协议指纹加入 `insecure`；新增 legacySid 迁移，升级时按旧 SID + 相同 insecure 唯一继承 nodeId，再退化到同源端点轮换。
>
> **UDP 健康与策略组**
> ⑦ **SS UDP 无回包也记成功**（`udp.rs`）：不再在本地 `connect()` 后记成功；首个解密有效回包才成功，明确 send/recv 错误记失败，10s 无首包记失败。
> ⑧ **TUIC/Hysteria2 失败不回馈自动组**（`udp.rs`）：同样改为首包成功；建连、发送、收包失败均写 UDP 健康，供自动组切换和恢复。
> ⑨ **换端口后旧健康结果写回**（`strategy.rs`、`netstack.rs`、`lib.rs`）：TCP/UDP 共用带代次校验的 `record_versioned`，校验与记账在同一写锁内；热重载在发布新节点表前推进代次，旧在途拨号/UDP 会话结果直接丢弃。
> ⑩ **无测速时 TCP 节点永久排除**（`strategy.rs`）：失败冷却 5 分钟后返回 Unknown，允许一次真实连接复试；探测明确失败才继续排除，复试失败重新冷却。
> ⑪ **组间失败阈值串扰**（`strategy.rs`）：健康表共享原始失败/成功计数，各组按自己的阈值独立判定；低阈值组记失败不再立即拖死高阈值组。
>
> **测速与负载均衡**
> ⑫ **HTTP 测速误判合法响应**（`outbound.rs`）：Host 头保留非默认端口；跳过 1xx 临时响应，读到最终状态码再判定，103 Early Hints 后的 204 不再被当失败。
> ⑬ **一致性哈希成员变化大量迁移**（`strategy.rs`）：由 `hash % 候选数` 改为按稳定 nodeId 的 Rendezvous Hashing，移除成员只迁移原本落在该成员上的目标。
>
> 构建验证：Rust 667、MITM 120、Android 446 全过；内核 1.20.22，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.8.2（内核 1.20.21，versionCode 282）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.2/NanmenDNS-4.8.2-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.2/NanmenDNS-4.8.2-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.2/NanmenDNS-4.8.2-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.2)
> **历史版本**：[4.8.1](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.1) · [4.8.0](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.0) · [4.7.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.9) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

>
> 2026-12-06 4.8.2 正式版。4.8.1 实机审计后续 9 项：
>
> **DNS**
> ① **DoH 把 Bootstrap DNS 当成连接目标**（`dns.rs`）：旧实现用 `reqwest.resolve(doh_host, bootstrap_ip)`，实际连接的是 Bootstrap 服务器本身；Bootstrap 与 DoH 服务不在同一地址时查询必失败。改为自定义 `BootstrapResolver`，只用 Bootstrap DNS 解析 DoH 域名，再连接解析结果；URL 主机名原样保留，TLS SNI/证书校验仍针对 DoH 域名。
> ② **删掉最后一条缓存后重启读回旧地址**（`dns.rs`）：`save_cache()` 遇到空热表直接返回，短 TTL/超窗条目在 `get_for` 和 `clear_query_caches` 里被删时也没有标脏。现在清空也标脏并写空快照，重启不会再从旧文件恢复；写盘期间新增变更继续用 `dirty_seq` 保护。
> ③ **普通 DNS 能解析多级 `[Host]` 别名、拨号前解析却失败**（`dns.rs`）：拨号入口原来只把 qname 改写到第一层别名。新增 `walk_host_aliases()`，查询与拨号共用同一套多级遍历、循环检测、深度限制、末端本地 IP 和域名级上游选择。
> ④ **主备竞速跳过异常应答复核**（`dns.rs`）：`race=true` 时主上游先回即采纳，绕过 `fallback_filter`。现在主上游命中复核条件时保留结果，继续等待已发出的备用查询；备用可用按“备用·污染复核”采纳，不可用才回主结果。
> ⑤ **两张网络系统 DNS 地址相同会沿用旧网络答案**（`SystemDns.kt`、`ConfigStore.kt`、`NamuVpnService.kt`、`dns.rs`）：缓存作用域新增 `cache_network`，绑定实际承接系统 DNS 的 `Network.networkHandle/interfaceName`；切换网络即使 DNS 都是 192.168.1.1 也会换作用域并跳过旧缓存。`_dns_signature` 同步包含网络身份，切网能触发重载。
>
> **规则与连接**
> ⑥ **端口放行规则被后面的域名拦截盖掉**（`engine.rs`）：DNS 没有端口，原来直接跳过 PORT/UID/IP/进程/脚本规则，后面的域名 REJECT 就会提前生效，连接层再套用这份 DNS 判定把直连改成拦截。现在这些 DNS 判不了的前置规则按配置顺序登记为 `route_unknown`，只提取 AND 中的域名必要条件；命中后面域名规则时若前面存在不可判定规则，DNS 不交付分流结论，交给连接层按真实端口/UID 复判，广告过滤仍独立叠加。
> ⑦ **代理已切备用节点、实时连接仍显示首选节点**（`conns.rs`）：增量快照原来只比较字节和速率，出口/动作/回退说明变化不会重发。新增 `route_rev`，`update_route` 修改动作、节点或 note 时推进序号，`json_since` 将其纳入变化条件。
> ⑧ **命中历史写盘期间新记录被旧快照清掉待写标记**（`hits.rs`）：新增 `history_seq` 变更序号；`persist_inner` 先取序号再读快照，写盘成功只有序号未变才清 dirty，否则保留到下一轮重写。
> ⑨ **「测试规则」把模拟节点标成实际使用**（`lib.rs`、`Dialogs.kt`）：测试入口改为“模拟出口/模拟目标”，并在结果里明确列出未参与判定的条件：目的端口按 0、UID 未提供、空节点健康表（运行中回退/熔断未参与）。
> 构建验证：Rust 659、MITM 120、Android 442 全过；内核 1.20.21，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.8.1（内核 1.20.20，versionCode 281）

> **历史版本**：[4.8.0](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.0) · [4.7.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.9) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

>
> 2026-12-05 4.8.1 正式版。4.8.0 审计剩余 11 项 + 用户增量包 2 项（H2 leader 取消释放、TUIC/Hysteria2 UDP 健康上报）共 13 项：
>
> **路由与规则**
> ① **直连补拨备用 IP 绕过规则复判**（`outbound.rs`、`netstack.rs`）：直连首 IP 失败后，同域名备用地址不再直接 `connect_routed`；新增 `CandidateFilter`，每个候选 IP 都用同一份域名/端口/嗅探/UID 上下文重新判定，只有仍为 DIRECT 的地址才补拨，IP-CIDR/GEOIP 落到 PROXY/BLOCK 的候选被跳过。
> ② **未知 UID 时金融 App 整包保护失效**（`finance.rs`）：`bypass_reason` 先查 UID 整包与域名硬排除；已启用 UID 保护但归属查询返回未知时，不再继续按“全部应用”进入 MITM，返回“金融归属未知保守放行”并单独记日志；没有整包 UID 清单时保持原行为。
> ③ **排除模式兼容写法会扩大解密范围**（`MitmConfig.kt`、`GlobalRuleStore.kt`、`ConfigStore.kt`、`rewrite.rs`）：壳层新增 `normalizeMitmAppMode()`，`allow/only→allow`、`deny/skip/bypass→deny`，读写与下发统一；内核 `AppScope::parse` 的空 deny 不再回退 `All`，未知归属保持放行、已知归属才按名单匹配。
> ④ **回滚快照沿用重装前的旧 UID**（`Models.kt`、`AppUidResolver.kt`、`ConfigStore.kt`）：包名规则展开成 UID 时把原始包名写入 `app_package`；回滚/切网重放 `refreshFollowedDns()` 现在即使 DNS 不是 follow 也会重解析每条包名规则；应用重装后换成新 UID，已卸载应用则停用该条，不再让旧 UID 命中另一个应用。
> ⑤ **外部 RULE-SET 里的应用规则被跳过**（`AppRuleSetRewriter.kt`、`RuleSetExpander.kt`、`ruleset.rs`）：下载/构建时把 `PROCESS-NAME`/`APP`/`APP-NAME` 行改写成等价 `UID` 行，保留顺序、缩进、策略与 `no-resolve` 等尾随选项；内核规则集解析新增 `UID` 类型；无法解析的包名保留原行并计数提示，不再静默漏看。
>
> **壳层事务与并发**
> ⑥ **Root 私人 DNS 快照落盘失败后重试跳过确认**（`PrivateDnsController.kt`）：每次 disable 先以磁盘 `awaitPrivateDnsPending()` 为准；磁盘无快照时优先重用内存里的原始 mode/host 重新落盘；系统本来 off 且无旧快照直接返回；`su` 失败不再清掉刚写入的有效快照。
> ⑦ **网络回调排队期间手动断开，旧请求仍拉起 VPN**（`AutoConnect.kt`）：事件到达时即冻结 `issuedAt` 与 `generation`；延迟结束和冷却补试都先校验代次，补试沿用原时刻，不再把“冷却结束”当成新的自动启动请求。
> ⑧ **配置恢复与普通保存锁顺序相反**（`ConfigStore.kt`、`DataStoreSettingsRepository.kt`）：统一为 `fileIoBarrier → stateLock`；新增 `withProfileFileBarrier()`，`set/update/save/applySavedProfile` 全部先拿文件队列锁，`persist()` 内的 `submitFileIo` 依赖 `ReentrantLock` 重入，消除互等。
> ⑨ **备份导出可能混入旧配置**（`M7Backup.kt`）：整个 `exportJson()` 放进 `runProfileFileIo`，在文件队列边界内用 `activeSnapshot()` 同时取活动方案名与内存配置，再读磁盘正文；配置与正文不再来自两个时间点。
> ⑩ **方案迁移覆盖无需改动的文件、清单写在重写之后**（`ProfileMigration.kt`）：只把 `changed=true` 的文件加入计划；先逐份备份并校验长度，任一失败整批不动；清单用原子写提前落盘并列出全部待改文件；任一 Profile 写入失败则整批用备份还原，确认还原成功后才删清单。
> ⑪ **UID 采集代次竞态会停掉新线程**（`UidTablePublisher.kt`）：新增 `markStaleIfCurrent()` 与 `currentGeneration()`，代次复查与 `staleSession/running` 修改放进同一把锁；覆盖层成功清 dirty 前也复查代次，旧线程不再碰新一代的共享状态。
>
> **用户增量包**
> ⑫ **H2 leader 取消/失败后同批流一直等不到连接**（`mitm/h2.rs`）：`UpstreamSlot` 改为共享槽，等待 `rx.changed()` 并处理 sender 关闭；新增 `LeaderGuard`，leader 取消或失败时释放 sender、清 `connecting`，同批流立即拿到失败结果而不是挂到超时。
> ⑬ **TUIC/Hysteria2 UDP 建连结果不写健康**（`udp.rs`）：UDP 建连成功/失败向 `UdpHealth` 记健康，失败节点进入冷却/恢复判定，避免自动组持续把坏 UDP 节点当可用。
> 构建验证：Rust 653、MITM 120、Android 442 全过；内核 1.20.20，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.8（内核 1.20.19，versionCode 280）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.0/NanmenDNS-4.8.0-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.0/NanmenDNS-4.8.0-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.8.0/NanmenDNS-4.8.0-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.8.0)
> **历史版本**：[4.7.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.9) · [4.7.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.8) · [4.7.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.7) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-05 4.8 正式版。MITM 脚本/HTTP2 并发与取消、正文组帧、脚本存储、重写端口、Cron 步长、直连补拨，以及用户提供的 4.7.9 全量修复包共 27 项：
>
> **MITM 与脚本**
> ① **脚本超时后属性回读仍继续执行**（`script.rs`）：`$request/$response` 的属性回读纳入同一 deadline；进入回读前已超时直接跳过，回读全部结束才置 finished；超时恢复原始 message 并清 short_circuit/aborted。
> ② **上传期间源站提前响应会卡到上传结束**（`mitm/mod.rs`、`h2.rs`）：H1 把上游读写半拆开，上传与读响应头 `select!` 并发，提前响应立即中止上传、连接不复用；H2 已缓冲请求体与响应 future 并发，提前响应 abort 上传任务。
> ③ **`$persistentStore` 落盘失败仍返回成功**（`script.rs`）：写入改为 pid+serial 临时文件、`sync_all` 后 rename；写/删/清返回实际落盘结果，失败回滚内存旧值。
> ④ **`$httpClient` 回调里再设定时器不执行**（`script.rs`）：删除“先 timers 再 drain_http”的两段式，统一 `drive_events()` 处理微任务、到期 timers 与 HTTP 完成队列，全部分支共享 deadline。
> ⑤ **纯响应头脚本仍等正文字节**（`mitm/mod.rs`、`h2.rs`）：新增“脚本是否需要正文”预判；只改头的脚本走 header-only/直通，不再为不读正文的脚本缓冲整包。
> ⑥ **HTTP/1.1 无正文状态组帧不干净**（`http1.rs`）：204/205/304 过滤 Content-Length/Transfer-Encoding/Content-Encoding/Trailer/摘要头；205 显式补 `Content-Length: 0`，204/304 不补。
> ⑦ **H2 请求体 Mock 后响应脚本仍执行**（`h2.rs`）：`copy_response` 新增 `response_scripts_enabled`，缓冲与流式两条路径一致禁用响应脚本。
> ⑧ **URL 重写端口与 `:authority` 不一致**（`mitm/mod.rs`、`h1/h2`）：新增 `host_authority()`，默认 443 省略端口；只有 URL 显式写端口才同步 target，H1 Host 与 H2 URI 使用同一结果。
> ⑨ **Cron `*/2` 被当成 wildcard**（`cron.rs`）：只有整个字段严格 `*` 才是 wildcard；`*/N` 按步长集合。DOM/DOW 保留“都限定时取并集”的语义。
> ⑩ **脚本下载校验与执行语法不一致**（`script.rs`）：`validate_source` 改为 global script 编译语义，普通 Loon 脚本通过、`export default` 与半截脚本拒绝；改为函数表达式编译，避开 armv7/arm64 `JSValue` 布局差异。
> ⑪ **DIRECT 单 IP SYN 超时后整条请求失败**（`outbound.rs`）：真实 IP 先拨 2s，失败后在总预算 4s 内按同域名解析其他地址补拨一次；排除失败 IP、不可路由地址与重复项，正常路径仍只拨单 IP。
> ⑫ **H2 首连失败被同批每条流各拨一次**（`h2.rs`）：`UpstreamHandle` 增加 connecting watch 与 failure 冷却；只有 leader 拨号，同批流共享失败结果 500ms，总预算 10s/等待 11s。
> ⑬ **H2 正文预读占满改写额度**（`h2.rs`）：预读增加 3s 截止；超时立即释放 rewrite permit，已读前缀按原编码先下发，剩余 RecvStream 继续透传，纯头脚本照常执行。
> ⑭ **脚本排队过期仍被执行**（`script.rs`）：`ScriptJob` 带绝对 deadline（timeout+250ms），worker 取到过期任务直接回 `queued=true/timed_out=true` 并丢弃，不再占用工作线程。
> ⑮ **响应头条件不参与脚本预判**（`script.rs`、`loon.rs`）：`matches_before_response_context` 在响应头已知时按实际值求值；JSON 脚本遇 HTML 直接排除，不先缓冲整包正文。
> ⑯ **H2 上传流 RESET 被当成连接级错误**（`h2.rs`）：上传错误分 Stream/Fatal；CANCEL/NO_ERROR/REFUSED_STREAM 只结束当前流并继续等响应，不淘汰共享连接。
> ⑰ **热重载替换下来的旧池不回收**（`mitm/pool.rs`）：`MitmPool::retire_all()` 清 H1、drain H2、逐条 `close_if_idle()`；`Drop` 自动退场，空闲立即关、活跃退租后关。
> ⑱ **脚本日志把“命中”误报成“已执行”**（`script.rs`、`h2.rs`）：新增 entered/executed/body_changed 三相；排队过期不算执行，日志区分命中/进入/执行/正文变化。
> ⑲ **H2 客户端取消后仍等上游**（`h2.rs`）：P2。等上游响应头、缓冲正文、等 trailers 三个阶段都 `select!` 监听下游 `poll_reset`；取消后立即放弃上传/响应/正文，释放上游流配额与改写内存。
>
> **4.7.9 全量修复包（壳层/协议）**
> ⑳ **H1/H2 请求体读取无上限等待、响应头可夹带冲突组帧**（`mitm/mod.rs`、`http1.rs`）：固定长度/chunked 请求体读取加 15s 超时；响应头校验重复/冲突 Content-Length 与非法 Transfer-Encoding，冲突直接拒绝。
> ㉑ **规则集缓存写入后模块重建失败不回滚**（`Actions.kt`）：导入/换源先备份 `.txbak`，模块重建失败恢复旧缓存或删除新建文件；`block/deny/reject-*` 统一按拦截动作判断，大小写与订阅写法不再漏判。
> ㉒ **协议握手可永久挂起、流任务泄漏**（`proto/`）：AnyTLS 心跳改有界通道并把会话读写任务绑到流生命周期；Snell 同样在流 drop 时 abort；SOCKS5/HTTP CONNECT/WebSocket 握手加 10s 超时；VMess 分块计数 checked_add、读关闭 10s 回收；Reality 写路径补 TLS flush/drain 错误；SS 加密失败不再返回空密文；WireGuard 应用侧断开即回收连接。
> ㉓ **壳层并发状态与主线程 IO**（`AutoConnect.kt`、`UidTablePublisher.kt`、`DataStoreSettingsRepository.kt`、`HitRepository.kt`、`MitmScreen.kt`、`ScanScreen.kt`）：自动连接代次改 AtomicLong/volatile；UID 会话换代加锁；设置缓存 volatile+synchronized；命中开关回写实际生效值；MITM 脚本统计移出主线程；扫码页销毁时移除回调并解绑 CameraX provider。
> ㉔ **备份/恢复与界面边界条件**（`M7Backup.kt`、`ProfileMigration.kt`、`ConfigDnsScreen.kt`、`RoutingScreen.kt`）：备份 `ruleState` 存在但格式错误时明确失败，不再静默丢规则；配置迁移复用原子写；删除 DNS 行前检查索引；路由页重写/脚本计数改用本地 MITM 内容，跳过大写域名按忽略大小写判断。
> ㉕ **诊断与命中日期边界**（`Diagnostics.kt`、`hits.rs`）：native 库不可用时不再调用 JNI；格式化固定 Locale.US；`mktime` 置 `tm_isdst=-1`，夏令时地区日界线不再偏移。
> ㉖ **Loon 条件嵌套可无限递归**（`loon.rs`）：条件解析深度上限 64，超深表达式按不支持处理，避免栈溢出。
> ㉗ **H2 协议层上传错误被吞**（`proto/h2.rs`）：上传任务返回错误时先向上传播，不再继续等响应导致连接挂住。
> 构建验证：Rust 651、MITM 120、Android 439 全过；内核 1.20.19，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.7.9（内核 1.20.18，versionCode 279）

> **4.7.9 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.9/NanmenDNS-4.7.9-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.9/NanmenDNS-4.7.9-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.9/NanmenDNS-4.7.9-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.9)
> **历史版本**：[4.7.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.8) · [4.7.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.7) · [4.7.6](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.6) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-05 4.7.9 正式版。模块更新原子性、自动组 UDP 复试、订阅并发、Clash UUID、规则缓存、SOCKS5 UDP 共 10 项：
> ① **模块更新缺新规则集仍替换旧版**（`Actions.kt`）：`RuleSetFetchResult.missing` 记录“下载失败且无缓存”的规则集；`missingNewRuleSets()` 只拦截本次新出现、上一版没有的依赖，旧依赖缺失不误伤；发布前缺新依赖整包保留上一版。
> ② **自动组把 UDP 节点判死后一直不回收**（`core/src/strategy.rs`）：`availability_scoped()` 对 UDP 的 `Some(false)` 增加 5 分钟冷却复试；已收到成功回包也返回 `Unknown` 让自动组重新纳入候选，成功累计到恢复阈值才转健康，失败重新计时。
> ③ **模块正文、清单与 ETag 各自提交**（`Actions.kt`）：清单写失败立即回滚正文；同步提交被删除/换址/新版本取代的模块恢复旧 ETag；清单写失败按提交逆序回滚全部文件；`ModuleWriteTx.close()` 对“已提交未 seal”主动回滚。
> ④ **批量同步回滚顺序错误**（`Actions.kt`）：复核确认 `ModuleWriteTx.rollback()` 与 `syncSelectedModules()` 均按提交逆序，两个模块共用同一依赖时后提交先还原；保留 `two_transactions_on_same_target_roll_back_in_reverse_order` 回归测试。
> ⑤ **取消批量同步遗留前面模块的暂存文件**（`Actions.kt`）：清理 `stagedModules` 的外层 `try/finally` 前移到下载循环之前；取消发生在下载下一份期间也会关闭前面已暂存事务，`close()` 覆盖提交后取消路径。
> ⑥ **修改节点参数后旧 TCP 拨号污染新节点健康**（`core/src/netstack.rs`）：真实拨号写回前比较决策快照与当前配置的 `connection_fingerprint()`；参数已变化直接丢弃旧结果，失败仍记首选节点、成功仍记实际节点。
> ⑦ **同一订阅并发刷新慢结果覆盖新结果**（`Actions.kt`）：新增按来源的 `subscriptionRefreshLocks`；手动刷新与后台任务在 `Mutex` 内串行下载、导入和失败记录，不同来源仍可并发。
> ⑧ **Clash YAML 中无效 VMess/VLESS UUID 被当成有效节点**（`core/src/subscribe.rs`）：导入期复用 `parse_uuid()` 校验，空值/非法值直接拒绝；`clash_diagnostic()` 增加“缺少 UUID / UUID 格式无效”诊断，无效项计入导入诊断。
> ⑨ **Clash 规则提供方用新版 ETag 命中旧缓存**（`ClashRuleSets.kt`、`ConfigStore.kt`）：缓存正文与元数据成对写，meta 增加 `bodySha256`；任一写入失败回退旧文件并返回 false，`expand()` 明确提示“缓存写入失败，重启后回退上一份缓存”。
> ⑩ **SOCKS5 UDP 中继地址可能选错服务器**（`core/src/outbound.rs`、`core/src/proto/socks.rs`）：新增 `tcp_connect_with_peer()` 保留实际 TCP 对端；代理返回 `0.0.0.0/::` 时直接复用该 IP，不再重新解析节点域名，代理明确返回域名时仍按域名解析。
> 构建验证：Rust 639、MITM 116、Android 439 全过；内核 1.20.18，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.7.7（内核 1.20.16，versionCode 277）

> **4.7.7 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.7/NanmenDNS-4.7.7-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.7/NanmenDNS-4.7.7-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.7/NanmenDNS-4.7.7-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.7)
> **历史版本**：[4.7.6](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.6) · [4.7.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.5) · [4.7.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.4) · [4.7.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.3) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-05 4.7.7 正式版。规则热重载、切网恢复、模块事务、DNS 签名、CA 私钥、恢复队列、Root ZIP、自动连接、磁贴状态、订阅重试共 10 项：
> ① **同路径更新规则后旧 UDP 会话仍走旧出口**（`lib.rs`）：保存上次实际加载成功的路由指纹，热重载与候选指纹比较；提交成功后再推进，只改日志等非路由项不切出口。
> ② **切网回退重新混入有问题的模块或规则**（`NamuVpnService.kt`）：恢复优先使用已冻结的 `lastGoodJson` 与对应 `TunnelSpec`，只刷新随网络变化的 DNS 地址，不再从当前全局规则/模块版本重建配置。
> ③ **两个模块共用规则集时聚合失败回滚不到同步前**（`Actions.kt`）：事务按提交逆序回滚，并逐文件校验还原结果；还原失败保留备份并明确报错，不再静默当成功。
> ④ **系统 DNS 签名与内核实际使用地址对不上**（`ConfigStore.kt`、`NamuVpnService.kt`）：候选配置生成时写入 `_dns_signature`，提交后记录随配置携带的签名；最新观察值不同则补跑一次热重载。
> ⑤ **CA 证书没变、私钥丢失时热重载仍报成功**（`mitm/ca.rs`、`mitm/mod.rs`）：每次指纹检查都从同一份 PEM 解析证书与私钥并校验公钥匹配；复用和去重都基于已验证材料，坏文件保留旧内核并明确失败。
> ⑥ **备份恢复后排队旧任务仍可能覆盖 `.conf`**（`ConfigStore.kt`、`M7Backup.kt`）：恢复与普通保存共用文件队列和事务边界，先排完旧写入，再提交恢复后的 `.conf` 与 DataStore。
> ⑦ **Root 信任模块 ZIP 重新导出同一张 CA 仍可能丢旧包**（`TrustModuleGenerator.kt`）：用 `IS_PENDING` 完整写入再发布，发布后完整读取校验，确认可读后才清理旧包；名称冲突返回 MediaStore 实际文件名。
> ⑧ **自动连接误拒绝可运行配置、时钟回拨误丢启动请求**（`Models.kt`、`AutoConnect.kt`、`NamuVpnService.kt`）：零节点规则模式与“无节点回落直连”允许自动连接；启停请求先后改用 `elapsedRealtime()`。
> ⑨ **快捷磁贴一直显示上一次连接状态**（`NamuTileService.kt`）：面板可见期间订阅 `runtime.state`，区分连接中/已连接/断开中/未连接，离开面板取消订阅。
> ⑩ **无效订阅被当作临时网络故障反复重试**（`Actions.kt`、`SubscriptionUpdateWorker.kt`）：保留结构化 `retryable` 失败原因，只有超时/断网/5xx 等可恢复错误进入 WorkManager 退避；内容不合法保留旧节点和错误提示。
> 构建验证：Rust 635、MITM 116、Android 435 全过；内核 1.20.16，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.7.6（内核 1.20.15，versionCode 276）

> **4.7.6 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.6/NanmenDNS-4.7.6-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.6/NanmenDNS-4.7.6-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.6/NanmenDNS-4.7.6-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.6)
> **历史版本**：[4.7.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.5) · [4.7.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.4) · [4.7.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.3) · [4.7.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.2) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>
> 2026-12-05 4.7.6 正式版。MITM UID 隔离、QUIC/TCP 接管、UDP 晚到归属、CA 复用与 ZIP 事务、坏配置恢复、DNS 状态、IPv6 合并、离线待应用、快照清理共 13 项：
> ① **同域名不同 UID 的 MITM 失败计数互相污染**（`mitm/mod.rs`、`mitm/rewrite.rs`）：握手处理接收 `client_uid`，失败计数、成功清零、临时放行查询统一按 `(UID, 域名)`；归属未知时不累计域名级失败、不写域名级放行，只跳过当前连接。
> ② **关闭域名嗅探后 QUIC 仍丢、回落 TCP 不进改写**（`netstack.rs`）：拆分 `routing_sniff` 与 `mitm_sni_peek`；关闭嗅探只停止 SNI 参与选路，443 仍为 MITM 读取 ClientHello；QUIC 迫降独立使用 `quic_host_sni`，与 TCP MITM 接管范围一致。
> ③ **UDP 归属晚到后沿旧规则**（`netstack.rs`）：`UdpClient` 记录 `decision_uid`；同一五元组从“未知”补齐为真实 UID（或 UID 变化）时强制重判。出口不变保留会话并更新归属，拦截或出口变化关闭旧会话。
> ④ **慢速整表读取卡住 UID 快查**（`UidTablePublisher.kt`）：拆成 `namu-uid-fast` 与 `namu-uid-full` 两条线程；快车道只处理内核排队的新连接，整表线程独立超时、失败计数与 10s 退避；两线程用 token/会话号隔离迟到结果。
> ⑤ **替换 CA 后热重载继续用旧私钥签证**（`mitm/ca.rs`、`mitm/mod.rs`）：`MitmCa` 记录实际加载证书 DER 的 SHA-256；`can_reuse` 改为比较候选 CA 的实际 DER 指纹，指纹变化即重建签发器与叶证书缓存。
> ⑥ **重新生成 CA 后 Root 信任模块 ZIP 同名覆盖**（`TrustModuleGenerator.kt`）：ZIP 按证书 DER SHA-256 前 8 位命名；先写临时名、删旧同名 ID、再发布正式名并核对 MediaStore 实际 `DISPLAY_NAME`，失败清理临时文件并保留旧包。
> ⑦ **未生效的新配置卡死切网恢复**（`NamuVpnService.kt`）：缓存 `lastGoodConfig` / `lastGoodJson` / profile；切网恢复时最新配置构建或校验失败，回退上一份成功配置与冻结规则，并按新网络重新解析跟随系统的 DNS。
> ⑧ **冷启动回滚删掉正在用的规则快照**（`ConfigStore.kt`）：清理引用集除 `_frozen_rule_sets` 外，直接扫描当前及上一版 JSON 的 `rules[].value` 中 `RULE-SET` / `DOMAIN-SET` 绝对路径；旧备份缺标记也保护实际文件。
> ⑨ **系统 DNS 变化在应用成功前被记为已处理**（`NamuVpnService.kt`）：拆分 `lastObservedDnsSignature` 与 `lastAppliedDnsSignature`；失败后同一 DNS 再次上报仍重试，启动/热重载/重建/回滚成功才推进已应用值。
> ⑩ **模块关闭 IPv6 后系统仍收到内核不应答的 IPv6 DNS**（`ConfigStore.kt`、`NamuVpnService.kt`）：新增实际 IPv6 合并值（显式配置优先，否则取启用模块 `generalOptions.ipv6`），建 TUN、发布 DNS 地址、重建比较统一使用该值。
> ⑪ **离线保存 MTU/接管范围一直停在“应用中”**（`ApplyCoordinator.kt`、`NamuVpnService.kt`）：新增 `pendingApplyAttempt` 与“等待网络”状态；无网络不推进 revision、不丢弃请求，网络恢复后即使底层网络对象没变也补跑。
> ⑫ **重启内核时坏 CA 先停掉旧内核**（`lib.rs`）：`nativeStart` 在 `stop_engine()` 前创建 stats、构建并校验 `MitmState`；坏 CA 直接报错返回，旧引擎继续工作，后续启动复用同一份已校验对象。
> ⑬ **热重载 2 秒去重窗口吞掉 CA 变化**（`lib.rs`）：热重载去重摘要加入 `mitm_ca_stamp`（CA 路径 + 实际 DER 指纹），CA 原子替换后即使 JSON 完全相同也会触发重载。
> 构建验证：Rust 633、MITM 116、Android 429 全过；内核 1.20.15，JNI 36 符号 × 2 ABI；lintVitalRelease/assembleRelease/M0 通过。

# 南门 DNS 4.7.2（内核 1.20.11，versionCode 272）

> **4.7.2 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.2/NanmenDNS-4.7.2-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.2/NanmenDNS-4.7.2-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.2/NanmenDNS-4.7.2-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.2)
> **历史版本**：[4.6.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.9) · [4.6.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.8) · [4.6.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.7) · [4.6.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.5) · [4.6.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.4) · [4.6.3](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.3) · [4.6.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.2) · [4.6.1](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.1) · [4.6](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)
>

> 2026-12-05 4.7.2 正式版。UDP 选路/健康、测速合并、嵌套组、真实连接阈值、切网与 TUN 生命周期共 16 项：
> ① **UDP 轮询按包换节点**（`netstack.rs`）：同一五元组已有存活会话时复用其出口，只有新流才解析策略组；热重载代次变化强制重选。
> ② **UDP 故障切换一直选坏节点**（`udp.rs`、`netstack.rs`）：SOCKS5/SS/Trojan/VLESS UDP 建链失败与成功写入独立的 UDP 健康表，按组阈值判死/恢复。
> ③ **节点换端口后复用旧测速结果**（`outbound.rs`、`config.rs`）：测速合并键改为稳定 ID + 完整连接指纹 + URL；每个等待者使用自己的超时预算。
> ④ **父组忽略子组测速结果**（`strategy.rs`）：嵌套组解析出最终叶子后，用父组测速 scope 与阈值重新评价延迟/健康。
> ⑤ **真实连接失败阈值失效**（`strategy.rs`、`netstack.rs`）：真实拨号按所属组阈值记账；健康判定按当前组阈值重算连续失败/成功。
> ⑥ **改测速 URL 后仍等旧周期**（`strategy.rs`）：健康调度键加入 URL 与叶子成员，变化即视为新任务立即执行。
> ⑦ **TCP 回退 B 仍显示 A**（`outbound.rs`、`conns.rs`、`netstack.rs`）：拨号返回实际节点与回退说明，实时连接保留「首选/实际」两栏。
> ⑧ **策略组页面漏 UDP 出口**（`Models.kt`、`Dialogs.kt`）：读取 `currentTcp/currentUdp`，两者不同时分开展示。
> ⑨ **TUN 失效后假连接**（`netstack.rs`、`lib.rs`、`NamuVpnService.kt`）：协议栈非停机退出发布 `stackFailed/needsRebuild` 并冻结 uptime；服务看门狗重建 TUN 并更新界面。
> ⑩ **切回 A 仍拆隧道去 B**（`NamuVpnService.kt`）：拆旧隧道前重新读取系统当前网络；纯切网任务已回到可用 A 时撤销。
> ⑪ **上一网络失败吃掉下一网络重试**（`NamuVpnService.kt`）：重试预算绑定目标网络，目标换代自动重置。
> ⑫ **旧重建失败清掉新配置**（`NamuVpnService.kt`）：失败结果返回是否被当前 revision 接受；过期失败优先执行排队的新配置，不停机。
> ⑬ **跟随系统 DNS 与目标网络不一致**（`SystemDns.kt`、`ConfigStore.kt`、`NamuVpnService.kt`）：建 TUN/重建按目标底层网络读取系统 DNS，主用或备用任一跟随都在实际地址变化时重载。
> ⑭ **切网脚本误跑/漏跑**（`NamuVpnService.kt`）：只在新底层网络成功提交后触发，按实际出口去重；`onLost` 回切也走同一路径。
> ⑮ **开机延迟自连越过手动停止**（`AutoConnect.kt`）：广播到达即固定 `issuedAt` 与意图代次；停止时取消延迟任务，服务端继续按停止时刻拒绝旧请求。
> ⑯ **无节点直连分流被拦截**（`Models.kt`、`AutoConnect.kt`）：`FINAL=DIRECT` 的零节点配置与手动启动共用 `canRunWithoutNodes()`，允许自动连接。
> 构建验证：Rust 612、MITM 116、Android 420 全过；内核 1.20.11，JNI 36 符号 × 2 ABI；lintVital/assembleRelease/M0 通过。
# 南门 DNS 4.7.3（内核 1.20.12，versionCode 273）

> **最新版下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.3/NanmenDNS-4.7.3-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.3/NanmenDNS-4.7.3-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.7.3/NanmenDNS-4.7.3-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.3)
> **历史版本**：[4.7.2](https://github.com/nanmenyuze/nanmen/releases/tag/v4.7.2) · [4.6.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.9) · [4.6.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.8) · [4.6.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.7) · [4.6.5](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.5) · [4.6.4](https://github.com/nanmenyuze/nanmen/releases/tag/v4.6.4) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

> 2026-12-05 4.7.3 正式版。TUN 生命周期、规则/测速代次、DNS 缓存、脚本与 cron 调度共 16 项：
> ① **TUN 致命错误被当正常停机**（`netstack.rs`、`lib.rs`、`NamuVpnService.kt`）：读写致命错误直接返回，协议栈发布 `STACK_FAILED`；热重载返回 `-3`，服务标记重建而不是回滚配置。
> ② **同 Wi-Fi 重建重试被撤销**（`NamuVpnService.kt`）：撤销守卫要求 `requestedNetwork != null && currentTunHealthy`；TUN 为空时保留重试资格，同一目标两次失败后停止并清理。
> ③ **改规则后 UDP 流仍走旧出口**（`netstack.rs`、`lib.rs`）：新增 `udp_route_generation`，规则提交/切节点成功即递增；五元组复用与 QUIC path 都按该代次失效重判。
> ④ **CNIP 热更新后缓存域名仍返回旧地址**（`dns.rs`、`lib.rs`）：缓存作用域并入 `cn_ip_stamp`（路径 + 大小/时间/设备/inode）；启动与热重载都在加载缓存前打标，反查映射不参与失效。
> ⑤ **共享测速被首个调用者超时取消**（`outbound.rs`）：`ProbeSlot` 独立任务拨号，调用者只限制自己的等待；最后等待者离开才移除并 abort，任务结束自行清理。
> ⑥ **Fake-IP 首连错过晚到 IPv6**（`dns.rs`、`outbound.rs`）：首连失败先 450ms 轮询 `real_cache`，发现未试过地址立即回退；没有才强制重查，不再忽略已写回的 AAAA。
> ⑦ **规则源换址失败退出旧规则**（`Actions.kt`）：去掉同步前预提交 URL；`syncSelectedRuleSources` 只在下载/校验成功且 URL 未被再次改动时原子提交新地址与缓存，失败保留旧源。
> ⑧ **空脚本覆盖旧缓存**（`Actions.kt`）：脚本刷新改用带状态码下载；304 沿用缓存，200 空正文/校验失败直接拒绝，通过后才原子替换。
> ⑨ **测速成功掩盖真实 TCP 失败**（`strategy.rs`）：近 5 分钟达到当前组阈值的真实失败一票否决 probe Healthy；真实成功达到恢复阈值后恢复，诊断仍保留各组 probe 记录。
> ⑩ **脚本表热加载漏首个 cron**（`lib.rs`）：`wake_scheduler()` 移到策略、节点、选中、MITM、配置全部发布之后，调度器不会在旧空表上重新挂起。
> ⑪ **无效日期 cron 反而执行**（`cron.rs`）：`CronNext` 区分 `At` 与 `Recheck`；复查到期只重算，算出有效日期才进入触发队列，2 月 30 日不会执行。
> ⑫ **测速运行中调度循环毫秒空转**（`strategy.rs`）：计算等待时跳过 running 的 schedule_key；`RunningGuard::drop` 主动 `wake_scheduler()`，本轮结束立即接下一轮。
> ⑬ **同名节点改端口仍等旧周期**（`strategy.rs`）：schedule_key 纳入每个叶子的 `connection_fingerprint()`，端口/密码/传输变化即视为新任务立即测速。
> ⑭ **规则源同步累积 .bak/.tmp**（`Actions.kt`）：`finally` 统一清理未提交 staged；成功删除本次及历史备份，失败回滚成功再删，回滚失败保留可恢复备份并报错。
> ⑮ **未提交规则源报同步成功**（`Actions.kt`）：`GlobalRuleStore.update` 记录真正提交的 ID；成功数、页面元数据、热重载都只用这份结果，被删除/换址/拒绝的源不计成功。
> ⑯ **UDP 诊断被 TCP 测速盖成 unknown**（`strategy.rs`）：`diag_transport` 按节点+协议分别取 probe/conn，`health_json` 的 TCP/UDP 独立合并；无任何记录仍返回 null。
> 构建验证：Rust 613、MITM 116、Android 420 全过；内核 1.20.12，JNI 36 符号 × 2 ABI；lintVital/assembleRelease/M0 通过。

> 2026-12-05 4.7.0 正式版。配置详情页统一入口、MITM 编码/gRPC 流、热重载 DNS 与脚本参数复用 13 项：
> ① **详情页改写/脚本参数保存后不生效**（`ProfileEditor.kt`、`Actions.kt`）：配置详情页原来把 URL/头部/正文重写和脚本参数写进 `AppConfig.mitm` 副本，内核组装只读全局本地重写；现统一走 `Actions.updateLocalMitm` / `setMitmScriptArguments`，与全局入口共用同一份保存、应用与热更新链路。
> ② **旧位置编辑一次性迁移**（`GlobalRuleStore.kt`、`ConfigStore.kt`）：启动时把方案 `mitm` 里已保存的改写、脚本与参数合并进 `localMitm` / `scriptArguments`，按字段与脚本键去重，成功后写 `profile_mitm_migrated_470` 标记；失败不写标记，下次启动重试。
> ③ **开启正文改写后正常响应变 406**（`http1.rs`）：`Accept-Encoding: br, *;q=0` 时 `*` 的 q=0 明确拒绝 identity，显式 identity 优先于通配；无可解码交集时保留客户端原协商并跳过本次正文改写，不再错误回 identity 让客户端 406。
> ④ **gRPC 外层 gzip 头被删、正文仍压缩**（`h2.rs`）：区分 HTTP `content-encoding` 外层压缩与 `grpc-encoding` 消息压缩；外层压缩存在时清空正文规则/脚本、关闭逐帧改写，原始编码头与压缩正文一起透传。
> ⑤ **HTTP/2 响应脚本不匹配仍等正文收完才发头**（`h2.rs`、`mod.rs`、`script.rs`）：收到源站响应头后先用状态码/方法/请求头排除确定不命中的脚本，只在脚本仍可能命中时才缓冲正文；只匹配 404 的脚本遇到 200 时响应头立即返回。
> ⑥ **gRPC 流式改写同一条响应头规则执行两次**（`h2.rs`）：流式分支不再重复 `plan.response_ops` / `apply_header_ops`，复用入口已处理的响应头，`response-header-add` 只落一个字段。
> ⑦ **回放旧配置后脚本仍用热改后的参数**（`mitm/mod.rs`、`script.rs`、`lib.rs`）：完整配置提交复用 MITM 实例时同步本次提交的脚本参数覆盖，热改值不能冒充新配置；新增 `replace_argument_overrides` 与 `sync_script_arguments`。
> ⑧ **升级后参数弹窗显示默认值、保存覆盖旧设置**（`Dialogs.kt`、`ConfigStore.kt`）：弹窗与内核下发共用 `migrateScriptArguments`，旧稳定键与新键都按唯一归属迁移，未改字段不会被默认值覆盖。
> ⑨ **热重载旧 DNS 引擎写反查映射**（`lib.rs`）：DNS 配置与过滤输入未变时复用同一颗 `DnsEngine`，反查映射、缓存与在途查询不换实例；确需换实例时先落盘、接续反查表，再按代次交付。
> ⑩ **损坏规则集仍显示应用成功**（`Actions.kt`、`Dialogs.kt`、`ConfigScreen.kt`）：本地规则文件、订阅与配置导入统一严格 UTF-8，坏字节不再替换成 U+FFFD 后骗过预检；内核启动/热重载前仍逐个校验可读、非空、有效 UTF-8、非二进制、JSON 可解析且至少 1 条可用规则，失败保留上一版并报告来源。
> ⑪ **切网脚本 no reactor / 返回值被吞**（`lib.rs`、`NamuVpnService.kt`）：JNI 从 Android 网络回调线程进入时显式进入内核 Tokio Handle，壳层检查 `-1` 并写日志。
> ⑫ **热切节点后 2 秒内重载同配置假成功**（`lib.rs`）：运行状态检查、去重判断与提交共用引擎锁；热切成功清空去重记录，随后同配置重载一定真正提交。
> ⑬ **休眠后定时脚本不唤醒 / 冷启动回滚诊断错配置**（`lib.rs`、`NamuVpnService.kt`）：脚本参数热更新与热重载后主动 `wake_scheduler()`；冷启动成功分支只提交实际生效的 `commitJson`，诊断不再显示候选失败配置。
> 构建验证：Rust 610、MITM 116、Android 420 全过；内核 1.20.10，JNI 35 符号 × 2 ABI。注意：`validate_referenced_rule_sets` 仍会拒绝空或不可解析的本地 RULE-SET，这是 4.6.9 起的行为。
> 2026-12-05 4.6.9 正式版。DNS 应答/缓存/热重载、UID 覆盖层、规则集预检、脚本与热切、诊断回滚 11 项：
> ① **SERVFAIL 被当成成功应答**（`dns.rs`）：响应校验拒绝 SERVFAIL/REFUSED/FORMERR/NOTIMP，同组竞速不再由失败应答抢先，串行主备会转备用，熔断计数正常累计；NXDOMAIN 与空 NOERROR 仍是正常结果。
> ② **DNS 缓存写盘失败不再重试**（`dns.rs`）：缓存增加变更序号，临时文件与 rename 都成功且期间无新变更才清 dirty；目录恢复后下一次保存会重试，保存期间的新增记录不会被误清。
> ③ **热重载后旧 DNS 引擎仍写反查映射**（`dns.rs`、`netstack.rs`、`lib.rs`）：新旧引擎共享同一张未过期反查表；DNS 回包按引擎代次校验，换代后用当前引擎在 20 秒总预算内重查，旧 App 缓存 IP 的新连接按新规则判定。
> ④ **UID 覆盖层过期项长期占内存**（`uidmap.rs`）：每次提交先清过期项，插入时跳过已过期时间戳，TCP+UDP 总量裁到 `MAX_FLOWS`；不再只靠单次提交上限。
> ⑤ **TCP 整表纠正误丢同五元组 UDP 结果**（`uidmap.rs`）：覆盖层下限键加入传输协议，TCP 纠正只作废 TCP，稍后到达的合法 UDP 归属仍生效。
> ⑥ **IPv4 映射地址端口兜底漏命中**（`uidmap.rs`）：端口索引使用归一化后的目标地址，`::ffff:a.b.c.d` 与普通 IPv4 一致。
> ⑦ **损坏规则集预检通过、重载假成功**（`Actions.kt`、`engine.rs`）：规则同步/导入/换源/URL 导入启用严格 UTF-8，坏字节不再被替换成 U+FFFD；内核启动与热重载前逐个检查本地 RULE-SET/DOMAIN-SET 可读、非空、有效 UTF-8、非二进制、JSON 可解析且至少 1 条可用规则，失败保留旧配置运行。
> ⑧ **切网脚本报 no reactor**（`lib.rs`、`NamuVpnService.kt`）：JNI 进入内核 Tokio runtime Handle 后再触发脚本；壳层检查返回值，失败写日志，不再静默。
> ⑨ **热切节点后 2 秒内重载同配置假成功**（`lib.rs`）：运行状态、去重判断与提交放在同一把引擎锁；切换节点成功后清空重载去重记录，随后重载一定真正生效。
> ⑩ **休眠后第一个定时脚本不唤醒调度器**（`lib.rs`）：脚本参数热更新成功后主动唤醒调度循环，空任务表不再一直挂起。
> ⑪ **冷启动回滚后诊断显示失败配置的 DNS**（`NamuVpnService.kt`）：成功分支只提交实际生效的 `commitJson` / `rollbackJson`，不再把候选配置当作运行配置。
> 另复核 4.6.8 三项：同一 UDP 流后续包不提前放行、Fake-IP 双栈首连、MITM 集成测试 `uid_wake` 均通过。构建验证：Rust 604、MITM 114、Android 418 全过。
> 2026-12-04 4.6.6 正式版。UID 等待/会话、UDP 暂存、DNS 熔断与 Fake-IP 双栈、规则顺序与外部库版本 12 项：
> ① **TCP UID 超时后反复重等**（`netstack.rs`）：UID 查询改为「未开始/等待中/已完成」三态，超时只转一次「已完成」并启动一次 60ms 嗅探窗口，重新入队保留阶段与计时，不再同一连接记 3 次超时。
> ② **未知 UDP 流拖住整个 TUN 循环**（`netstack.rs`）：待查报文按流暂存，UID 返回或到期后按序处理；等待移出主循环，已知流与本地 DNS 继续收发；新增 UID 唤醒，到期后做 3 秒负缓存，避免每 200ms 重新登记。
> ③ **域名指定上游失败触发全局 DNS 熔断**（`dns.rs`）：Host/[DNS] 域名策略独立记录健康，全局熔断只由全局主上游结果更新；竞速时备用先回不再冒充主上游成功。
> ④ **整表纠正的旧 UID 被覆盖层写回**（`uidmap.rs`、`UidTablePublisher.kt`）：壳层只提交本轮新增/更新条目；内核按采集时间作废旧覆盖并设下限，TTL 按实际采集时间计算，旧查询结果无法复活。
> ⑤ **切网换代时 UID 校验与读写竞态**（`lib.rs`）：会话换代、取待查队列、提交整表/覆盖层、安装引擎共用一把门锁；待应用表带会话号，安装引擎前在门锁下重放，启动窗口不再丢表。
> ⑥ **Fake-IP 双栈直连等慢的一族**（`dns.rs`）：A/AAAA 并发解析，任一族通过 rebind/CNAME 校验即可拨号；另一族继续跑完并按族落缓存，后续连接可作回退地址。
> ⑦ **IPv4 Fake-IP 的 UDP 发不到仅 IPv6 目标**（`udp.rs`）：按还原后的目标地址族创建/复用 UDP socket，回包源地址仍还原为客户端请求的 Fake-IP。
> ⑧ **Fake-IP UDP 只用首个候选**（`udp.rs`）：保留全部候选并按流选定地址；仅明确 `send_to` 失败才换下一个，普通 UDP 不因无回包重复发送。
> ⑨ **精确 DOMAIN,PROXY 被后置后缀 REJECT 盖成 NXDOMAIN**（`engine.rs`）：PROXY/策略组也进入分流首条命中顺序，命中后结束本轮分流匹配，独立广告过滤继续执行，pre-matching 优先级保留。
> ⑩ **IPv6 的 NOT(GEOIP,CN)、NOT(SCRIPT) 脚本缺失/报错/超时仍拦截**（`engine.rs`）：复用三态「不可判定」，只有明确 false 才允许 NOT 反转命中。
> ⑪ **PROTOCOL,QUIC 被壳层算有效、内核只剩 FINAL**（`Actions.kt`、`NativeCore.kt`）：订阅覆盖前用内核真实编译条数校验，0 条保留旧缓存并显示首条拒收原因。
> ⑫ **同一路径替换 CNIP 后热重载仍用旧库**（`lib.rs`）：2 秒去重同时比较配置 JSON 与外部规则文件版本（CNIP/GEOIP/ASN/广告源/规则集），内容变了必须真正重编译。
> 另修诊断「轮/秒」把毫秒当秒显示 0.0 的问题（`Diagnostics.kt`）。
> 内核 1.20.6；Rust 589 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6.5 正式版。UID 等待不再堵 TUN、归属查询按会话隔离，QUIC 判定与直连熔断 7 项：
> ① **12 条 TCP 并发时最后一条等 2.41s**（`netstack.rs`）：UID 查询改为非阻塞状态机，未归属连接先挂起并每 20ms 回主循环收包，不再逐条 `await`；归属回来立刻继续，超时才按未知放行。
> ② **TLS 首包在等 UID 时被判超时漏改写**（`netstack.rs`）：嗅探窗口从「连接建立」改为「UID 结果返回」起算，200ms 的等待不再吃掉 60ms 的 ClientHello 窗口。
> ③ **旧线程取走新会话的 UID 查询**（`lib.rs`、`NativeCore.kt`、`UidTablePublisher.kt`）：查询队列加会话号，会话不符直接返回空且不清队列，旧线程无法消费新会话的待查流。
> ④ **旧缓存盖过新归属、过期只在查询成功时清**（`uidmap.rs`、`UidTablePublisher.kt`）：覆盖层带 120s 时间戳，查询时校验有效期；新整表与旧覆盖冲突时以新表为准；`::ffff:a.b.c.d` 归一成 IPv4 匹配；覆盖层清理移到每轮推送前，不再依赖下一次成功查询。
> ⑤ **普通 UDP 443 被当成 QUIC 丢进黑洞**（`netstack.rs`）：只有首包具备 QUIC Initial 特征、或该流已被识别为 QUIC，才建立探测与黑洞；普通 UDP 443 不再被静默丢弃，同端点新流也不受连坐。
> ⑥ **三个关闭端口连带熔断正常端口**（`netstack.rs`）：`ECONNREFUSED` 说明地址可达、只是端口没开，不再计入 IP 级多端口熔断；IP 冷却只静音真正失败过的端口，没失败过的端口保留探测机会；QUIC 假活判定从 10s 扫描改为 500ms 检查，5s 门槛不再被拖到 10s 以上。
> ⑦ **同一域名换正常 IP 仍继承旧 IP 冷却**（`netstack.rs`）：熔断键从「域名+端口」改为「域名+实际拨号 IP+端口」，同一域名解析到另一个正常地址时独立尝试。
> 内核 1.20.6；Rust 583 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6.4 正式版。UID 等待与耗电、升级后命中恢复、订阅与规则源一致性 11 项：
> ① **同一未知 UDP 流每个包各等一次，把 TUN 主循环堵住**（`netstack.rs`）：按五元组把等待合并成一条共享截止时间，后续包只等剩余时间；UDP 每批未知流一次性并发等待，整批只承受一个预算；已识别归属的包优先处理，未知归属结果做 3 秒负缓存；等待表上限 512，过期即清。
> ② **切网重建后 UID 采集停在旧会话**（`UidTablePublisher.kt`、`NamuVpnService.kt`）：`nativeStart` 成功即换线程重新读取会话号；整表下发收到 `-2` 不再原地退出，而是自动换号重来。
> ③ **Wi-Fi 掉线后仍白拆正常隧道**（`NamuVpnService.kt`）：纯切网任务重选目标后发现就是当前仍在用的网络（如蜂窝）时直接取消，不拆隧道；MTU/路由范围变更仍按需重建。
> ④ **从 4.6.1 升级后今日命中与来源仍归零**（`hits.rs`）：旧格式没有按来源计数时，从小时桶回填累计与今日，用最近命中补来源名称与排序；新增迁移单测。
> ⑤ **UID 采集 200ms 空转、覆盖表无条件重发**（`UidTablePublisher.kt`）：只有 UID 规则真正在等归属时保持 200ms，仅连接页查看时退到 1s；覆盖层 JSON 内容不变不再跨 JNI。
> ⑥ **无连接时每秒空转一次**（`netstack.rs`）：空闲兜底 1s→3s，新报文仍由 `readable` 立即唤醒。脚本通知 5s 轮询按你的要求保持不动。
> ⑦ **订阅刷新丢掉节点筛选与重命名**（`Actions.kt`）：保存来源时复制旧对象，只更新下载状态与计数，不再把 `nodeFilter`/`nodeRename` 重建为空。
> ⑧ **筛选后剩 0 个节点仍覆盖旧订阅**（`Actions.kt`）：提交前检查筛选后的有效节点数，空结果保留上一版并提示原因。
> ⑨ **远端配置换了规则 URL 后新文件不生效**（`Actions.kt`）：规则源按 id 合并并允许登记新来源，文件校验通过才进入内核加载列表，随后触发热重载。
> ⑩ **统计回写复活刚删除或停用的规则源**（`AppContainer.kt`）：改为在写锁内按当前列表合并，只改条数，不再整表写回旧快照。
> ⑪ **远端配置挤掉独立规则集更新、模块 304 空重建**（`Actions.kt`、`PeriodicWorkers.kt`）：远端配置与独立规则集各自判断到期，失败交给 WorkManager 退避重试；模块 304 时比较正文与依赖指纹，内容没变不重建、不热重载。
> 内核 1.20.6；Rust 576 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6.3 正式版。网络切换与自动连接 7 项：
> ① **Wi-Fi 已掉线仍按它重建隧道**（`NamuVpnService.kt`）：无可用网络时撤销已排队的重建；拆旧隧道前再核对一次目标网络，失效就改用当前可用网络，一个都没有则保留旧隧道等网络恢复。
> ② **手动断开后 VPN 自己连回去**（`AutoConnect.kt`、`NamuVpnService.kt`）：手动/系统/失败停止都会取消排队的自动连接；自动启动请求带发出时刻，早于本次停止的请求一律拒绝。
> ③ **短时间恢复网络丢掉自动连接机会**（`AutoConnect.kt`）：5 秒冷却内被跳过的尝试会在冷却结束时补一次，并重新检查开关、网络与停止状态。
> ④ **声明的底层网络与实际出口不一致**（`NamuVpnService.kt`）：优先使用系统默认网络 `activeNetwork`，与内核上游套接字实际走的口径一致。
> ⑤ **开机自连在真正执行前被系统收掉**（`AutoConnectReceiver.kt`）：广播改用 `goAsync()`，等启动决策处理完再 `finish()`。
> ⑥ **首页临时关闭私人 DNS，断开后可能不恢复**（`HomeScreen.kt`、`DataScreen.kt`、`NamuVpnService.kt`、`PrivateDnsController.kt`）：入口统一交给运行中的服务登记接管；先确认备份已落盘（DataStore 写锁 + 超时）再改系统设置，停止时由服务恢复。
> ⑦ **SSID 名单大小写被混为一谈**（`SsidTrigger.kt`）：只剥系统返回值最外层一对引号，其余按原名精确匹配。
> 内核 1.20.6；Rust 575 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6.2 正式版。4.6.1 复核 7 项：内核清单一致性、UID 首包放行、归属采集生命周期、命中来源统计与实时连接游标：
> ① **发布包自校验报 source hash mismatch**（`core/build-android.sh`、`build.gradle.kts`）：打 .so 时工作树混入 15 个纯格式化文件的差异，未进仓库导致重算哈希不一致；还原为仓库版本后用最终源码重编两个 ABI，重新生成 `kernel_version.txt`，重新解压发布包校验通过。
> ② **UID 回传前首包已发出、TCP 已建上游连接**（`netstack.rs`）：依赖 UID 的新流在首次选路/决定 MITM 前做一次限时查询（TCP 260ms、UDP 200ms，20ms 一步）；超时走明确的未知归属分支，不再出现「首包放行、后续才拦」。
> ③ **无 root 时采集线程三轮后退出、后来的连接无人查询**（`UidTablePublisher.kt`）：待查询队列改为 200ms 快车道常驻，整表读取退避只影响慢车道；su 不可用不再退出线程，持续处理系统查询队列。
> ④ **采集只按 UID 分流规则登记**（`lib.rs`、`netstack.rs`、`UidTablePublisher.kt`）：新增 `nativeSetUidDemand`，按 App MITM 与金融保护同样触发待查询。
> ⑤ **重启后「今日命中」为 0、来源列表为空**（`hits.rs`）：历史文件一并持久化按天/按来源计数与规则名；同一天恢复今日值，跨天只清今日、保留累计与来源。
> ⑥ **实时连接游标倒退**（`conns.rs`）：同一会话内游标取 `max(旧游标, 本轮最大 ID)`，只更新旧连接时不再把已显示的连接重复下发。
> ⑦ **安装/重装应用后包名映射不刷新**（`NamuVpnService.kt`）：监听 `PACKAGE_ADDED/REMOVED/REPLACED/CHANGED`，合并 1.2 秒内事件后触发一次热重载，包名规则、按 App MITM 与金融保护随即重算。
> 内核 1.20.6；Rust 575 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6.1 正式版。DNS 合并计数、命中历史持久化、连接事件溢出与 UID 归属 10 项实测问题：
> ① **8 个并发查询共用一次上游、拦截只记 1 次**（`dns.rs`、`stats.rs`）：single-flight 只共享上游应答，`dns_blocked`、命中历史与 DNS 日志按**每个真实客户端**各记一次；后台刷新的拦截改记 `dnsRefreshBlocked`，不再冒充用户查询。
> ② **导出漏掉 5 秒合并窗口内的查询**（`dns_log.rs`、`lib.rs`）：新增 `nativeDnsLogsSnapshot`，在副本上物化 pending 条目再导出，不推进页面游标、不打断合并周期。
> ③ **重启后命中序号从 1 重来、累计为 0**（`hits.rs`）：历史文件持久化 `seq` / `totalHits`，加载时接着旧值续号；老文件按 ring 最大序号回填，新命中不再排到旧记录后面。
> ④ **清空历史写盘失败仍报成功**（`hits.rs`、`NativeCore.kt`、`Diagnostics.kt`）：`clear()` 先原子写空历史再清内存，失败保留原记录并把 false 一路传回页面；定期落盘与清空串行化，避免清空后旧快照被写回。
> ⑤ **关闭事件超 2048 条后连接表卡住**（`conns.rs`、`LiveConn.kt`）：关闭事件环溢出置 `overflow` 标记，连接表新增会话号；壳层看到换代或溢出即整表重读，旧游标不再让新连接永远不出现。
> ⑥ **NOT 把未知 UID 翻成命中**（`engine.rs`）：UID 条件在归属未知时返回「不可判定」走三态传播，`NOT(UID x)` 不再变成整网误拦。
> ⑦ **UDP 查 TCP 表、端口冲突按顺序猜归属**（`uidmap.rs`、`netstack.rs`）：按传输协议分索引，精确匹配失败与简化索引冲突一律返回未知，不再退化成 UID 0 或按插入顺序决定。
> ⑧ **停止重启内核后旧归属表仍拦 UDP**（`lib.rs`、`UidTablePublisher.kt`）：归属表绑定 VPN 会话，停止即换代并清空待应用表；旧轮询线程迟到的结果返回 -2 被拒收。
> ⑨ **无 root 设备按 App 规则永远「归属未知」**（`UidResolver.kt`、`UidTablePublisher.kt`）：接入 `ConnectivityManager.getConnectionOwnerUid()`，内核把查不到归属的新连接排队，壳层逐条反查后作为覆盖层下发；同时补读 `/proc/net/udp{,6}`。
> ⑩ **模块或嵌套 UID 规则不触发采集**（`lib.rs`、`UidTablePublisher.kt`）：由编译后的规则引擎报告 UID 需求（覆盖模块与 AND/NOT），壳层按实际生效配置启停采集。
> 内核 1.20.6；Rust 572 项、MITM 114 项、Android 单测全过。

> 2026-12-04 4.6 正式版。备份恢复事务、节点身份与规则缓存 11 项实测问题：
> ① **导出能生成自己恢复不了的备份**（`M7Backup.kt`）：导出前检查最终字节数，导入用 64 KiB 缓冲边读边限长；两端口径统一 32 MiB。
> ② **空 presets 恢复后留下旧方案**（`M7Backup.kt`）：区分旧备份缺字段与新备份 `presets: []`；明确空数组时整体清空并清除失效的活动方案 ID。
> ③ **重试恢复删掉唯一旧副本**（`M7Backup.kt`）：每次恢复使用独立 `.restore-tx/tx-*` 事务目录，启动/重试先检查未完成事务，旧文件确认还原后才清理；兼容 4.5.9 前的固定 `.restore-backup`。
> ④ **冷启动快照写失败直接跳过回滚**（`NamuVpnService.kt`）：候选配置生成、回滚快照写入、内核启动失败统一接入同一回滚入口，可回退到同模式上次成功快照。
> ⑤ **selection.json 损坏拖垮整份节点库**（`GlobalNodeStore.kt`）：节点正文与选中项分开解析；选中项坏了只按现有节点重建选择并重写，不覆盖 `nodes.json`。
> ⑥ **全局规则落盘失败仍报恢复成功**（`GlobalRuleStore.kt`、`PresetStore.kt`、`M7Backup.kt`）：配置、节点、全局规则、方案与模块聚合全部提交成功后才报成功并清理事务备份；任一失败回滚内存与磁盘状态。
> ⑦ **只差 UDP 开关的节点仍被合并**（`NodeIdentity.kt`）：有效 UDP 能力纳入 SID，`udp=false` 与 `true/null` 不再共用身份；同源同端点刷新仍保留已有永久 `nodeId`。
> ⑧ **HTTP 200 错误页覆盖好缓存**（`RuleSetExpander.kt`、`ClashRuleSets.kt`、`Actions.kt`）：替换缓存前校验实际域名/CIDR/端口值，失败保留旧正文与旧 ETag。
> ⑨ **刷新订阅改掉手动策略组选择**（`Actions.kt`）：组选择迁移只作用于本次刷新订阅拥有的组，手动组与其他订阅组按永久 `nodeId` 保存的选择保持不变。
> ⑩ **无 RULE-SET/DOMAIN-SET 的订阅丢全部普通规则**（`Actions.kt`）：展开结果先复制再清空原列表，纯普通规则、普通+规则集混合、刷新替换旧规则均保留。
> ⑪ **模块回滚仍可能读到混合版本**（`ConfigStore.kt`、`Actions.kt`）：模块正文、脚本、规则集依赖与三份聚合先写入同一版本目录，最后切 `modules-current.txt` 指针；构建端一次固定版本，读不到半套。
> 内核 1.20.6；Rust 558 项、MITM 114 项、Android 单测 411 项全过。

> 2026-12-04 4.5.9 正式版。模块聚合事务、规则集缓存与订阅节点映射 6 项实测问题：
> ① **模块聚合失败留下半套规则**（`ConfigStore.kt`、`Actions.kt`、`M7Backup.kt`）：三份聚合文件先写同一暂存目录，全部成功后逐个原子替换；任一失败按备份回滚，调用方同步回滚内存状态，不热重载、不提示成功、不删恢复备份。
> ② **坏规则集响应覆盖上一份有效缓存**（`Actions.kt`、`ClashRuleSets.kt`）：模块规则集先按类型展开校验，Clash provider 先解析再写缓存；解析不出规则就继续用上一份缓存与 ETag。
> ③ **不同 gRPC 节点被判重复**（`NodeIdentity.kt`）：SID 纳入实际传输类型、gRPC serviceName/multi、flow、REALITY、端口跳跃、WireGuard 等会改变连接的参数；永久 `nodeId` 沿用原值。
> ④ **快速切换方案旧回调覆盖新方案徽标**（`PresetStore.kt`、`Actions.kt`）：方案应用加代际 token，异步补下载完成后只有最新一次操作能写徽标、提示成功或触发重启。
> ⑤ **节点重命名误删策略组**（`SubscriptionNodeRules.kt`、`Actions.kt`）：先按原始名计算被筛掉节点，再执行重命名；用原节点→最终节点映射更新策略组成员、规则目标、FINAL 与组选择。
> ⑥ **节点去重后规则指向另一条线路**（`SubscriptionNodeRules.kt`、`Actions.kt`）：按 SID 记录每个原始节点最终保留的是哪条线路，策略组、规则与 FINAL 统一按该映射改写，不再按下标错配。
> 内核 1.20.6；Rust 558 项、MITM 114 项、Android 单测 411 项全过。

> 2026-12-04 4.5.8 正式版。DNS/规则边界与 H2 大上传、热重载唤醒、测速去重、连接池回收、脚本通知交接 11 项实测问题：
> ① **规则集缓存重绑丢逐条修饰符**（`core/src/ruleset.rs`）：缓存命中重绑只替换基础动作，保留每条 `pre-matching` / `extended-matching`。
> ② **模块规则集的 no-resolve / pre-matching / extended-matching 未下发**（`ModuleParser.kt`、`ConfigStore.kt`）：RULE-SET 与 JSON 对象路径把尾随选项写入动作，模块合并与去重键同步纳入三个修饰符。
> ③ **本地精确 DIRECT 遇到 CNAME/[Host] 别名仍被拦**（`engine.rs`、`dns.rs`）：统一 `is_explicit_allow` 判定，`@@` 白名单、关键词/正则白名单与本地 DIRECT 共用同一放行结论。
> ④ **NOT 把 no-resolve 的跳过条件翻成命中**（`engine.rs`）：AND/OR/NOT 改为三态传播，缺域名目标的 IP/GEOIP 条件返回不可判定，只有确定命中才执行动作。
> ⑤ **DNS 缓存恢复不补反向映射 / 反向映射被 5 秒下限延寿**（`dns.rs`）：恢复路径按剩余 TTL 重建反向映射，下限 1 秒，不再套运行时 5 秒下限与 60–600 秒截断。
> ⑥ **H2 5000 字节上传仍返回 502、改址后丢尾字段**（`mitm/h2.rs`）：预读截断后不再二次读空吞正文，END_STREAM 交给转发任务读到真正 EOF；改址补读完整时一并读取并转发 trailers。
> ⑦ **热重载漏唤醒定时脚本或自动测速**（`cron.rs`、`strategy.rs`、`lib.rs`）：`Notify` 改会话级 `watch` 广播，两个循环各自订阅重算，晚订阅也能看到最新版本。
> ⑧ **跨策略组测速重复拨号**（`outbound.rs`）：所有调用者统一 `OnceCell::get_or_init` 等待同一次在途探测，领跑任务取消后才由等待者接手。
> ⑨ **H2 池同键淘汰不关连接、诊断计数记错协议**（`mitm/pool.rs`）：同键淘汰复用空闲关闭逻辑，活跃连接退租后回收；周期回收按 H1 / H2 / H2-idle 分别计数。
> ⑩ **H2 上游空闲每连接 100ms 定时器**（`mitm/h2.rs`）：删除固定轮询，改为每次协议事件 poll 后同步对端流配额，空闲时不再周期唤醒。
> ⑪ **脚本通知交接仍可能漏最后一条**（`script.rs`、`NativeCore.kt`、`NamuVpnService.kt`）：写端与消费端共用同一把 JNI 队列锁，`rename + 批量取出` 完成后再逐条投递系统通知。
> 内核 1.20.6；Rust 558 项、MITM 114 项、Android 单测 398 项全过。

> 2026-12-04 4.5.7 正式版。DNS/规则引擎 13 项与 Android 模块导入 1 项实测问题：
> ① **重叠关键词让 DNS 选错规则**（`engine.rs`）：关键词 AC 改为重叠遍历，命中后按配置序号取最早一条，后置 DIRECT 不再盖掉前置换 REJECT。
> ② **DNS 忽略 pre-matching**（`engine.rs`）：DNS 与连接层共用预匹配优先级；规则集展开后稳定排序，预匹配拦截前移，DNS 去重键加入预匹配标志。
> ③ **本地精确直连与实际 DNS 矛盾**（`engine.rs`）：本地规则产生的 DIRECT 在 DNS 层同样立即放行，与连接层豁免口径一致；普通分流 DIRECT 仍只结束分流匹配。
> ④ **DNS 规则源只认部分放行类型**（`engine.rs`）：`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD` 的 DIRECT 纳入放行匹配，与精确域名白名单同优先级。
> ⑤ **模块 REJECT 被应用两次**（`ModuleParser.kt`）：模块 `[Rule]` 的域名拒绝只进入有序规则表，不再复制进广告域名表。
> ⑥ **仅 DNS 模式忽略纯域名 AND/NOT**（`engine.rs`）：只依赖域名的逻辑树纳入 DNS 匹配；含 PORT、UID、IP、SCRIPT 等条件的规则整条跳过并提示「仅连接层生效」。
> ⑦ **放进 AND/OR 后 IP 条件忽略 no-resolve**（`engine.rs`）：递归求值时传递 `no-resolve` 与目标类型，只限制依赖解析地址的条件，域名条件照常参与。
> ⑧ **GEOIP 只在组合规则里时数据库没加载**（`engine.rs`）：递归扫描逻辑子项，顶层及 AND/OR/NOT 内出现 GEOIP 都决定加载国家库或 ASN 库。
> ⑨ **后缀规则末尾带点时两层都漏匹配**（`engine.rs`）：规则值与查询名共用域名规范化，入索引和去重前统一处理末尾根域点。
> ⑩ **规则集截掉正则末尾的 `]`**（`ruleset.rs`）：只有整行同时以 `[` 开头、`]` 结尾才剥外层列表括号，规则值内部字符保留。
> ⑪ **展开规则集丢逐条 pre-matching**（`ruleset.rs`）：展开时保留逐条修饰符，引用规则只统一指定动作。
> ⑫ **恢复 DNS 缓存后没恢复真实 IP 到域名的映射**（`dns.rs`）：缓存应答按当前规则复查，通过后按剩余 TTL 补建反向映射，共用已有共享 IP 歧义处理。
> ⑬ **同名精确规则和后缀规则互相覆盖来源**（`engine.rs`）：归因键区分精确与后缀，按实际命中的规则取来源。
> ⑭ **Android 模块导入选项未下发**（`ModuleParser.kt`）：`no-resolve`、`pre-matching`、`extended-matching` 随规则下发并纳入去重键。
> 内核 1.20.5；Rust 554 项、MITM 集成 111 项、Android 单测 395 项全过。

> 2026-12-04 4.5.6 正式版。WebSocket 五项复检与三个模块问题：
> ① **透传遇到无关热重载丢字节**：透传隧道也监听重载，仅规则形态变化时双向 Close 1001，形态未变继续原隧道。
> ② **改写连接重载时把 Close 写进半帧**：转发写入可被退场信号打断，关闭握手与收尾全部限时。
> ③ **`""` 空替换和 `\d+` 被错误解析**：空替换与转义序列按规则语义处理，不再误判。
> ④ **无关 HTTP 规则更新导致 WebSocket 断开**：按 URL 有效规则形态判断是否需要退场。
> ⑤ **普通 HTTP Upgrade 隧道误收 WebSocket Close**：仅 WebSocket 连接执行 WS 关闭语义。
> ⑥ **域名收敛把能命中规则的域名剔除**：收敛前保留仍可命中模块规则的域名。
> ⑦ **同模块同名脚本串参数**：脚本参数按模块与脚本身份隔离。
> ⑧ **Loon 改写生效、模块命中仍显示 0**：命中计数与规则归因按实际来源统计。
> 内核 1.20.4；Rust 543 项、MITM 集成 111 项全过。

> 2026-12-04 4.5.5 正式版。MITM 组帧/脚本上下文、gRPC 多成员 gzip 与压缩协商 14 项实测问题：
> ① **H1 只改响应头丢 Content-Length**（`mitm/mod.rs`）：`$done({headers})` 整组替换响应头后按实际组帧恢复 Length/Chunked/EOF 边界，发完正文才结束。
> ② **Loon 只加响应头把 gRPC 流拖成整包**（`mitm/mod.rs`、`h2.rs`）：流式资格只要求规则不读响应正文；只改头的规则在发头前执行，单向流首帧不再从 55ms 延到 1s。
> ③ **H2 脚本改 204 仍等源站结束**（`mitm/h2.rs`）：先发 204 结束下游流，再后台 5s 限时排空上游，持续推送的源站不再拖住客户端。
> ④ **二进制直通忽略 `$done()` 中止**（`mitm/mod.rs`、`h2.rs`）：响应头脚本结果统一为透传/改状态/中止；中止时 H1 关连接、H2 RST 当前流。
> ⑤ **压缩回退把只改头脚本也跳过**（`mitm/mod.rs`、`h2.rs`）：编码无交集只关正文解码/改写/读正文脚本，头脚本继续走无正文路径。
> ⑥ **替换文件缺失时 H1 清空定长 gzip 上传**（`mitm/mod.rs`）：先确认 mock 文件可读再消费原始上传；读不到直接放行原始压缩字节与 Content-Encoding。
> ⑦ **GET 改 HEAD 后客户端收到不完整响应**（`mitm/mod.rs`、`h2.rs`）：区分下游原始方法与上游最终方法；上游 HEAD/下游有正文时按实际空正文重建组帧（H1 重写长度，H2 只发头并排空）。
> ⑧ **改址后目标响应规则拿不到 `$request.body`**（`mitm/mod.rs`、`h2.rs`）：按最终 URL 重算正文需求，写上游前补一次有界预读；超时/超限仍按流式上传继续。
> ⑨ **H1 请求脚本 `$done({})` 丢上传尾字段**（`mitm/mod.rs`）：只有正文字节真的变化才替换组帧；字节未变恢复原始 Length/Chunked/Encoding，0-chunk 与 trailer 原样转发。
> ⑩ **H2 替换上传后响应规则读旧请求头**（`mitm/h2.rs`）：响应条件与脚本共用最终发往源站的请求头快照，包含替换后的类型、长度与编码。
> ⑪ **gRPC 改写只保留第一个 gzip 成员**（`mitm/grpc.rs`）：改用多成员 gzip 解码，两个成员的字段都改写；解压超限或失败透传原帧。
> ⑫ **多行 Accept-Encoding 只取第一行**（`mitm/mod.rs`、`h2.rs`）：同名字段先合并再协商，上游只写一行协商结果。
> ⑬ **单行协商丢掉 identity 拒绝条件**（`mitm/mod.rs`、`h2.rs`）：改写路径在最终响应处复核原始偏好，源站忽略协商回明文时改发 406。
> ⑭ **正文条件头规则在 304 漏跑 / HEAD 白丢缓存校验**（`mitm/mod.rs`、`h2.rs`）：缓存预判同时看动作与条件；条件确实读正文才绕开 304，HEAD 执行不了的正文规则保留原校验头。
> 内核 1.20.3；Rust 535 项、集成测试 111 项全过。

> 2026-12-04 4.5.4 正式版。条件请求、gRPC 流式下发、压缩协商与尾字段 12 项实测问题：
> ① **正文改写删掉写请求的 If-None-Match**（`mitm/mod.rs`、`h2.rs`）：缓存校验头只在 GET/HEAD 上摘除；PUT/PATCH/DELETE 上的 If-None-Match 是防覆盖前置条件，条件写不再从 412 变成 200。
> ② **gRPC 流式头脚本设 204 后仍下发 DATA**（`mitm/h2.rs`）：执行头脚本后按最终状态码重新判定，204/205/304 走无正文结束分支，立即 END_STREAM，上游后台限时排空。
> ③ **H1 压缩协商仍可能致 406**（`mitm/mod.rs`、`http1.rs`）：H1 复用 H2 的协商方式，只保留 gzip/deflate；客户端只接受 br/zstd 且拒绝 identity 时保留原协商并跳过改写；请求序列化不再擅自剥掉 br。
> ④ **H2 能接收 deflate、改完却发明文**（`mitm/h2.rs`、`http1.rs`）：重编码同时支持 gzip 与 deflate，按客户端实际接受的编码发出；重压失败或无可用编码时保留源站原始压缩响应。
> ⑤ **超限 gRPC 消息的分片方式影响后续改写**（`mitm/h2.rs`）：单条消息超过上限时按帧头声明长度流式透传，消费完整帧后恢复逐帧改写，后续小消息不再一起放弃。
> ⑥ **确定不匹配的脚本拖住 gRPC 首条消息**（`script.rs`、`mitm/h2.rs`、`loon.rs`）：流式资格判断先按请求方法、头、正文与已到达的状态码排除确定不命中的脚本，POST-only 正文脚本不再把 GET 流切到整包缓冲。
> ⑦ **H1 忽略响应脚本 `$done()` 的中止**（`mitm/mod.rs`）：正文缓冲路径在写出任何响应头之前处理 `aborted`，直接结束客户端连接；响应脚本结果统一为透传、改写、中止三种。
> ⑧ **文件型请求替换把上传清空**（`mitm/mod.rs`、`h2.rs`）：`mock-request-body data-path=/file=` 在运行时按 `mock_base_dir` 读取并校验（4 MiB 上限）；读不到就保留原始上传并记日志，不再把解析阶段的空正文发给源站。
> ⑨ **只加响应头就让正文摘要失效**（`mitm/mod.rs`、`h2.rs`）：正文未变时保留源站原始编码与字节，不重压；只有正文实际改写才移除 `Content-Digest`/`Digest` 或按最终字节重算。
> ⑩ **H1 只改响应头就丢 chunked 尾部字段**（`mitm/mod.rs`）：正文未变时沿用原始分块组帧与 trailer，不再改成定长响应只留 `Trailer` 声明。
> ⑪ **H2 缓冲响应改成 204 后仍发 trailers**（`mitm/h2.rs`）：无正文状态复用 `send_final`，204/304 在最终响应头处结束流，源站 trailers 不再下发。
> ⑫ **gRPC 流改写成功后仍转发旧尾部摘要**（`mitm/h2.rs`）：累计记录是否真的改过帧；发生改写时移除失效的 `Content-Digest` 等摘要字段，保留 `grpc-status`、`grpc-message` 等业务尾字段。
> 内核 1.20.2；Rust 534 项、集成测试 89 项全过。

> 2026-12-04 4.5.3 正式版。连接池、WebSocket 与 DNS 应答 10 项实测问题：
> ① **H1 把源站已关闭的连接当作可复用**（`mitm/pool.rs`、`mod.rs`）：池条目标记关闭状态，取出时淘汰；复用失败只对可安全重试的读请求（GET/HEAD/OPTIONS/TRACE、无正文、无 Expect）在尚未向客户端发响应前换新连接重试一次，不再回 502。
> ② **H2 长流堵住同一源站的短请求**（`mitm/pool.rs`、`h2.rs`）：池化连接按对端 SETTINGS 实时更新并发流上限（建连先按 1 保守），申请时读当前值，连接已满改取另一条，短请求不再排到长流结束。
> ③ **WS 纯透传不跟热重载**（`mitm/ws.rs`、`mod.rs`）：透传隧道也监听重载，URL 有效规则形态变化时双向 Close 1001，由客户端重连后按新规则协商；形态未变继续同一条隧道。
> ④ **正在改写的 WebSocket 退不掉**（`mitm/ws.rs`）：转发写入可被退场信号打断，关闭握手与收尾 shutdown 全部限时 5 秒，热重载不再卡在阻塞写。
> ⑤ **规则集缓存键忽略内容变化**（`ruleset.rs`）：缓存键在路径+修改时间外加文件大小与 `dev:ino`，保留时间戳的替换也会重新加载。
> ⑥ **关闭广告过滤后显式 `DOMAIN,REJECT` 失效**（`engine.rs`、`dns.rs`）：分流顺序表命中的 REJECT 标记为 `route`，拦截判定只看规则本身，广告总开关不再压掉显式分流规则。
> ⑦ **查询名在 `@@` 白名单仍被 CNAME 目标拦截**（`dns.rs`）：CNAME 判定带入原查询名白名单结果，首次解析、缓存复查、后台刷新与 Fake-IP 直连复用同一判定。
> ⑧ **Fake-IP 直连忽略 CNAME 的短 TTL**（`dns.rs`）：直连缓存寿命取解析链上 CNAME 与地址记录的最短 TTL，TTL 为 0 时不缓存。
> ⑨ **`[Host]` 别名绕过过滤**（`dns.rs`）：合成别名应答前统一校验别名本身与完整别名链，命中拦截照常返回拦截应答。
> ⑩ **DNS 缓存命中沿用上一条查询的名称拼写与 RD**（`dns.rs`）：命中只复用答案数据，事务 ID、问题段与 RD 按当前请求重建，符合 RFC 1035。
> 内核 1.20.1；Rust 529 项、集成测试 73 项全过。

> 2026-12-03 4.5.1 正式版。MITM 的 H2 缓存/脚本判定、编码协商与 H1 组帧 10 项实测问题：
> ① **H2 正文正则未命中仍跳过响应脚本**（`mitm/h2.rs`）：脚本互斥条件改为 `scripts_for_url && !body_changed`，与 H1 对齐——未真正改正文时响应脚本照常执行。
> ② **请求脚本改 URL 后缓存预判仍用旧 URL**（`mitm/h2.rs`）：请求脚本执行完重新生成最终 URL，缓存预判与响应脚本匹配共用它；改址后不再拿着旧路径的 ETag 回 304。
> ③ **H2 已缓冲请求正文却传空字节给缓存预判**：改为传缓冲后的实际正文，并区分「未读到正文（未知）」与「已确认空正文」；带缓存校验也能按正文规则改写。
> ④ **H2 改了正文仍带旧 Content-Digest 尾字段**：正文字节变化时清掉尾部 `content-digest`/`digest`/`content-md5`，其余尾部字段保留。
> ⑤ **HTTP/1.1 正文替换超限时只改头的脚本也被跳过**：超限回退先执行响应头脚本并应用其状态码，再原样转发原正文。
> ⑥ **未命中正文规则 H2 仍重算压缩协商**：无正文改写时原样透传 `Accept-Encoding`；需改写时只选客户端接受且内核能处理的编码，无交集则保留原协商并跳过改写（不再把 `br, identity;q=0` 改成 `identity` 引 406）。
> ⑦ **H1/H2 改了上传正文仍发旧 Content-Digest**：四处改写分支统一清除失效的 `content-digest`/`digest`/`content-md5`。
> ⑧ **H2 正文正则只在 200 生效**：改为「非无正文状态都参与匹配」，201 等正常响应与 H1 同口径；206/HEAD/204/304 保护不变。
> ⑨ **同一 gzip 上传 mock-request-body 随组帧方式变结果**：定长与 chunked 走同一判断，改写时同步移除 `content-encoding` 并重写长度。
> ⑩ **H1 正文未命中却丢掉 chunked 尾部字段**：保留原始分块组帧（含 0-chunk 后的 trailer），未改写时原样转发，改写时才重新组帧。
> 内核 1.19.1；Rust 521 项、集成测试 64 项全过。

> 2026-12-03 4.5 正式版。省电 10 项（保活 15s、cron/health 空表挂起、无连接兜底 1s、后台统计 15s、状态通知 30s、日志与命中后台挂起、池回收 15s）+ 脚本通知交接串行化 + gRPC 三项（逐帧预算、双向流改写、仅改头脚本不缓冲）+ DNS 三项（规则集在引用处展开、后缀 DIRECT 不屏蔽广告、DNS 层按配置顺序取最小序号）。
> 内核 1.19.0；Rust 521 项、集成测试 52 项全过。

> 2026-12-03 4.4.4 正式版。MITM 本地响应与流式路径 5 项实测问题：
> ① **gRPC 响应脚本卡住双向流**（`mitm/h2.rs`）：请求体还在上传时不再为执行「依赖完整正文」的脚本而等待整个响应，先放行响应头与首帧，正文脚本退化为只改头；trailers（grpc-status）照常透传。
> ② **H1 脚本本地返回的 HEAD/204 带正文**（`mitm/mod.rs`）：本地响应按请求方法与最终状态码统一生成——HEAD 只发头，204/205/304 清掉正文与长度头；Loon 本地响应同口径。
> ③ **H2 脚本本地返回的二进制被改坏**：改用 `body_bytes()` 原始字节，不再走 lossy 文本镜像（4 字节非 UTF-8 不再变 8 字节），长度按实际字节设置。
> ④ **脚本改状态码在直通分支丢失**（`mitm/mod.rs`、`h2.rs`）：`run_response_header_scripts` 返回合法状态码，二进制/超限/304 等无正文直通分支一并应用，不再出现「头改了、状态码还是源站的」。
> ⑤ **H1 NDJSON 首条被缓冲**：流式媒体类型判断抽成 H1/H2 共用函数（SSE、NDJSON、JSONL、JSON-SEQ、multipart、stream+json），纯头脚本执行完即逐块转发，源站未结束客户端就能收到首条记录。
> 内核 1.18.4；Rust 499 项、集成测试全过。

> 2026-12-03 4.4.3 正式版。4.4.2 实测问题 10 项 + 诊断报告里的 2 项确证问题，全部落到代码。
> ① **H1 上一条正文串进下一条请求**（`mitm/mod.rs`）：chunked 分支改写成功时仍把组帧字节回填连接缓冲，`prepare_request_body` 不再消费它，残留被下一条请求当成正文读走（同连接 POST 后 GET，源站收到 GET + 旧正文）。现在只有「超限跳过改写」才回填。回归用例 `h1_chunked_body_rewrite_does_not_leak_into_next_request` 覆盖同连接 POST→GET。
> ② **H1 分块上传漏判响应条件**：可预览正文的白名单原先只放行 `BodyKind::None` 和定长且未超限的请求，chunked 一律不采集，导致响应条件看不到 5 字节正文。chunked 现在也进有界采集。
> ③ **H2 缓存判定时机**（`mitm/h2.rs`、`script.rs`）：判定挪到最终上游请求成型之后，用脚本改头后的 headers 重建 `final_request_headers`；`response_body_possible` 遇到 `depends_on_response()` 的条件按「未知」处理，不再在收到响应前用默认值把 `status == 200` 判成不命中。H1 同步改用同一判定，规则明确不命中时保留 304，不再无谓地摘校验头变 200 全量重传。
> ④ **H2 204/205/304 不再执行正文脚本**：`body_permitted` 与 `allow_loon_body` 分开判断，修 gRPC 二进制脚本时误把 204 放进正文可用分支的问题。
> ⑤ **H2 池回收后上游不关**（`mitm/pool.rs`）：`H2Entry` 加关闭信号，`mark_closed` / `evict_if_expired` / `close_if_idle` 都发通知，连接任务 `select!` 到信号即退，空闲回收不再等下游断开。
> ⑥ **空闲嗅探期限**（`netstack.rs`）：应用层截止时间提到分支之前计算，idle 分支取 `min(app, 250ms)`。2.4 秒 UDP 空闲窗口内 TUN 空读从多次降到 1 次；无其他会话时新 TCP 首包从约 253 ms 降到嗅探窗口量级。
> ⑦ **后台测速重复拨号**（`strategy.rs`、`outbound.rs`）：每组同一时刻只跑一轮，上一轮未结束不再叠加；同一「节点 + 测速目标」的并发探测共享一次在途结果（`probe_node_shared`），不同组不再各自拨号。
> ⑧ **后台每 5 秒生成整张策略组状态表**（`lib.rs`、`StatsRepository.kt`）：新增 `nativeStatsLight`，常驻轮询只取流量与运行计数；策略组健康表（约 119 KiB / 980 成员）只在组页面打开或导出诊断时取全量。
> ⑨ **两次热重载重复解析同一批规则**（`ruleset.rs`、`lib.rs`）：规则集缓存从「容量 8 的 Vec 顺序淘汰」改为 64 条 HashMap，10 个规则集不会再互相挤掉；同一份配置 2 秒内重复提交直接复用上次结果。
> ⑩ **H2 诊断漏记后续接口**（`mitm/mod.rs`、`h2.rs`）：`ConnTrace` 从「每连接只记第一条」改为按路径去重留痕（上限 8 条），并区分「无候选规则」「有候选脚本但条件未满足」「脚本执行但内容未变」。
> ⑪ **不可路由地址前置判断**（`outbound.rs`）：`0.0.0.0/8`、组播/保留段、未指定 IPv6 直接判失败，不再白等拨号超时；`connect_any_with_pref` 先剔除不可路由候选。
> ⑫ **TLS 失败重复计数**（`outbound.rs`）：`tcp_connect` 移到 TLS 异步块之外，拨号失败不再同时记一次 `tls_fail`。
> 内核 1.18.3；Rust 495 项、集成测试全过。

> 2026-12-03 4.4.2 正式版。两批实测回归共 11 项，全部改完。
> ① **Hysteria2 分享链接丢掉端口跳跃**：`shareLink()` 原来不写 `mport`，导出再导入会丢 `20000-30000`。原 PR 的写法是「authority 保留范围 + 追加 mport」，会让链接里端口范围出现两次，而且 `host:20000-20005,30000` 这段标准客户端的 `url.Parse` 直接失败。本版改为标准写法：authority 只放单端口，范围走 `?mport=`。解析端本来就同时支持 authority 与 mport，自解析不受影响。
> ② **测速把 TLS 失败混成连接失败**：`ProbeFail::Tls` 枚举一直存在，但 `classify_proxy_err` 从不返回它，证书错误和端口没人听在列表里长得一样。现在 TLS/证书/`TimedOut` 分别归入 `Tls`、`Timeout`。
> ③ **AnyTLS 首包拆成两次 TLS 写**：认证与 Settings/SYN/PSH 是同一次逻辑握手，分开写会在移动网络（TCP_NODELAY）下拆成多个 TCP 段，首包多等一个 RTT。合并为一次写。
> ④ **HTTPS 测速只给 2/3 预算**：只有 http 目标才有 https 回退，HTTPS 目标给 2/3 等于凭空砍掉 1/3，冷启动 QUIC/TLS 握不完就误判超时。现在 HTTPS 拿全预算。
> 内核 1.17.23；Rust 464 项、壳层 393 项全部通过。

> 2026-12-02 4.3 正式版。三条主线：
> ① **MITM 客户端弃连误判**（`mitm/mod.rs`）：`is_client_tls_abort` 原来把错误文案里出现 `alert` 一律当成证书绑定失败，于是 `received fatal alert: UserCanceled`（客户端主动取消握手）也会 `mark_bypass`，整个域名在 `fail_open_ttl`（默认 300s）内不再解密，表现为「B 站首页改写时好时坏」。现在按四层判定：先看 `io::ErrorKind`（`UnexpectedEof`/`ConnectionReset`/`ConnectionAborted`/`BrokenPipe`/`NotConnected` 直接按弃连）；再看 alert 的具体描述，只有 `UserCanceled`、`CloseNotify`、`NoRenegotiation` 属于客户端弃连，`UnknownCA`、`HandshakeFailure`、`BadCertificate`、`ProtocolVersion`、`NoApplicationProtocol` 仍是真失败并保留临时放行；证书类错误继续放行；最后才是 IO 文案兜底。**兜底没有改成「未知即弃连」**，协议不兼容不会被误判成弃连而失去透明放行。
> ② **订阅抓取与成熟客户端对齐**（`Actions.kt`）：V2Board 系面板按 `flag` 参数或 UA 子串分流，认不出落到 `General` 分支只返回 base64 通用列表（仅 ss/vmess/trojan），这正是「机场有 41 个多协议节点、本端只拿到 27 个 VMess」的原因。现在与 Clash Verge / FlClash 一致：单次请求、URL 原样、不追加 `flag`，默认 UA `clash-verge/v2.4.2`，失败即报错不换通道。另保留本地文件导入（SAF，16MB 上限）、追加导入常驻提示、订阅来源详情显示原文形态（`payloadFormat` / `nodeTypes`）。
> ③ **订阅导入幂等**（`Actions.kt` + `NodeIdentity`）：历史多次「追加」留下的 `X (2)` 副本按 SID 收敛——同来源同 SID 只留一条，优先保留没有自动后缀的那条；刷新时同 SID 以新导入的为准，不再叠副本。同时修正策略组校验：内核 `groups` 会把「成员全是 DIRECT 而被跳过」的组名留在列表里，壳层改用 `proxy_groups` 比对并豁免被清空的组，不再误报「策略组没有有效成员」。
> ④ 内核升级为 nanmen_core-1.17.22；Rust 463 项、壳层 392 项全部通过。

> 2026-12-01 4.2.4 正式版。这一轮把「审计 → 修法 → 验收」清单里的五处现场缺陷全部落到代码：
> ① **停机状态残留**（`NamuVpnService.kt`）：`stopVpn()` 在 `++vpnGen` 的同一把 `lifecycleLock` 内清空 `targetNetwork`、`pendingNetworkRebuild`、`rebuilding`、`rebuildRetried`、`rebuildAfterReload` 与切网确认代际；重建线程收尾先比代际，不符时只放弃自己的写回，不再把重试意图带进新会话；切网确认回调带投递时代际再校验；`stopNetworkMonitor()` 改为先摘回调再判空（原来没有 callback 时会提前 return，把已投递的重建留到下一次会话）。只补清零仍留着竞态，所以做了代际隔离而不只是清零。
> ② **VLESS 半关闭**（`vless.rs`）：残余方向改为 60 秒**无进展**上限，按每次读/写计时、成功转发即续期；`shutdown()` 自身也设上限。半关闭那一刻**已经挂起的那次读**由 watch 唤醒后重发一次带上限的读——只置标志位不够，那一轮读仍是无上限的，而 `should_reap_idle` 明确跳过 closing 连接，等于永久泄漏一对 socket。上限只作用于残余方向，活跃连接的空闲不受影响（SSH/IM 心跳不会被误杀）。
> ③ **全量模式访问局域网**（`engine.rs`、`config.rs`、设置页）：内核内置局域网直连基线，不用壳层 `excludeRoute(IpPrefix)`（Android 13 才有，12/12L 要另写兼容路径）。判定放在「用户规则一条都没命中」之后、FINAL 之前，显式 `IP-CIDR,10.8.0.0/16,PROXY` 仍可把远端内网交给节点，`global` 模式同样执行。网段取 LAN bypass 口径（10/8、172.16/12、192.168/16、169.254/16、127/8、224/4、fc00::/7、fe80::/10、::1、ff00::/8），不含 100.64/10。新增「局域网直连」开关，默认开。
> ④ **跨进程回滚**（`ConfigStore.kt`、`NamuVpnService.kt`）：补上冷启动恢复入口——先试用户当前配置，起不来才校验并回退到**同一方案**上次成功落盘的快照（回滚目录是全局的，按 `_profile` 隔离，换方案后不会拿别的方案的节点/规则顶），界面明确提示已回退。落盘仍是同目录原子替换，失败时保留旧文件并记录原因，不 delete 后再 rename。去重改为比较规范化后的完整配置（对象键排序、规则数组保序），键序变化不再被当成新一代把上一代挤掉。
> ⑤ **WireGuard 换址自愈**（`wg_tunnel.rs`）：触发只认隧道本身失活——连续 2 次重握手失败且仍有在用连接就摘注册并断开连接，上层重连时重新解析地址、逐个尝试下一个端点；无连接时连续 6 次（约 90 秒）退出空闲隧道。`claim_tunnel` 不再复用失活隧道，`registry_put` 同 key 重建时关闭旧隧道（否则旧 driver 继续向旧地址 rekey，服务端同一 peer 的 endpoint 被两边互顶）。单条 TCP 失败不触发换址。另清理 `netstack.rs` 的 `decide_action_uid` 死代码。
> ⑥ 内核升级为 nanmen_core-1.17.19；Rust 557 项、壳层 389 项。

## 4.2.4 及前序版本

- WireGuard 按公钥、隧道配置和实际 UDP 地址复用；测速跳过已有活动 peer 的冲突配置，建连和测速共享同一次握手。
- Android VPN 在停旧隧道前冻结并校验规则快照；重建失败时释放未接管的 TUN 描述符。
- 首次重建完成后重新检查已排队的后续网络，符合切换条件时继续重建。
- 规则快照清理保留当前与上一代配置引用，重复提交同一配置时保留上一代。

## 4.2.2 及前序版本

> **4.2 发布页**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.2-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.2-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.2-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)
>
> **历史版本**：[4.1.10](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.10) · [4.1.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.9) · [4.1.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.8) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

> 2026-12-01 4.2 正式版（由 4.1.11 增量升级后统一版本号，4.1.11 未单独发布）。本版是**进程级所有权 + 提交版本化**的一轮，四条主线：
> ① **VPN 内核/状态/Private DNS 按进程级所有权归属**（`NamuVpnService.kt`、`NamuApp.kt`、`PrivateDnsController.kt`）：新增 `owner`、`nativeOwner`、`privateDnsOwner` 三个所有者指针，`isCurrent(gen) = owner === this && gen == vpnGen && !stopping`。`startNative()` 在 `nativeLock` 内先结束旧实例的引擎再移交所有权；`stopNativeIfOwned()` 只停自己持有的引擎，旧服务的 `onDestroy` 回调不会再关掉新连接的 native。Private DNS 接管同样按 owner 归还；快速重连时若备份仍处于 pending，不用已被接管的 `off` 覆盖它。进程启动时的残留恢复改走 `NamuVpnService.restoreStalePrivateDns()`，只在没有活跃 owner 时执行。
> ② **配置提交按版本编号**（`ApplyCoordinator.kt`）：`revision` 单调递增，每次 `requestApply` 都进一版；`onServiceResult(attempt, …)` 只有 `attempt == revision` 才清「应用中」并写结果，**过期结果不影响新请求的状态**；应用失败不再回滚壳层配置，用户已保存的改动保留下来供修正后再次应用（内核侧的回退仍由服务负责）。`onServiceStopped()` 统一清 `applying`/`lastAppliedJson`。
> ③ **Hysteria2 证书指纹与凭据**（`config.rs`、`hysteria2.rs`、`outbound.rs`、`subscribe.rs`、`Models.kt`）：新增 `pin_sha256`（别名 `pinSHA256`/`pin-sha256`），接受十六进制与冒号分隔两种写法，校验服务端叶证书 DER 的 SHA-256 并覆盖 TLS 握手签名；格式非法直接报错而不是静默放行。导入与分享保留完整的 `username:password`（含 URI 百分号编码字符）。**4.1.10 及更早版本导入过的指纹/用户名密码节点需要用原链接重新导入，订阅节点刷新订阅即可。**
> ④ **WireGuard 复用与健康检查**（`wg_tunnel.rs`、`wireguard.rs`）：隧道复用前比对握手与接口参数（对端公钥、PSK、内层地址、MTU），参数变了就重握手，不再拿旧隧道硬套。健康检查的 DNS 解析、拨号与 HTTP 请求共用一个超时；`resolve_target_ip()` 让拨号与探测走同一套地址选择，allowed-ips 之外的地址直接给「旁路」诊断，不会把直连 200 当成隧道健康。
> ⑤ **HTTP/2 与 gRPC 传输**（`h2.rs`、`grpc.rs`）：h2 用 `ResponseStream` 同时驱动上传与响应头，响应头没到也能先上行；遇到 400 时用保留的可重放前缀退回裸 Host，只重试一次。gRPC 解析响应头与 trailers 里的 `grpc-status`，Trailers-Only 响应（错误直接放在首批头）也能把 RPC 错误返回给调用方。
> ⑥ 内核升级为 nanmen_core-1.17.17；Rust 550 项、壳层 384 项。


- VPN 内核和状态归当前服务会话所有，旧服务停止回调不能关闭新的连接。配置应用结果按提交版本区分，失败时保留已保存的改动，供检查和重新应用。
- Hy2 导入和分享保留完整的用户名密码及 SHA-256 证书指纹。提供指纹时校验服务端叶证书及握手签名。已用 4.1.10 或更早版本导入过的相关节点需用原链接重新导入，订阅节点可刷新原订阅。
- WireGuard 更换对端公钥、预共享密钥、内层地址或 MTU 后会使用新配置建隧道。健康检查的 DNS、拨号及 HTTP 请求共用一个超时，且拒绝把直连响应当作隧道可用。
- HTTP/2 在响应头到达前即可上传，保留可完整重放的裸 Host 重试。gRPC 将响应头或尾部的 RPC 错误传递给调用方。

## 南门 DNS 4.1.10（内核 1.17.13，versionCode 206）

> **4.1.10 下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.10-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.10-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.10-mapping.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)
>
> **历史版本**：[4.1.9](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.9) · [4.1.8](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.8) · [4.1.7](https://github.com/nanmenyuze/nanmen/releases/tag/v4.1.7) · [全部 Release](https://github.com/nanmenyuze/nanmen/releases)

> 2026-12-01 4.1.10 正式版：第五轮审计 5 项，全部对照官方实现定修法。
> ① **WireGuard 停止取消在途首连**（`proto/wg_tunnel.rs`）：`shutdown_all()` 在同时持有隧道表与 flight 表的锁时推进代际，并给每个在途 flight 发取消信号；建连任务 `select!` 竞速「取消」与「建隧道」，停止时连 DNS、UDP 初始化与第一个握手一起取消，不再等 5s 超时。重连拿到的是当前代际的 flight，旧任务结束只释放自己的 key，不会清掉新登记。`connect()` 入口、复用命中、等待结果后各核对一次 epoch。
> ② **失败发布与回滚不再脱离会话**（`NamuVpnService.kt` / `ApplyCoordinator.kt`）：所有失败路径统一走 `reportApplyFailure(gen)` → `publishIfLive(gen)`，代际核对、`onServiceResult` 与壳状态回滚在同一个 `lifecycleLock` 临界区；热重载的 native 调用在 `nativeLock` 内复核 `gen != vpnGen`，停止后不再进入回滚。重建连续失败时，只有仍在当前会话才执行 `stopVpn()`。
> ③ **Hysteria2 多端口**（`proto/hysteria2.rs` / `subscribe.rs` / `Models.kt`）：导入接受官方 authority 端口范围、`mport` 与 Clash `ports`；分享链接导出范围（IPv6 保留方括号）。运行侧把端口跳跃下沉到 UDP 中继——**同一条 QUIC 会话每 30 秒换一个外部端口**，旧 socket 多留一轮让在途包落地；首拨超时或瞬态失败可在候选池里换端口重试。对照 sing-box `server_ports` 与 mihomo `ports` 的会话级换端口语义。
> ④ **gRPC / HTTP2 上行按发送窗口分块**（`proto/grpc.rs` / `proto/h2.rs`）：新增 `send_with_capacity`，`reserve_capacity` 后按 `poll_capacity` 返回的可用窗口分块 `send_data`；窗口为 0 时挂起等待，应用侧读得慢会真正传回上游背压。h2 下行改为「写成功才归还窗口」。
> ⑤ **互操作判定收紧**（`core/tests/interop_official.rs` / `anytls_e2e.rs`）：响应必须是完整 HTTP——2xx、`Content-Length` 与实际正文一致、chunked 终止块与 trailer 读完；读超时、读错误、HTTP 错误、正文截断一律判失败。AnyTLS 测试保留内部读取错误。

> 验证：Rust 主机测试 539 项；单独跑真实 30 秒 Hy2 同会话换端口收发；NDK r28c 重编双 ABI（LOAD 段 16KB 对齐）；`verifyKernel` + 378 项 JVM 单测 + 调试包构建通过。设备侧仍需真机验收。

# 南门DNS 4.1.9 正式版（内核 1.17.12，versionCode 205）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.9/NanmenDNS-4.1.9-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.9/NanmenDNS-4.1.9-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.9/NanmenDNS-4.1.9-mapping.zip)

> 2026-12-01 4.1.9 正式版：第四轮审计 5 项。
> ① WireGuard 关闭信号独立于建连队列（`AtomicBool` + `Notify`），队列满也不漏关；rekey 握手可被 50ms 粒度的关闭信号打断；新增 `EPOCH` 代际，`shutdown_all` 与 `registry_put` 同锁比对，停止期间完成的握手不会重新登记；登记改为按身份（`Arc::ptr_eq`）摘表。
> ② 壳层回滚把代际核对与写盘放进同一 `lifecycleLock`（`restoreShellIfLive(gen)`），重建成功提交整体并入 `publishIfLive`。
> ③ Hysteria2 `ports`/`mport` 接进 Rust 导入器，坏表达式回落固定端口；补握手期 reset/超时换端口重试。
> ④ gRPC `MultiHunk` 按 Xray `stream.proto` 遍历所有 `0x0A+varint+data` 段按序拼接，旧实现只认单段会把 protobuf 包装当数据交给上层。
> ⑤ AnyTLS 测试改按现行语义（settings v≥2、空 SYN、目标地址在首个 PSH），互操作测试从「只打印」改为汇总断言——收紧后首次运行即抓出端口跳跃的一例瞬态失败。

# 南门DNS 4.1.8 正式版（内核 1.17.11，versionCode 204）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.8/NanmenDNS-4.1.8-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.8/NanmenDNS-4.1.8-source.zip) · [mapping](https://github.com/nanmenyuze/nanmen/releases/download/v4.1.8/NanmenDNS-4.1.8-mapping.zip)

> 2026-12-01 4.1.8 正式版：全协议互操作实测（sing-box 1.14.6 + mihomo）后修的协议层缺陷：WireGuard 隧道生命周期与复用、Hysteria2 端口跳跃、gRPC 多段解码、AnyTLS v2 语义对齐。


- VPN 热重载的失败结果和旧配置恢复与会话代际一起检查，覆盖 MITM 证书失败。
- WireGuard 停止时取消在途首连。重连使用当前会话的握手结果。
- Hysteria2 支持官方多端口分享链接，保留订阅端口范围。每 30 秒切换当前 QUIC 会话的外部 UDP 端口。首拨超时可在预算内改用另一候选端口。
- gRPC 和 HTTP/2 上传等待发送窗口。互操作测试将超时、读取错误、HTTP 错误和正文截断判为失败。

# 南门DNS 4.1.7 正式版（内核 1.17.11，versionCode 203）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.7-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.7-source.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)

> 2026-12-01 4.1.7 正式版：修复第六轮审计 7 条（DNS 全入口内核校验、WG 测速与隧道生命周期、VPN 全路径代际）。
> ① DNS 换源/同步的真正口径：新增 `nativeCountDnsRules`——壳层把文本（或 sing-box JSON）交给内核 `FilterEngine` 逐行 `add_line`/`load_singbox_source` 解析，返回**内核真能装进拦截表的条数**。导入、换源、日常同步三处都以它为准（native 不可用才回退 Kotlin 计数）。同时修正 Kotlin fallback：`||ads.example^$third-party` 这类带 `$` 条件、内核整条 skip 的规则不再计入；`\Q…\E`、`\h/\H/\G/\R/\X` 这些 JVM 认而 Rust regex 拒的构造一并拦截。
> ② WireGuard 测速与隧道分离：allowed-ips 未覆盖测速目标时，探测直接返回新的 `bypass` 失败桶「测速目标不经过 WireGuard 隧道」，不再把「直连拿到 200」记成节点健康。业务流量的分流行为不变。
> ③ VPN 全路径代际：热重载、切网重建、配置回滚、启动失败回调统一走 `publishIfLive(gen)`——代际与运行态校验和 `markConnected`/`onServiceResult` 在同一临界区，停止后旧任务不会再写回「已连接」。`onDestroy` 改为只要未进入停止流程就作废代际并清理，服务在启动阶段被销毁时旧启动线程不会继续提交 TUN。
> ④ 隧道驱动迁到常驻 runtime：WireGuard 的建连任务与 driver 一律 spawn 到 `wg_runtime()`，不再挂在调用方的临时 Tokio 运行时上。手动测速用临时 runtime 建出的隧道，测速返回后不会被一起 drop，VPN 正在复用的隧道不会被带断。
> ⑤ 并发首连补两处窗口：`build_tunnel` 开头再查一次全局隧道表（查表与登记是两步，避免「刚建好又被握手一遍」）；建连任务独立 spawn，发起请求超时取消时等待者仍共享同一次尝试，不会各自重发。
> ⑥ IPv6 字面量测速：`probe_host()` 用类型化 `Url::host()` 归一化主机——`host_str()` 的 `[::1]` 方括号不再让 `parse::<IpAddr>()` 失败而留下 `0.0.0.0` 占位，TLS 也不再用带方括号的 ServerName；只有 HTTP `Host:` 头按规范保留方括号。
> ⑦ sing-box DNS 源日常同步：`DnsRuleContent.count` 遇到 `{"rules":…}` 走 sing-box 解析分支，合法 JSON 不再被纯文本计数误判成 0 条。

> 2026-11-30 4.1.6 正式版：修复第五轮审计 5 条（WireGuard 失败合并与端点族、DNS 全入口正则校验、VPN 启停串行化、测速 IP 目标）。
> ① WireGuard 并发首连：建隧道改为 single-flight——同一节点的并发请求共享**同一次尝试**，失败结果也共享。此前只共享成功：无人应答时每个等待者各等 5s 超时，6 个并发就是 30s，并把握手包放大成 6 倍；旧失败用例因提前 `abort` 收包端触发 ICMP `Connection refused` 而假通过，现已改为「端口全程监听、每次握手都等满超时」并验证 6 个请求共用一次失败。
> ② DNS 正则校验补齐全部入口：`RustRegexCompat.accepts()` 统一判定（JVM 编得过且 Rust `regex` 认），日常同步的 `DnsRuleContent` 与 sing-box JSON 的 `domain_regex` 都接入——只含 `(?=ads)` 的源不会再被当成有效规则替换旧缓存、装入 0 条。
> ③ VPN 启停串行化：新增 `lifecycleLock`，`startVpn` 的检查与置位、提交、发布（`onServiceResult`/`markConnected`/监听注册/UID 发布）与 `stopVpn` 的置位/清场、停止收尾回调全部进同一临界区，消除「检查通过后停止先清场、启动随后又注册回来」的 TOCTOU。
> ④ WireGuard 外层 UDP 按**服务端端点**选地址族：内层配 IPv4、服务端只有 AAAA 的双栈节点不再绑 `0.0.0.0` 跨族连接失败。
> ⑤ 测速 URL 写成 IP 时直接把该 IP 写入目标：`https://1.1.1.1/` 不再拿占位 `0.0.0.0` 参与 allowed-ips 判定与内层拨号。
> ⑥ 内核升级为 nanmen_core-1.17.10。

> 2026-11-30 4.1.5 正式版：修复第四轮审计 4 条（WireGuard Fake-IP 与地址族、DNS 正则兼容性、VPN 副作用代际、并发成功路径）。
> ① WireGuard 目标地址：Fake-IP 判定改为直接复用内核 `outbound::is_fake_ip`，同时覆盖 IPv4 `198.18.0.0/15` 与 IPv6 `fc00:1:0:1::/64`（4.1.4 只排除了 v4，v6 合成地址仍会被当成真实地址）；域名解析返回多个地址时，按**内层已配置的地址族**筛选候选，只配 IPv4 的节点不会再选到 v6 结果。
> ② DNS 换源校验：新增 Rust regex 兼容性检查——`(?=…)` 前瞻、`(?<=…)` 后顾、`\1` 反向引用、`(?P=name)`、`(?{`、`(?#` 这些 JVM 接受但 Rust `regex` crate 直接拒绝的构造不再计为可用，避免「Kotlin 校验通过、内核装入 0 条」。命名分组 `(?<sub>…)` 两边都支持，不误杀。
> ③ VPN 启停副作用：提交成功后的发布段改为「代际 + 运行态」双条件放行，`onServiceResult("连接成功")`、`markConnected`、`startNetworkMonitor`、`startNotifUpdates` 全部受约束；`stopVpn` 的延迟收尾回调记录本次停止的代际，发现已重新连接就只关自己的 TUN、不覆盖新一轮状态。
> ④ 并发首连测试补成功路径：新增一个能真正应答握手的测试服务端（Noise_IKpsk2 responder + 极简 TCP，回 `HTTP/1.0 200` 后 FIN），验证 6 个并发请求**全部拿到响应**、且整场只握手一次；原「无人应答」用例保留，继续覆盖失败合并。
> ⑤ 内核升级为 nanmen_core-1.17.9。

# 南门DNS 4.1.4 正式版（内核 1.17.8，versionCode 200）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.4-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.4-source.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)

> 2026-11-30 4.1.4 正式版：修复第三轮审计 6 条 + 4 处 UI。
> ① WireGuard 目标地址：只在地址明显不可用（未指定 / 回环 / 广播 / 组播 / Fake-IP）时才解析域名，不再覆盖已有真实 IP；解析失败直接报错；`allowed-ips` 之外用同一个已判定 IP 直连。
> ② 双栈节点：`10.0.0.2/32,fd00::2/128` 两个内层地址都装上隧道接口，内层源地址按目标族选择。
> ③ TCP 半关闭补齐反方向：服务端先 FIN 且缓冲读空时主动摘掉下行发送端，应用立刻读到 EOF。
> ④ DNS 换源校验按内核 `add_line` 口径重写：hosts 行计入、`DOMAIN,invalid` 不计入、`DOMAIN-REGEX` 要求可编译、纯 `IP-CIDR` 仍拒绝。
> ⑤ VPN 启停：新增 `vpnGen` 代际号，TUN 提交与 `running` 置位在 `nativeLock` 内核对；停止落在 `nativeStart` 返回与提交之间时启动线程放弃提交并关掉自己的 TUN。
> ⑥ 并发首连测试收包窗口扩到覆盖整场测试，断言只握手一次、6 个请求耗时接近一次握手超时；README 与协议矩阵版本号统一。
> ⑦ UI：模块菜单「同步全部模块」（宽度 220→188dp）、规则集右上角「同步」改图标、添加节点协议改 3 列 chip 网格、订阅导入框不再回填上次链接。
> ⑧ 内核升级为 nanmen_core-1.17.8。

# 南门DNS 4.1.3 正式版（内核 1.17.7，versionCode 199）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.3-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.1.3-source.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)

> 2026-11-30 4.1.3 正式版：修复第二轮审计 9 条。
> ① WireGuard `mac1` 算法错：WireGuard 的 `mac()` 是 keyed BLAKE2s-128（`Blake2sMac<U16>`），旧实现用 HMAC-BLAKE2s-256 截断 16 字节，同一报文结果不同（`ae9759ae…` vs `5484805a…`）。配合 4.1.2 修正前的 KDF，WireGuard 从首版起就没真正连通成功过一次。
> ② 测速 / Fake-IP 的 `0.0.0.0` 占位地址：先按域名 `resolve_all` 取真实 IP 再判 `allowed-ips`，不再「测速必失败」或把该走隧道的请求判成直连。
> ③ 并发首连不再各建一条隧道：`tokio::sync::Mutex` 建隧道锁 + 拿锁后二次查表（std `Mutex` 跨 `await` 会让 future 非 `Send`）。
> ④ rekey 等待期间到达的下行包回灌接收队列，不再丢包造成周期性卡顿。
> ⑤ TCP 半关闭的客户端方向：应用关写侧后先排空上传队列再发 FIN，不再提前拆 socket 丢响应。
> ⑥ DNS 换源装 0 条：新增 `RuleContentGuard.dnsUsableCount`，纯 `IP-CIDR` 等 DNS 层装不进去的列表直接拒绝。
> ⑦ `startVpn` 防重入：`@Volatile starting` 串起整段启动，第二条启动指令不再建第二份 TUN。
> ⑧ 源码 ZIP 的非法文件名（`core/` 下一个 29 字节垃圾文件）已删，Windows 解压不再报错。
> ⑨ 内核升级为 nanmen_core-1.17.7。

# 南门DNS 4.1.1 正式版（内核 1.17.5，versionCode 197）

> 2026-11-30 4.1.1（含 4.0.9–4.1.0 中间构建，均未单独发布）：新增三种协议/传输。
> ① Snell v1/v2/v3 出站：argon2id(m=8KiB,t=3,p=1) 派生与 mihomo 一致并带独立参考向量；v1 ChaCha20-Poly1305、v2/v3 AES-128-GCM；v4–v6 与 obfs 在导入期拒绝；`snell://` 与 Clash / Loon `[Proxy]` 节点可导入，版本存 method 槽位。
> ② WireGuard 出站：自写 Noise_IKpsk2 握手（HMAC-BLAKE2s、TAI64N、64 位滑动重放窗口）+ smoltcp 用户态 TCP 隧道，每节点一条隧道、一个 UDP socket、120s rekey、25s 保活；`allowed-ips` 之外直连；MTU 576–1500；`wireguard://`、Clash、Loon 节点与节点编辑器支持；UDP 不转发。握手 KDF 在 4.1.2 修正，4.1.1 的 WireGuard 实际不可用。
> ③ HTTP/2（h2）传输：VMess/VLESS/Trojan 可走 TLS + h2（每条 TCP 流独立握手、单 PUT 请求），h2c 导入期拒绝，Reality + h2 拒绝。
> ④ gRPC 传输修复：4.0.5–4.0.8 的 gRPC 用两条独立 duplex，下行管道无人读导致 BrokenPipe、65535 字节后卡死，即已发布的 4.0.x gRPC 节点实际不通；改为单 duplex split 并补 release_capacity。
> ⑤ 内核升级为 nanmen_core-1.17.5。

# 南门DNS 4.0 正式版（内核 1.16.8，versionCode 186）

> **下载**：[APK](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.0-official.apk) · [完整源码](https://github.com/nanmenyuze/nanmen/releases/latest/download/NanmenDNS-4.0-source.zip) · [Release 说明](https://github.com/nanmenyuze/nanmen/releases/latest)

> 2026-11-29 4.0 正式版：iOS27 风格 UI 全量落地 + 三项内核/启动优化，正式包改走 release 变体。
> ① 视觉层：GlassDock 收窄至 340×64，卡片圆角 24dp / 对话框 30dp，Success 色统一 0xFF34C759，设置页改彩色图标 + 分区标题（路由 / 重写与脚本 / 配置管理 / 诊断与恢复）。
> ② 交互收尾：模块页大标题左对齐、滚过 40dp 折叠为栏内居中标题（`ShadowTopBar` 新增 `collapse` 参数）；方案胶囊显示「方案 · X」，四处「FINAL」统一叫「最终策略」（规则类型关键字不变）。
> ③ UDP 目标表缩容：上限 512→256、空闲回收 90s→25s，静态缓冲上限 64MB→32MB，单目标 64K 收发缓冲不动（QUIC 需要）；补 3 条验收单测（迟到回包丢弃计数、有会话静默超 25s 不被误收、表满淘汰后仍能建连）。
> ④ 熔断只补诊断：新增「120s 窗口内有端口失败记账的 IP 数」「当前冷却中 IP 数」，抑制次数为 0 不再等于没记录。
> ⑤ Baseline Profile：手写 `baseline-prof.txt` 覆盖 `NamuApp` / `MainActivity` / 主导航与各主页面、配置与节点存储；引入 `profileinstaller`，侧载也进后台编译队列；release 包内含 `assets/dexopt/baseline.prof`。
> ⑥ 16KB 对齐核对：双 ABI 三个 LOAD 段 `align=0x4000`。内核升级为 nanmen_core-1.16.8，内核单测 384/384。

# 南门DNS 3.9.3 正式版（内核 1.16.0，versionCode 176）

> 2026-11-28 3.9.3 正式版：规则集改为内核直读文件，并给展开结果加内容哈希缓存。分流规则集不再由壳层展开成十万级条目再序列化成 JSON 下发（十万条单次应用约 3 秒），壳层只下发「本地缓存文件路径 + 类型 + 策略」，内核在加载配置时按同一套口径自行解析，规则位置、pre-matching / extended-matching、no-resolve 与 per-source 归因都不变；实测十万条约百余毫秒。壳层仍要扫一遍正文，但只为把 URL-REGEX / USER-AGENT 下沉 MITM，并加了正文预筛。同步计数、模块诊断、HTTP 两类下沉的结果按「格式版本 + 类型 + 策略 + 正文 SHA-256」落盘缓存，正文没变直接复用，变了自然换 key。内核升级为 nanmen_core-1.16.0。

> 2026-11-28 3.9.3 兼容性与一致性修复：① 前置过滤、展开与热重载共用同一套规则集引用解析，用 id 保存的引用不再被跳过；② HTTP/2 上游断连不再被误判成客户端弃流，错误串带 `upstream/` 来源标记，只有确认是客户端取消才跳过 502 分支；③ 规则文件读入时去掉 UTF-8 BOM，首行 `# NAME: 中文名` 与首条规则不再漏识别，并补了导入 / 200 同步 / 304 读缓存的回归用例；④ 换源改为「先下载校验成功，再一次性提交缓存 + 规则源 + 引用行」，新地址超时或 404 时保留上一版，不再让旧分流规则失效；⑤ 规则集内容真的更新后一律触发热重载，DNS 过滤源同步成功也会立即生效，日志统一为「规则集已更新」；⑥ HTTP/2 解压后超限改为跳过正文改写、按原头有界转发完整原始压缩数据，不再返回「能解压但解析不了」的截断 JSON；⑦ 后台同步合并时用途以当前状态为准，同步期间把同一 URL 从 DNS 过滤改成分流不会被旧快照写回 `routingOnly`。

> 2026-11-28 3.9.2 正式版：规则集支持服务器声明中文名称，并修复 h2 两处数据面问题。规则集正文任意注释行可写 `# NAME: 广告拦截`（`NAME` 不区分大小写，最长 80 字符），导入、普通同步和 HTTP 304 读取缓存时都会解析；服务器声明优先，没有声明时保留已有名称，首次导入仍回退 URL 文件名。h2 普通文本响应将「真正解码失败」与「成功解压但输出超限」分开：前者仍原样直通，后者保留上限内前缀并重建 Content-Encoding / Content-Length，不再因解压后超限放行完整正文；原始压缩正文超限仍走有界流式直通。客户端在响应送达前弃流的日志补充经过脱敏的 host+path，便于定位未送达请求。内核升级为 nanmen_core-1.15.1。

# 南门DNS 3.9.1 正式版（内核 1.15.0，versionCode 174）

> 2026-11-28 3.9.1 正式版：规则集显示与页面归属收口。规则集标题不再回退到 `mod_...` 哈希 id：新导入按 URL 最后一段文件名生成可读名称（去扩展名、解码 URL 转义），旧数据即使没有保存名称也会即时显示推导名；已有自定义名称保持不变。例如 `mintleaf-rules-ads-lite.txt` 显示为 `mintleaf-rules-ads-lite`。模块页不再显示规则集条目，只保留模块、额外重写与本地重写；规则集的开关、排序、同步、换源仍统一在「分流 → 规则集」。同步修正模块页隐藏规则集后的拖拽排序下标。规则、方案与内核数据面不变。

# 南门DNS 3.9.0 正式版（内核 1.15.0，versionCode 173）

> 2026-11-28 3.9.0 正式版：新增「方案」。单配置下不改回多 Profile，而是在全局规则库之上加一层开关快照：一个方案记录分流模式、FINAL、广告过滤开关、本地规则开关，以及模块 / 规则集 / 额外 MITM 的启用状态与相对顺序，不存规则内容和节点。入口放在分流页顶部「方案」行（原模块页菜单里的「状态预设」升级并移走，模块页不再保留该入口），对话框内可存为方案、应用、改名、删除。不单独保存「当前方案 id」，按当前状态反推命中哪个方案，改动任何一项即显示「自定义」；方案未记录的新条目可自由开关，方案里已删除的条目不参与比较并在下次保存时清理；应用时若分流模式变化走 VPN 重启，否则热应用。旧预设文件兼容（无分流段的旧方案只恢复开关与顺序）。备份文件新增 `presets` 段，旧备份没有该段时保留本机方案。内核与数据面不变。

# 南门DNS 3.8.9 正式版（内核 1.15.0，versionCode 172）

> 2026-11-28 3.8.9 正式版：规则集导入边界修复 + 模块页入口收口。规则集改为「一 URL 一源」：同一列表先按 REJECT 再按代理导入时复用原条目并切换语义，不再生成两条同 id（id 是 URL 哈希）的源导致开关/排序/换源串台；存量同 URL 双源在读取时自动去重（优先保留分流源）。同 URL 换策略再导入会更新引用行，不再静默忽略；源切回 DNS 过滤时同步删除引用行；换源改写同时覆盖写 url 与写 id 的引用行。模块页导入菜单删除「导入规则集」（统一走规则页添加规则对话框），「同步全部已启用模块」只同步模块，不再顺带同步规则集（规则集同步保留在规则集页右上角）；删除失去调用方的旧 `importRuleSet` 与无 composable 的死路由 `ConfigRoute`。内核与数据面不变。

# 南门DNS 3.8.8 正式版（内核 1.15.0，versionCode 171）

> 2026-11-28 3.8.8 正式版：规则集导入收口。规则集页删除全部导入入口（页内＋、空态点击、手动规则 URL 行），只保留管理（开关/排序/换源/删除）与右上角同步；导入统一走「规则」页添加规则对话框的类型+策略选择：RULE-SET/DOMAIN-SET+URL 导入后归规则集页管理（REJECT→DNS 过滤源；DIRECT/PROXY/策略组→分流源+cfg.rules 引用行插在 FINAL 前），不再落本地规则行；其余类型仍留本地规则。规则集行新增语义徽标（DNS 过滤/直连/代理/分流）。换源保留引用行策略（replaceRuleSetUrl）。内核与数据面不变。

# 南门DNS 3.8.7 正式版（内核 1.15.0，versionCode 170）

> 2026-11-28 3.8.7 正式版：配置页按 Shadowrocket 配置详情格局重排为四卡（分区计数卡：通用/规则/Hosts/URL 重写/头部重写/正文重写/脚本/代理分组；规则集 URL 卡；编辑纯文本/校验/导出卡；测试规则/恢复快照/恢复默认卡）。原「连接与路由」并入通用页：IPv6/首选 IPv6/Fake-IP 应答/DNS 覆写/备用 DNS/跳过代理/嗅探，红减绿加列表样式，解析策略/按域名 DNS/高级 DNS 保留在后；新增配置级脚本页（启停+参数）。远端配置 URL 入口退役（与规则集/通用页重复，解析兼容保留）。删除内置规则随包快照（assets/snapshot 与播种逻辑），首装不再自带规则/模块/脚本缓存，全部由用户 URL/模块导入。清理 lint UnusedResources：删 ic_tab_config/ic_tab_data/ic_tab_nodes 三个未引用 Dock 图标。内核与数据面不变。

# 南门DNS 3.8.3–3.8.6（补记，据代码注释回溯）

> 这几版未在 README 留档，以下按源码注释可核实的内容补记，不代表完整变更清单：3.8.4 节点页并入首页（小火箭格局），`NodesRoute` 退役，通知「切换节点」直达首页；规则源 / 规则集改为 `GlobalRuleStore` 单一事实源，`cfg.ruleSources` 仅作内核条数镜像；规则源上移/下移与重排同步重排 `cfg.rules` 里的 RULE-SET / DOMAIN-SET 引用行。3.8.6 规则集增删改 / 开关 / 排序全走 `Actions`，规则集 id 为 URL 哈希；规则集页右上角新增同步动作（原分流页「立即同步规则源」收敛到此）；证书与 HTTPS 解密配置归设置页，模块页不再放入口；本地文件格局参考小火箭，规则 / 规则集各一个二级入口。3.8.3 与 3.8.5 在源码中没有可核实的改动注释，不补写。

# 南门DNS 3.8.2 正式版（内核 1.15.0，versionCode 165）

> 2026-11-28 3.8.2 正式版：按《南门DNS 解耦重构方案 v2.3》完成 **P2 三页替换**。底部 Dock 收敛为「首页 / 节点 / 分流 / 模块 / 设置」：节点页直接承载多订阅源（启停、筛选、重命名入口）与节点列表/延迟/选择、策略组入口；分流页直接承载运行模式与 FINAL、规则来源列表（开关 + 上移/下移排序 + 内核实际条数）、本地规则与规则源管理入口；模块页保留模块开关/拖拽排序，并新增「HTTPS 解密与 MITM 域名」入口。数据统计与配置管理移入设置，详情路由保留用于深链；内核与 P1 数据面不变，应用版本 3.8.2 / 165，内核仍为 nanmen_core-1.15.0。

> P2 验证：Kotlin 327/327、Rust 主套件 364/364 通过；`verifyKernel`、`lintVitalRelease`、`assembleRelease` 通过，APK 16KB 对齐与 v3 验签正常，证书与 3.7.1 基线一致；无真机回归，页面在 Android 12+ 实机上的滚动与 Dock 安全区需装机复核。

# 南门DNS 3.8.0 正式版（内核 1.15.0，versionCode 163）

> 2026-11-27 3.8.0 正式版：按《南门DNS 解耦重构方案 v2.3》完成 P1 六项。模块管线收口到 `GlobalRuleStore.state.modules` 单一事实来源，模块页计数、备份/恢复与排序不再读配置里的旧 `moduleSources`；Loon 脚本按清单内 API 兼容（`$request/$response/$persistentStore/$httpClient/$notification/$argument` 等），未支持能力在模块页明确标注并带脚本名；`USER-AGENT` / `URL-REGEX` 不再被静默丢弃，本地规则、订阅规则与模块规则统一下沉 MITM，在解出请求头/URL 后判定；`GEOIP` 支持任意两位国家/地区码与 `AS+数字`（内置 DB-IP Lite IPv4 段表，CN 仍保留 cnip 兜底，IPv6 不命中）；每个订阅源可单独设置节点筛选（`-关键词`、`re:正则`）与重命名（前缀、`{name}`、`s/旧/新/`），筛掉的节点会同步从组/规则引用中安全摘除；`url-test` 按运行时健康探测自动选最优并遵守 30 秒切换门限，组页显示当前出口。仍未承诺 Loon 全生态、ECH/QUIC v2/0-RTT。

> 数据面延续 3.7.2：节点全局库 + 永久 nodeId、单配置、连接层 REJECT、全端口嗅探、规则源实际条数绑定。GEOIP 数据来自 DB-IP Lite（CC BY 4.0，见 `docs/THIRD_PARTY_DATA.md`），脚本兼容清单见 `docs/LOON_SCRIPT_API.md`。

> 自动化验收：Rust 457/457 通过（363 主套件 + 94 集成/协议，另有 1 项性能基准单独执行）；Kotlin 325/325 通过。1 万 DOMAIN-SUFFIX 规则决策基准（release）：冷 P95 11.652μs、热 P95 0.210μs，热命中 2000 次。`verifyKernel`、`lintVitalRelease`、`assembleRelease` 均通过；双 ABI 包内 `.so` 与 Release 构建产物逐字节一致并含 `nanmen_core-1.15.0` 标记，APK 通过 16KB 对齐和 v3 验签，签名证书与 3.7.1 基线一致。GEOIP/ASN 为 IPv4 离线库；真机安装、节点热切换与 GEOIP 实际命中仍需设备复核，不以 JVM/主机测试替代真机结论。

# 南门DNS 3.7.2 正式版（内核 1.14.0，versionCode 162）

> 2026-11-27 3.7.2 正式版：按《南门DNS 解耦重构方案 v2.3》完成节点、配置与运行状态解耦。节点进入全局独立节点库，以永久 `nodeId` 定位，SID 仅用于订阅刷新继承；改名、重排与唯一三元组凭证轮换保留选择，SID 冲突不自动继承并在节点页提示。配置只保存分流、去广告与策略组定义，导入直接应用到当前单配置，不创建第二份日常 Profile；节点、订阅和各组选择不随配置导入、导出、恢复或重置改变。切节点通过 JNI 只替换运行时出口，不改配置、不清规则决策缓存、不重启 VPN。配置变更前自动保留最近 10 份不可变快照。

> 数据面补齐连接层 REJECT 与全端口 TLS/HTTP 首包嗅探：显式本地/模块路由优先，未命中显式路由时才由模块/DNS 过滤补齐拦截；没有域名或超过 60ms 预算仍进入 IP/端口/FINAL 判定。规则引擎增加 4096 容量 LRU、域名哈希候选和 IPv4/IPv6 CIDR 区间索引，缓存只保存 Action/说明/归因，不冻结具体节点出口；修复索引合并与 `filter_only` 模式顺序，保持 pre-matching、普通规则、IP 延后及 FINAL 的既有优先级。Loon 兼容仍限方案清单内能力，不宣称全生态或 ECH/QUIC v2/0-RTT 已支持。

> 自动化验收：Rust 454/454 通过（361 主套件 + 93 集成/协议，另有 1 项性能基准单独执行）；Kotlin 320/320 通过。1 万 DOMAIN-SUFFIX 规则决策基准：冷 P95 68.414μs、热 P95 1.358μs，热命中 2000 次、缓存容量 501/4096。`verifyKernel`、`lintVitalRelease`、`assembleRelease` 均通过；双 ABI 包内 `.so` 与 Release 构建产物逐字节一致并含 `nanmen_core-1.14.0` 标记，APK 通过 16KB 对齐和 v3 验签，签名证书与 3.7.1 基线一致。真机安装后的节点热切换、配置迁移与嗅探开/关连接延迟仍需在设备上复核，不以 JVM 测试替代真机结论。

# 南门DNS 3.7.1 正式版（内核 1.13.47，versionCode 161）

> 2026-11-27 3.7.1 正式版：补齐 REALITY/uTLS 与 `flow=xtls-rprx-vision`。VLESS/Trojan 支持 `security=reality`、`pbk`、`sid`、`client-fingerprint`；客户端用 shaped-rustls 塑形 ClientHello，首包带真实的 X25519MLKEM768 混合 key share 与 32 字节会话 ID，按 REALITY 规范完成 X25519 + HKDF-SHA256 + AES-256-GCM 认证，并用服务端 Ed25519 证书的 HMAC 校验目标站点。Vision 按 Xray 的 `[UUID][cmd][contentLen][paddingLen][content][padding]` 帧封装上行、解包下行，服务端不再报 `client flow is empty`。已用官方 Xray 26.11.9 REALITY 服务端完成握手与 VLESS 回显互操作。保留 3.7.0 的 Hysteria2 Gecko、3.6.9 的 Salamander 及更早能力；内核 `nanmen_core-1.13.47` 双 ABI 重编。

> 验收：Rust 448/448、Kotlin 309/309、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.47` 标记。源码包已剔除 `keystore/`、`keystore.properties`、`local.properties` 与构建产物。

## 南门DNS 3.7.0 正式版（内核 1.13.46，versionCode 160）

> 2026-11-27 3.7.0 正式版：按“10 进 1”把 3.6.9 进位到 3.7.0，并补齐 Hysteria2 Gecko 混淆。Gecko 包在 Salamander 外面再加一层握手整形：短头 QUIC 包原样走 Salamander；长头握手包拆成 2–8 个随机长度分片，每片写成 `[0x80][msgID][chunkIdx:4|totalChunks:4][padLen u16][random padding][chunk]`，再把最终 UDP 包填充到 512–1200 字节，最后逐片做 Salamander。客户端中继按 `msgID` 重组乱序/重复到达的分片，30 秒 TTL、64 个并发包上限；短头包直接透传。订阅支持 `obfs=salamander|gecko`、Clash `obfs`、Loon `obfs`/`obfs-password`；手动节点可切换 Salamander/Gecko，分享链接与标签同步（`Hysteria2·Gecko`）。其他混淆算法仍明确拒绝。除本地双中继 e2e 外，已用官方 Hysteria 2 服务端（真实 Gecko、min/max 512/1200）完成 UDP 回显互操作验证。保留 3.6.9 的 Salamander、3.6.8 的 AnyTLS/远程规则集/本地模块同步；内核 `nanmen_core-1.13.46` 双 ABI 重编。

> 验收：Rust 446/446（358 主套件 + 88 集成/协议，含 Gecko 分片/乱序重组单测、Salamander/Gecko 双中继 UDP e2e、官方 Hysteria 服务端互操作）、Kotlin 302/302、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.46` 标记。

# 南门DNS 3.6.9 正式版（内核 1.13.45，versionCode 159）

> 2026-11-27 3.6.9 正式版：补齐 Hysteria2 Salamander 混淆。内核按官方算法处理每个 QUIC 包：附加 8 字节随机 salt，计算 `BLAKE2b-256(psk + salt)`，载荷逐字节异或哈希前 32 字节；客户端在本地 `127.0.0.1`/`[::1]` 起 UDP 中继，quinn 只连中继，真实服务器地址由中继转发并自动加/解混淆，TCP 与 UDP relay 共用同一条混淆路径。`Node.method=salamander`、`Node.flow=obfs-password` 走现有节点 JSON/配置链路，不新增字段。订阅支持 `hysteria2://...?obfs=salamander&obfs-password=...`、Clash `obfs`/`obfs-password`、Loon `[Proxy] Hysteria2` 的 `obfs`/`obfs-password`；手动节点新增“Salamander 混淆”开关与密码输入，分享链接回写 `obfs`/`obfs-password`，节点标签显示 `Hysteria2·Salamander`。非 Salamander（如 Gecko）继续明确拒绝，不导入必然连不上的节点。新增 Salamander 加解混淆纯函数单测与“客户端中继 + 服务端解混淆代理 + 本地 h3 QUIC 服务端”的双向 UDP 端到端验收。保留 3.6.8 的 AnyTLS TCP、远程规则集与本地模块同步修复；内核 `nanmen_core-1.13.45` 双 ABI 重编。

> 验收：Rust 442/442（355 主套件 + 87 集成/协议，含 Salamander 单测与双中继 UDP e2e、AnyTLS、Loon 远程规则集、Hysteria2 UDP 分片重组）、Kotlin 300/300、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.45` 标记。

# 南门DNS 3.6.8 正式版（内核 1.13.44，versionCode 158）

> 2026-11-27 3.6.8 正式版：在 3.6.7 的 Loon `[Remote Rule]` 远程规则集与 Hysteria2 UDP 基础上，补齐 AnyTLS TCP 出站。内核新增 `core/src/proto/anytls.rs`：TCP + TLS 建连后发送 `SHA256(password)` 32 字节、padding 长度 `u16` 与 30 字节随机 padding 完成认证；随后发送 `cmdSettings`（`v=1`、`client=南门DNS-3.6.8`、默认 padding scheme 的 MD5）与 `cmdSYN`（streamId 1，SOCKS5 地址支持域名/IPv4/IPv6 + 2 字节大端端口）。会话帧为 `[command u8][streamId u32 BE][data length u16 BE][data]`，已处理 PSH、FIN、Alert、SYNACK；TLS 会话层与应用侧通过 `tokio::io::duplex` 解耦，读写半独立循环。订阅支持 `anytls://password@host:port?sni=...&insecure=1`、Clash `type: anytls`，Loon `[Proxy]` 支持 `AnyTLS` 类型，手动节点、分享链接与节点标签同步开放。AnyTLS 协议本身不做 UDP，节点按 `udp: false` 下发；当前每个目标 TCP 连接新建一个 AnyTLS 会话，未做跨连接复用。新增本地受控 TLS 服务端端到端验收：校验密码哈希、padding、Settings 与 SYN 目标，并回显 PSH。保留 3.6.7 的远程规则集/Hysteria2 UDP、3.6.6 的 Loon `[Plugin]`/TUIC UDP、3.6.5 的 Loon 端口规则等全部改动；内核 `nanmen_core-1.13.44` 双 ABI 重编。

> 验收：Rust 437/437（351 主套件 + 86 集成/协议，含 AnyTLS TLS 认证/Settings/SYN/PSH 回显、Clash/Loon/URI 导入、Hysteria2 UDP 分片重组、Loon `[Remote Rule]` 注册回滚）、Kotlin 297/297、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.44` 标记。

# 南门DNS 3.6.7 正式版（内核 1.13.43，versionCode 157）

> 2026-11-27 3.6.7 正式版：合入 3.6.3-Loon远程规则集累计源码增量，并保留 3.6.6 的 Loon `[Plugin]` 导入、TUIC TCP/UDP 与 Hysteria2 TCP。规则侧新增 Loon `[Remote Rule]`：仅接受 HTTPS URL，`tag` 作为模块名，`enabled` 缺省 true（`false`/`0` 停用），`policy` 可为节点、策略组或 `DIRECT`/`PROXY`/`REJECT`/`REJECT-DROP`；同一 URL 的启用状态冲突时沿用首条并告警。远程规则集以 `RuleSource(name, routingOnly=true)` 保存，`[Remote Rule]` 生成的 `RULE-SET` 规则保留原顺序和策略，只有引用它的配置启用对应规则集时才参与匹配；规则集不混入全局 DNS 过滤文件。配置保存成功后才把插件与规则集注册到 `GlobalRuleStore`，注册失败回滚刚保存的 profile。`syncRuleSources` 增加互斥、304 空缓存校验、`RuleSetExpander` 可解析性校验，并在已连接且规则集实际更新时请求重下发；模块页显示自定义名称。

> 协议侧新增 Hysteria2 UDP relay：认证后读取 `Hysteria-UDP` 响应头，只有为 true 才建立 UDP；使用 QUIC DATAGRAM 承载 `UDPMessage`（4B Session ID + 2B Packet ID + 1B Fragment ID + 1B Fragment Count + QUIC varint 地址长度 + `host:port` + 载荷），按当前 datagram 上限自动分片，接收端按 `(Session ID, Packet ID, Addr)` 重组；4096 字节载荷分片往返已通过本地 h3 服务端验收。TUIC v5 UDP relay 继续保留（`CMD_PACKET=2` 单向流、`CMD_DISSOCIATE=3`）。

> 验收：Rust 433/433（348 主套件 + 85 集成/协议，含 Loon `[Remote Rule]` 解析/注册回滚、Hysteria2 UDP datagram 分片重组）、Kotlin 296/296、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.43` 标记。

# 南门DNS 3.6.6 正式版（内核 1.13.42，versionCode 156）

> 2026-11-27 3.6.6 正式版：在 3.6.5 的 Loon 规则兼容与 TUIC v5 TCP 基础上，补齐 Loon `[Plugin]` 配置导入与 TUIC UDP relay。配置侧 `[Plugin]` 只接受 HTTPS URL，`tag` 映射模块名、`enabled` 缺省为 true（`false`/`0` 停用），重复 URL 告警并跳过；配置保存成功后才注册为全局模块，注册失败会回滚刚保存的 profile，避免“配置已落盘但插件没注册”。TUIC 新增 `CMD_PACKET=2` 单向流 relay：客户端不声明 QUIC DATAGRAM 能力，每条 UDP 报文开一个单向流写 `assoc_id`、递增 `pkt_id`、`frag_total=1`、`frag_id=0`、载荷长度、地址与载荷，服务端按同一形态回包；退出发送 `CMD_DISSOCIATE=3`。TUIC 节点默认 `udp: true`，仍支持 `?udp=false` 显式关闭；`Node::udp_supported()`、`UdpMode::Tuic` 与 netstack UDP 分派已接通。内核 `nanmen_core-1.13.42` 双 ABI 重编。

> 验收：Rust 429/429（345 主套件 + 84 集成/协议，含 Loon `[Plugin]` 回滚、TUIC Packet 帧布局与本地 QUIC UDP 单向流往返）、Kotlin 295/295、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.42`、`src/proto/tuic.rs` 与 `src/proto/hysteria2.rs` 标记。

# 南门DNS 3.6.5 正式版（内核 1.13.41，versionCode 155）

> 2026-11-27 3.6.5 正式版：合入 3.6.3-Loon规则兼容累计源码增量，同时保留 3.6.4 的 TUIC v5 TCP 出站。规则侧新增 Loon `DEST-PORT` / `SRC-PORT` / `PROTOCOL`，端口值支持单端口、`80-443` 闭区间以及 `>=443` / `<=443` / `>443` / `<443` 比较表达式；`[Rule]` 行尾的 `no-resolve`、`extended-matching`、`pre-matching` 现在随 `RuleItem` 一并保存并下发，不再被当成规则值或动作。内核 `RuleKind::Port` 改为端口范围，新增 `SourcePort`，由 netstack 把 TCP/UDP 真实源端口传入；`rule` 模式下按域名/地址规则分阶段稳定排序，保留 pre-matching 拦截优先、普通规则顺序和 `FINAL` 兜底。修复 SNI/Host 嗅探结果写回 DNS 反查表导致下一条同 IP 连接误把嗅探名当成原始域名的问题，嗅探结果只作用于当前连接。TUIC 的 URI/Clash/Loon 导入、手动节点、分享链接与本地 QUIC/TCP 端到端验收全部保留；TUIC UDP relay 仍未接入，节点保持 `udp: false`。内核 `nanmen_core-1.13.41` 双 ABI 重编。

> 验收：Rust 426/426（343 主套件 + 83 集成/协议，含端口范围、源端口、no-resolve/pre-matching、嗅探域名隔离与 TUIC 端到端）、Kotlin 293/293、lintVitalRelease 无问题；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.41`、`src/proto/tuic.rs` 与 `src/proto/hysteria2.rs` 标记。

# 南门DNS 3.6.4 正式版（内核 1.13.40，versionCode 154）

> 2026-11-27 3.6.4 正式版：TUIC v5 从“能力矩阵不支持”改为真实 TCP 出站。内核新增 `core/src/proto/tuic.rs`：用 quinn 建 QUIC/TLS（ALPN `h3`），认证走单向流 `[5,0] + UUID(16) + TOKEN(32)`，TOKEN 取当前 TLS 会话 RFC5705 exporter（label 为 UUID 16 字节、context 为明文密码）；认证后在同一 QUIC 连接新开双向流，发送 `[5,1] + 地址`，支持域名（1 字节长度）、IPv4、IPv6 与 2 字节大端端口。TLS/SNI/跳过证书校验复用现有 rustls 策略。订阅支持 `tuic://uuid:password@host:port`（兼容 `?password=` 旧写法）、Clash `type: tuic`、Loon `[Proxy] TUIC`；UUID 非法或缺密码会落到 `invalid` 诊断，不会静默导入必然连不上的节点。手动添加节点开放 TUIC（UUID、密码、SNI、允许不安全证书），分享链接与节点标签同步支持；TUIC UDP relay（CMD=2/3/4）仍未接入，节点按 `udp: false` 下发。新增本地受控 QUIC 服务端端到端验收：真实 TLS 握手、exporter 认证、Connect 帧与 TCP 回显。保留 3.6.3 的 Hysteria2 TCP、3.6.2 多订阅来源/Clash 规则集、3.6.1 代理页精简与一键测速等全部改动；内核 `nanmen_core-1.13.40` 双 ABI 重编。

> 验收：Rust 422/422（339 主套件 + 83 集成/协议，含 TUIC 协议帧、URI/Clash/Loon/缺密码用例与 QUIC/TCP 回显）、Kotlin 292/292、lintVitalRelease 通过；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.40` 与 `src/proto/tuic.rs` 标记。

# 南门DNS 3.6.3 正式版（内核 1.13.39，versionCode 153）

> 2026-11-27 3.6.3 正式版：Hysteria2 从“能力矩阵不支持”改为真实 TCP 出站。内核新增 `core/src/proto/hysteria2.rs`：用 quinn 建 QUIC，按官方协议 `POST https://hysteria/auth`（`:host: hysteria`、`Hysteria-Auth`、`Hysteria-CC-RX`、`Hysteria-Padding`），仅状态码 233 继续；认证后在同一 QUIC 连接新开双向流，发送 QUIC varint `0x401` + `host:port` + padding，逐字段校验服务端 status/message/padding，失败原因回到连接日志。TLS/SNI/跳过证书校验复用现有 rustls 策略，QUIC ALPN 固定 `h3`。订阅支持 `hysteria2://` / `hy2://`、Clash `type: hysteria2`、Loon `[Proxy] Hysteria2`；Salamander/Gecko 混淆明确拒绝并给 `unsupported_param`，不会静默导入必然连不上的节点。手动添加节点开放 Hysteria2（认证密码、SNI、允许不安全证书），分享链接与节点标签同步支持；Hysteria2 UDP/datagram 仍未接入，节点按 `udp: false` 下发。保留 3.6.2 的多订阅来源/Clash 规则集/基础默认值/A1 统计自适应、3.6.1 代理页精简与一键测速、3.6 的 `FINAL` 空值代理与 3.5.8/3.5.7 全部修复；内核 `nanmen_core-1.13.39` 双 ABI 重编。

> 验收：Rust 412/412（330 主套件 + 82 集成/协议，含 Hysteria2 varint/URI/Clash/Loon/缺密码用例）、Kotlin 290/290、lint 0 error / 0 warning；release 构建通过，APK v3 签名，双 ABI `.so` 均含 `nanmen_core-1.13.39` 与 `src/proto/hysteria2.rs` 标记。

# 南门DNS 3.6.2 正式版（内核 1.13.38，versionCode 152）

> 2026-11-27 3.6.2 正式版：订阅来源管理与 Clash 规则集兼容。订阅入口不再用“追加/清空”开关覆盖全部节点，URL 导入按来源独立保存：同一份配置可保留多条订阅，各自启用/暂停、单独刷新或全部刷新；刷新失败只记录该来源的失败信息并保留上一份节点/规则/策略组，成功后才替换。新增“管理订阅”列表和单来源详情，移除来源会一并清理它的节点、规则、策略组和 `FINAL` 归属，仍有规则引用时拒绝移除；旧版单订阅地址会自动迁移成一条来源。Clash 订阅支持 `rule-providers` / `RULE-SET` / `DOMAIN-SET`：内核解析声明，壳层下载并按 `behavior=domain/ipcidr/classical` 展开，落盘缓存支持 `ETag` / `Last-Modified`，304 或网络失败时使用上一份缓存；`no-resolve` 从引用行和 `classical` 内联规则传入内核，域名目标不会先解析成 IP 再被 IP/GEOIP 规则截胡。非 CN 的 `GEOIP` 会明确提示当前不会命中；导入/刷新前新增整份路由校验，空组、循环、失效成员、规则或 `FINAL` 指向已删除目标都会拒绝写入并保留上一版。导入诊断会展开规则集逐项状态。基础配置默认值同步调整：新建/恢复默认配置时 `fallbackFilter=false`、`cnDirect=false`、`FINAL=proxy`，已有配置文件仍按旧解码默认值保留原行为。统计轮询随前后台自适应：前台 1s、后台 5s，回前台立即补一帧；实时连接新增实际出站节点/策略链/选路原因。保留 3.6.1 的代理页精简/一键测速、3.6 的 `FINAL` 空值默认代理、3.5.8 订阅归属与 3.5.7 的 TCP/配置宽容解析；内核 `nanmen_core-1.13.38` 重编，新增 `no_resolve` 与实时连接出站字段。

> 验收：Rust 401/401（319 主套件 + 82 集成/协议）、Kotlin 288/288、lint 0 error / 0 warning；release 构建通过，APK v3 签名。

# 南门DNS 3.6.1 正式版（内核 1.13.38，versionCode 151）

> 2026-11-27 3.6.1 正式版：代理页精简重构。订阅入口收敛为“导入节点”一行，订阅剩余流量/到期信息作为副标题直接展示，移除独立订阅流量卡；手动添加节点移入导入弹窗的“手动填写”，不再单独占一行。代理页顶栏新增“一键测速”，按每批最多 6 个节点测速并显示剩余数量；节点行的延迟文本本身即测速按钮，失败节点显示“失败”，测速期间显示转圈。移除测速 URL 配置、自动选择最快节点开关、导出节点、删除所有节点和节点详情里的“设为当前服务器”；保留长按多选删除。移除 `NodeTestWorker` 的 15 分钟后台自动测速，应用启动时取消旧队列；自动选择配置字段保留用于兼容旧配置，但不再驱动 UI 或后台任务。测速结果只更新名称与节点身份都未变化的节点，避免测速期间编辑节点导致延迟写错；批量测速不切换当前选中节点。顶栏 `SecondaryTopBar` 支持右侧动作，空态副标题为空时不再留空白行。保留 3.6 的 `FINAL` 空值默认代理、普通规则空值直连、3.5.8 订阅归属/分流和 3.5.7 TCP/配置宽容解析；内核未改动，仍为 `nanmen_core-1.13.38`。

> 验收：Rust 401/401（319 主套件 + 82 集成/协议）、Kotlin 268/268、lint 0 error / 0 warning；release 构建通过，APK v3 签名。

# 南门DNS 3.6 正式版（内核 1.13.38，versionCode 150）

> 2026-11-27 3.6 正式版：修正 `FINAL` / `MATCH` 空动作语义。3.5.7 为避免规则动作 `"null"` 误判 Block，把所有空串/`"null"` 都归到直连；但 `FINAL` 是兜底策略，空值表示“未显式指定”，代理配置下应默认走当前选中节点（Proxy），否则未命中任何规则的境外域名会落 DIRECT 直连被墙超时。3.6 将两条兜底入口分开处理：顶层 `final_policy` 与规则列表里的显式 `FINAL` / `MATCH`，空串/`"null"` 默认 `proxy`；明确写的 `DIRECT`、`REJECT` 或策略组仍按原语义生效；`filter_only` 下仍统一降级直连。普通规则动作的空串/`"null"`继续按直连兜底，不再出现把正常流量误拦成 Block 的重试风暴。配置解析层同时把真正的 JSON `null` 顶层 `final_policy` 归一为 `proxy`，字符串 `"null"`保留给引擎统一归一化。内核 `nanmen_core-1.13.38` 双 ABI 重编；壳层与 3.5.8 的订阅归属/分流、节点来源、端到端测速、3.5.7 的 TCP 吞吐与配置宽容解析全部保留。

> 验收：Rust 401/401（319 主套件 + 82 集成/协议）、Kotlin 266/266、lint 0 error / 0 warning；release 构建通过，APK v3 签名。

# 南门DNS 3.5.8 正式版（内核 1.13.38，versionCode 147）

> 2026-11-27 3.5.8 正式版：代理订阅与分流归属修复。`RuleItem`、`ProxyGroup` 新增 `subscriptionSource`，`AppConfig` 新增 `finalPolicySource`：订阅导入的规则、策略组和 `FINAL` 都记住所属订阅来源。刷新时只替换同一来源的规则/策略组/`FINAL`，其他订阅和手动策略组即使重名也保留；节点刷新为空时会清掉该订阅自己的分流项并把 `FINAL` 回落到 `proxy`，但不碰其他来源独立设置的 `FINAL`。策略组别名现在同时避开已存在的其他订阅组名，组成员引用、规则目标与 `FINAL` 同步重映射；旧数据没有归属字段时按“来源不确定”保留，避免首次刷新误删。订阅导入先记录当前配置名，网络请求返回后若用户已切换配置则拒绝写入，防止串档。规则下发顺序统一为“本地规则 → 当前配置 → 模块 → 订阅规则”，模块规则不再作为原始 JSON 追加在最后；`GlobalRuleStore` 与 UID 表按需采集把订阅规则单独识别，不再重复收进本地规则。`filter_only` / 纯直连模式切换时清空 `finalPolicySource`，避免继承订阅归属。保留 3.5.7 的规则 `"null"` 直连兜底、半开降档/ TUN 高水位/ 512K 发送缓冲、配置宽容解析、节点来源与端到端测速；内核未改动，仍为 `nanmen_core-1.13.38`。

> 验收：Rust 398/398（316 主套件 + 82 集成/协议）、Kotlin 266/266、lint 0 error / 0 warning；release 构建通过，APK v3 签名。

# 南门DNS 3.5.7 正式版（内核 1.13.38，versionCode 146）

> 2026-11-27 3.5.7 正式版：合入 3.5.7 真机诊断修复与节点订阅/规则分流整合包，保留 3.5.6 的节点来源、端到端测速与配置预校验。规则动作 `""` / 字面 `"null"`（org.json `optString` 对 JSON null 的残留）在壳层解析和内核 `classify_action` 双侧都按直连兜底，不再落成 Missing→Block 造成重试风暴；订阅规则与本地规则按“规则模式”合并：订阅/Clash 导入规则并入当前配置，与本地规则按类型/值/动作/匹配标志去重，策略组名与内置动作重名时加“（策略组）”别名并同步改写规则目标、`FINAL` 与组成员引用；`GlobalRuleStore` 不再把订阅规则重复收进本地规则，UID 表按需采集也会识别配置里的应用规则；`filter_only` / `dns_only` 不再下发节点与策略组，节点表问题不拖累纯过滤启动。内核 TCP 发送缓冲默认提到 512K；半开降档改为“半开 ≥128 且大档名额已用 ≥一半”才触发，测速连接不再被半开数量单独压到 128K；TUN 高水位只在 `pending_out` 达上限 4 倍的极端失控时停读，避免 ACK 被饿死造成下载锯齿；未确认进展增加下行字节增长判据，新增 60 秒下行速率时间线 `downKBs` 诊断。配置解析新增 `parse_lenient`：按字符串字段路径把误写的数字/布尔标量转字符串，规则值、节点凭据、hosts 等不再整份拒绝启动，失败日志带出错列附近上下文；订阅解析层对重名节点加数字后缀兜底。iOS27 视觉包只取模块排序行的 `key(entry.id)` 修复，避免排序后相邻行继承图片/按压/动画状态；3.5.1 旧版数据页、导入弹窗逻辑未覆盖，3.5.3 命中历史二次确认、3.5.5/3.5.6 订阅节点修复全部保留。

> 验收：Rust 398/398（316 主套件 + 82 集成/协议）、Kotlin 260/260、lint 0 error / 0 warning；内核 `nanmen_core-1.13.38` 双 ABI 重编；release 构建通过，APK v3 签名。

# 南门DNS 3.5.6 正式版（内核 1.13.37，versionCode 145）

> 2026-11-26 3.5.6 正式版：节点与订阅整合修复。节点新增 `source` 来源标记：订阅节点按订阅地址哈希归档，手动节点记为 `local://manual`；下拉/后台刷新只替换当前订阅来源的节点，手动节点和其他订阅不再被一并覆盖。订阅重名不再互相顶掉：导入时对现有节点全局查重并自动加唯一后缀，同步重写代理组成员引用，保留选中节点和有效的组选中项；追加导入改为按名称集合过滤，不再 O(n²) 扫描。订阅地址只在成功解析出节点后写回，零节点只显示诊断、不保存；刷新前若订阅地址已变更则拒绝，避免把旧订阅结果写到新地址。启动加载时对旧数据里的重名节点再做一次唯一化。测速改为端到端：新增 `nativeProbeNodes`，经真实代理协议转发测速 URL 的 GET 并要求有效 HTTP 响应，入口握手快但转发不通的节点不再被误选；并发上限 6、超时 5s，自动选节点只使用探测成功的节点，测速 URL 可在节点页配置（`pingUrl`）。配置下发修正脚本环境 `nodePort` 为字符串，启动/重建前用 `nativeValidateConfig` 预校验，热重载解析失败返回 `-2` 并保留上一版配置，不再先停旧内核再失败；重建失败会恢复旧配置并提示。内核 UDP 支持判定改用节点级 `udp_supported()`，尊重 `udp: false`。节点页重名 key、二维码导入零节点提示同步修正。保留 3.5.5 的 iOS27 视觉、TCP 吞吐修正、3.5.3 数据页二次确认和模块分布归并。

> 验收：Rust 396/396、Kotlin 257/257、lint 0 error / 0 warning（1 information）；内核 `nanmen_core-1.13.37` 双 ABI 重编；release 构建通过。

# 南门DNS 3.5.5 正式版（内核 1.13.35，versionCode 144）

> 2026-11-26 3.5.5 正式版：在 3.5.4 基础上合入 3.5.4 TCP 吞吐修正与 iOS27 视觉，同时移植 3.0.21 订阅/节点修复。TCP 下行搬运配额由全局 512 块改为每连接 128 块 + 全局 2048 块软上限：11 条并发下载时前 4 条不再吃光整轮额度，后续连接每轮都能拿到自己的配额。relay 上行增加预取槽（流水深度 2）与 `write_up_flow` 连续写：写块 N 的同时收取块 N+1，写完当前块立即接续，减少 TLS 写缓冲接近满时的 Pending 往返，上传速度和抖动都有改善。iOS27 视觉改用系统蓝（浅色 #007AFF / 深色 #0A84FF）、深色纯黑底、半透明玻璃表面与描边；Dock 恢复页面层采样，增加 22dp 背景模糊、折射 lens、拖动筛滴与 3dp 阴影，图标改为 Rounded 风格；主页面改为 `MainPageChrome` 大标题折叠 + 顶栏背景模糊，主 Tab 转场改为弹簧滑动，弹窗/菜单加入缩放淡入。数据页保留 3.5.3 的清空命中历史二次确认与按 sourceId 合并的模块分布，不被 UI 包回退。订阅/节点修复：重复节点名自动追加唯一后缀并保留端口/引用，追加导入不再用 O(n²) 同名过滤；URL 导入会把订阅地址写回配置，零节点导入只显示诊断、不保存订阅也不关闭原弹窗；节点页对重名节点使用索引 key，避免 LazyColumn 崩溃；日志轮询不再要求 VPN 已连接，内核启动失败时能立即读到运行日志并提示查看。

> 验收：Rust 395/395、Kotlin 255/255、lint 0 error / 0 warning（1 information）；内核 `nanmen_core-1.13.35` 双 ABI 重编；release 构建通过。

# 南门DNS 3.5.4 正式版（内核 1.13.35，versionCode 143）

> 2026-11-26 3.5.4 正式版：合入 3.5.1 TCP 性能与双栈拨号增量，保留 3.5.2 的规则驱动 MITM、IP 级熔断和 3.5.3 的备份/日志/命中历史修复。TUN 收包校验和默认只算发（RX 报文由本机协议栈生成，逐包验收是纯开销），配置 `tunRxChecksumVerify` 可恢复验收做真机 A/B；TX 校验始终保留，避免内核丢弃错误包。TCP 半开堆积达到 128 条后，新建 listener 强制降到 128K 小档，避免 512 条半开 × 大档 384MB 的最坏占用。下行 relay 暂存增加全局 32MB 上限（排到 24MB 恢复）与每轮 512 块搬运配额，重流量连接不再拉长单轮；每连接速率改为各自 10s 窗口、每轮最多结算 64 条，去掉每 10s 全量扫 1024 条的长轮尖刺。relay 上行写改为独立分支，客户端 FIN 会先把上传尾部写完再关写侧，上行阻塞不再卡住下行；发送停滞判据改为“未确认队列无进展”，并在 20s 时给疑似重传超时告警。双栈拨号改为 v4/v6 交错排序、非首选族 250ms 让位、剩余候选顺序补试并加 4s 总时限，避免首选族全不可达时白等。诊断新增主循环 CPU µs、worker 线程 CPU 占比、半开降档/大档占用、未确认停滞次数与慢连接 top5。

> 验收：Rust 393/393、Kotlin 253/253、lint 0 error / 0 warning（1 information）；内核 `nanmen_core-1.13.35` 双 ABI 重编；release 构建通过。

# 南门DNS 3.5.3 正式版（内核 1.13.35，versionCode 142）

> 2026-11-26 3.5.3 正式版：从 3.0.21 整合修复增量里只移植 3.5.2 尚缺的非内核修复，不回退 3.5.2 的规则驱动 MITM、IP 级熔断和 3.5.1 的导航/Dock 改动。数据页修正命中窗口数字与标签顺序；模块分布按 sourceId 合并 DNS/URL/脚本命中，优先显示模块当前名称，旧快照里的 `script|mod_x` 内部键不再直接暴露；清空命中历史增加二次确认。配置备份/导出补齐 `pool_enabled` 与 `pool_idle_secs`，恢复后上游连接复用不再退回默认关闭。日志清空改为“全部 / 运行日志 / DNS 查询日志”三选一，日志页移除重复清空入口；运行日志与 DNS 日志导出文件名分开，避免互相覆盖。HTTPS 解密页从系统设置或模块管理器返回前台时重新核验证书状态，不再停留在旧状态。内核未改动，仍为 `nanmen_core-1.13.35`。

> 验收：Rust 385/385、Kotlin 253/253、lint 0 error / 0 warning（1 information）；release 构建通过。

# 南门DNS 3.5.2 正式版（内核 1.13.35，versionCode 141）

> 2026-11-26 3.5.2 正式版：规则驱动 MITM 与 IP 级熔断。MITM 新增 `hostnames_rule_driven`（默认开启）：从 Surge URL/Header/Body、Loon 与 WebSocket 重写、脚本预筛正则及条件树反推可能命中的域名，只对确有规则覆盖的模块域名解密；模块 `[MITM]` 里登记但无任何规则可命中的域名（如 gRPC 长连接）改为透明转发。规则里无法定位域名（`.*`、`^https?://` 等）时整体放弃收敛，宁可多解密也不让规则失效；被剔除域名写入 `mitmScopeDropped` 并显示在诊断报告。直连新增 IP 级熔断：同一地址在 120 秒内被 3 个不同高端口（≥1024）轮番拨号超时，判定该地址整体不可达，冷却从 60 秒按轮次升到 120/240/300 秒；443/80/8080 等业务端口不参与 IP 级累计，仍由原 key 级熔断独立判定，成功拨通会清掉对应端口失败记账。新增 `dialBreakerIpRejected` 统计。保留 3.5.1 的 MITM 证书入口收敛、DNS 日志单一枢纽与 GlassDock 实色表面，以及 3.5.0 的应用排除、CA 热重载、DNS 缓存分域和 UDP DNS 并发上限。

> 验收：Rust 385/385、Kotlin 252/252、lint 0 error / 0 warning（1 information）；内核保持 `nanmen_core-1.13.35`；双 ABI 重编；release 构建通过。

# 南门DNS 3.5.1 正式版（内核 1.13.35，versionCode 140）

> 2026-11-26 3.5.1 正式版：去重与导航栏修复。设置页移除顶部重复的「MITM 证书」卡，证书入口统一保留在 HTTPS 解密区的「证书」分组；DNS 与拦截详情移除「日志」段，DNS 查询日志入口归并到「日志与诊断 → 日志与导出」，并显示当前条数，日志入口收敛到单一枢纽。GlassDock 取消页面层采样：不再放大 Dock 后方页面内容，改为实色卡片表面加主色浅底的选中 lens，保留 pill 造型、按压反馈与液态切换动效；NavHost 同步移除 `pageLayer`/`pageOrigin` 捕获，消除玻璃透底与选中 lens 造成的穿影。保留 3.5.0 的应用排除、MITM 热重载、DNS 缓存分域、UDP DNS 并发上限、QUIC UID 判定与 H2 无改写直通修复。

> 验收：Rust 375/375、Kotlin 252/252、lint 0 error / 0 warning（1 information）；内核保持 `nanmen_core-1.13.35`；APK v3 签名通过。

# 南门DNS 3.5.0 正式版（内核 1.13.35，versionCode 139）

> 2026-11-26 3.5.0 正式版：应用排除与网络内核修复。按 App MITM 排除改为“未知归属一律不解密”：Deny 模式存在无法解析的包名时下发 `app_scope_incomplete`，内核暂停 MITM，避免被排除应用被误解密；Allow 空列表不再退化为全局，Deny 空列表仍按全局处理。应用选择器保留已保存但当前不可见的包，列表改为 320dp 上限的懒加载，读取失败/无桌面应用/无匹配分别提示；Deny 下未选应用保存为全局，并显示无法识别警告。UID 表按需采集改看全局规则与全局 MITM 范围，不再受单配置副本影响。MITM 热重载在 CA 不可用时返回 `RELOAD_CA_UNAVAILABLE`，壳层提示“仍在使用上一版配置”，不再静默切到无证书状态；配置与 CA 文件 revision 均未变化时才复用旧 MITM 引擎。DNS 持久缓存按解析器设置哈希分域，旧无域缓存冷启动一次；后台刷新并发上限 16。UDP DNS 增加 128 并发上限、单 TCP 连接 8 查询、256 条待回包上限，过载时计数丢弃，动态目标回收与回包重试重构，避免无界任务堆积。QUIC 迫降改用 Initial SNI 或唯一反查域名，并按 UID 范围判断，防止被排除应用走 HTTP/3 绕过 MITM。H2 二进制响应脚本补齐测试；无改写时保留原始正文、编码与分帧，不再统一改 Content-Length。脚本工作池无脚本时不再空转线程，最多 8 线程。诊断新增 `dnsOverloadDropped`。保留 3.0.19–3.0.27 全部已确认 UI/动效/全局规则/诊断精简成果。

> 验收：Rust 375/375、Kotlin 252/252、lint 0 error / 0 warning（1 information）、编译告警 0；内核 `nanmen_core-1.13.35`；APK v3 签名通过。

# 南门DNS 3.0.27 正式版（内核 1.13.34，versionCode 138）

> 2026-11-26 3.0.27 正式版：首页运行卡流光。运行状态点增加品牌色径向光晕，连接成功时 360ms 渐显、断开 160ms 渐隐；运行时长下方新增贴合时间文本宽度的流光弧线，光点按 3.6 秒线性循环沿弧线移动，并在光点处叠加双层光晕与白色高光；动画仅在已连接且页面处于前台时运行，退到后台自动暂停并在恢复时从头续播。保留 3.0.26 的全局圆角/字阶/浮层/开关流光，以及 3.0.25 的模块菜单精简。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.26 正式版（内核 1.13.34，versionCode 137）

> 2026-11-26 3.0.26 正式版：全局视觉统一。卡片/运行卡/数据卡圆角统一为 26/34/30dp，控件、菜单、弹窗圆角统一为 16/24/32dp，描边与填充灰阶微调；新增页面标题与导航标题字阶，Material3 Typography 接入统一字阶。首页、配置、模块的下拉菜单全部改用 `FloatingMenu` 半透明浮层；弹窗改为浮层底色、圆角 32dp、胶囊操作按钮，输入框统一 15sp/46dp；开关增加开启流光，首页 VPN 开关在启动/停止时显示「正在启动/正在停止」状态；模块无图标时统一使用品牌色占位，不再随机配色；GlassDock 色散改为品牌色与白色玻璃边缘；日志、节点、过滤页统一 16dp 外边距与卡片圆角；引导页图标改为 92dp 圆形底板并接入页面标题字阶。保留 3.0.25 的模块菜单精简、SSID/QUIC 修复与 3.0.24 的二级页转场。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.25 正式版（内核 1.13.34，versionCode 136）

> 2026-11-26 3.0.25 正式版：高级设置修复与模块菜单精简。首页流量模式由弹窗改为下拉菜单，箭头随展开旋转并统一按压动效；模块菜单拆分为「导入本地模块」「URL 导入模块」「导入规则集」和「自定义规则」，导入弹窗按来源切换字段与按钮，本地导入直接拉起文件选择器；移除模块空态的重复导入按钮、模块菜单的手动全局脚本触发，以及 MITM 页的空脚本参数行和重复手动触发入口。设置页移除「脚本运行参数」，参数统一在 MITM 页仅有参数时显示；SSID 自动连接文案重写，名单合并模块 `[General]` 的 ssid-trigger，过滤 `<unknown ssid>`，恢复前台时刷新权限状态；金融保护、BBR、QUIC 回落与 MTU 在连接中切换后自动重启；`ConfigStore` 补下发 `quicFallback`。保留 3.0.24 的横向二级页转场、标题栏滚动变色与 DNS 行内编辑。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.24 正式版（内核 1.13.34，versionCode 135）

> 2026-11-26 3.0.24 正式版：界面动效与交互精修。二级页改为横向推入/推出转场，主 Tab 保持淡入淡出；统一 `DetailChrome` 让标题栏随内容滚动由底色渐变为卡片色并显示细分割线；DNS 地址编辑由弹窗改为行内展开，自动聚焦、键盘避让、滚动带入视口，主/备用 DNS 均支持逐条编辑；规则行改为双行布局、动作标签右对齐并限宽；按压动效统一使用阻尼比 0.86、刚度 500 的弹簧，开关按压缩放调整为 0.97；点击型设置行标题加中等字重，行值字号 14→13；快速编辑保存中禁止返回，并启用系统预测返回。保留 3.0.23 的 DNS 独立编辑页与统一二级页，3.0.22 的三张数据卡与诊断精简。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.23 正式版（内核 1.13.34，versionCode 134）

> 2026-11-26 3.0.23 正式版：统一二级页与 DNS 编辑。配置页「通用」改为「DNS」，进入独立 DNS 编辑页：主/备用 DNS 按条增删编辑，启用回退，劫持 DNS、关闭 AAAA、DNS 查询日志、按域名 DNS 策略增删改，以及高级 DNS 的 Bootstrap IP、DoH 请求头、异常应答复核、非 CN IP 复核、Fake-IP 与真实 IP 名单；编辑采用草稿，返回时未保存会确认，保存后统一应用。原「高级设置」改为「连接与路由」，只保留 IPv6、IPv6 优先、TLS/HTTP 域名嗅探、跳过代理与过滤范围。二级页统一使用固定标题栏 + 独立滚动内容，快速编辑改为返回/保存图标，模块详情、配置文件详情、MITM 与规则详情同步收口。保留 3.0.22 的三张数据卡、诊断页精简与入口收敛。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.22 正式版（内核 1.13.34，versionCode 133）

> 2026-11-26 3.0.22 正式版：数据卡片与入口精简。数据主栏将 MITM 提为独立统计卡，与 DNS、流量并列展示改写/失败数；诊断页移除重复的 DNS、流量、MITM 指标与实时连接弹窗，只保留内核实际状态及日志/导出操作；设置高级页移除重复的「运行数据与诊断」「运行日志」入口和「当前网络」行，日志与诊断统一从数据页进入；模块通用项与脚本参数无内容时不再显示空行；模块列表为空时隐藏「导入模块」菜单。保留 3.0.21 的恢复默认配置、规则集状态与迁移备份修复，以及 3.0.19 的精简 UI。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.21 正式版（内核 1.13.34，versionCode 132）

> 2026-11-26 3.0.21 正式版：3.0.20 壳层全局化修复增量。配置详情新增「恢复默认配置」，确认后恢复出厂解析/路由/拦截/MITM 参数并清空节点、策略组、订阅，模块与全局规则不受影响；规则集行补充规则数、已是最新、最近更新时间、失败旧缓存与来源方案，`RuleSource` 新增 `notModified`，HTTP 304 不再误报异常；本地规则命中与 issues 归因统一显示「本地规则」；迁移时其他方案独有拦截域名保留为停用规则并标来源，不再直接全局启用；`migration_backup/` 增备规则缓存原件（`rule_cache/`），并修正备份目录未创建导致静默失败。保留 3.0.19 的 `#F2F2F7` 底色与去重复入口、3.0.20 的全局规则/统一应用架构。

> 验收：Rust 374/374、Kotlin 254/254、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.20 正式版（内核 1.13.34，versionCode 131）

> 2026-11-26 3.0.20 正式版：壳层规则/模块全局化重构。配置只保留 DNS 上游/备用/回退/按域名 DNS/IPv6 等解析参数与 Hosts、代理分组、高级设置；规则编辑、规则源与重写入口迁入模块；HTTPS 解密总开关、应用范围与证书归设置页（设备级）。新增全局 `global_rules.json`：模块启停与顺序全局共享，本地规则/拦截域名/重写脚本与独立规则集统一管理，切换 DNS 配置不再影响拦截、分流与 HTTPS 改写；本地规则条目删光后隐藏，置顶只影响显示不改变匹配顺序。旧配置迁移幂等，备份 `migration_backup/`，其他方案独有项停用保留并标来源。统一 `ApplyCoordinator` 接管配置切换、模块启停/排序/同步，服务确认前显示“应用中”，失败恢复上一份可用壳快照；诊断新增“内核实际状态”，显示实际生效 DNS、模块/规则数与最近应用结果。保留 3.0.19 的 `#F2F2F7` 底色、去重复图标/入口、配置文件详情内编辑/复制/删除、模块行无障碍排序与 MITM 日志入口收敛，以及 3.0.18 的 Fake-IP 排除名单、3.0.17 的 IPv6 全链路、3.0.16 的 `[DNS]` 策略与 `hijack-dns`、3.0.15 的 AND/OR/NOT 与 SCRIPT 规则、3.0.14 的 GlassDock/界面整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Rust 374/374（清除累积包内三处重复 `#[test]` 后）、Kotlin 253/253、lint 0 error / 0 warning / 0 information、编译告警 0；双 ABI `.so` 均含 `nanmen_core-1.13.34` 标记；APK v3 签名通过。

# 南门DNS 3.0.19 正式版（内核 1.13.34，versionCode 130）

> 2026-11-26 3.0.19 正式版：底色与重复功能精简。全局背景由 `#F3F6F9` 调整为 `#F2F2F7`；`SettingsRow` 移除装饰性图标参数，设置、配置、数据、MITM 与模块页统一为纯文字行；首页“当前配置”快捷入口与独立“没有可用节点”卡片合并进“节点与订阅”行；配置页移除配置文件信息弹窗及其重复的复制/删除入口，保留配置详情内的编辑、复制与删除；模块页移除详情内的单独更新与上下移按钮，排序改由模块行的无障碍自定义操作完成，同步范围明确为“全部已启用模块”；MITM 页移除重复的“导出安装日志”入口，安装日志统一从“数据 → 日志与诊断”导出；证书指纹仍支持轻点整行复制。保留 3.0.18 的 Fake-IP 排除名单、3.0.17 的 IPv6 全链路、3.0.16 的 `[DNS]` 策略与 `hijack-dns`、3.0.15 的 AND/OR/NOT 与 SCRIPT 规则、3.0.14 的 GlassDock/界面整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Kotlin 247/247、lint 0 error / 0 warning / 0 information、编译告警 0；内核保持 `nanmen_core-1.13.34`；APK v3 签名通过。

# 南门DNS 3.0.18 正式版（内核 1.13.34，versionCode 129）

> 2026-11-26 3.0.18 正式版：Fake-IP 排除名单增量。内核升级为 `nanmen_core 1.13.34`：`[General] always-real-ip` / `fake-ip-filter` 全链路生效，配置导入、模块 `[General]` 与设置页“Fake-IP 排除名单”编辑器下发内核 `fake_ip_filter`；当前配置优先，模块只补未占用条目。排除语义对齐 Loon：裸域为后缀（含自身与子域），`*`/`?` 走 glob，mihomo `+.` 前缀归一为后缀；预计算 `.后缀` 避免热路径分配。内核基线排除表（lan/local/msftncsi/captive portal/NTP/STUN 等）保留。保留 3.0.17 的 IPv6 全链路、3.0.16 的 `[DNS]` 按域名策略与 `hijack-dns`、3.0.15 的 AND/OR/NOT 与 SCRIPT 规则、3.0.14 的 GlassDock/界面整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Rust 374/374（清除累积包内三处重复 `#[test]` 后）、Kotlin 247/247、lint 0 error / 0 warning / 0 information、编译告警 0；双 ABI `.so` 均含 `nanmen_core-1.13.34` 标记；APK v3 签名通过。

# 南门DNS 3.0.17 正式版（内核 1.13.33，versionCode 128）

> 2026-11-26 3.0.17 正式版：IPv6 全链路增量。内核升级为 `nanmen_core 1.13.33`：新增 `ipv6` 总开关（默认开启），关闭时壳层不创建 v6 TUN 地址/路由，v6 流量留在物理网络，内核等效关闭 AAAA（Fake-IP v6 不再分配）；新增 `prefer-ipv6`（默认关闭，v4 优先），开启后直连候选 v6 优先、同族保持原序。配置导入 `[General] ipv6/prefer-ipv6`、模块 `[General]` 效果与设置页“IPv6”“IPv6 优先”开关三路接入，本地显式值优先。既有 v6 能力保留：TUN `fd00:1::1/64` 与 `::/0`、v6 包解析、`IP-CIDR6`、Fake-IP v6 池、出站/UDP/SOCKS v6 与 `[v6]:port` 上游；GEOIP 仍仅 CN v4。保留 3.0.16 的 `[DNS]` 按域名策略与 `hijack-dns`、3.0.15 的 AND/OR/NOT 与 SCRIPT 规则、3.0.14 的 GlassDock/界面整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Rust 373/373（清除累积包内两处重复 `#[test]` 后）、Kotlin 243/243、lint 0 error / 0 warning / 0 information、编译告警 0；双 ABI `.so` 均含 `nanmen_core-1.13.33` 标记；APK v3 签名通过。

# 南门DNS 3.0.16 正式版（内核 1.13.32，versionCode 127）

> 2026-11-26 3.0.16 正式版：DNS 策略增量。内核升级为 `nanmen_core 1.13.32`：新增 Surge/Loon `[DNS]` 按域名策略，pattern 采用后缀语义（裸域与 `*.` 均含子域），最长后缀命中者替换本次查询主上游并按列表顺序重试；Host server 优先级更高，策略未命中时不静默回退全局 fallback。`hijack-dns` 变为真实开关：默认开启，TUN 内全部 `:53`（UDP+TCP）接管本地解析；`false/off/no/0` 时 `:53` 走正常路由规则。壳层 `[General] hijack-dns`、模块 `[General]`、远端配置与设置页开关四路接入，本地显式值优先；配置导入/模块/远端 `[DNS]` 解析、设置页“按域名 DNS 策略”多行编辑器与“劫持 DNS”开关同步落地。保留 3.0.15 的 AND/OR/NOT 与 SCRIPT 规则、3.0.14 的 GlassDock/界面整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Rust 372/372（清除累积包内两处重复 `#[test]` 后）、Kotlin 240/240、lint 0 error / 0 warning / 0 information、编译告警 0；双 ABI `.so` 均含 `nanmen_core-1.13.32` 标记；APK v3 签名通过。

# 南门DNS 3.0.15 正式版（内核 1.13.31，versionCode 126）

> 2026-11-26 3.0.15 正式版：规则逻辑增量。内核升级为 `nanmen_core 1.13.31`：新增 AND/OR/NOT 逻辑规则（`((KIND,值),...)` 表达式、子项可嵌套、深度不超过 8、NOT 恰好一个子项）与 SCRIPT 规则（引用 `mitm.scripts` 脚本，脚本内 `function match(ctx)` 返回布尔，ctx 含 domain/ip/port/protocol/uid；线程本地 QuickJS、100ms 中断与 8MB 内存上限，脚本缺失或异常不命中）；逻辑/SCRIPT 规则参与 extended-matching 与预匹配，UID 统计递归计入逻辑子项。壳层 Clash/Surge/模块三条解析链与规则编辑器支持四类新规则（表达式校验、多行输入与类型标签）；重写响应 302/307、mock-response-body、reject-dict/reject-array 全链路可用并补 307/reject-array/reject-dict 回归测试。保留 3.0.14 的 GlassDock 液态动效、全局界面/入口整合、DNS 取消公共兜底与模块同步 304 修复。

> 验收：Rust 371/371（清理重复 `#[test]` 后）、Kotlin 236/236、lint 0 error / 0 warning / 0 information、编译告警 0；双 ABI `.so` 均含 `nanmen_core-1.13.31` 标记；APK v3 签名通过。

# 南门DNS 3.0.14 正式版（内核 1.13.30，versionCode 125）

> 2026-11-25 3.0.14 正式版：GlassDock 液态玻璃动效升级。胶囊切换改为阻尼比 `0.74`、刚度 `420` 的弹簧；横向最多拉伸约 40%、纵向轻微压扁；520ms 液态过渡在起点/终点生成折射圆球并与主胶囊融合；使用 `pageLayer` 对 Dock 后方内容做局部放大采样，移动时叠加很轻的蓝/红边缘色散；连续点击会取消旧过渡并从当前位置续接。同时按“界面精修和入口整合 → 全局界面重整”的顺序覆盖：数据主栏改为 DNS/流量分区入口与 MITM、诊断入口，数据详情按 `DataSection` 分别进入 DNS 与流量页；诊断页收敛为运行日志与诊断总览，设置高级页移除重复日志/诊断入口；全局采用 `#F3F6F9` 背景、白色卡片、44dp 圆形返回键、32sp 页标题与紧凑快捷入口布局。DNS 取消公共兜底、模块同步 304 修复与全部消警结果继续保留。

> 验收：Rust 366/366、Kotlin 233/233、lint 0 error / 0 warning / 0 information；双 ABI `.so` 均含 `nanmen_core-1.13.30` 标记；APK v3 签名通过。

# 南门DNS 3.0.13 正式版（内核 1.13.30，versionCode 124）

> 2026-11-25 3.0.13 正式版：在 3.0.12 基础上全量覆盖 UI 重构增量，应用版本提升为 `3.0.13` / `versionCode 124`，内核升级为 `nanmen_core 1.13.30`，取消自动公共 DNS 兜底：默认备用 DNS 为空，无主上游时仍可使用 Host 映射。底部 Dock 从“首页/模块/设置”改为“首页/配置/数据/设置”，模块库收进配置页并支持返回；数据主栏改为 DNS 与拦截、流量与连接、MITM 统计三卡，趋势/实时连接等下沉到新的“数据详情”二级页；设置页重排为 MITM 证书、外观/自动连接、备份与恢复/高级设置，运行数据与诊断移入高级设置；首页改为品牌双色标题、运行大卡与更紧凑的速率/节点布局。视觉令牌同步调整：操作蓝改为 `#0057D9`、品牌橙 `#C54F00`、纯白背景/卡片、浅描边分组、运行卡 32dp、数据卡 28dp；按反馈移除数据页重复的“自动删除日志”入口（仅保留诊断页）与设置页“重新查看引导”入口；模块同步修复 HTTP 304 被误判为重定向、以及无本地缓存却发送条件请求的问题；保留大圆角模块详情、基础配置面板与全部消警修复。









> 验收：Rust 366/366、Kotlin 233/233、lint 0 error / 0 warning / 0 information；双 ABI `.so` 均含 `nanmen_core-1.13.30` 标记；APK v3 签名通过。

# 南门DNS 2.9.2（G2 出口）

> 内核 crate / JNI：`nanmen_core` / `libnanmen_core.so`；许可证：**GPL-3.0-only**（见 `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md`）。

> 2026-11-23 G2 出口（测试版本名 2.9.2，内核 1.13.24，versionCode 107）：S1–S6 全部落地，**不开放 3.0 UI**。versionCode 107 用于区分 G1 的 106，避免覆盖安装歧义。
> - S1 组模型：`groupSelections` 改为 Profile 字段，`ConfigFile` 升 v4；`GroupValidator` 校验重复组、缺成员、自引用/环、过期选择，并输出 `profile\0group` 旧→新映射；切换/导入前拦截硬错误。
> - S2 迁移：`ProfileMigration` 逐份 dry-run、备份、原子写入与回滚；备份目录 `files/configs/profile-migration-backup/`，清单 `.profile-migration-v4.json`；迁移有改动时重载 active `.conf`。
> - S3 模块库/排序：`ModuleSource.order`，`orderedModules()` 按显式顺序重建；`ModuleOrder.move/setEnabled/mergeSync` 保证拖拽不改 id、同步不覆盖 `enabled/order`。
> - S4 结构回归：2.9.1 的 13 条修复全部保留，逐项证据见 `docs/3.0_G2_EXIT.md`。
> - S5 B 档：`supportedRouteTypes` 增 `UID`；jq/data-path、Map Remote、`$notification` 保持接入；脚本 `$environment` 补 `nodeName/nodeType/nodeServer/nodePort`（不含凭据）；GeoIP 仍只声明 CN。
> - S6 C 壳：`ssidTriggerEnabled/ssidTriggerNames/ssidLocationOptIn` 默认关，本地 opt-in 后才读 SSID；Android 13+ 增加 `NEARBY_WIFI_DEVICES`（neverForLocation），因平台仍将当前 SSID 归为 location-sensitive，读取时保留 FINE_LOCATION 并只做本地名单比较，不存、不上报位置；`[General]` 的 skip-proxy/bypass/ssid-trigger/proxy-test-url/test-timeout/force-close-connections 映射到壳层，其余键只审计。
> - 验收：Rust 347/347、Kotlin 209/209、lint 0 error / 38 warning；迁移 dry-run + 回滚演练通过；v2 本地小时桶读入即升级为 v3 UTC，避免改时区二次校正；两套 ABI 16K 对齐，证书与 2.9.1/2.9.2 连续。
> - 定位：G2 是数据层/壳层出口，不是 3.0 正式 UI；3.0 视觉与交互仍未开放。

> 2.9.2 测试版 G1 预演（内核 1.13.23，versionCode 106）：只做 3.0 数据层与最小四态预演，不改 3.0 组结构、不重做视觉。
> - D0 归因：统一 `{ruleId, sourceType, sourceId, sourceName, order}`，覆盖 DNS/Host/Loon/Body/WS/Script/分流；配置缺元数据时兜底到 `config`，未知统一 `unknown|unknown`，不虚增模块分布。
> - D1 per-source：今日/累计命中只在生效首条规则累加；bypass/无规则不计；今日按设备本地自然日清零，累计不清。
> - D2 最近命中：内存 200 条、持久化 50 条；只存域名＋模块＋时间＋动作，不存 path/query/body/headers；默认开、可关可清空，关闭后不再写盘。
> - D3 小时历史：168＋当前桶，**UTC 整点对齐**，显示层按设备时区转换（跨时区旅行桶边界不跳）；原子写、损坏读盘进 error 态并可重建；v3 起写 UTC，旧 v2 本地小时桶读入时按当前 UTC 偏移校正。
> - D4 ShellFacade：loading/empty/error/success 四态；空态优先级按“未启动→引导；已启动窗口 0 且 ring 空→空态；窗口 0 但 ring 有→成功态显示 0、拦截率—、标注本窗口暂无查询”；历史命中不进当前窗口。
> - D5 Script Loon 语义：每阶段首条条件 true 的脚本；`$done()` 放弃请求断开（cron/generic 除外）、`$done({})` 透传、`$done({response…})` 终止响应并禁后续脚本；Rewrite↔Script disable 表落地 h1/h2；模块级 `legacy-chain` 默认关，仅作 2.8 旧模块兜底。
> - 验收：Rust 345/345（含 D1–D3/D5 新增用例）、Kotlin 199/199、lint 0 error / 38 warning / 4 information；两套 ABI 16K 对齐，证书与 2.9.1 连续。
> - 定位：2.9.2 是 **G1 数据层预演**，不是 3.0 壳正式版本；3.0 组/配置重构仍未开工。G1 评审证据见 `docs/2.9.2_PREVIEW_G1.md`。

> 2.9.1 正式版（内核 1.13.22，versionCode 105）：壳层与调度审计修复。
> - 配置异步保存：入队时冻结 active 配置名和配置快照，改完 A 立刻切 B 不会再把 A 写进 B。
> - TUN 参数：热重载比较 `mode + mtu + fullRoute` 完整 `TunnelSpec`，连接中改 MTU 或 DNS-only 全量接管会真正重建 TUN。
> - 备份：导出/恢复 `files/modules/module_*.sgmodule`、`files/scripts/script_*.js`、`files/ruleset_*.txt`，新机恢复本地导入模块不再因为 `local://` 没有远程地址而失效；缺正文模块和规则集/脚本依赖问题回显到恢复结果。
> - Clash 导入：`load-balance` 不再降级成 `select`，保留 `lb_mode`/`strategy`（缺省 round-robin）与 `switch_interval`。
> - 模块同步：下载结束按当前模块对象合并，只写同步字段，保留用户刚改的 `enabled`、`intervalSeconds`、`url`；同 id URL 已变则丢弃旧结果。
> - 订阅刷新：`refreshSubscription()` 返回 `ImportResult`，零节点提示“未解析到可用节点，已保留上次节点”，部分成功显示可用/跳过数量，不再一律说“已刷新”。
> - cron：`CompiledScriptRule` 编译期缓存 `CronSpec`，调度键包含 cron 表达式，改时间后旧时间不再命中；延迟任务执行前回查脚本是否仍存在且 cron/trigger/正文未变；无解表达式 6 小时复查一次，不再每秒扫描 527040 分钟。
> - 验收：Rust 256 lib + 全量集成测试、Kotlin 199/199、lint 0 error / 38 warning；两套 ABI 16K 对齐，V2 证书与 2.9 连续。

> 2.6 = Android 12+ 应用壳（`minSdk 31`）+ 自研 MITM 去广告内核（1.13.0）。在 2.3.7 基础上补齐 M7 备份/恢复、迁移与崩溃报告、实时连接/网络状态、重载失败回滚，并把基础配置 DNS 改为跟随手机底层网络，新增 RULE-SET / DOMAIN-SET / PROTOCOL 规则能力，并修复 h2 空闲连接被误判握手超时；内核版本仍为 1.12.5。
>
> 2.3.8 测试包追加（不改版本号）：按 App 分流（`UID`/`PROCESS-NAME`/`APP` 规则 + Root 读 socket 表，见 `docs/APP_ISOLATION.md`）；DNS-only 默认全量接管（硬编码 DNS 与 DoT 853 进 TUN，可在配置页关闭）；上游应答的 CNAME 链检测（拦截 CNAME 伪装）；分流 `REJECT` 域名规则并入 DNS 过滤（DNS-only 下也真正拦截）；新增「纯过滤」模式（全量 TUN、不需要节点、代理类动作自动降级直连，可做连接层 REJECT / 853 拦截 / MITM，`AutoConnect` 也允许无节点自动连接）；MITM 支持按 App 生效（全部 / 仅选中 / 跳过选中，TCP 443 用 socket 表定位 UID，银行与证书固定应用可精确排除）；Loon 旧版 `url - action` 写法（社区模块最常见的 `- reject-dict`）不再被当成不支持而丢弃。
>
> 2.3.8 测试包再追加（不改版本号）：逐连接快照表与「实时连接」列表（内核 `conns.rs` 记录 UID/域名/IP/端口/动作/命中规则/MITM 标记/存活时长，JNI `nativeConnections(since)` 增量下发，壳层每秒轮询、按内核活跃总数自动淘汰已关闭条目）；Surge `.sgmodule` 的 `[URL Rewrite]` 补齐 `302`/`307`、3 段 `header`（URL 替换）与 `mock`/`mock-request-body`/`mock-response-body`（翻译成等价 Loon 规则执行，不再计为不支持）；修正 Loon 旧语法 `^url https://new 302|header`（动作在末位）被整行丢弃的问题。内核 1.12.8。
>
> 2.6 正式版 = 合并两条迭代线。数据面（来自 2.3.9~2.3.12，内核 1.12.9）：TUN 收发改缓冲池 + 批量写 + 背压诊断（`tunTxDrop`/`tunPendingDrop`/`tunPendingPeak`/`tunTxBackpressure`/`tunWriteWouldBlock`/`tunWriteError`）；ICMP Echo 本地回显；直连拨号熔断（按目标冷却、连续失败自愈、`dialBreakerRejected`）与「保持真实失败时序」的抑制策略；并发上限改为淘汰最久空闲（`tcpLimitEvicted`）而非拒绝新连接；空闲兜底回收（`tcpIdleReaped`）；HTTPS/HTTP 连通性探测本地代答；切网滞回（5s 确认窗口）与重建失败自动重试；节点级 `udp:false` 与 SOCKS5/Trojan/VLESS UDP。过滤与分流（来自 2.3.8 测试包，内核 1.13.0）：按 App 分流（`uidmap` + Root 读 socket 表）、按 App MITM、CNAME 伪装拦截、DNS-only 全量接管、纯过滤无节点模式、Surge `[URL Rewrite]` 的 302/307/header/mock 映射、Loon `url target action` 旧语法、逐连接快照与「实时连接」列表。

> 2.6.1 正式版（只调数据面档位与 TCP 小包参数，内核 1.13.1）：下行三档成对抬到 512 —— `MAX_TX_QUEUE`（smoltcp tx 暂存包）512、`MAX_PENDING_OUT`（待写 TUN 队列，512×2048B≈1MB）512、`MAX_TX_WRITE_BURST`（每轮写入，≈1MB/轮）512；读侧 `MAX_RX_BURST` 64→512。并把读 TUN 从「依赖 select 的 readable 分支被选中」改为每轮固定执行的非阻塞步骤（`readable` 只负责唤醒并清就绪位），避免边沿触发或漏唤醒把 RX 停住——RX 一停 ACK 回填就慢，下行窗口会跟着被压。`SNI_WAIT_MS` 保持 60ms 不动。同时关闭 TCP Nagle（`set_nagle_enabled(false)`）、延迟 ACK 从 smoltcp 默认 10ms 压到 5ms，减少小包合并与确认等待叠加出来的 RTT 级停顿。>

> 2.6.2 正式版（内核 1.13.2）：把「单流慢」的主因补上——`TCP_SOCKET_BUFFER` 128K→512K（窗口缩放 shift=1→3，单流上限从 128K/RTT 抬到 512K/RTT），并配内存水位守卫：512K 档只给前 128 个 TCP socket，超出降级到 128K 档，1024 条连接最坏 ≈352MB（裸提会到 1GB）；判别仪表新增 `tcpRecvFull`（本地接收缓冲打成满/窗口 0）、`tcpSendStalled`（对端零窗口导致发送停滞，附一次性告警日志）、每连接累计字节（`up`/`down`，壳层差分算速率并在「实时连接」显示）、`tcpBufferDenied`；QUIC 假活回落开关落到配置项 `quicFallback`（默认开，443/UDP 2.5s 无回包判黑洞，10 分钟内对同一目标丢弃 QUIC）；源码 zip 不再夹带构建机 `local.properties`。> 版本：2.6（versionCode 90）；内核 1.13.0。

> 2.6.3 正式版（内核 1.13.3，只修 2.6.2 的口径问题，无新增功能面）：大档名额改「并发」口径（`TCP_SOCKETS` 随 socket 关闭立刻归还，新连接可补位，不再被开机早期的推送/IM 长连接长期占满），新增 `bigTierInUse` 诊断；判别仪表从「次数」改为「条件成立期间累计毫秒」（`tcpRecvFull` = 接收缓冲满且 relay 仍有余量积压，`tcpSendStalled` = 待发非空但对端零窗口，超 3s 打一条告警），每连接速率改由内核 10s 采样写进快照（`upBps`/`downBps`）并打 top-5 日志；QUIC 黑洞判定改为按 (目的 IP, 端口)、仅在有上行活动时计时（纯空闲不判死）、收到该会话任何下行包即清除，并新增 `quicBlackholed` 计数与切网清空（壳层 `nativeClearQuicBlackhole`）。

> 2.6.4 正式版：规则集载体兼容与 CSV 拆分修复。`RuleSetExpander` 不再只认 Surge 文本，新增 Clash `payload:` YAML 与 sing-box source JSON 解析（`domain`/`domain_suffix`/`domain_keyword`/`domain_regex`），含 `ip_cidr`、端口等非域名条件的规则整条跳过（AND 语义，不误杀）；二进制 `.srs` 明确提示端上不解析；空内容、未缓存、整集一条都没展开都会写进 `modules_mitm.json` 的 `ruleSetIssues`，模块页可见，不再静默失效。`parseRuleLine` 改走统一的 `RuleLineParser`：按策略位置切分，`DOMAIN-REGEX,^ads{1,3}\.x\.com$` 的 `{m,n}` 不再被逗号截断，`IP-CIDR,x,DIRECT,no-resolve` 的尾随选项也不会顶掉动作；规则集行允许省略策略，由集合策略覆盖。内核保持 1.13.4，未改动数据面。
> 2.6.3 热修（内核 1.13.4，版本号不动）：修掉 `TCP_SOCKETS` 在「正常关闭（FIN 走完 state==Closed）」路径上的漏减——该路径原先用裸 `sockets.remove`，没归还大档计数，导致计数单调上涨、`next_tcp_buffer_bytes` 对之后所有新监听器永久返回 128K，把 512K 修复整条废掉；改为统一走 `release_tcp_socket`。`tcpBufferDenied` 接线：水位降级分支真正计数。速率 top-5 日志加 `512K`/`128K` 档位标签，便于下一份诊断直接闭环。`bigTierInUse` 刷新移出 QUIC 开关分支，关掉 QUIC 回落时仪表不再冻结。

> 2.7 正式版（内核 1.13.13）：这一版把数据面从「调参数」推到「换基线 + 加能力」。
> - 内核依赖 smoltcp 0.11 → 0.14，TCP 栈行为与 0.14 对齐后再叠加本项目的档位/守卫。
> - TUN 巨帧 MTU 9000（壳 `setMtu` 与内核 `iface` 取同一配置值，`establish` 失败回退 1500 并写回配置）；队列不再按包数写死，而是按 1MB 字节预算随 MTU 换算（1500 档仍 512 包，9000 档约 116 包，排队字节量与背压口径不漂移）；单包上限抬到 9216。
> - 上游 per-socket `TCP_CONGESTION=bbr`（`tcpBbrOk`/`tcpBbrFail` 计数，内核不支持时静默回退 cubic）；同时采样 SO_RCVBUF/SO_SNDBUF 自动调窗真实值（`upstreamRcvbufMax`/`upstreamSndbufMax`），不锁死缓冲以免关掉自动调窗。
> - 金融连接保护（默认开，设置页可关）：银行/证券/云闪付等独立 App 整包不 MITM；微信/支付宝/QQ 按域名硬排除（`finance.rs` 内置 tenpay/wechatpay/alipay 支付与账号域名）+ 域名分词金融关键字启发，只豁免混合 App 的关键字启发，硬排除优先；命中计入 `mitmFinanceSkipped`。
> - QUIC Initial 解析（`quic.rs`）：从 Initial 包取 SNI，补上「DNS 映射缺失时 QUIC 无域名可判」的空档。
> - 脚本 `$argument` 按声明类型注入（string/number/boolean），Rewrite/Script 条件与动作里的 `${参数}` 按默认值先展开；参数类型随模块一起下发内核。
> - MITM 诊断补齐：`mitmReqs`/`mitmNoRule`/`mitmH2Failed`/`mitmTlsAborted`/`mitmCanceled`/`mitmBypassed` 与临时放行域名快照 `mitmBypassHosts`；DNS 侧新增 `dnsAnySplit`（ANY 拆 A+AAAA 本地合并）与 `dnsUpstreamFail`；主循环新增 `loopRoundMsLast`/`loopRoundMsMax` 与 `tunPoolMiss`；诊断页展示实际 MTU、上游 socket 缓冲峰值与 BBR 生效/回退条数。
> - 保留 2.6.3 的正常关闭计数漏减热修与 2.6.4 的规则集/CSV 解析修复。版本 2.7 / versionCode 95。

> 2.8 正式版（内核 1.13.19，versionCode 102）：MITM 证书与运行时观测补强，并调整自愿打赏入口。
> - 系统 CA 支持一键安装/更新：检测 Magisk/KernelSU/APatch 后写入 `/data/adb/modules/namu_mitm_ca`，证书先落到常驻 `cacerts_staging`，再整目录 bind 到 Conscrypt APEX/legacy 证书库；bind 前 `cmp` 幂等，随后 `nsenter` 注入 init 与 zygote/zygote64 命名空间（PID 去重）。无 Root 时只导出带指纹前缀的模块 zip，不写半吊子模块。
> - 新增「移除系统 CA」：只按 `/proc/mounts` 里 `source == 我们 staging` 精确 umount，逐层校验到无残留，再删模块/日志/状态；APEX 自身和其他模块的挂载一律不碰。
> - CA 状态改为临时文件 + rename 原子写，结尾带 `done=1`；UI 轮询完成标记后回显。模块只含证书段，私钥不出 App 私有目录。
> - 证书模块冲突检测：复用 Root 通道读 init/zygote 挂载栈，最上层不是我们时提示「重新注入」；无 Root 退化为 DER 不一致提示。
> - MITM 大响应提前直通：非文本 Content-Type 且没有二进制脚本，或 `Content-Length > 2 MiB`，在响应头改写后直接流式透传；chunked 超限回退前先 flush 已缓冲前缀，不丢字节。新增 `mitmBodyBypassed`。
> - MITM host 维度观测：按 host 记录 conns/failed/canceled/noRule/rewritten，256 条近似 LRU；stats 输出失败 Top10 与无规则 Top10，UI 支持复制域名与一键加入 skip（只影响新连接）。数据只在本机内存，不上报。
> - 打赏入口移除微信收款码；支付宝改为个人收款码深链 `alipayqr://platformapi/startapp?saId=10000007&qrcode=<编码后的收款码链接>`，点一下直接进「向你付款」页，金额由付款人自填；未安装支付宝时回退 https，仍失败则显示收款码图片。
> - 验收：Rust 236/236、Kotlin 178/178、lint 0 error、两套 ABI 16K 对齐。

> 2.9 正式版（内核 1.13.21，versionCode 104）：六项维修与 A1/B2/B1。
> - host 收敛：B站模块只保留实际有 rewrite/script 的 host，补大会员/开屏/满意度调研规则，DNS 规则补 `cm.bilibili.com`；Host 榜单“加入跳过”改为可逆 toggle，`skipHostnames` 移除即恢复，下一次热重载仅影响新连接；榜单无规则率改按请求数（不是连接数）统计。
> - BBR：首条 WAN socket 试设 `TCP_CONGESTION=bbr` 并 getsockopt 复核，缓存支持/不支持；不支持后不再逐连接 setsockopt，`tcpBbrFail` 只保留探测失败/真实异常，手动总开关仍可强制关。
> - 观测：缓冲池未命中拆 `tunPoolMissRx`/`tunPoolMissTx`；熔断日志改为“冷却中，本机按拨号失败时序收尾（未发 SYN）”；Private DNS `mode=off` 不再展示残留 specifier。
> - A1：备份恢复成功后调用 `MitmManager.export` 复用/生成 CA，再用 `RootCaManager.inspect` 核对；同机同证书不提示，只有指纹变化或系统库/模块都没有匹配证书时才一键安装。
> - B2：叶子证书按 host single-flight，并发首连只签一次；rcgen 放阻塞线程池，不压 async worker；等待有界（128）、4s 超时/打满回退直签，新增 `mitmLeafCacheHit/Miss`、等待/超时/打满/实际签发指标。
> - B1：outbound tcp/tls 拨号与握手指标；MITM 上游池默认关闭，开启后 h1 独占租约、h2 按对端 `SETTINGS_MAX_CONCURRENT_STREAMS` 限流，池键含 host/port/scheme/ALPN/SNI/insecure + target/action；h2 仅在 header 未发出时重试，不盲重试已上传正文。
> - 测试：Rust 252/252 lib + 全量集成、Kotlin 181/181、lint 0 error；两 ABI 16K 对齐。

> 2.8.1 正式版（内核 1.13.20，versionCode 103）：补齐模块改写与脚本运行时的剩余缺口。
> - jq 不再限定 mini 子集：新增自有 lexer/parser/evaluator，覆盖 `.a.b`/`.[]`、管道与逗号、数组/对象构造、`map`/`select`/`del`、比较与算术、`if`、`//`、赋值、`to_entries`/`from_entries`/`with_entries`、`sort`/`sort_by`/`unique`/`unique_by`、字符串函数与 `@base64/@json/@uri/@csv`；`json-jq`/`-jq` 导入不再拒绝。
> - Map Local 除 `data=` 内联外，支持 `data-path=`/`file=`，运行时相对 App 私有目录读取，文件缺失回退 404；Map Remote 翻译为 URL 前缀改写，跨域后按新 host 重建目标并保留路径/查询串。
> - Script v2 条件支持 method、status、request/response header、request/response body 与运行期 Argument 比较；请求正文条件自动触发正文缓冲。Argument 导入即按声明类型注入 `$argument`，运行期修改不重编译脚本。
> - JS 新增 `$environment`（App/系统/设备/语言/时区/版本）与 `$utils`（字节长度、Base64、MD5/SHA1/SHA256/HMAC、URL escape/unescape、geoLookup/getNetworkInfo 占位对象）；`require` 仅开放 crypto/base64/util 内置纯函数模块，不开放文件系统/网络/进程。`$notification.post` 写入 JSONL 队列，由 VPN 前台服务轮询转成系统通知（Android 13+ 检查通知权限）。
> - `[MITM]` 支持 `skip` 列表并合并进内核 `skip_hostnames`，其余细项保留审计；`[General]` 识别 skip-proxy/bypass/dns-server 等常用键，可执行项由壳层接入，TUN 路由项保留原文不虚假承诺。
> - 验收：Rust 248/248 lib + 全量集成测试、Kotlin 179/179、lint 0 error、两套 ABI 16K 对齐。

> 2.7.1 测试版（内核 1.13.13，versionCode 96）：Surge `[Header Rewrite]` 在请求侧 `set_header` 之后，同步把同一条规则追加到 `plan.response_headers`，h1/h2 的 terminal 与上游响应两条路都执行（保持双向兼容，避免只改响应头导致现有模块的请求头改写失效）。Kotlin 新增 `[Map Local]`：`data=` 内联正文翻译成 `mock-response-body`，`status-code=`/`header=` 一并透传，`data-path=`/`file=` 与 `[Map Remote]` 显式报不支持。Script v2 条件不再只限单条 `${url}`：Kotlin 原样透传条件表达式，内核复用 `LoonCond` 条件树，`pattern` 退化为 URL 预筛，实际执行前用 `ScriptMessage.headers` 精确求值；不认的条件继续显式报错。

## 壳设计文档

- Android 12+ 应用壳设计：`docs/UI_SHELL_ANDROID12.md`

## Loon / 小火箭兼容性基线（第 1 步）

- 兼容矩阵：`docs/LOON_COMPAT_BASELINE.md`（节点协议、配置/插件、规则、重写、Script API、MITM）
- M0 基线报告：`docs/M0_BASELINE_REPORT.md`（环境、目标版本、清洁构建、阻塞项）
- M1 修复报告：`docs/M1_SILENT_DROP_REPORT.md`（逐项诊断、AdBlock、REGEX/PORT、HTTPS TLS、模块预览）
- M2 统一配置报告：`docs/M2_UNIFIED_CONFIG_REPORT.md`（版本化模型、来源解析、迁移备份、回滚恢复）
- M3 策略组报告：`docs/M3_STRATEGY_GROUP_REPORT.md`（select/url-test/fallback、组嵌套、TCP/UDP 分离、热更新）
- M4 配置/规则/协议报告：`docs/M4_CONFIG_RULES_PROTOCOL_REPORT.md`（Loon/小火箭导入、Clash 组、规则源缓存、规则扩展）
- M4 协议能力矩阵：`docs/M4_PROTOCOL_CAPABILITY_MATRIX.md`（已实现组合、VMess/Reality/Hysteria2/TUIC 评估与拒绝边界）
- M5 Loon 重写报告：`docs/M5_LOON_REWRITE_REPORT.md`（插件逐段解析、旧/新 [Rewrite]、HTTP/1.1 与 h2、本地导入）
- M6 脚本引擎报告：`docs/M6_SCRIPT_ENGINE_REPORT.md`（QuickJS 选型、ABI/许可证、生命周期、资源限制、MITM 接入）
- M6 脚本 API 矩阵：`docs/M6_SCRIPT_API_MATRIX.md`（`$request/$response/$done`、`$httpClient`、`$persistentStore`、Loon/小火箭差异）
- M7 发布验证报告：`docs/M7_RELEASE_VALIDATION_REPORT.md`（备份恢复、迁移/崩溃报告、重载回滚、实时连接、证书/隐私/限制）
- DNS 默认说明：`docs/DNS_SYSTEM_DEFAULT.md`（基础配置跟随手机 DNS、旧默认迁移、fail-closed）
- 规则集说明：`docs/RULESET_PROTOCOL.md`（RULE-SET / DOMAIN-SET 缓存展开、PROTOCOL、未实现边界）
- h2 超时修复：`docs/H2_IDLE_TIMEOUT.md`（客户端 preface 60s、空闲连接安静回收）
- M5 重写能力矩阵：`docs/M5_REWRITE_CAPABILITY_MATRIX.md`（逐动作支持/不支持边界）
- 固定样本：`compat/fixtures/` 48 个，机器可读预期：`compat/expected/cases.json` 52 条
- 机读矩阵：`compat/matrix.json` 99 行；逐 case 覆盖：`compat/expected/coverage.json` 52 条
- 回归基线：`core/tests/compat_fixtures.rs` 13 项、`core/tests/compat_rules.rs` 1 项、`app/src/test/java/com/namu/dns/CompatFixtureTest.kt` 9 项
- 2.6 基线：Rust 174 lib + 集成套件全通过、Kotlin 全通过、`verifyKernel` 通过；APK/源码 hash 见构建产物与 `SHA256SUMS.txt`
- 规则集/PROTOCOL：`RULE-SET` / `DOMAIN-SET` 导入时缓存并展开，`PROTOCOL,TCP|UDP` 由内核按连接类型匹配；纯规则集模块可导入；详见 `docs/RULESET_PROTOCOL.md`
- 状态：**IMPLEMENTED_WITH_BLOCKERS**；M6 代码/单测通过，脚本端到端仍未验收（无真机、无 iOS/Loon/Shadowrocket 对照设备、无真实授权脚本全集）
- 结论：模块可解析 Loon `.plugin` 的 `[Argument]/[General]/[Rule]/[Rewrite]/[Host]/[Script]/[MITM]`，执行常用 `[Rewrite]` 与结构化 `[Script]`；参数替换、Host 映射、General 全局项仍只记录并展示功能缺口；应用/UID 规则、VMess/Reality/Hysteria2/TUIC 仍明确拒绝

## M6：脚本运行时与 API

- 选型 QuickJS（`rquickjs` 0.12.2，MIT），Rust 内核直接编译/链接；Android arm64-v8a / armeabi-v7a 两套绑定已入库，`.so` 符号与体积验证通过。
- 4 个专用脚本线程，每线程独立 QuickJS Runtime；内存 32 MiB/线程、栈 512 KiB、默认超时 5 s（上限 10 s）；`$done` 首次生效、多次只计数；死循环/超时会被中断，不拖垮隧道。
- 沙箱默认无宿主 fs/net/process API，`eval`/`Function` 全局禁用，能力只经白名单函数注入；完成/失败/超时/跳过计数写入脚本诊断日志。
- 已实现 `$request`、`$response`、`$done`、`$httpClient`（get/post/put/delete/head/options/patch）、`$persistentStore`、`$argument`、`$notification`、`console.log`、`setTimeout/setInterval`。
- `binary-body-mode=true`：`$request/$response.body` 以 Uint8Array 暴露，支持自写 gRPC 帧脚本按原始字节解析和 `$done({body})` 回写；`binary_frame` 验收已纳入 Rust 测试。
- `$httpClient` 改为异步任务队列 + 独立 Tokio runtime：支持 `timeout`/`timeoutMs`（50 ms–10 s）、headers 对象/数组、回调在脚本求值后由完成队列驱动；不再在回调里同步阻塞网络 I/O。
- 三项 MITM 热路径优化：叶子证书缓存满 128 条只 FIFO 淘汰最老一条、HostMatcher 后缀匹配不再 `format!` 分配、HTTP/1 头部扫描从上次末尾增量继续。
- 已驱动 QuickJS 微任务队列：`async/await`、Promise 链、Promise rejection 捕获、`$httpClient` 回调后的续体都能继续执行并调用 `$done`；新增 5 条公开 API 验收测试（请求改写、异步网络、持久化、2 MiB 大正文、请求短路）。
- 请求脚本可改方法/URL/头/正文，`$done({response})` 可短路生成本地响应；响应脚本可改状态/头/正文；HTTP/1.1 与 h2 都接入，声明 `binary-body-mode` 的 gRPC 响应可进入脚本。
- 安全边界：默认拒绝 localhost/私网/环回（含重定向），单次脚本最多 32 次 HTTP、响应 1 MiB；`$httpClient` 默认 4 s、最大 10 s；持久化 1 MiB/256 键；脚本并发 4，拿不到许可直接跳过。
- Kotlin 链路：`[Script]` 结构化解析（phase/pattern/script-path/requires-body/max-size/timeout/tag/argument/enable/binary-body-mode），导入/同步时下载并缓存脚本。
- 导入预览用橙色警示展示脚本数量与 remote `script-path` 来源；不提供模块级脚本开关或额外来源确认。
- 解析器修复：Surge `%APPEND%` MITM 前缀、中段通配主机（`m*.maps.example.com`）、`URL-REGEX ..., REJECT` 转为 MITM 重写；17 个自写合成模块样本已纳入回归；真实模块库仍通过 URL 导入，不随源码仓库分发。
- 差异表与未验收项见 `docs/M6_SCRIPT_API_MATRIX.md`；不承诺 Loon/Surge/Shadowrocket 全生态兼容。

## M5：Loon 插件解析与重写

- 模块页与配置页都新增「从本地文件导入」：本地读取、预览、确认后落盘；本地模块标记 `local://文件名`，不会被远端同步误拉取。
- `ModuleParser` 逐段输出行数/可用行数/状态；`[Rule]` 执行，`[MITM]/[URL Rewrite]/[Header Rewrite]/[Rewrite]` 存储，`[Argument]/[General]/[Host]` 部分记录；`[Script]` 的运行时支持已由 M6 接入，旧式 `script(...)` 动作或缺少 `script-path` 的行仍明确报缺口。
- 新增 `core/src/mitm/loon.rs`：支持 Loon 旧版空格语法和新版 `request/response if ... then ...`；URL 替换、302/307、reject、请求/响应头、请求/响应体正则、JSON 增改删、inline mock。
- HTTP/1.1 与 HTTP/2 都接入 Loon 请求计划：2 MiB 正文预算、超限/压缩回退、`Expect: 100-continue`、跨域改写、响应头组帧补回；`reject` HTTP/1.1 断开、h2 RST_STREAM。
- 明确不支持：`jq`、`data-path` 文件 mock、`script(...)`、`&&`/`||` 等复杂条件；不把 Surge `[URL Rewrite]` 的支持推导成 Loon `[Rewrite]`。
- 版本：2.2.1（versionCode 73），内核 1.11.6；Rust 148/148、Kotlin 96/96、Lint 0 error/38 warning。

## M4：配置、规则集和协议

- Loon/小火箭 `.conf` 从预览改为导入：内联节点、`select/url-test/fallback` 组、常用规则、DNS；未知段落保留，应用/UID 规则拒绝。
- Clash 规则目标保留策略组名，组名优先于内置 `PROXY`；`proxy-groups` 导入为设备策略组；`proxies` 节点仍走订阅。
- 远程规则源支持 `ETag`/`Last-Modified` 条件请求，304 复用缓存；失败保留旧文件和 `.bak`，UI 标记“失败·用旧缓存”。
- 规则引擎新增 `DOMAIN-WILDCARD`、`GEOIP(CN)`；`PROCESS-NAME`/`UID` 等无可靠数据源的规则明确拒绝，不静默丢弃。
- 协议新增本地受控服务端验收：Trojan/VLESS/SOCKS5 建立、双向、失败、重连；SOCKS5 / Trojan / VLESS UDP 单独验证（含节点级 udp:false）；未实现的 VMess/Reality/Hysteria2/TUIC 准确拒绝。
- 版本：2.1（versionCode 71），内核 1.11.5；Rust 139/139、Kotlin 95/95、Lint 0 error/38 warning。

## M3：策略组与规则分流

- `select` / `url-test` / `fallback` 三种组：手动选择持久化、最低延迟选择、按顺序故障切换与恢复阈值
- 组可嵌套；规则和最终策略可直接写组名，`node:` 强制节点；解析链显示“顶层组 → … → 叶子节点”
- 组选择存 `AppConfig.groupSelections`，随 DataStore 持久化，不写入 `.conf`；节点更新导致选择失效时明确报错并禁用该组
- 内核与壳层双校验：空组、重复组名/成员/节点、自引用、嵌套循环（DFS + 保存前 `wouldCreateCycle`）、缺失引用、节点/组同名
- TCP/UDP 分开解析：UDP 只允许 `ss`/`socks5`，TCP 探测结果不写 UDP 健康；规则测试同时展示 TCP/UDP 判定
- 健康检查按组 `test_url` / `interval` / `timeout` / `failure_threshold` / `recovery_threshold` 执行；`select` 不自动切换
- 热更新用 `Ctx.decision` 读写锁保证新连接看到同一代规则/组/节点快照；已有连接继续旧节点
- 配置模型升到 v3；Rust 134/134、Kotlin 94/94、Lint 0 error / 38 warning、清洁构建通过

## M2：统一配置模型与迁移

- `ConfigFile` 增加 `version`（当前 v2）；旧扁平 JSON 与缺 version 的 2.x 文件自动迁移。
- 未知根字段通过 `unknownRoot` / `AppConfig.configUnknown` 原样保留，保存时不覆盖已知字段。
- 新增 `ConfigSourceParser`：原生 JSON、Clash、Loon、小火箭统一识别/诊断/预览；Loon/小火箭只预览不启用。
- Clash 只导入已实现规则/DNS 模式子集，节点仍走订阅导入；错误引用与重复名称按路径定位。
- 迁移前保留 `.legacy.bak`，写 `.tmp` 原子替换并校验；`recover()` 处理残留 tmp、缺失/截断目标；`ConfigFileStore` 保存前保留 `.bak`，配置详情可回退上一版。

## M1：消除静默丢弃与修复基线缺陷

- 订阅解析新增 `diagnostics` / `diagnostic_counts` / `total_lines`：未知 scheme、已知不支持协议、不支持参数、无效条目逐项计数；`raw` 已脱敏。
- 混合有效/未知节点不少算；全部条目被跳过时也返回诊断，不覆盖现有节点。
- AdBlock 支持 `||domain^` 后缀、`|domain|` 精确、`hosts`、裸域名和 `@@` 例外；`$` 条件、元素隐藏、无效语法按原因跳过。
- 模块解析器与手动规则 UI 接入 `DOMAIN-REGEX` / `PORT` / `IP-CIDR6`，非法值在导入前拒绝；规则继续走持久化与 `RuleEngine` 执行。
- HTTPS 代理节点先 TLS 握手再 `CONNECT`，UI 显示为 `HTTPS`；新增本地 TLS 测试代理回归。
- 模块导入预览显示完整支持/部分支持/跳过项；丢失分流目标时必须确认后才能导入。

## 2.0 Android 12+ 应用壳（versionCode 70，历史基线）

- 最低系统改为 Android 12（API 31）；旧壳改动已删除，采用本壳的整页捕获 + Dock 硬件模糊
- 底栏为「首页 · 策略 · 数据 · 设置」四项等宽玻璃 Dock；Dock 背景用 Android 12 RenderEffect 模糊采样底下页面，图标/文字/短线独立绘制
- 页面内容可滚入 Dock 下方；列表末端按实际底栏高度留白（`LocalDockClearance`），不再固定 34dp
- 策略页分「规则｜模块」两段，切页保留导航状态；首页显示真实连接状态、本次查询与拦截数，并保留代理节点入口
- 公共顶栏改为主题底色，Accent 松绿；切页短淡入，无待机循环动画
- 版本名 2.0，versionCode 70；内核仍为 1.11.5

## 1.34.0 gRPC protobuf 字段级改写（versionCode 68）

- h2 的 `application/grpc` 200 响应命中 body 规则时，按 5 字节 gRPC 帧解析 protobuf wire format，递归改写字符串/bytes 字段值
- 不依赖 proto schema，不改变字段号、wire type、字段顺序或帧边界；普通字段、嵌套消息、同一响应多帧都支持
- 压缩帧（flag=1）原样保留；gRPC-Web 不走该路径；解析失败、输出超限或未命中改动时回退原始流式转发
- 改写成功更新 `content-length`，保留 `grpc-encoding`、`content-encoding` 与 trailers；`mitm_rewritten` 照常计数
- 复用全局改写预算，gRPC 按三份正文上限预留，最多 2 条流并发
- 新增 5 项 protobuf 单元测试 + 1 项 h2 gRPC 端到端测试；Rust 测试 106 项通过

## 1.34.0 h2 并发与内存修复（versionCode 67）

- h2 请求上传与上游响应改为并发推进：客户端先发一条消息、等服务端回话再发下一条时，不再互相等待；响应提前结束时停止向已结束的请求流继续写
- DATA 发送按当前可用流控窗口分片，不再等窗口攒够整个 16 KiB 块；小窗口传大响应时，同一连接的短请求也能完成
- 客户端主动取消上传按 `RST_STREAM` 识别为流级取消，不再把共享上游连接标记失效；取消一条上传后，后续 RPC 仍复用原连接
- h2 正文改写增加全局内存预算：每条流按原文、解压结果、改写结果三份预留，最多 2 条流同时改写；额度不足直接原样流式转发，回退时立即释放额度
- 新增 4 项回归：双工提前响应、小窗口大响应、取消上传复用连接、预算额度控制；Rust 测试 100 项通过

## 1.34.0 全面检查（versionCode 66）

- 首启引导明确产品定位：DNS 广告过滤无需 Root、开箱即用；MITM 去广告面向 Root 设备
- MITM 系统级信任继续只走 KernelSU/Magisk 系统信任模块；安装并重启后所有 App 信任 CA，证书绑定应用按握手失败自动放行
- 保留 v65 的精简 Root 定位，不回退用户证书区安装入口

## 1.34.0 精简 Root 定位（versionCode 65）

- DNS 广告过滤无需 Root；MITM 去广告面向 Root 设备
- 移除 MITM 页「用户证书区（本应用可见）」状态与「安装到用户证书区（无 Root）」入口
- 删除 `MitmManager.installUserCert` / `userCertInstalled`、`MitmViewModel` 对应状态与回调，以及相关单测
- MITM 系统级信任只保留 KernelSU/Magisk 系统信任模块：生成含本机 CA 的模块 zip，安装后重启，全 App 信任且重启不丢
- 仍保留 CA 生成、PEM/DER 导出、CA SHA-256 指纹与系统证书区 DER 比对；首启引导文案同步为 Root 模块方案

## 1.34.0 h2 健壮性修复（versionCode 64）

- 清理 `ca.rs` 测试中未使用的 `HandshakeSignatureValid` / `ServerCertVerified` import，`cargo check` 0 warning
- `te` 请求头按 HTTP/2 规范处理：只保留 `te: trailers`，其余值（含多值中的非 trailers）全部删除，避免上游因非法 TE 拒绝请求
- 上游连接改为惰性建立：只有非拒绝 stream 才建连；连接失败自动重试 1 次，仍失败才返回 502；拒绝流不再无谓握手
- 上游 `send_request` 失败会按代际失效旧连接并重连重试；请求体转发失败只失效同代连接，避免误伤其他 stream 新建的连接

## 1.34.0 HTTP/2 响应体改写（versionCode 63）

- h2 MITM 在 `200`、非 HEAD、文本类 `Content-Type`、`Content-Length <= body_limit` 的响应上重组 DATA 帧，gzip/deflate 解码后复用 HTTP/1.1 的 rewrite 引擎
- 改写成功时移除旧 `Content-Encoding` / `Content-Length`，写入新 `Content-Length`，并保留响应 trailers；`200 改写 h2 x→y 字节` 计入 `mitmRewritten`
- 超过 `body_limit` 立即回退为「原始响应头 + 已收原始字节 + 剩余流式转发」，不把大正文读进内存；br/zstd、解压超限、改写放大超限同样原样透传
- SSE、multipart、NDJSON 不进入响应体改写；gRPC 从 v68 起单独走 protobuf 字段级改写
- 一条下游 h2 连接只建立一条上游 TLS/h2 连接，连接内多个 stream 复用；集成测试两条并发 RPC 的上游 TLS accept 为 1，本机端到端 45ms
- 新增测试：gzip 响应改写、DATA 超限回退、一条下游连接并发 RPC 的上游握手数

## 1.34.0 MITM h2 与 gRPC 拒绝（versionCode 62）

- MITM 服务端 ALPN 改为 `h2, http/1.1`：客户端优先协商 h2，不支持 h2 的客户端仍回落 HTTP/1.1
- 新增 HTTP/2 透明桥接：按 stream 解析请求头/URL，请求体、响应体按流控窗口分块转发，不把大响应无界缓存在内存
- URL 规则命中 gRPC（`Content-Type: application/grpc*`）时，用 HTTP/2 trailers 返回 `grpc-status: 7` 与 `grpc-message`，客户端按 gRPC 错误处理；普通 HTTP/2 拒绝仍返回 204/200/tinygif
- 拒绝、放行、握手分别计入 `mitmRejected` / `mitmConns` / `mitmFailed`；视频 App gRPC 广告请求被 URL 规则命中后即可出数

## 1.34.0 系统信任模块装证书（versionCode 61）

- MITM 页的「生成系统信任模块（KernelSU/Magisk）」：在 App 内生成含本机 CA 的模块 zip 到「下载/NamuDNS」，用 KernelSU/Magisk 从存储安装后重启
- 模块自包含证书（只取 `ca.pem` 的证书段，不把私钥写进模块），开机早期合并 Android 14+ Conscrypt APEX 或旧版系统证书目录；tmpfs 叠加，不修改只读分区，重启不丢
- 模块含 `customize.sh` 设置脚本权限；`post-fs-data.sh` 启动早期注入，`service.sh` 在 APEX 时序异常时兜底并绑定到 Zygote；不再 umount 现有系统/APEX 挂载
- 生成后系统证书区状态仍按 APEX DER 比对；重启后回到 MITM 页显示「已检测到」即模块生效

## 1.34.0 A 批优化（壳层）

- A1 快捷设置磁贴：下拉通知栏一键连接/断开，未授权 VPN 时跳回 App 引导
- A2 大屏/折叠屏：内容区最大 640dp 并居中，避免全宽单列过于空旷
- A3 日志跟随：手动上滑自动暂停自动滚动，按钮改为「暂停滚动 / 回到最新」，兼容 Compose 1.7 的滚动状态检测

## 1.34.0 B 批体验优化（壳层）

- B1 通知栏：运行中每 2 秒刷新实时速率，新增「切换节点」动作；点按直达节点页
- B2 节点排序：默认 / 延迟优先（未测速排最后）/ 名称 / 分组，未测速节点显示「—」
- B3 规则管理：单条规则启用开关，禁用规则不下发内核；规则列表支持按类型/值/动作搜索
- B4 首启引导：VPN 权限、导入服务器、私人 DNS 与 Root 三页；设置页可重新查看

## 1.34.0 全面审查修复（versionCode 53）

- 修复 minSdk 24–25 兼容：Root/su 进程不再调用 API 26 的 `waitFor(timeout)` / `destroyForcibly`，导航栏浅色图标资源拆到 `values-v27`
- 修复 su 输出读取先于超时判断导致的永久阻塞；统一后台读输出、轮询退出、超时销毁
- VPN 启动统一走 `NamuVpnService.start()`，前台服务启动被拒绝时清除“启动中”状态；内核缺失和服务销毁路径补齐状态/后台恢复处理
- 修复扫码页 CameraX `ExperimentalGetImage` 显式 opt-in、导航枚举混淆保留，以及 MITM 导出文件名提示

## 1.34.0 M2/M4（versionCode 54）

- M2：MITM 页的忙碌态、CA 状态、证书导出/安装与域名保存收进 `MitmViewModel`，切页状态不丢；JVM 行为测试覆盖导出失败、安装失败、开关联动等路径
- M4：配置详情新增 MITM 分区，展示启用状态、手动域名/跳过域名数量，并直达证书与规则管理页
- 保留 versionCode 53 的 minSdk 24/25 进程兼容、su 超时、启动失败状态、主题资源和 CameraX opt-in 修复

## 1.34.0 MITM 稳定性与证书安装修复（versionCode 57）

- 请求体改为头解析后按原始组帧流式转发，>8 MiB 上传不再整段读入内存；补 `Expect: 100-continue` 本地应答，避免客户端等待死锁
- 请求头长度语义严格校验：非法/冲突的 `Content-Length`、`Content-Length` 与 `Transfer-Encoding` 并存、非 chunked 的传输编码直接拒绝，堵住请求走私入口
- 响应改写上限同时约束压缩前大小、解压后输出和改写后输出；gzip/deflate 解压超过上限、改写放大超过上限时都回退原始响应
- WebSocket 请求保留 `Upgrade` 语义，收到 101 后把客户端与上游切换为双向字节隧道；不再把 `Connection: Upgrade` 改成 `close`
- MITM/日志中的请求路径默认去掉查询串，诊断报告不再带出临时签名或 token；代理 WebSocket 日志同样脱敏
- DNS 反向映射记录同一 IP 的域名冲突；只有唯一映射时才允许用 UDP 443 丢包迫使 QUIC 回落 TCP，共享 CDN IP 不再误伤其他域名
- 用户证书安装适配 Android 10+：系统禁止 Intent 直装 CA，改为导出 PEM/DER 到 `下载/NamuDNS` 并打开安全设置；Android 9 及以下保留系统安装页。MITM 页继续显示 CA SHA-256 指纹与用户证书区检测状态

## 1.34.0 证书信任与 SNI 修复（versionCode 56）

- 443 连接不再先用 DNS 反向映射决定 MITM 域名：优先读取本次 ClientHello 的 SNI，CDN 共用 IP 时按真实 SNI 签发叶子证书；读不到 SNI 就不 MITM，透明转发
- 路由与上游 TLS 也优先使用 SNI，避免反向域名属于其他站点时继续用错域名；SNI 缺失时才回落到反向映射
- MITM 页显示当前 CA 的 SHA-256 指纹；从系统证书安装界面返回本页时，通过 `AndroidCAStore` 按 DER 比对用户证书区，显示“已检测到/未检测到”，便于排除重装后残留旧证书

## 1.34.0：MITM 去广告合并

- 内核：并入 `core/src/mitm`（CA 生成、HTTP/1.1 over TLS 解密、URL 正则拒绝/响应体改写、Header 改写、UDP 443 QUIC 拦截回落 TCP、握手失败 5 分钟自动放行、响应体上限 2MB）
- 兼容 1.33 壳下发的原始规则行：`MitmConfig` 新增 `url_rewrites` / `header_rewrites`，`skip_hostnames` 作为 `skip` 别名；内核在 `from_config` 时复用 Surge 解析器编译成结构化规则，避免「开关开了但规则不生效」
- 壳：新增「设置 → MITM 去广告」页（总开关、CA 生成、KernelSU/Magisk 系统信任模块、仅导出 PEM/DER、手动域名/跳过域名编辑、模块规则计数、运行数据）
- 壳：`NativeCore.nativeMitmExportCa`、`StatsData` 五个 MITM 计数、`Actions.setMitmEnabled/setMitmHostnames/setMitmSkip`（写配置 → 重建模块合并 → 运行中热重载）
- 壳：配置下发补齐 `ca_file` / `body_limit` / `fail_open_ttl` / `upstream_insecure`；证书路径与 `MitmManager.caFile` 一致
- 数据页新增「MITM 去广告」统计区块；模块页文案更新为 MITM/URL/Header 重写已生效
- 版本：壳 1.34.0（versionCode 61，系统信任模块装证书版），内核 1.11.1
- 使用：先在「MITM 去广告」生成 CA；系统级信任走 KernelSU/Magisk 系统信任模块，安装后重启生效；银行/支付类建议加入跳过列表

## 壳 1.33.0：M1 MITM-Ready

- 配置文件新增 `mitm` 分区：`enabled`、`hostnames`、`skipHostnames`、`urlRewrites`、`headerRewrites`；旧配置缺该键时默认空，不改变既有配置行为
- `AppConfig` / `ConfigFile` 双向保留 MITM 分区；`ConfigFile.fromAppConfig` 与 `toAppConfig` 均不丢数据，配置文件切换可带走 MITM
- `ModuleParser` 解析 `[MITM] hostname = ...`（逗号分隔、支持 `*.example.com` 通配）和裸 hostname 行；`[URL Rewrite]` / `[Header Rewrite]` 保存原始规则行；`[Script]`、`[Host]` 等仍计入 ignored，避免静默失效
- 纯 MITM 模块不会产生 DNS 阻断/分流规则；`ConfigStore.rebuildModules` 额外生成 `modules_mitm.json`，启用模块的 hostname/URL 重写/Header 重写合并进内核配置顶层 `mitm`
- 当前仅存储/合并数据，内核 1.10 忽略未知字段；实际解密、证书与 UI 编辑入口留给内核 1.11 / M2，避免把「Ready」误当成已生效

## 壳 1.32.1：审查修复

- Rust `dns_query_log_aggregates_same_domain` / `dns_query_log_keeps_latest_entries` 共用 `DNS_LOG_TEST_LOCK`，默认并行 `cargo test` 不再互相清空全局 DNS 日志；本机连续 15 轮默认并行测试 26/26 通过
- composable `NamuApp` 改名为 `NamuAppShell`，与 Application 类 `com.namu.dns.NamuApp` 区分；`MainActivity` 调用同步更新
- `PrivateDnsController.hasRoot()` 改为解析 `su -c id` 输出里的 `uid=0`，不再只看退出码
- Private DNS 恢复失败时保留 pending，下次启动/覆盖安装继续重试；VPN 服务 `onDestroy` 也补一次恢复，避免全局设置长期停在 off（卸载瞬间无法执行代码，这是 Android 限制）

## 壳 1.32.0：无障碍、触感、设置收尾

- 5.1 `IosSwitch` 增加 `Role.Switch` 与 `stateDescription`，TalkBack 可播报「已开启/已关闭/不可用」；开关实际触控区 51×48dp。T 按钮、首页/配置详情按钮、`TextAction`、`MiniTextAction`、筛选 chip、节点测速按钮等小控件统一扩到至少 48dp
- 5.2 连接开关、首页/服务器页切节点、底部 Tab 切换加 `TextHandleMove` 轻触反馈；节点详情弹窗里切换节点也会触发
- 5.3 设置页「外观」继续支持跟随系统/浅色/深色并同步状态栏/导航栏图标明暗；「延迟测试方法」落到 `pingMethod` 配置，可选 TCP 握手或 TLS 握手，首页测速、节点单测和自动选节点共用；「自动连接」入口继续可用；首页顶部新增订阅信息行（剩余流量、已用/总量、到期、更新时间，点击可刷新）
- 5.4 统一清理重复 import；首页连通性测试和服务器单节点测速状态提升到 `HomeViewModel` / `NodesViewModel`，切页不丢；`EmptyState` 支持图标；运行日志/DNS 查询日志自动滚动改为 `animateScrollToItem`
- 测速方法默认 TCP 兼容所有节点；TLS 握手只适合 TLS 节点，但能发现「TCP 端口通、TLS 握手失败」的情况。自动选节点仍由 WorkManager 每 15 分钟执行

## 壳 1.31.0：按需连接、订阅管理、扫码、节点页与 WorkManager

- 4.1 新增 `AutoConnectReceiver`（BOOT_COMPLETED / MY_PACKAGE_REPLACED）和默认网络回调；开启「自动连接」且 VPN 已授权时自动拉起前台服务。未授权/无节点时降级为通知，不在后台弹 Activity
- 4.2 `fetchTextResult` 带回响应头，解析 `subscription-userinfo` 的 upload/download/total/expire，持久化到 active 配置；首页和服务器页展示剩余流量、到期与更新时间；首页/服务器页支持下拉刷新；`SubscriptionUpdateWorker` 每 6 小时更新
- 4.3 新增 `ScanScreen`：CameraX 预览 + MLKit 二维码识别，识别节点/订阅二维码后走现有导入流程；拒绝相机权限或相机不可用时切换手动粘贴；顶部扫码入口从占位改为真实 `ScanRoute`
- 4.4 服务器页改为 `LazyColumn`，支持名称/地址/分组/协议搜索、单节点测速、长按多选批量删除；分组折叠状态用 SharedPreferences 记忆；NodeRow 增加按压缩放反馈
- 4.5 新增 `RuleUpdateWorker` / `NodeTestWorker`，替代 Activity `LaunchedEffect` 里的规则更新和自动测速循环，划掉界面后仍由 WorkManager 周期执行

## 壳 1.30.0：实时速率、内核统计、深色模式与日志增强

- 3.1 新增 `SpeedSampler`：对累计 up/down 做 1 秒差分并保留最近 60 个采样点，全部使用 Long 运算，避免大流量下 Float 精度抖动；数据页用 Canvas 双色 sparkline 展示上行/下行曲线
- 3.2 数据页补齐内核已输出但壳未接的统计：活跃连接、运行时长、总连接、stale/负缓存/并发合并/rebind/回落、AAAA 拦截，以及 DNS 延迟 `<10/<50/<100/<300/<1000/≥1000` 六档柱状图
- 3.3 `NamuColors` 拆成 light/dark 双套调色板，`NamuTheme(darkTheme)` 支持跟随系统/浅色/深色；设置页「外观」可切换并持久化到 active 配置，顶栏、底栏、卡片、弹窗、日志页均按深色重新校准
- 3.4 运行日志支持 E/W/I 级别与关键字过滤；DNS 查询支持拦截/放行/失败/过滤与域名搜索；点按条目展开全文，长按复制单条

## 壳 1.29.0：配置文件模型、迁移与两级配置页

- 2.1 新增 `ConfigFile` / `GeneralConfig` 模型：`general` 分区收纳 DNS、隧道、路由、规则更新等标量设置，顶层保存 `rules` / `ruleSources` / `modules` / `customAds`；`general` 使用嵌套 JSON，同时兼容旧版扁平 `.conf`
- 2.2 启动时一次性迁移旧 `.conf`：缺失的 general 字段用当前全局设置补齐，旧文件已有键优先；已有 `general` 的文件直接跳过，重复启动不重写、不丢规则；迁移前保留 `*.legacy.bak`
- 2.3 新增 `ConfigRepository`：切换配置时先改 active 名再整体替换内存配置，触发 `onApplied` 重建模块并让运行中的服务走 `ACTION_RELOAD`；`default.conf` 不可删除，删除当前配置回落到 default，支持新建/导入/删除
- 2.4 配置页改为两级：一级是配置文件列表，点任意文件进入二级详情；详情按「当前配置 / 通用 / 规则 / 模块」分区，模块区可直接进入模块管理
- 2.5 配置改动只写当前 active `.conf`，不再刷新全局 `default.json`；启动时优先读取 active 文件，DataStore 里的快照仅用于保留节点/订阅并在文件缺失时兜底

## 壳 1.28.0：运行状态层重构

- `SettingsRepository` 改用 DataStore（`namu_settings`），首次启动一次性幂等迁移旧 `namu_prefs` / `namu_private_dns`；旧偏好保留但不再读写
- `StatsRepository` 在 IO 线程轮询 `nativeStats`，用前后帧差分计算上行/下行实时速率；断开后保留最后一次会话统计，重连时重置
- 服务状态切换后的补帧也由容器内的 IO 协程执行，`nativeStats/nativeLogs/nativeDnsLogs` 不再从主线程调用
- `LogRepository` 按 `sinceId` 增量拉取 `nativeLogs` / `nativeDnsLogs`，通过 `StateFlow` 暴露运行日志与 DNS 日志，最多保留 300 条
- `HomeViewModel` / `DataViewModel` / `SettingsViewModel` 各自暴露 `UiState`，页面不再直接读 `App` 的可变字段；用 Turbine 覆盖配置、运行状态、日志与设置的状态流转
- `App` 只剩 `context` 与 `AppContainer` 入口；`MainActivity`、`NamuVpnService`、`Diagnostics`、配置/节点/模块/日志/对话框全部迁移到仓库或容器
- 数据页接入实时速率展示；断开连接不再清空本次会话统计

## 壳 1.27.0：外壳与 UI 架构重构

- 加入 ViewModel / Navigation Compose / DataStore / kotlinx.serialization / WorkManager 与测试库
- 新增 `Routes.kt`：首页、配置、数据、设置、节点、日志（运行/DNS 两种 kind）、配置详情、模块、扫码全部改为 `@Serializable` 类型安全路由
- 新增 `AppContainer` 手动 DI 容器与 6 个仓库接口/默认实现：Config、Node、Rule、Stats、Log、Settings；默认实现先委托现有 `App` / `Actions` / `ConfigStore`，行为不变
- 新增 `NamuNavHost`：Navigation Compose 接管原 `AnimatedContent` + 5 个布尔导航；顶栏标题、返回按钮、底栏显示随当前路由联动，原屏幕回调全部映射为路由跳转
- `MainActivity` 删除 `HomeTab`、`showLogs`、`showDnsLogs`、`showConfigDetail`、`showModules`、`showNodes` 布尔状态，只保留 VPN 权限/启停/重启职责
- 「扫码」保留为独立 `ScanRoute` 路由对象；当前左上角扫码入口仍复用节点导入流程，避免改变现有行为

## 内核 1.10.0 / 壳 1.26.0：负缓存、日志聚合、复核策略与连接诊断

1. **本地拦截 NXDOMAIN 带 SOA**
   - `blocked_response` 现在在权威区写入 `block.namu.dns.` 的 SOA，TTL/MINIMUM 取配置 `dns.block_ttl`（默认 60 秒，可在「配置 → DNS → 拦截 TTL」切换 15/30/60/120/300）
   - 客户端可按 RFC 2308 做否定缓存，减少广告 SDK 每几十毫秒重试一次
   - 新增本地拦截应答缓存（同一 TTL），热门广告域不再重复查 10 万条规则；换规则时自动清空
   - 上游 NXDOMAIN 没有 SOA 时，负缓存 TTL 由 `dns.negative_ttl` 控制（默认 30 秒）
   - 拦截明细只写 DNS 查询日志，不再写运行日志；运行日志保留连接错误/嗅探/启动等关键信息

2. **同域名重复日志 5 秒窗口聚合**
   - DNS 查询日志按「域名+类型+动作+原因」聚合 5 秒，日志项新增 `count`
   - 日志页显示「本地规则 · 5 秒 120 次」，导出/诊断报告保留准确次数与平均耗时
   - 首次加载/导出会先把未到期的窗口落盘，不会出现「有查询但页面空白」

3. **复核策略拆分，fallback 支持 DoH/DoT**
   - 默认只复核私网/保留/广播等明显异常，不再因为「非中国大陆 IP」就重新查明文 UDP
   - 新增 `dns.fallback_geo_check`（默认 false）：只有显式开启后才把非 CN IP 交给备用复核
   - `fallback` 现在支持 `udp://`、`tls://`、`dot://`、`https://`（DoH），与主上游共用 `query_kind`
   - 统计把备用查询拆成：主上游失败 / 熔断 / 竞速胜出 / 策略复核；报告里的「备用查询」不再被误读成「DoH 失败次数」

4. **指标口径与连接失败信息**
   - `dnsAvgMs` 明确为「上游查询平均耗时」；新增 `dnsLocalAvgMs` 统计本地拦截/缓存/过滤应答耗时
   - 新增 `dnsCacheLookups`，缓存命中率只按「真正进入缓存路径」的查询计算，不再被 820 次本地拦截拉低
   - 连接日志带 `#连接编号`、目标域名/IP、端口、实际动作、耗时；失败示例：
     `#37 连接失败 sdk.e.qq.com:443 [rule] 耗时 4002ms: 直连超时 8.8.8.8:443`
   - 直连超时错误本身也带上具体地址，并发连接可一一对应

## 内核 1.9.8 / 壳 1.25.9：DNS 端点迁出 TUN 接口地址

- 修复「私人 DNS 已关闭、VPN 已连接，但 DNS 查询仍为 0」：原来 `addAddress("10.10.10.2")` 与 `addDnsServer("10.10.10.2")` 用了同一个地址，Android 内核会把发往本机接口地址的报文直接本机投递，不写进 TUN
- DNS 端点改为 `10.10.10.53` / `fd00:1::53`：不再作为 VpnService 接口地址，只加 `/32`、`/128` 路由与 `addDnsServer`，报文必须经过 TUN 才能到达内核
- smoltcp 侧仍把 `10.10.10.53`、`fd00:1::53` 加为接口地址并绑定 53 端口，保证应答源地址正确
- 保留 1.25.8 的「TUN 内所有 :53 劫持」：应用硬编码 `8.8.8.8:53`、`114.114.114.114:53` 仍会进本地引擎

## 内核 1.9.7 / 壳 1.25.8：DNS 劫持范围、Fake-IP 排除与 fallback 污染复核

- DNS 劫持从「只认固定 DNS 地址」扩到 TUN 内所有目的地址的 53 端口：UDP 按目的地址动态建 socket，应答源仍保持 8.8.8.8:53 / 114.114.114.114:53；TCP/53 同样由本地 DNS 服务端应答，且不再被分流规则误拦
- Fake-IP 增加排除表（mihomo fake-ip-filter 同款）：`dns.msftncsi.com`、`www.msftconnecttest.com`、captive portal、`*.lan`/`*.local`、NTP、STUN 等返回真实地址，避免联网探测、NTP、STUN 误判；配置 `dns.fake_ip_filter` 可追加
- fallback 增加污染复核（mihomo fallback-filter 同款）：主上游应答命中私网/保留网段或非 CN IP 时，用 fallback 复核，结果可用才替换；CN 段复用 `cnip.txt`，`dns.fallback_filter` 默认开
- 后台刷新与直连真实解析统一走同一套熔断/污染复核路径，不再绕开 fallback-filter

## 内核 1.9.6 / 壳 1.25.7：无 Root 下的 DoT 853 拦截

- `decide_action` 对 853 早退 Block，TCP 连接主动 RST，尝试让系统私人 DNS 回落
- 数据页与诊断报告新增 DoT/DoQ 853 拦截计数
- 实测：Android Private DNS 若走系统受保护解析器，853 包可能根本不进 TUN，仍会出现 DNS 查询 0；此路径不能替代关闭私人 DNS

## 内核 1.9.4 / 壳 1.25.1：动画耗电与诊断线程修复

- GroupCard 仅在 glow=true 时创建无限呼吸动画，其余卡片不再持续请求帧
- 诊断报告改到 Dispatchers.Default 构建，JNI/内存/日志拼装不再压主线程
- README 与注释统一为实际导出路径 `Download/NamuDNS`
- 缓存落盘重载保留精确剩余 TTL，1/2 秒短 TTL 不再被抬到 5 秒
- AsyncFd::new 迁移到 AsyncFd::register，清掉内核最后一个编译警告

## 内核 1.9.3 / 壳 1.25.0：动画、诊断报告与 10 万规则基线

- UI 动效：连接卡片呼吸描边、行副标题切换上滑淡入、开关按压回弹、节点行按压缩放、日志条目入场动画
- 诊断报告：数据页「导出诊断报告」，包含设备/系统、内核版本、运行时长、请求与缓存命中率、DNS 延迟分桶、内存、网络、两份日志
- 内核新增 DNS 上游延迟分布（<10/50/100/300/1000ms 与 ≥1s 六档）

## 内核 1.9.2 / 壳 1.24.2：断网恢复、构建可移植与 TTL 严格化

- 网络切换：可用性优先（已验证网络压过未验证 Wi-Fi）；断网后恢复、重建中再次切网都会补一次隧道重建
- 构建：链接器全部由 NDK 路径推导，删除 `.cargo/config.toml` 里的绝对路径；`cargo build --locked`
- 构建校验：哈希纳入 Cargo.toml / Cargo.lock 与两个 `.so` 自身摘要，防止二进制被误替换
- DNS 否定缓存：移除 10 秒下限，TTL=0 不缓存，0/1/2 秒短 TTL 不走 serve-stale
- 节点导入：SOCKS5/HTTP 用户名密码做百分号解码，IPv6 主机去掉方括号；补导入→分享→再导入测试

## 内核 1.9.1 / 壳 1.24.1：审查修复与日志导出

- 构建校验改为「源码内容 SHA-256」比对：zip 解压/git 检出不再因 mtime 重置误报，改代码才需要重编内核
- DNS 缓存写入键直接使用原始请求键（含 DO/CD），修复上游应答 DO=0 时「写入键≠查询键」永不命中
- 模块规则跨模块按 类型|值|动作 去重，与预览文案「导入后自动去重」一致
- 「测试规则」提示改为分流语义（命中即停、FINAL 最后），不再混入 DNS 白名单说法
- 日志与 DNS 查询页新增「导出」：写入「Download/NamuDNS/namu_log_时间.txt」，Android 9 及以下写到应用外部目录
- 清理 udp.rs 死代码 endpoint 与多余 mut

## 内核 1.9.0 / 壳 1.24.0：功能与体验

- 规则诊断：规则带来源（配置/订阅/模块名）；「测试规则」显示命中规则、来源、判定动作与实际使用节点，并说明白名单优先、FINAL 最后
- 规则管理：模块导入改为「先预览后确认」，预览显示阻断/分流/不支持条数、与现有模块重复条数；确认后自动去重
- 连接稳定性：沿用并加固 Wi-Fi/蜂窝切换重建 TUN（500ms 防抖）、反复启停串行化
- 日志治理：单条日志超过 1KB 截断，环形缓冲仍为 600 条，避免异常报文撑爆内存

## 内核 1.8.2 / 壳 1.23.3：稳定性收尾

- 否定缓存按 RFC 2308 取 SOA 记录 TTL 与 SOA MINIMUM 的较小值；缓存命中时应答/权威区/附加区 TTL 一并递减
- 缓存写入键与查询键统一（qclass/DO/CD），修复 1.23.2 引入的「写入键与查询键不一致导致永不命中」
- 订阅重定向的鉴权头校验改为完整同源：协议、主机、有效端口三者一致才允许携带
- 构建可靠性：`build-android.sh` 去掉 NDK 硬编码路径；新增 Gradle `verifyKernel` 任务，校验 `.so` 版本戳与 Rust 源码新旧

## 内核 1.8.1 / 壳 1.23.2：稳定性修复

- Fake-IP UDP 回包源地址还原：直连与 SS/SOCKS5 都按客户端原始目标回包，QUIC、游戏、语音通话不再被套接字丢弃
- DNS 缓存与并发合并键加入 qclass、DO、CD，避免不同语义查询复用错误应答
- sing-box 规则含端口/取反/进程等不支持条件时整条跳过并告警，不再只保留域名条件造成误拦截
- 分享链接补全 insecure、flow、WebSocket 参数，修复 vless 重复 fragment；IPv6 服务器统一加方括号；SS 用 URL-safe Base64

## 壳 1.23.0 / 内核 1.8.0：全面代码审查修复（46 个测试全部通过）

**高优先级修复**
- 热重载现在一并更新运行配置/节点/选中线路（Ctx.cfg/nodes/selected 改为可热更）：
  连接中切换「域名嗅探」、修改节点参数不再静默失效；Kotlin 侧移除只比节点名的 nodesKey，
  一律优先热重载、失败才整核重启
- TCP 半关闭语义修正：客户端 FIN 只关闭 client→server 方向，服务端响应继续读到 EOF；
  netstack/ss/vless/ws 的中继桥接全部改为「写侧结束后继续读完读侧」，不再丢响应数据
- VLESS 订阅解析：security 缺省按规范视为 none（明文）；Clash YAML 的 tls 按布尔读取；
  Reality/XTLS Vision/grpc 等未实现节点计入 unsupported 并给出警告，不再静默导入必失败的节点
- WebSocket/HTTP CONNECT 握手保留头部之后的早到数据（PrefixedStream/链式读取），
  服务端 101/200 后紧跟首帧不再丢失；头部扫描改增量，状态码只解析状态行

**中等与低危修复**
- DNS 缓存重启重载时把报文内 TTL 压到剩余有效期，杜绝 TTL 膨胀
- 新增 nativeTestRule：「测试规则」直接调内核 RuleEngine::decide_detail，
  含模块规则/CN 直连/模式覆盖/无节点策略，与运行时完全一致
- 直连 Fake-IP 还原改走本地 DNS 引擎（resolve_real：加密上游+缓存+rebind 防护），
  不再向物理网络系统 DNS 泄露直连域名；UDP 直连同样受益
- 全锥 UDP 会话只接受「发送过的目标」回来的包，阻断路径外注入
- SOCKS5 UDP ASSOCIATE 握手加 12s 超时；VLESS 响应头读取加 8s 超时
- 停止后统计保留：Stats 增加 stopped_at 冻结 uptime，nativeStats 停止后返回会话汇总
- 关键词 AC 构造失败回退逐条 contains（原空模式兜底会拦截一切域名）
- VPN 启动全程后台线程；每秒轮询的 JNI/JSON 解析移出主线程；配置落盘走单线程后台队列
- SOCKS/VLESS 地址编码超 255 字节域名直接报错（原截断长度字节会破坏协议流）
- 缓存改 O(1) 命中 LRU（last_use 序号），落盘按热度取前 4096；命中免全量解析
- 分流规则值加载期归一化：DOMAIN-KEYWORD 大小写不敏感，后缀匹配零分配
- 出站 TLS 配置全局缓存（secure/insecure 各一份），不再每连接重建根证书库
- CN IP 库：u64 计算杜绝 /0 移位溢出，加载时合并重叠区间保证二分正确
- rebind 防护补充 0.0.0.0/广播/组播/CGNAT 100.64/10/基准段 198.18/15
- bootstrap 解析校验应答 ID/question；移除 tcp_query 恒假的长度检查死代码
- WS：回 Pong、校验 Sec-WebSocket-Accept、分片累积 4MB 上限
- SS UDP 增加 salt 重放防护；分享链接 ss 改 URL-safe Base64、密码 percent-encode
- 明文 HTTP 订阅导入给出警告；拒绝 HTTPS→HTTP 降级跳转
- 缺 rules 键的配置回退默认私网直连规则；TCP 并发上限 1024；DNS 待发队列上限 256；
  TUN 部分写入显式报错；DNS over TCP 查询并发处理（RFC 7766 允许乱序应答）
- 竞速查询输家保持存活，失败场景不再重复发起新查询
- 清理死代码：Config.custom_rules、trojan::bridge、dns::gethostname/name

**回归测试**：新增 12 个针对性测试（VLESS 缺省/Reality 拒绝/Clash 布尔 tls、超长域名编码、
缓存 TTL 不膨胀、关键词大小写、CN /0 与重叠、SS UDP 重放、统计冻结、decide_detail 一致性、
WS 早到数据+Accept 校验、HTTP CONNECT 早到数据）。`cargo test --release` 46 个测试全部通过。

**构建说明（内核）**：需要 Rust stable + Android NDK。示例（arm64）：
`rustup target add aarch64-linux-android`，配置 NDK 链接器后
`cargo build --release --target aarch64-linux-android`，产物替换
`app/src/main/jniLibs/arm64-v8a/libnanmen_core.so`（armeabi-v7a 同理）。



Kotlin 壳 + 自研 Rust 内核（`core/`，crate `nanmen_core`，JNI `libnanmen_core.so`）。本版本内核 1.12.5，
通过对照第三方开源内核（sing-box 1.14 / dnsproxy / mosdns / AdGuard Home / mihomo）修补自研内核短板。

## 壳 1.22.0：多配置文件（内核沿用 1.7.2）

- 新增 ConfigFileStore：每份配置独立存成 `filesDir/configs/*.conf`（JSON），只含 DNS/规则/模块等配置字段，不含服务器
- 配置页改成小火箭式：恢复默认 / 新建配置文件 / 导入本地配置 / 从 URL 导入 / 测试规则 / 模块 + 本地文件列表
- 文件行显示修改时间与大小、默认配置橙点、正在使用蓝勾、蓝色「i」进详情
- 切换配置文件：整体替换 DNS、规则、模块并重建模块索引，服务器节点与订阅保持不变；连接中自动热重启
- 详情里可设为当前、复制配置内容、删除（default.conf 不允许删除）
- 设置改动会同步回写当前 .conf，不会出现「设置改了但文件还是旧的」
- 新增「测试规则」：输入域名/IPv4，按当前规则顺序匹配并显示命中的规则与动作

## 壳 1.21.0：服务器分组折叠（内核沿用 1.7.2）

- 节点新增 group 字段（订阅取域名、剪贴板导入记「手动导入」），内核忽略该字段，不影响连接
- 导入订阅新增「追加到现有节点」开关：关闭=清空重导，开启=保留已有分组、同名节点覆盖
- 首页服务器列表按来源分组，分组标题带数量与旋转箭头，展开/收起用高度+淡入动画
- 「添加」和「管理」拆成两个入口

## 内核 1.7.2：映射落盘窗口收紧

- 周期落盘 60s → 30s；停止、热重载仍是即时落盘。磁盘文件仍只存最近 8192 条，大小不随运行时间增长。
- 结论：重启后「查不到域名」的窗口从最长 60s 缩到最长 30s，正常停止/切配置几乎无窗口。

## 壳 1.20.0（内核 1.7.2）

- 首页服务器行的「i」打开节点详情弹窗：协议、地址、加密/SNI/路径、延迟、是否当前
- 详情内可直接「设为当前」「复制分享链接」「删除该服务器」（删除后自动重选首个节点并在连接中重启内核）

## 壳 1.19.0：动效与统一（内核沿用 1.7.1）

- 页面切换：Tab 与二级页统一用淡入 + 轻微横向滑入的过渡
- 底部胶囊标签栏：选中态改为滑动的高亮胶囊，图标文字颜色渐变
- 设置行：iOS 式点按反馈（轻微内缩 + 淡灰底），不再生硬
- 分组卡片：进屏时上浮淡入；圆角与左右边距统一为 14dp / 12dp
- 弹窗：缩放 + 淡入出现
- 数据页指标：数值变化带补间动画
- 日志页：列表改为圆角卡片，与其它页面统一
- 修复：服务器行的蓝色「i」按钮原来会误触切换节点，现在进入服务器管理

## 内核 1.7.1：外部审查修正（第八批）

- 精确域名规则不再向子域名回溯（原来 example.com 会误伤 a.example.com）；后缀规则语义不变，补了单测
- 关闭 Fake-IP 时也记录「真实 IP → 域名」反向映射，UDP 才能命中域名规则
- rebind 防护的拦截结果不再被日志记成「放行」；后台缓存刷新同样过 rebind 检查
- 连续保存配置不再丢最后一次：重载进行中收到新请求会排队，结束后补跑
- DoT 连接池排队时间计入 8s 总预算；UDP 会话空闲回收 300s → 180s
- nativeStart 等 TUN 协议栈真正就绪（最多 300ms）后才返回，界面不再提前显示「已连接」

## 壳 1.17.0：小火箭式 UI（内核沿用 1.7.0）

- 首页：首行改为当前节点名 + 连接开关；连通性测试右侧改成小火箭式圆形「T」按钮
- 首页节点行：圆形协议徽标、延迟右置、蓝色「i」信息按钮（进入服务器管理）
- 设置页：按小火箭分组为「高级（延迟测试方法/诊断/外观）」与「隧道（隧道/代理/TCP/UDP）」
- 数据页：日志分组增加「自动删除」开关（连接前清空上次日志，真实生效）；新增「服务器节点」分组：导入节点、导出节点（复制分享链接到剪贴板）、删除所有节点（二次确认）
- 底部标签栏改为小火箭式悬浮胶囊

## 内核 1.7.0：终检修正（第七批）

终检时发现 1.6.0 声称修复的「并发合并应答 ID 回写」实际没有写进代码（字符串替换未命中、未复核）。
本版真正落地，并新增端到端测试（本地假上游 + 两个并发请求不同 ID），去掉补丁该测试必失败，防止再犯。

同时加固：
- DoT 写入前校验查询长度 ≤ 65535（超长会破坏长度前缀）
- TCP DNS 应答长度前缀超 16 位时丢弃（避免截断成错误长度）
- 订阅解析：YAML 端口超过 65535 视为无效节点（原 as u16 会静默回绕到别的端口）

## 内核 1.6.0 增量（第六批）

- DoT 改为 4 条连接的小连接池：突发解析不再排队等单条 TLS 连接；空闲 30s 回收，出错自动重连重试
- 直连与 TLS 连接支持双栈回落：解析出多个地址时依次尝试前两个（各 4s），避免首个 IPv6 地址不可达就整体失败；已是真实 IP 的连接不再重复解析
- 节点列表改为 Arc 共享：每条 TCP 连接不再整份克隆节点配置（高并发下减少分配）
- TCP 收包与 TCP DNS 读循环复用 scratch buffer：不再每个报文新建 16KB

## 内核 1.5.0：全量内审（第五批）

内审范围：dns.rs / netstack.rs / lib.rs / engine.rs / outbound.rs / proto/* / subscribe.rs / sniff.rs / udp.rs，重点看崩溃点、协议正确性、资源泄漏。

修复（用户可感）：
- single-flight 合并应答没有改回请求方 ID：并发查询时跟随者收到 leader 的 ID，客户端按 RFC 丢弃应答，表现为偶发"解析超时"。现在合并后统一回写本查询 ID
- UDP DNS 应答不按客户端 EDNS 载荷截断：非 EDNS 客户端（声明 512）可能收到 1232 字节应答被丢弃。现在超长应答置 TC 位只留问题段，客户端按标准改走 TCP（本内核内置 TCP DNS 服务端）

修复（健壮性）：
- 落盘改为脏标记驱动：只有缓存/Fake-IP 真正变化才写盘，避免每 60s 无条件写几 MB
- Fake-IP 落盘只保留最近 8192 条，防止长期运行后文件膨胀
- race 分支与全局锁的 unwrap 改为容错（poison 锁不再 panic）

已知但本轮不改（记录在案）：
- 应用自带 DoH / DoH3 / HTTPDNS 时仍可能绕过本地过滤：DNS-only 全量接管后 53 端口任意目的地址都已被劫持、853 默认被 `block_dot` 拒绝，但 443 上的加密 DNS 在不开 MITM 时无法识别；系统私人 DNS 仍建议关闭或设为自动
- 单条 DoT 连接串行化，突发查询会排队（可扩成 2-4 条连接池）
- 直连域名用系统解析，查询会走底层网络 DNS（隐私上可接受）
- WS 握手未校验 Sec-WebSocket-Accept、早到帧会丢弃（自建节点场景影响小）

## 内核 1.4.0 增量（第四批）

- DNS 缓存落盘预热：停止/每 60s 把缓存（含负缓存）写盘，启动时载入，重启后热域首次解析直接命中（sing-box cache_file 同款）
- Fake-IP 池满改为按分配顺序淘汰最老映射，不再整表清空——整表清空会让存量 Fake-IP 指到错误域名
- 统计新增 dnsAvgMs（上游平均往返耗时）；数据页新增「DNS」卡片：查询数 / 缓存命中 / 平均耗时

## 内核 1.3.0 增量（第三批）

- DoT 连接复用：TLS 配置与证书库只加载一次，查询复用同一条 TLS 连接，空闲 30s 或出错才重连（原来每查询一次完整 TCP+TLS 握手并重读系统证书）
- bootstrap 修正：上游写域名时用 bootstrap DNS 真正解析出 IP（原实现直接把 bootstrap 地址当上游地址连，等于连错服务器）
- 转发查询 EDNS 载荷抬到 1232：减少大应答被 512 字节截断后回退 TCP；UDP 接收缓冲 2048→4096
- `dns.block_aaaa`「关闭 AAAA」：节点只有 v4 出口时返回空 NOERROR，避免 App 拿到 v6 地址连不通（mihomo ipv6:false 同款），设置页可开关
- 关键词规则改用 Aho-Corasick 单次扫描（规则上万条时不再逐条 contains）

## 内核 1.2.0 增量（第二批）

- single-flight 并发去重：同域并发查询共享一次上游请求，跟随者直接复用结果（AdGuard/dnsproxy 同款）
- 上游熔断：连续 3 次失败后 30s 内直接走备用，到期半开试探主上游（mihomo health-check / AdGuard failover）
- DNS rebind 防护 `dns.rebind_protection`（默认开）：公网域解析出私网/环回/链路本地地址视为投毒，白名单豁免（dnsmasq stop-dns-rebind / AdGuard）
- 真 LRU：缓存命中移到队尾，不再 FIFO 误淘汰热域（mosdns lru）
- 热域预取：命中 ≥3 且剩余 TTL < 1/5 时后台刷新（mosdns prefetch）
- AdGuard `$important` 语义：显式 important 拦截优先于 `@@` 例外白名单
- 配置/规则热重载：节点与线路不变时 `nativeReloadRules` 只换过滤/分流/DNS 引擎，TUN 与连接不中断；旧 Fake-IP 先落盘再由新引擎加载（sing-box serviceReload）
- 统计扩展：dnsCached / dnsStale / dnsNegative / dnsCoalesced / dnsRebind / dnsFallback / dnsTcpRetry

## 内核 1.1.0 修补清单（参考来源）

- 应答校验：ID / question / opcode / QR 全比对，错配应答不进缓存（dnsproxy、sing-box）
- UDP 应答 TC 截断自动转 TCP 重查（sing-box、dnsproxy）
- 负缓存：NXDOMAIN / 空 NOERROR 按 SOA minimum TTL 缓存，SERVFAIL 不缓存（sing-box extractNegativeTTL）
- 乐观缓存：过期条目先应答（TTL 压到 5）再后台刷新，`dns.serve_expired` 可关（mosdns serve-expired、sing-box optimistic）
- 主/备上游并发竞速 `dns.race`，先回先用（dnsproxy parallel、sing-box race）
- 转发前剥离 EDNS Client Subnet，避免泄露客户端网段（AdGuard、dnsproxy 默认）
- Fake-IP 映射落盘 `fake_ip_file`，60s 周期 + 停止时 flush，重启后连接层仍可反查域名（mihomo、sing-box cache_file store_fakeip）
- 规则格式新增 sing-box source rule-set（domain / domain_suffix / domain_keyword / domain_regex），
  与订阅生态同格式；AdBlock / hosts / 纯域名语法保留
- 缓存命中递减 TTL、Fake-IP、反向映射、嗅探、拦截应答模式（nxdomain/zero）为自研原有能力，保留

## 构建

- JDK 17、Android SDK（compileSdk 36 / minSdk 31）、Gradle 8.14
- Rust：`cargo build --release --target aarch64-linux-android`（及 armv7-linux-androideabi），
  需设置 `CC_<target>` / `AR_<target>` 指向 NDK r28 的 clang / llvm-ar；
  `.cargo/config.toml` 已配置 linker 与 16K 页对齐
- 产物 `core/target/<target>/release/libnanmen_core.so` 放入 `app/src/main/jniLibs/<abi>/`
- 签名：`keystore/namu.jks` + `keystore.properties`（不随源码包分发）
- `./gradlew :app:assembleRelease`

## 测试

`cd core && cargo test`：195 个内核单测 + 集成测试（应答校验 / ECS 剥离 / 负缓存 / 乐观缓存 / sing-box 规则接入 / 拦截应答 / Fake-IP 反向映射 / 嗅探 / SS UDP / 订阅解析 / MITM 脚本与 TLS / 巨帧队列 / 金融排除等）。
## 自愿打赏（可选）

南门DNS 以 **GPL-3.0-only** 开源，**全部功能完整开放，无任何付费内容、会员或功能解锁**。如果它对你有帮助，可以自愿请作者喝杯咖啡。打赏前请知悉：

- 打赏**完全自愿**，不构成对任何软件、服务或功能的购买；
- 打赏**不解锁任何功能**，不换取优先支持、定制开发或其他对价；
- 本项目仅供学习与研究，**不提供任何代理服务、节点订阅或跨境网络服务**，打赏不会改变这一性质，也不产生任何服务义务；
- 请量力而行，学生与经济尚未独立的朋友尤其不建议打赏。

打赏入口：App「设置 → 关于 → 支持作者」。目前只保留支付宝个人收款入口：点击后通过 `alipayqr://platformapi/startapp?saId=10000007&qrcode=...` 深链直接进入支付宝「向你付款」页，金额由付款人自己填写；未安装支付宝时回退打开收款码网页，仍无法打开则显示收款码图片。爱发电入口默认关闭，可在 `DonateDialog.kt` 的 `DonateInfo.AFDIAN_URL` 填写后显示。
