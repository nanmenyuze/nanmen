# M4 协议能力矩阵（南门DNS 4.2.3 / 内核 1.17.18）

> 目标版本：Loon 3.5.3、Shadowrocket 2.2.66（版本来源见 `compat/targets.json`）。
> 原则：只声明经过解析或本地受控服务端验证的组合；未实现组合必须明确拒绝，不能“导入成功但连不上”。

## 1. 已实现协议与传输组合

| 协议 | 传输 | TLS | UDP | 当前状态 | 验收证据 |
|---|---|---|---|---|---|
| Shadowsocks AEAD（aes-128/256-gcm、chacha20-ietf-poly1305） | TCP | 否 | 支持 | 支持 | `core_test::ss_udp_roundtrip`、`ss_udp_replay_rejected`；TCP 由加密/分块单测覆盖 |
| SOCKS5（无认证/用户名密码） | TCP | 否 | 支持（UDP ASSOCIATE） | 支持 | `protocol_e2e::socks5_connects_roundtrip_and_reconnects`、`socks5_udp_associate_is_separate_and_roundtrips` |
| Trojan | TCP / WebSocket / gRPC / h2 | TLS（默认开）；Reality（仅 TCP） | 支持（UDP ASSOCIATE） | 支持 | `protocol_e2e::trojan_plain_connects_roundtrip_and_reconnects`；`udp::udp_proto_tests::trojan_udp_roundtrip_with_local_server` |
| VLESS | TCP / WebSocket / gRPC / h2 | TLS 可选；Reality（仅 TCP） | 支持（长度分帧） | 支持 | `protocol_e2e::vless_plain_connects_roundtrip_and_reconnects`；`udp::udp_proto_tests::vless_udp_roundtrip_with_local_server` |
| VMess | TCP / WebSocket / gRPC / h2 | TLS 可选 | 不支持 | 支持 | `core_test`、`protocol_e2e::vmess_*`；h2 走 `proto::h2`（每流独立 TLS+h2 握手） |
| HTTP / HTTPS CONNECT | TCP | HTTPS 时 TLS | 不支持 | 支持 | `core_test::http_connect_keeps_early_data`、`https_proxy_connects_with_tls_before_connect` |
| AnyTLS | TCP | TLS（固定开） | 不支持 | 支持 | `core/tests/anytls_e2e.rs`：SHA256 密码认证、padding、Settings v2、空 SYN、首条 PSH 目标地址与回显 |
| Hysteria2 | QUIC | TLS（可指定叶证书 SHA-256 指纹） | 支持 | 支持（3.6.3 起） | `core/tests/hysteria2_udp_e2e.rs` |
| TUIC | QUIC | TLS | 支持 | 支持（3.6.4 起） | `core/tests/tuic_e2e.rs` |
| Snell v1 / v2 / v3 | TCP | 否（自有 AEAD） | 不支持 | 支持（4.1.1 起） | `proto::snell`：argon2id(m=8KiB,t=3,p=1) 独立参考向量、分块/nonce 单测、握手环回；v4–v6 与 obfs 明确拒绝 |
| WireGuard | UDP（IP 隧道） | — | 不转发（仅 TCP 流） | 支持（4.1.1 起；4.1.2 修正握手 KDF，4.1.3 修正 mac1 算法，4.1.4 修目标地址与双栈内层地址，4.1.5 修 v6 Fake-IP 与地址族筛选，4.1.6 修失败合并与外层端点族，4.1.7 修隧道常驻运行时与测速旁路，**未在真实服务端验证**） | `proto::wireguard::tests::kdf_matches_kernel_reference_vectors`（内核 noise.c HKDF 已知答案）、`responder_side_handshake_matches_spec`（独立 responder）、重放窗口；`compat_fixtures::ssr_is_diagnosed_and_wireguard_is_imported` |

说明：
- gRPC / h2 传输（VMess/VLESS/Trojan）：gRPC 自 4.0.7 起支持，4.1.1 修正了 4.0.5–4.0.8 中双 duplex 导致下行不通的真实缺陷；h2 为 4.1.1 新增，仅 TLS 上的 h2，h2c 在导入期拒绝；Reality + h2 拒绝。4.1.11 并行处理 h2 首包与响应头，gRPC 解析响应头和 trailers 中的状态码。
- WireGuard：自写 Noise_IKpsk2 握手 + 64 位重放窗口 + smoltcp 用户态 TCP；每节点一条隧道、一个 UDP socket、120s rekey；`allowed-ips` 之外的目标按直连处理；MTU 取 576–1500（缺省 1420）。客户端不作为 responder，不处理服务端发起的握手。
- SSH、ShadowTLS、SSR、Juicity、Mieru 等均未实现，按 `unsupported_protocol` 诊断跳过。
- UDP 对 SS、SOCKS5、Trojan、VLESS、Hysteria2、TUIC 声明可用；HTTP、AnyTLS、Snell、WireGuard 不声明。所有节点都受节点级 `udp: false` 约束，策略组按 UDP 解析时只认节点真实能力，不做“TCP 探测成功即 UDP 可用”的推断。

## 2. 未实现协议评估

| 协议 | 订阅出现频率判断 | 技术依赖 | 候选库/许可证评估 | M4 结论 |
|---|---|---|---|---|
| VMess | 中高（老订阅常见） | VMess AEAD、alterId、传输层 | 已有自研 AEAD TCP/TLS/WebSocket 实现 | 已支持 alterId=0、TCP/TLS/WS；gRPC/h2 等未实现传输明确拒绝 |
| VLESS Reality | 高（近两年常见） | uTLS 指纹、Reality 服务端公钥/ShortId | `sing-box`（GPL-3.0）、`rustls` 无 Reality 支持；需自研 uTLS 兼容层 | 不引入；Reality / 非空 flow / gRPC 明确拒绝 |
| Hysteria2 | 中（QUIC 订阅增长） | QUIC、BBR、带宽协商、UDP | `quinn`（MIT/Apache-2.0）可复用 QUIC | 3.6.3 起 TCP 已实现；3.6.7 起 UDP relay 已实现（QUIC DATAGRAM + 分片重组）；3.6.9 起 Salamander 混淆已实现（8B salt + BLAKE2b-256）；3.7.0 起 Gecko 已实现（Salamander 上的长头握手 2–8 片随机分片 + 512–1200B 填充） |
| TUIC | 中低 | QUIC、UUID/密码、UDP relay | 同 Hysteria2，`quinn` 可复用 | 3.6.4 起 TCP 已实现；3.6.6 起 UDP relay 已实现（每条报文一个单向流 Packet，未使用 QUIC DATAGRAM） |

复用门槛（未满足则不合并）：
1. 许可证允许当前分发方式；GPL/AGPL 依赖不进入闭源 APK。
2. 提供 `arm64-v8a` / `armeabi-v7a` 预编译或可用 NDK 28 交叉编译。
3. 不引入与现有 Rust `tokio` 运行时冲突的全局运行时/事件循环。
4. 依赖可锁定、可审计，升级不破坏 `kernel_version.txt` 哈希校验。
5. 有本地或受控服务端的建立、双向、失败、重连测试，不能只做 URI 解析。

## 3. 明确拒绝的组合

| 输入 | 诊断分类 | 行为 |
|---|---|---|
| `ssr://` | `unsupported_protocol` | 跳过并显示原因，不生成节点 |
| Snell v4–v6、带 `obfs` 的 Snell 节点 | 导入拒绝 | 不生成节点（不假装支持） |
| VLESS/Trojan Reality + 非 TCP 传输、Reality + h2、非空 `flow` | `unsupported_param` | 跳过并显示原因（Reality 本身自 4.0.7 起支持，仅 TCP） |
| Trojan `security=reality`、非空 `flow`、非 tcp/ws | `unsupported_param` | 跳过并显示原因 |
| SS `plugin=`（SIP003） | `unsupported_param` | 跳过并显示原因 |
| `PROCESS-NAME` / `PROCESS-PATH` / `UID` / `APP` 规则 | 配置导入错误 / 内核告警 | 配置导入直接拒绝并提示“没有可靠 UID/进程名数据源”；内核不静默当成不匹配 |

## 4. 验收边界

- 本轮完成：本地受控服务端的协议握手、双向传输、失败与重连；SS/SOCKS5 UDP 单独验证；未实现组合诊断。
- 未完成/受阻：无 Android 真机、无真实订阅节点、无公网测速端点；TLS 证书链和真实网络抖动仍需设备侧复核。
- 版本基线：应用 `4.2.3 (versionCode 210)`，内核 `1.17.18`，`minSdk 31`。
- WireGuard 仅完成协议层已知答案与环回验证，握手/隧道未在真实 WireGuard 服务端上跑过（`runtime_verified: false`）。
