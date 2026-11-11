# ECNative 参数对照官方 EasyConnect 7.6.7 审计

日期：2026-11-11（当日凌晨在官方客户端在线状态下完成）
对照对象：`ec-native-rs/src/`（0.4.18 引擎）vs 官方 svpnservice/CSClient（SHA256 见附录）。
证据来源（三类，可复核）：
1. **运行日志**（官方客户端实时会话，只读）：`/Library/Logs/Sangfor/EasyConnect/L3VPN.log`、`IPPacket.log`、`DNSCONF.log`；
2. **静态反汇编**：[reports/rea-official-params-2026-11-10.md](../reports/rea-official-params-2026-11-10.md)（otool -tV，锚点全对上）+ 既有 REA/Ghidra 证据（`tools/keepalive-evidence.json`）；
3. **历史抓包**：`reports/transport-capture-easyconnect-20261108-212132/`。

## 实现复核（2026-11-11，源码已调整，尚未安装实测）

本次对照发现第 3 条载荷填充描述不符合当前源码；第 4 条混用了内部 MakeTunnel 类型与线上 clientMsg 类型，且把 select 计数误述为墙钟阈值。以下已修正。t0/t4 心跳调度及 socket 缓冲请求已落实到源码；不能据此宣称速度或真实网关稳定性已改善。

## 一、参数差异及处理状态

### 1. t0 命令心跳：已改为接收/发送后空闲约 35s
- 官方：CCmdThread::Run 用 select(1s) 循环计数，`cmpl $0x1e`(0x10010c8ea) 且 `%5==0`(0x10010c8f3) ⇒ 第 35s 发（0x10010c977）。日志实测 00:02:19→00:05:50 每跳恒 35s。
- 原实现：固定每 30s 同时发送 JJYY 心跳与 TIMQ type3。当前：t0 接收或心跳成功提交后重置空闲计时，空闲约 35s 发送；TIMQ 已拆开。官方计数为 select 超时次数，当前按单调时钟近似，并非完整复刻。
- 未证明旧节奏会导致功能故障；网关是否检查节奏指纹也无证据。

### 2. t4 会话通道 TIMQ 心跳：已拆为独立约 6s 周期
- 官方：CSClient TimeQry::Process 每轮 `SendAndRecvMsg(3)`（0x100052028），周期 = Run 的 `sleep(1)`(0x100050f74) + 5×`ECThread::Wait(1)`(0x1000520b4) ≈ **6s/次**；另有 300s 通道超时死线（0x100050d3b）。
- 当前 ECNative：type4 发出后开始独立约 6s 的 type3 周期，在控制协商、数据面验证和转发循环驱动；t0 接收不影响 t4 周期。局部恢复仍显式探测两个控制通道。计时从发送提交（可能入队）起算，不等待 ACKQ，与官方同步收发循环存在差别。
- 300s 死线的重置条件尚未跟通，本次不据此添加超时。ACKQ 仍仅作为观测，未实现完整语义解析。
- 附：TIMQ **type=4 首帧延迟官方 ≈0**（握手 43B 后立即 SendAndRecvMsg(4)，0x100051f29）——ECNative 默认 0ms 一致 ✓，旧的“握手后 ~2s(真实节奏)”注释已修正；保留诊断环境变量覆盖。
- 未证：TIMQ seq 初值与递增（抓包见 +5 递增；ECNative 初值 0x12e159 + type4 用 unix 秒，为猜测值）。

### 3. 数据保活帧载荷填充：当前实现已一致，无需修改
- 官方：`snprintf` 写入 48B 槽位，包含 47 字符和结尾 NUL。
- 当前 `make_keepalive` 已拼接 `SANGFORSCSIPCLIENT{token}L3VPNABCDEFGHIJKLMNOPQRSTUVWXYZ`，复制最多 47 字节，最后一字节为零。16 字符令牌时包含 `ABCDEFGH`。
- 原审计“39 字符后补零”的描述错误，本次未修改该构包实现。

### 4. 断线判定与恢复方式：存在近似与待证项，暂不修改
- 已保存反编译显示 `local_154` 在 1s select 超时时递增、socket 可读时清零，达到 61 左右进入接收通道重建。另有对象 `param_1+0x68` 的计数在 select 超时时递增，识别保活后清零，超过 60 通知发送线程。它们不是直接由墙钟计算的“60s 无下行”。
- 当前 `RECEIVE_IDLE=61s` 用连续接收空闲时间近似官方行为；精确语义不同，但不能仅凭 `cmp 0x3c` 判定应改为 60s。
- 官方接收路径传给 MakeTunnel 的内部类型为 6/7；ECNative 成对重建上/下行，线上 clientMsg 类型为 5/6。两者属于不同层级，内部参数到线上字段的转换链尚未核实，不能直接把 ECNative 握手字段替换为 6/7。
- 成对重建和 60s 内最多两次恢复仍为本项目工程选择，真实网关兼容性仍需验证。

### 5. 首轮保活验证：ECNative 8s 严格期限，官方无此机制 ⚠️（有意更严）
- ECNative：`REPLY_TIMEOUT=8s`、队列 30s、休眠 15s 检测（health.rs）。
- 已核实的官方路径使用接收/保活 select 计数及 cmd 侧失败 sleep(3)/sleep(1) 重连；未发现与当前首次 8s 验证对应的机制。
- 这是 0.4.13–0.4.18 的工程选择，注明"并非逐条复刻官方计数器"，与官方语义不同但已实测有效。

### 6. 路由安装形态：官方网关式（via VIP），ECNative 接口式（-interface utun）⚠️
- 官方：`rt_msghdr(92B) + 3×sockaddr_in(16B) = 140B`，日志 "route to X via 2.0.0.1 netmark 32"（0x10003e2dd）；DNS 映射地址逐条 /32 网关式。
- ECNative：`route add -net <cidr> -interface <utun>`（netconfig.rs，route(4) 消息 GATEWAY=AF_LINK）。
- 路由**表内容** 170/170 一致（0.4.6 已核对），仅下发形态不同；功能等价。

### 7. socket 选项：已请求 1 MiB 收发缓冲；保留现有 TCP keepalive
| 选项 | 官方 `_Create`(0x100113860) | ECNative `configure_tcp_socket`(sys.rs) |
|---|---|---|
| TCP_NODELAY | ✅ 1 | ✅ 1 |
| SO_KEEPALIVE | ✅ 1（**无细调**，走系统默认 7200s≈不生效） | ✅ 1 |
| TCP_KEEPALIVE/INTVL/CNT | ❌ 未设置 | ✅ 10s/3s/3（比官方激进） |
| SO_SNDBUF/SO_RCVBUF | 请求 **1 MiB**（0x100113acb/0x100113ae1，imm 0x100000） | 已请求各 1 MiB；失败记录日志，不中断连接 |
| O_NONBLOCK | ✅ 常开 | 仅 queued_io 期间 |
| SO_NOSIGPIPE | （未见） | ✅ |
- 缓冲可能受 macOS 上限限制；请求值不等于实际生效值。此前“系统默认约 128KB”未经当前 socket 实测。缓冲对本现场吞吐的影响仍需交替测试，不能视为已确认根因。

### 8. DNS 机制：官方独立 DNS worker，ECNative 临时 /etc/hosts 块 ⚠️（有意）
- 官方：DNSCONF.log 显示门户映射由 dns 模块应答，启停时备份/恢复 `/var/run/resolv.conf.sangforbak`，本地 TCP 监听（port 64788/5373）。
- ECNative：仅当本机解析与门户 `<Dns data>` 不一致时写 `# >>> ECNative VPN (auto) >>>` hosts 块，断开删除。
- 有意为之（0.4.6，避免动系统解析链），但机制上与官方不同：官方可拦答任意查询，ECNative 只钉住已知映射。

### 9. 登录后交互面：官方 ECAgent 全链（CheckReLogin→GetEncryptKey→DoConfigure SET TWFID blob→GetConfig→DoXmlConfigure→StartService），ECNative 仅 5 个 csp 预热 ⚠️
- 已被 RESEARCH.md §2.19 线上证明数据面不依赖该链；但网关视角下两客户端的会话建立路径不同（ECNative 不产生 SET TWFID blob 流量）。

### 10. 能力面差异：UDP 通道与 LZO ⚠️
- 官方 SEND_IP 携带 `udpport`（本网关恒 0）且存在 UdpSocket 路径；ECNative 纯 TCP，忽略 udpport。
- 官方压缩支持 zip=3(LZO)/5(ZLIB)；ECNative 收向仅 ZLIB，LZO 显式报不支持（transform.rs），发向恒 0。线上 zip=0 无影响。

### 11. 重连策略：官方失败即无限重试（sleep 3/1s），ECNative 退避 2/5/10s、最多 3 次 + 60s 稳定重置 ⚠️（有意）
- 官方证据：L3VPN.log 2026-11-09 20:22:18/20:22:23 连续 "RECONNECT failed"/"NEWCONNECT failed"，CCmdThread 失败后 sleep(3) 重连循环。
- ECNative 见 CHANGELOG 0.4.8/0.4.14/0.4.16；防半开隧道污染的设计选择。

## 二、已核实一致的参数 ✅

| 参数 | 官方证据 | ECNative |
|---|---|---|
| 数据心跳周期 ~31s | TcpSendThread `cmpq $0x1e`(30s)+select(1s) 粒度（0x100110ab1）；日志实测 30–32s | `PROBE_INTERVAL=31s`（health.rs） |
| 心跳帧 88B/76B、ID=BBAA、TTL 64、ICMP type 8、参数槽 0x5555、44 33、双校验和 | 0x1001105e0 + 0x100111f10 + keepalive-evidence.json | `make_keepalive` 包含第 3 条所述填充 |
| 保活应答判定：总长 0x33/0x4c/0x550、proto=1、dst=VIP、type=0、len≥0x1c | FUN_100112150 | `is_keepalive_reply` 一致；ECNative 额外校验 code/分片/IHL=20（官方不查，ECNative 更严） |
| MTU 1400 | SIOCSIFMTU imm 0x578 + `" mtu 1400 up"` shell 串（0x10000adc74/0x1000a7437），两边同为硬编码 | `mtu: 1400`（main.rs） |
| utun 点对点同 IP 形态 | SIOCSIFADDR/SIOCSIFDSTADDR | `ifconfig <n> inet vip vip up` |
| clientMsg 76B、t0 tail=FFFFFFFF、数据 tail=tapIP swap_bytes（无减一） | RESEARCH §2.19 + 抓包 | fake_tls.rs 一致 |
| TCP_NODELAY | 0x100113a21 | sys.rs |
| SEND_IP enc=1/zip=0/udpport=0 | L3VPN.log HandCmdMsg:889 | scan_send_ip 解析一致 |
| 帧格式：AABB 40B 命令帧、IPCPX 12B 头 XOR-0x40 | 既有反汇编 | frame.rs/ipcpx.rs |
| VIP = SEND_IP +8（tapip） | 官方日志 `tapip==lanip` 是同一语句两次 `inet_ntoa`（静态缓冲）打印假象；抓包证实 utun VIP=2.0.0.x（2.0.0.6/2.0.0.1），与 ECNative 解析一致 | ipcpx.rs `vip=u32be(+8)` |
| 路由表内容（170 条） | 官方在线路由表 | portal::route_list 0.4.6 逐条核对 |

## 三、待证项（不影响当前网关的日常使用）

1. **VIRTUAL_IP 落盘链**：官方 HandCmdMsg 把 SEND_IP 载荷解析成 map 并查 `"VIRTUAL_IP"` 键（0x100117dc3），utun VIP 最终写 CLinuxTun+0x4（GetVIP @0x1001120a8）；键值→成员的传递链未逐层跟完。若某网关把真正 VIP 放在 VIRTUAL_IP 而非 +8，ECNative 需同步解析。
2. SEND_IP 帧变体（官方 map 载荷可能超出 40B AABB 帧）——建议抓一次官方 SEND_IP 原始帧比对。
3. TIMQ seq 初值/递增规则、ACKQ 体偏移（官方结构体 +0x3c）与 ECNative 的观察式处理是否需要升级。
4. 0x10011200a `movw $0x3344` 的位移（子代理记录为 +0x6，与既有 Ghidra 反编译 +0x1a 矛盾；按 +0x1a 理解则与 ECNative 完全一致）。

## 四、结论

本次源码调整集中在 t0 空闲心跳约 35s、独立 t4 type3 约 6s 周期及 socket 各 1 MiB 缓冲请求。保活载荷当前已一致。恢复类型映射、300s 超时重置语义、TIMQ 序号规则仍待证；不按未核实推断修改协议字段。DNS、路由、健康策略和登录链保留原实现。离线测试不能证明真实网关吞吐或长期稳定性改善。

## 附录
- 官方二进制：svpnservice SHA256 `9f521455bb3349545c5ab7e7a00bfe1f2191e181c7eb8d515b4ef17867eb681e`；CSClient `947042c981763a8c5104f5f1ccf95829dc15bf3cc4fe687dcba99de8e52358e4`（安装目录不可读，副本取自工作区 dmg Payload，哈希一致）。
- 反汇编细节与地址证据：[reports/rea-official-params-2026-11-10.md](../reports/rea-official-params-2026-11-10.md)。
- 原始审计未修改代码；本次实现复核已调整源码，未改动运行中的官方客户端或系统网络。

## 五、后续复核（2026-11-11 第二轮，[rea-official-protocol-gaps-2026-11-11.md](../reports/rea-official-protocol-gaps-2026-11-11.md））

第三节待证项 1/2/4 已解决，并有新发现：

1. **VIRTUAL_IP 不是载荷键**：它是 SEND_IP handler 发往事件总线（com/sangfor/ssl/L3VPN）的通知事件标签 {"type":"VIRTUAL_IP","content":tapip,"conflict":…}。SEND_IP 按 **28B 固定头（AABB+24B）消费，无变长载荷**；utun VIP 链已闭环：msg+8 → RuntimeInfo[0] → SetIp → CLinuxTun+0x4（GetVIP 即读它）。ECNative 的 +8 解析完全正确；「40B」是 MakeTunnel 的 RecvV 确认帧长度，与 SEND_IP 无关。
2. **官方心跳内层 +6/+7 = 44 33（非零）**：原始字节 `66 c7 46 06 44 33` = `movw $0x3344, 0x6(%rsi)`，otool 正确、旧 Ghidra 反编译的 +0x1a 是错的。ECNative 此处发 00 00，网关两者都收（线上已验证），字节保真可选项。
3. **隧道类型表修正**（RESEARCH 旧表 5/8收/6/7发 有误）：**6/7=收隧道（6=首连 RECONNECT，7=干净重建 NEWCONNECT），5/8=发隧道**（同构标志位：首连 5，重建 8）。clientMsg 除 +0xc 一个字节外完全一致；服务器不区分 6/7。⇒ ECNative 局部恢复改用 **type 8(上)/7(下)** 即可与官方同构（待网关验证）。
4. **cmd 服务器主动命令**（ECNative 目前只处理 0/15，建议补）：type 3=SERVER_RESET（置 rt+0x891 → 重建 cmd 隧道）、8=SHUTDOWN（清理+退出循环）、14=IPKICK（kicked 标志停全部收发循环；时间差 ≤60s 为会话切换，静默重连不踢）；5/9/10/11=RECONNECTLATER_IPISBUSY/CONFLICT/IPVALID/GROUPIDVALID（应上抛用户可见错误）；4/6/7 仅日志；1/2/12/13 及 >15 走 default 无副作用。
5. **UDP 通道**：udpport=0 时官方也不走 UDP（使能位 rt+0x896 默认 0 + 探针目的端口 0 必败）；使能后是同一 IPCPX+XOR0x40 帧直接 sendto 网关:udpport，**无伪 TLS 层**。当前网关 UDP 面可继续不实现。
