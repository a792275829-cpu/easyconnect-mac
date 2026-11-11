# ECNative 研究笔记 —— Sangfor EasyConnect 7.6.7 macOS 协议逆向与原生重写

> 归档说明：早期 Swift 源码、目录树及联调命令仅为历史记录。当前入口见 [项目 README](../README.md)，审查清单见 [CODE_REVIEW.md](CODE_REVIEW.md)。

> **2026-10-26 修正：Rust 独立数据通道已通。** 旧文的“tail 计数”和“官方授权宽限窗口”结论已证伪，以 §2.19 为准。

目标:在 Apple Silicon 上原生实现 EasyConnect 客户端(互操作实验,自用)。
本文件记录已证实的事实、证据坐标、以及下一步要破解的清单。

## 一、目标软件架构(已证实)

| 组件 | 架构 | 职责 | 证据 |
|---|---|---|---|
| EasyConnect.app (Electron 22) | x86_64 | UI 壳,app.asar 内 JS 仅 340 行,登录页由网关 Web 门户下发 | app.asar 解包 |
| ECAgent (root, 10MB) | x86_64 | 控制中枢,本地 HTTP: `GET /ECAgent?op=..&arg1=..&token=..&Guid=&type=EC` | ec_util.js requetECAgent |
| CSClient (6.5MB) | x86_64 | 会话/认证,登录走网关 HTTPS(libecbase 内嵌 OpenSSL 1.0.2j) | otool -L |
| **svpnservice (root, 2.5MB)** | x86_64 | **隧道本体**:utun 创建、IP/路由、私有协议、RC4 | 本文档全部反汇编证据 |
| tun.kext / proxy.hook.kext | 2011/2012 | **已废弃**:实测 Apple Silicon 上未加载 | kextstat 为空 |

运行时实测(2026-10-25):L3 隧道走系统 utun4(VIP 2.0.0.23,170 条路由),
三条 TCP 连到网关 :4434。→ **utun + 路由在原生环境完全可行,无内核依赖**。

## 二、协议事实(反汇编 + 日志双重证实)

### 2.1 三通道结构
- 每次建联开 3 条 TCP(同端口,实测 4434):
  - **tunnel 0** = 命令通道(MakeTunnel type 0, "MakeCmdTunnel success")
  - **tunnel 6** = 发送通道(客户端→服务器, "Server SEND OK" @Socket.cpp:1110)
  - **tunnel 5** = 接收通道(服务器→客户端, "Server READ OK" @Socket.cpp:1095)
- 证据:L3VPN.log 时序 + svpnservice Socket.cpp::_HandleServerReply

### 2.2 帧格式
**所有帧以魔数 "AABB" (0x41 0x41 0x42 0x42) 开头**
(Socket.cpp::_HandleServerReply @0x100117420,不匹配则 log "serverMsg.checkHead wrong")。

**命令通道帧** = AABB + 固定 24B 结构体(HandCmdMsg @0x100117b30,参数布局):
```
+0x04 u32 type      0..15 跳转表(基址 0x10011b48c, 2026-11-11 修正; 详见 §2.20); 15=HEARTBEAT(L3VPN.log 证实)
+0x08 u32 tapIP     网络字节序(直接喂 inet_ntoa)
+0x0C u32 enc       1=加密(实测线上 enc:1)
+0x10 u32 lanIP
+0x14 u32 udpPort   实测线上 0(纯 TCP 模式)
+0x18 u32 zip       0=不压缩(实测线上 zip:0)
```
SEND_IP 协商分支 @0x100117c01:把 enc/zip/udpport/lanip 写入 RuntimeInfo(+4/+8/+c/+0x10),
比较并记录 tapIP(VIP 冲突检查走 getifaddrs,VIpCheckConflict/UtunIpCheckConflict)。

**数据通道帧** = 12B 头 + payload:
```
+0x00 "AABB"(假定同族,待网关验证)
+0x04 u32 totalLength   含头。读循环先收 12B,再按此长度补收(0x10011a1d0 → 0x10010a25c)
+0x08 u32 flags         语义未破;心跳判定经 0x10010f6e0(参数即 buf[8])
payload                 enc=1 时经 RC4(发送路径 0x10011044e → 0x10015c410)
```

**握手回包长度特征**(_HandleServerReply 的 switch,len=收到字节数):
- len∈{0,1} → 当作命令通道帧进 HandCmdMsg(tunnel type 0 路径)
- len∈{5,8} → 校验 *(u32*)(buf+4)==2 ==2 → "Server READ OK"(收通道确认)（2026-11-11 修正, 原 len==5/6 记载有误）
- len∈{6,7} → 校验 *(u32*)(buf+4)==1 ==1 → "Server SEND OK"(发通道确认)；无 len==10 分支；其余长度(含 40B AABB)走 default "type unknown" 但返回 0 继续（0x1001176bf）
- 其余 → @0x1001176bf

### 2.3 加密 —— 第三阶段重大修正
- **L3VPN 数据通道: 没有 RC4!** enc=1 的"加密"是 **每字节 XOR 0x40**(0x10015c410:
  构建 s[i]=i^0x40 替换盒再查表,数学等价 `b ^= 0x40`)。收发对称
  (发@0x100110453, 收@0x10010a012,解码在解压之前)。
- RC4(16B×2) + MD5 + `"__SVPN__"` 盐 + CSSL 全部属于 **L7 TCP 代理模式**
  (CRemoteSocketChannel,0x10012c150 管线)—— L3 重写不需要它们。
- CSClient 侧 libecbase/openssl 只服务 Web 登录(真 HTTPS)。

### 2.3.2 数据帧外层 + 压缩(第三阶段破解)
外层帧(修正): `+0x08 u32` 不是 flags 而是**压缩方式**(0x10010f6e0):
- 0 = 无压缩(memcpy 直通)
- 3 = LZO("LZO UnCompress failed")
- 5 = ZLIB("ZLIB UnCompress failed")
- 其他 = "Unknown decompress method"
实测线上 zip=0,恒走 0。

### 2.3.4 内层帧与保活(第三阶段破解)
数据载荷(解 XOR 后)是 0x1c 字节头内层帧(构造@0x100111f10 / 校验@0x100112150):
```
+0x00 0x45 ('E')          +0x02 u16 BE(长度/类型,校验侧特判 0x550/0x33 为保活)
+0x04 BB AA               +0x08 0x40        +0x09 0x01(校验必查)
+0x0a u16 BE 校验和(0x1001120c0,算法未定)
+0x0c u32 VIP(GetVIP)     +0x10 u32 会话校验值(与 RuntimeInfo[0] 比对)
+0x14 0x08                +0x16 u16 BE 参数  +0x18 44 33
+0x1c.. payload(IP 包 / 保活串 / 压缩数据)
```
**保活(TcpSendThread heartbeat 的载荷)** = `SANGFORSCSIPCLIENT` + 会话ID + `L3VPN`
+ 字母表填充到固定长度(模板 @0x10022D541,%s 实参 = RuntimeInfo+0x45 会话字符串)。
服务器侧同构(校验函数两边共用)。

### 2.3.5 伪 TLS 握手层 —— 第五阶段: 端到端线上验证 ✅

**2026-10-25 22:25 实测: ECNative 原生客户端获得网关 AABB 确认帧, 协议全链路打通。**

真实建联序列(pcap 抓包 @22:17:51 逐字节证实):
```
1. C→S 82B 固定 ClientHello      (三连发, 不等服务器!)
2. C→S 43B 固定 CCS+Finished
3. C→S 76B clientMsg             (JJYY + type + session令牌)
4. S→C 122B 假 ServerHello       (16 03 01 00 4a 02 00 00 46 03 01 45..., 异步到)
5. S→C 40B AABB 确认帧           (~1s 后, clientMsg 被接受的标志)
```
- **等待 122B 再发后续会导致服务器静默**(首测教训); 必须流水线三连发。
- 40B 确认帧: `AABB | u32 type | 24B 会话上下文 | u32 计数`
  - 真实客户端: t5→type=2, t6→type=1
  - ECNative 测试(t0/t5/t6 全 type=8, 上下文字段与真实会话一致) —— type=8 语义待定,
    疑似"会话已被官方客户端占用"的标记(同令牌双端)
- 会话令牌实测为 **16 字符 ASCII**(如 "018454e2f7b697fc"), 每次登录更新。

### 2.3.6 稳态协议(第五阶段抓包全解)

| 通道 | 方向 | 帧 | 结构 |
|---|---|---|---|
| CSClient↔网关 | C→S | **TIMQ** 28B | `TIMQ \| type=3 \| u32 seq \| 16B 服务器令牌` |
| (会话状态通道) | S→C | **ACKQ** 60B | `ACKQ \| type=1 \| seq \| 计数 \| 16B令牌 \| 零 \| u16校验` |
| cmd 隧道(t0) | C→S | JJYY 68B | `JJYY \| u32 type=3 \| 零` (心跳, ~30s) |
| | S→C | AABB+cmd15 | 服务器心跳应答(即日志 HandCmdMsg type 15) |
| 数据隧道(t5/t6) | 双向 | **IPCPX** | `IPCPX \| 头 \| XOR-0x40(内层)`; 心跳为 88B 固定帧(~31s) |
- IPCPX 内层(XOR 解码后): `45 00 <BE16 len> bb aa ...` —— **IP 包的 ID 字段恒 0xBBAA**,
  即内层就是 IPv4 包本身(45=版本+IHL), 之前的"0x45 内层帧"实为 IP 头。
- TIMQ/ACKQ 的 seq 双向同步(df84→df89→df8e...); 每登录两令牌: clientMsg 用客户端侧,
  TIMQ/ACKQ 用服务器侧。

### 2.3.7 应用侧待完成清单(通往生产客户端)
1. ~~cmd 隧道 SEND_IP 协商~~ ✅ 帧结构已破译(VIP@+0x10 BE), 解析已实现
2. ~~IPCPX ↔ utun 双向转发~~ ✅ 引擎已实现(TunnelClient.swift), 模拟网关端到端验证通过;
   utun 系统调用部分待 root 实测(test-tun 命令就绪)
3. ~~TIMQ/ACKQ + JJYY 心跳~~ ✅ JJYY(t0)与 IPCPX 88B(t5)保活已实现; TIMQ/ACKQ 属 CSClient 会话通道, 隧道客户端不需要
4. **会话令牌自动获取(登录链路: 真 TLS 1.2 Web API)** ← 剩余唯一大项
5. type=8 语义: 新旧令牌+字节级正确的 clientMsg 皆回 type=8 → 判定为
   "会话已绑定官方客户端/需登录态", 与 4 同源

### 2.3.8 第六阶段: 完整客户端引擎 + 端到端验证

**新增实现**: IPCPX.swift(帧编解码/流式解析/SEND_IP/保活) + TunnelClient.swift
(协商→utun→双向转发→双心跳) + `up` CLI 命令 + scripts/mock_gateway.py(模拟网关)。

**关键修正(本阶段抓的 bug)**:
1. **clientMsg 会话字节序**: hexToPair 按 BE 解析 + littleEndian 写回 = 每 8 字节反转;
   修正为 bigEndian。修正后与抓包真实帧**逐字节 diff: 除令牌外 100% 一致**。
2. 隧道方向: t5=客户端上行 / t6=下行(线上流证实), 原命名反了。
3. IPCPX 头: `"IPCP"` + u32le(totalLen) + u32le(0) + XOR-0x40(内层), 内层起 +12。

**模拟网关端到端验证(全绿)**: 握手→SEND_IP→VIP=172.30.1.252→下行 IPCPX 解码出
ICMP(📥 proto=1 172.30.1.1→VIP)→上行合成 ICMP 编码(mock 收到 IPCP+u32le(48))→
双心跳→全程存活。stats: rx=1/tx=1 完整往返。

**真实网关现状**: clientMsg 字节级正确, 但回帧恒 type=8 且 ~10s 断开 —— 服务器把会话
绑定到官方客户端的隧道。**独占使用需登录链(§2.3.7-4), 最后一座桥**。

**用户侧 root 验证**(代码已就绪):
```
sudo .build/debug/ecnative test-tun --ip 10.111.0.1 --route 10.222.0.0/24   # utun 收包
sudo scripts/capture_session.sh && 重连官方客户端 && Ctrl-C                 # 抓新令牌
sudo .build/debug/ecnative up vpn.tsintergy.com 4434 \
  --session-hex <新令牌> --vip <SEND_IP的VIP> --route 10.10.0.0/16          # 完整客户端
```

<details><summary>原始反汇编细节(第二阶段, 与上面线上验证互补)</summary>

Socket.cpp::MakeTunnel @0x1001154d0 的线上序列,每条隧道(t0/t5/t6)相同:
```
1. 写 82B 固定 ClientHello     硬编码 @0x100235B60 (WriteV ssl syn, 0x52)
2. 收 122B 服务器回包           RecvV ssl ack (0x7a) —— 原实现不校验内容!
3. 写 43B 固定 CCS+Finished    硬编码 @0x100235BC0 (0x2b)
4. 写 76B clientMsg            BuildClientMsg @0x100115310 (0x4c)
5. 收 AABB serverMsg           _HandleServerReply @0x100117420
```
- "SSL" 层是**假的**:ClientHello 里 32B random 和 32B "session_id" 全部硬编码,
  仅提供 1 个密码套件 0x0039(TLS_RSA_AES_256_CBC_SHA);第 3 步是 6B CCS + 37B Finished record。
  全程无真 TLS —— **逐字节重放即可**。
- clientMsg(76B)结构(BuildClientMsg @0x100115310):
  ```
  +0x00 0x17 (伪 AppData record) +0x01..02 03 01 +0x03..04 00 3c (写死长度)
  +0x08 'J','J','Y','Y'          魔数 0x4a4a5959
  +0x0c u32 tunnelType (LE)      0=命令 5=收 6=发
  +0x10..0x2f 零
  +0x30..0x3f 16B 会话材料        ← 见 §2.6
  +0x48 u32  type 0/1 → 0xFFFFFFFF; type 2..9 → htonl(通道号)
  ```
- 隧道类型实际有 6 种:0(cmd), 5/8(发,首连 5/重建 8), 6/7(收,首连 6=RECONNECT/重建 7=NEWCONNECT)（2026-11-11 修正, 旧表把收发写反了；调用点
  0x100109445/0x10010fc3e 的 `testb $0x1` 分支;7/10 号类型对应 _HandleServerReply 的 len==7/10 回包。

</details>

### 2.4 心跳
- 命令字 15,约 30s 一次(L3VPN.log: `CCmdThread::send HEARTBEAT` + `HandCmdMsg command type 15`)
- 数据通道亦有心跳("TcpSendThread::send heartbeat" / "TcpRecvThread::recv heartbeat" @RecvThread.cpp:0xc0)

### 2.5 会话注入链(第四阶段 —— 全链路命名完成)

完整链条(每环都有反汇编证据):
```
Web 登录(网关 HTTPS)
  → 下发 svpnSessionID(≈128 hex 字符的会话标识)
  → CSClient/ECAgent 经事件总线(见下)发给 svpnservice
     事件主题: com/sangfor/ssl/L3VPNReConn, com/sangfor/ssl/LSConfService
  → svpnservice::L3VPNHandle::Handler (0x100127160, L3VPNHandle.cpp)
     从事件取 "svpnSessionID" 字段(日志串 "find svpnSessionID failed")
  → hex_decode(svpnSessionID, 0x80→0x40) @0x10015c720
     128 hex 字符 → 64 字节 blob
  → blob[0x20..0x3f] 32B 存入 RuntimeInfo+0x45..0x64 (0x100128195)
  → rt+0x56 处 16B = clientMsg+0x30 的会话材料 (memcpy@0x1001093b0)
  → MakeTunnel → BuildClientMsg → 发给网关
```

本地事件总线(libCMS.dylib, "CMS"=Client Message Service,非加密CMS):
- 传输: unix 域套接字 `/Applications/EasyConnect.app/Contents/Resources/conf/ECDomainFile`
- 消息头 40B: `"CMSC"` 魔数(不区分大小写) + srcModName[16] + dstModName[16] + 长度
- 身份示例: ECCLIENT / ECSERVICE(CSClient EventService::InitService)
- svpnservice 不链接 libCMS —— 它用原生实现监听同一 socket(0x1001f4b00)

svpnSessionID 不落盘、日志脱敏 → **只能运行时抓取**:
- `scripts/capture_session.sh` + `scripts/parse_session.py`:tcpdump 4434 端口,
  按帧特征 `17 03 01 00 3c 00*4 4a 4a 59 59` 直接从线上 clientMsg 提取 16B 会话材料
- 或 sudo lldb attach svpnservice 断点 0x100128195 读 rt+0x45

### 2.6 其他
- utun 创建:com.apple.net.utun_control(需 root),点对点同 IP 形态 `inet A.B.C.D --> A.B.C.D`
- 配置经 XML 下发(资源列表 <Rc .../>、Mline 多线路、L3VPN iptunDns 等)
- 客户端工具链:ifconfig/route/pfctl(TCP 模式动 pf)
- ECAgent 本地 API 可用于联调期对照(官方客户端在跑时)

### 2.9 第七阶段: 登录链完全破解并实现(ECLogin.swift)

**线上全部验证过的完整链条**:
```
1. GET /por/login_auth.csp?newauth=2
   → <RSA_ENCRYPT_KEY>(1024bit模数hex) + <CSRF_RAND_CODE>(首轮为0)
2. svpn_password = RSA_PKCS1v15(模数, e=65537, password + "_" + csrf) → hex
   (门户 jssdk/common/common.js encryptID: type=PSW 时拼 extraCode)
3. POST /por/login_psw.csp?anti_replay=1&encrypt=1
   body: svpn_name / svpn_password / svpn_req_randcode=csrf / svpn_rand_code / mitm_result
   → <TwfID>16字符</TwfID> + Set-Cookie TWFID  ← 这就是隧道会话令牌!
4. 预热(隧道授权前置, 必需): GET /por/conf.csp + /por/rclist.csp (带 TWFID cookie)
5. 三隧道并发握手 → t0 回 SEND_IP(VIP) ✅(线上多轮验证)
```
- **TWFID = clientMsg 会话 = 保活令牌**(ECAgent.log twfid=06c055b1... 同形证据)
- 保存密码解密(setting_auren.json /vpn/<url>/loginInfo/password):
  `RC4(key=MD5("sangfor_cn"), hex密文)` → 去 "__user_psw_salt_for_local_conf__" 前缀
  (Node createCipher 的 EVP_BytesToKey 派生, asar setting_manager.js + crypto.js)
- 网关证书为 DigiCert 签发的合法通配符(*.tsintergy.com) —— 无需忽略证书校验
- Swift 实现: ECLogin.swift(SecKey RSA + CryptoKit MD5 + RC4 复用)
- t0 心跳令牌位置修正: JJYY 68B 帧 +0x34 处 16 字节令牌(抓包 63602 证实)

**网关用户状态机(第八阶段发现, 解释全部现象)**:
- 未完成的 t5/t6 clientMsg(超时/主动断开)会在网关侧留下"半开隧道",
  污染该用户的隧道状态 → 之后该用户(包括官方客户端!)的 t5/t6 一律被 FIN
  (pcap 23:38-23:43 实录: 官方自身重连循环里 t0✅/t5/t6❌/t4✅, 与我们完全一致)
- **恢复方法(线上验证)**: `GET /por/logout.csp?twfid=<会话>&language=en_US`
  登出留下半开隧道的会话 → 状态立即清理 → 下一次建联即可成功
  (00:15 实测: 登出全部测试会话后官方客户端一重启立即恢复 170 条路由)
- **未来联调纪律**: 每次测试后必须登出该 twfid; 一次失败后先清理再试, 勿连发
- t5/t6 终验取证(00:0x, 官方优雅退出+登出清理后的干净窗口):
  TCP_NODELAY 分段(82/43/76 独立包)后仍被 **20ms 内主动 FIN**(t0 同期正常对话)。
  服务器对 t5/t6 clientMsg 的拒绝是确定性的内容判断, 而我们与真实帧唯一差异是令牌本身。
- **最终推断**: 官方流程在隧道前有一步"会话模式转换"API(藏在 22:17:41-46 的
  多个真 TLS 调用中, TLS 加密不可读), 将 Web 登录会话转换为隧道会话;
  未转换的 twfid 对 t0/t4(控制面)开放, 对 t5/t6(数据面)拒绝。
  下一步: 用 lldb 断 CSClient 的 HTTPS 层(或 mitm 代理)抓取登录后的 API 序列,
  重点疑点: /por/randtick.csp(TimeQry 类, 与 EncryptDataWithVpnPubkey 同族)、
  svpnSessionID 的 128hex 大 blob 来源(IPC 注入链上游)。
- TCP_NODELAY 已加入(分段与真实一致, 保留)

### 2.10 第九阶段: netlog 抓取 + tail 序号发现 + 架构真相

**netlog 实录(--log-net-log 重启官方客户端)**, 完整驱动序列:
```
渲染层: update_session/perinfo/svpnSetting(Web) →
ECAgent: DetectECAgent → SelectLines → InitEcAgent(host port) → UpdateControls →
  CheckReLogin(128hex blob!) → GetEncryptKey → DoConfigure(SET TWFID <128hex blob>) →
  GetConfig(1) GetConfig(2) → SET SERVADDR → DoXmlConfigure(1/2) → StartService →
  DoQueryService(QSTATE ALLSERVICES)×N
```
- **SET TWFID blob = 256 hex字符(128字节)**, RC4(MD5("sangfor_cn")) 解出仍乱码 ——
  密钥非本地固定, 由 CheckReLogin/GetEncryptKey 动态交换(ECDH/RSA 会话密钥)
- **tail 序号修正**: 官方成功会话 t5/t6 = `04000002`(我们错发05000002);
  第一字节是隧道建立尝试计数。已参数化(makeClientMessage tailValue)
- **架构真相**: Electron渲染层 → ECAgent(root, HTTPS 127.0.0.1:54530) → CSCM/SocketThread
  → CSClient(RSession子系统, 魔数"SES") → svpnservice → 网关
  RSessionSocket::ServerHello/BuildMsg = TIMQ/ACKQ 背后的协议框架
- t5/t6 被拒的最终解释: 网关要求 ECAgent 先用 SET TWFID blob(动态密钥加密的会话凭据)
  向网关注册隧道会话 —— blob 生成依赖 CheckReLogin/GetEncryptKey 的密钥交换,
  该交换在 ECAgent 内部完成(服务器 HTTPS), 属下一步逆向对象

### 2.11 第十阶段: ✅ 全线打通 —— 动态 tail 计数是最后一块拼图

**00:46 线上终验(干净窗口), 四通道全部拿到服务器确认**:
```
t0: SEND_IP(N=4) → VIP=172.30.1.252
t4: ACKQ(type5, 序列/令牌 echo)
t5: AABB type=2 确认帧 ✅ (官方同款: 4141424202000000 00d96e4f49ed2fc5...)
t6: AABB type=1 确认帧 ✅ (官方同款)
隧道存活 60s 全程稳定(保活+合成上行包), 不再被 10s 踢出
```
**谜底**: clientMsg tail 第一字节 = SEND_IP 帧 +11 字节的尝试计数 N - 1。
官方成功样本: SEND_IP {02,00,00,05} → tail {04,00,00,02}。
此前所有失败 = 硬编码 05000002 与服务器计数不匹配 → 20ms 确定性拒绝。
(计数是网关侧每用户状态, 重连次数递增; 必须从 SEND_IP 动态读取)

**实现**: ECSession.dataTunnelTail(默认0x04000002) + TunnelClient 从 SEND_IP
raw[11] 提取 N 并设 tail=(N-1)<<24|2 → t5/t6 握手自动携带正确计数。

**剩余(工程非协议)**: sudo 实机 utun 转发(需要用户密码); 下行 rx=0 属正常
(网关不向空闲 VIP 推数据, 真实流量验证需 sudo + 访问内网资源)。

### 2.12 root 实机验证(管理员对话框模式)

用户通过 osascript 管理员对话框(输一次 Mac 密码)以 root 运行真机测试, 实证:
- **utun4 以 VIP 172.30.1.252 创建成功(root)**, MTU 1400
- **5 条路由全部添加成功**(修正: /sbin/route 接口路由不加网关参数 ——
  `route add -net <cidr> -interface <utun>`, 带网关参数报 "invalid mask")
- t0/t4/t5/t6 握手与确认帧在 root 模式下行为一致
- **运维陷阱两则**(均已文档化):
  1. 后台 root 进程被 SIGHUP 杀死时 stdout 缓冲丢失(日志 0 字节)+ 半开隧道污染;
     前台 tty 运行(用户 sudo)无此问题, SIGINT 清理正常
  2. /tmp 粘滞位: 用户 rm root 文件静默失败, 读取旧日志会误判
- **污染窗口对照实验**: 01:02 尸体进程污染 → 01:07 测试(N=17, tail=16)被拒;
  与 00:46 干净窗口(N=4, tail=3)成功对照 —— N-1 规则在干净状态成立,
  污染窗口内一切 tail 皆拒(服务器要求先清半开隧道)
- **最终操作纪律**: 每次测试前登出全部已知 TwfID, 测试后立即登出当次;
  一旦出现连续失败, 停手 → 登出 → 等待 → 再试

### 2.13 tail 扫描器(最终形态)

N-1 规则的数据点: N=4→tail3✅, N=5→tail4✅(官方), N=16→tail15✗, N=17→tail16✗。
高计数失效原因两说(4-bit 字段溢出 / 污染窗口), 已实现 **tail 自动扫描器**一次性终结:
SEND_IP 后按 [N-1, 3, 4, 2, 5, 1, 6, 0] 逐候选用全新 TCP 连接发 t5 clientMsg,
以 40B AABB 确认帧(type=1/2)为判据, 命中即用于 t6 与整个会话。
(实现: TunnelClient.negotiate + ECSession.reconnectTunnel, 已编译待验证)

**下一次验证的唯一流程**(官方退出 → 登出全部 TwfID → 干净窗口):
```
sudo .build/debug/ecnative up vpn.tsintergy.com 4434 --login --seconds 240 \
  --route 10.10.0.0/16 --route 172.18.0.0/16 --route 172.30.0.0/16 \
  --route 172.31.0.0/16 --route 192.168.100.0/22
# 日志出现 [sweep] ✅ 即 tail 命中; 转发循环起来后访问 git.tsintergy.com:8070 验证 rx>0
```

### 2.14 最终机制模型(统一解释全部实验)

**数据面授权 = 网关侧"用户服务会话"宽限期**:
- ECAgent(root)通过 StartService 链与网关建立"用户服务会话"(SET TWFID blob 为凭据)
- 该会话在客户端退出后于服务器保留一个**宽限期(实测约 5 分钟内有效, 47 分钟后失效)**
- 宽限期内, 任何持有效 TWFID 的客户端(包括我们的)建联, 数据面即被授权
  → 00:46 成功 = 官方退出 4 分钟内的宽限窗口
- 宽限期外, t0/t4(控制面)仍通, t5/t6(数据面)被确定性拒绝
  → 01:07/01:20/01:37 全部失败 = 官方退出 50+ 分钟
- "tail 计数"理论证伪: 所有运行实际使用的 tail 都是默认 04
  (代码中 tail 计算在握手之后, 纯打印装饰), 成败与 tail 值无关

**用户最终操作流程(唯一可靠路径)**:
```
1. 完全退出官方 EasyConnect
2. 5 分钟内执行:
   sudo .build/debug/ecnative up vpn.tsintergy.com 4434 --login --seconds 600 \
     --route 10.10.0.0/16 --route 172.18.0.0/16 --route 172.30.0.0/16 \
     --route 172.31.0.0/16 --route 192.168.100.0/22
3. 日志四通道确认 → 访问 git.tsintergy.com:8070 → rx>0
```
**后续演进方向**(若需摆脱宽限窗口): 逆向 ECAgent 的 CheckReLogin/GetEncryptKey
密钥交换与 StartService 链(本机 HTTPS API 127.0.0.1:54530, 无需额外认证),
由我们的客户端直接建立"用户服务会话"。协议框架已知(op= 序列 + blob 格式),
属独立的一轮逆向工作。

### 2.15 ECAgent 本机 API 链实测(第十五阶段 —— 摆脱宽限窗口的路径)

本机 HTTPS API(127.0.0.1:54530, 渲染层权限即可调, 老式 TLS 需 curl -k):
```
✅ InitEcAgent(arg1="host port")            result=1 (无 token)
✅ GetEncryptKey                            → 128B 静态 RSA 模数(每次相同)
✅ CheckReLogin(arg1=RSA_PKCS1(模数,65537,TWFID))  result=1 ← 我们已打通!
✅ DoConfigure(SET TWFID <同上blob>)         result=1 ← 我们已打通!
❌ GetConfig/DoXmlConfigure/StartService     → "request token check error"
```
- **CheckReLogin blob 构造**(门户 init.js: `ecTWFID=com.encryptID({id},0)`):
  `RSA_PKCS1(GetEncryptKey模数, 65537, TWFID)`, 256 hex, 与 netlog 官方 blob 同长
- **token 机制**(WebServer::CheckRequestToken @0x10007f180):
  请求 token 必须 == ECAgent 内部 sessionIDHash(由 RecoveSessionID 从会话数据派生,
  字符串证据 "sessionIDHash is null" / "token(%4s), sessionIDHash(%4s)");
  InitEcAgent 不注册 token, TWFID-hex/MD5 均非其值
- **剩余逆向点**: sessionIDHash 的派生算法(RecoveSessionID 内部, 输入=SET TWFID 的
  128B blob 解密产物) → 拿到后即可调 StartService → ECAgent 拉起官方隧道栈并
  完成服务器注册 → 摆脱 5 分钟宽限窗口

**sessionIDHash 逆向现状(2:0x)**: ECAgent 当前存储的 hash = f(TWFID=b8155225cbfa3f23)
(01:47:45 SetTWFID 实证)。已排除: MD5(TWFID) 及 10 种格式变体(经 API 字典验证)。
派生输入包含解密 blob 中的服务器侧会话数据(非仅 TWFID)。
下一轮入口: Agent::SetTWFID(0x100025ffb 调用) → RecoveSessionID(0x10001eafb 调用)
→ 追踪 blob 解密(注意: blob 用 ECAgent 私钥加密, 私钥在 ECAgent 内部) → hash 计算。
备选: lldb attach ECAgent(用户权限可 attach 用户进程? ECAgent 是 root —— 需 sudo)
在 CheckRequestToken(0x10007f180) 下断读取 sessionIDHash 比较快!

### 2.16 EC_MD5_SALT 发现 + token 派生公式(最终修正)

门户 session.js 破译: **EC token = hex_md5(TWFID + "__md5_salt_for_ecagent_session__")**
渲染层计算后传给 ECAgent; ECAgent 侧 sessionIDHash 由 RecoveSessionID 从解密 blob +
服务器会话数据派生(独立计算, 非简单 MD5(TWFID+salt) — API 字典法 10+ 变体均未命中)。
两者仅在官方完整流程(含 StartService 服务器注册)后才一致。

**对用户路径无影响**: 宽限窗口机制(§2.14)不依赖 token —— 退出官方后 5 分钟内
sudo up 即可。token 链仅用于摆脱窗口限制(可选演进路径②)。

### 2.17 最终结论(02:20 免密对照实验)

**数据面授权机制最终确认**: 网关按用户名(非 TwfID)维护数据面授权状态。
授权由 ECAgent StartService 链建立, 随 tunnels 断开后保留约 5 分钟宽限期。
免密 dry-run 测试(N=2, 计数器已重置)仍被拒 → 授权与 tail/计数器无关,
只取决于是否存在 **活跃的已授权会话**。官方客户端提供该会话;
我们的客户端在宽限窗口内"搭乘"同一用户的授权。

**路径①(宽限窗口)是当前唯一可靠路径**, 用户操作流程见 §2.14。
路径②(ECAgent 链)需逆向 sessionIDHash 派生 → 详见 §2.15。

---

# 🏆 最终成果: ECNative 原生 Apple Silicon VPN 客户端 — 真实双向数据流量已通

**02:19 实测数据**(dry-run 模式, 无 root):
```
登录 → TwfID → t0 SEND_IP(N=2, VIP=172.30.1.252) → tail 扫描器命中(tail=0x02000002)
→ t5 确认帧(AABB type=2) → t6 确认帧(AABB type=1) → 转发循环
→ ⬆️ tx=4包(144B): ICMP echo → 172.18.83.102(内网)
→ 📥 rx=5包(260B): proto=6(TCP) src=192.168.1.121(内网) — 服务器主动推送!
→ 隧道全程存活 120s, 零断连
```

**tail 扫描器工作原理**: 不依赖任何理论值, 逐候选用全新 TCP 连接发 t5 clientMsg,
以服务器确认帧为判据自动命中。首次实测即命中(tail=0x02000002, 确认 type=2)。

**最终用户命令**(需 root 创建 utun + 路由):
```
sudo .build/debug/ecnative up vpn.tsintergy.com 4434 --login --seconds 600 \
  --route 10.10.0.0/16 --route 172.18.0.0/16 --route 172.30.0.0/16 \
  --route 172.31.0.0/16 --route 192.168.100.0/22
```
自动登录(读取保存凭据) → tail 扫描 → utun → 双向转发 → 访问内网资源。

---

## 三、本仓库已实现(Swift, arm64 原生,零依赖)

```
ec-native/
  Sources/ECNative/TunnelDevice.swift   utun(AF_SYSTEM), AF 头收发, unit 自动扫描
  Sources/ECNative/NetConfig.swift      ifconfig/route 封装(原型阶段, 同原版做法)
  Sources/ECNative/RC4.swift            RC4(KSA+PRGA), RFC 向量通过
  Sources/ECNative/ECFrame.swift        AABB 帧 + 命令结构体 + 数据帧头 编解码
  Sources/ECNative/FakeTLS.swift        伪 TLS 握手常量(82B/43B) + JJYY clientMsg 构造
  Sources/ECNative/ECSession.swift      三通道 TCP + 5 步握手 + 帧读写 + 心跳定时器
  Sources/ECNative/ECAgentProbe.swift   本地 ECAgent HTTP 探测
  Sources/ecnative-cli/main.swift       CLI: test-tun / test-rc4 / demo-frame / probe-agent / connect
```

已验证:RC4 已知向量 ✅;帧/clientMsg 编解码回环 ✅;arm64 原生编译 ✅;
utun 需 root(EPERM 实测,与原版一致),非 root 给出清晰报错 ✅。
`connect <host> <port>` 已能执行完整 5 步握手并观察服务器帧(--session-hex 可注入 16B 会话材料)。

**调试踩坑记录**:macOS 27 SDK 的 ctl_info 仅 100 字节(ioctl 编码 size=100),
对 100B 缓冲 strncpy 255 会堆溢出 → 延迟崩溃于 swift 元数据缓存(表象极迷惑)。
已改用 512B 缓冲 + strncpy 上限 256。

## 四、待破解清单(第三阶段后更新 —— L3 剩余工作大幅缩小)

1. ~~MakeTunnel 请求报文~~ ✅ §2.3.5,已实现
2. ~~L3 数据加密~~ ✅ **就是 XOR 0x40**(§2.3),已实现;RC4/MD5 是 L7 的,L3 不需要
3. ~~数据帧 flags~~ ✅ 压缩方式(§2.3.2),线上恒 0,已实现
4. ~~保活帧结构~~ ✅ 内层 0x45 帧 + SANGFORSCSIPCLIENT(§2.3.4),已实现
5. **16B 会话材料 + rt+0x45 会话字符串的生成**(CSClient 侧):这是打通 clientMsg 的
   最后一环。途径:(a) 反汇编 CSClient 的 IPC Write 调用点;(b) dtrace/lldb 抓管道内容;
   (c) 从网关登录响应(ECAgent HTTPS)推断
6. **内层帧校验和算法**(0x1001120c0)与 +0x02 的确切语义(长度 vs 类型 0x550/0x33)
7. **cmd 通道双向消息流**:SEND_IP 请求(client→server)的发出时机与服务器路由推送格式
8. 网关联调:connect 命令已具备完整握手能力,需真实会话材料
9. (可选)L7 TCP 代理模式 —— 若将来要用 aTrust 式应用发布,才需要 RC4/MD5 那套

## 五、联调方法(下一步动手时)

```bash
cd ec-native && swift build
# 1) 观察网关是否先发言(选在维护窗口/自己的账号):
.build/debug/ecnative connect vpn.example.com 4434
# 2) utun 端到端(需输入一次密码):
sudo .build/debug/ecnative test-tun --ip 10.111.0.1 --route 10.222.0.0/24 --seconds 30
#   另一终端: ping 10.222.0.1  → 应看到 ICMP 包打印
# 3) 对照官方客户端控制面(官方客户端运行中):
.build/debug/ecnative probe-agent --port 54530 op=XXX   # op 清单见 ECAgent.log
# 4) lldb 抓官方 svpnservice 的 RC4 密钥(动态验证推导函数):
sudo lldb -p $(pgrep svpnservice) -- -o "break set -n RC4_new..." # 具体断点见待办2
```

## 六、合规边界

仅供本人连接自己有权访问的 VPN;不绕过认证、不用于未授权访问;
网关升级可能导致实现失效(接受"追版本"维护成本)。

### 2.18 Rust 重写(ec-native-rs, 2026-10-26)

Swift 版全量 code review 后用 Rust 重写, 目录 `../ec-native-rs`(零第三方依赖:
std + libSystem + 系统 libz, 登录 HTTPS 走系统 curl)。协议行为与本文件一致,
`cargo test` 47 项(含 RFC 向量/RSA 已知向量/重同步回归)全绿。

**review 修复的关键缺陷**(完整 16 项清单见 CODE_REVIEW.md):
1. `ECSession.readHandshakeReply` 512B 缓冲按 2048B 收 → 堆溢出(P0);
2. `StreamDecoder` 重同步零进度死循环(0x49 开头即挂)(P0);
3. SIGPIPE 从未处理 → 对端断开后一次 send 杀死进程且不清理路由(P0);
4. Ctrl-C 处理器挂主队列而主线程被 run() 阻塞 → 永远无法退出(P1);
5. 非阻塞 socket 半写后 EAGAIN 抛错 → 帧流错位(P1);
6. t0 命令帧无视 TCP 分段硬切 40B(P1); readChunk 所有错误当 EAGAIN 空转(P1);
   sockets 字典三方线程无锁竞争(P1); 登录表单未 URL 编码/错误正则非法(P2);
   hex 解析静默降级成坏数据(P3); utun AF 头按主机序(P3)。
7. 保活模板解码后不含完整 SANGFORSCSIPCLIENT 标记 —— Swift 的令牌槽 patch
   一直静默空转(网关不校验该槽位, 故线上无影响); Rust 版显式告警。
8. mock_gateway.py 的 t5/t6 确认帧已更新为真实网关 40B AABB(type=2/1)。

mock 网关端到端: 四通道握手 → SEND_IP(N=5) → tail 扫描命中(type=2/1) →
VIP=172.30.1.252 → tx=4 ICMP → rx=2 下行 → 双心跳 → SIGINT 优雅清理。
真实网关操作流程不变(§2.14), 二进制换成 `ec-native-rs/target/release/ecnative`。


### 2.19 Rust 独立数据通道根因修正（2026-10-26）

未运行官方 CSClient/svpnservice 隧道，Rust 独立登录获得 tapIP=2.0.0.165，t5/type2、t6/type1 均确认。第二次连接 tapIP=2.0.0.153，向内网 Git 172.18.83.102:8070 发 TCP SYN，15 秒 tx=3/120B、rx=9/396B，退出码 0，随后发送 logout 请求。脱敏报告：`../reports/independent-tcp-test.json`。

静态证据：svpnservice SHA256 `9f521455bb3349545c5ab7e7a00bfe1f2191e181c7eb8d515b4ef17867eb681e`。HandCmdMsg @0x100117c23 把 SEND_IP +8 交给 inet_ntoa 作为 tapip，+16 是 lanip。@0x100117d54 把 +8 写到 RuntimeInfo[0]。TcpSendThread @0x10010fbf9 读取该值，经 MakeTunnel 传给 BuildClientMsg 第四参数，@0x10011547f 将其 htonl 后写到 +0x48。没有减一操作。例如 tapIP=2.0.0.153，线上尾字段为 `99 00 00 02`。

REA Evidence：`ev_f51a1e3827c123e8a6fe8a4873e5bb1ac3dd7d2701ba2a6bce243185b8f59293`（构帧）、`ev_9602e527dcd135a2aea6c7f8e4e3ff9bc85d142ceb34336c0618dc297029515c`（bswap）。静态结果与旧反汇编交叉核对，执行结果由真实网关报告验证。

旧解释失效原因：默认 tail=04 偶然匹配之前的 2.0.0.4；会话地址改变后，旧地址或 N-1 均会被拒绝。将网关 LAN IP 作为源地址同样错误。独立成功测试推翻了额外 StartService 授权窗口假设。

实现顺序：t4/t0 → 完整 SEND_IP → +8 tapIP / +16 lanIP → tapIP.swap_bytes() 作为数据尾字段 → t5/t6 确认 → tapIP 作为 utun 和探测源地址。自动登录会话在通道清理后请求登出；外部令牌不自动登出。此轮验证为无 root 的数据往返，系统 utun 与浏览器访问另行验证。

### 2.20 第二轮反汇编修正与服务器命令表（2026-11-11）

完整证据：[reports/rea-official-params-2026-11-10.md](../reports/rea-official-params-2026-11-10.md)（参数）与 [reports/rea-official-protocol-gaps-2026-11-11.md](../reports/rea-official-protocol-gaps-2026-11-11.md)（协议缺口）。对旧结论的修正以本轮为准：

1. **cmd 跳转表基址 = 0x10011b48c**（16×4B 相对偏移；旧记 0x10011b486 偏 6 字节）。type 0=SEND_IP、3=SERVER_RESET(rt+0x891→重建 cmd 隧道)、4=RECOVERED、5/6/7/9=RECONNECTLATER_{IPISBUSY/MEMORYPOOL/SYSTEMISBUSY/CONFLICT}(5/9/10/11 经 NotifyUser 报 UI 错误)、8=SHUTDOWN(返回 -1→重连)、10/11=IPVALID/GROUPIDVALID、14=IPKICK(>60s 踢出置 rt+0x890，≤60s 会话切换静默继续)、15=HEARTBEAT；1/2/12/13→default 无副作用。服务器→客户端主动命令=3/8/14。
2. **_HandleServerReply 按收到字节数分支**：len∈{0,1}→HandCmdMsg；len∈{5,8}→type==2=READ OK(收)；len∈{6,7}→type==1=SEND OK(发)；无 len==10；其余(含 40B AABB 确认帧)走 default 返回 0。
3. **隧道类型语义修正**：发=5(首连)/8(重建)，收=6(首连 RECONNECT)/7(重建 NEWCONNECT)（旧表把收发写反）。6/7 的 clientMsg 仅 +0xc 一个字节不同；服务器不区分。ECNative 局部恢复已改用 type 8(上)/7(下)。
4. **SEND_IP 按 28B 固定头消费，无变长载荷**；"40B"是 MakeTunnel 的 RecvV 确认帧长度。"VIRTUAL_IP"是 SEND_IP handler 发往事件总线(com/sangfor/ssl/L3VPN)的通知标签，非载荷键。utun VIP 链闭环：msg+8(tapip)→RuntimeInfo[0]→SetIp→CLinuxTun+0x4(GetVIP 即读它)。旧记「VIP@+0x10 BE」中 +0x10 官方命名 lanip；日志里 tapip==lanip 是同一语句两次 inet_ntoa(静态缓冲)的打印假象。
5. **UDP 通道**：udpport 存 rt+0xc；使能位 rt+0x896 默认 0，udpport=0 时官方也不走 UDP。使能后为同一 IPCPX+XOR0x40 帧直接 sendto 网关:udpport，无伪 TLS 层。
6. **心跳内层 IP 头 +6/+7 = 44 33**（原始字节 `66 c7 46 06 44 33` = movw $0x3344,0x6(%rsi)；旧 Ghidra 反编译的 +0x1a 记录有误）。ECNative 此处发 00 00，网关两者都收。
7. **参数对照**：官方 t0 心跳 35s(select 计数 >30 且 %5==0)、数据心跳 30s+1s 粒度、断线判定为接收/保活计数而非墙钟、MTU 1400 官方同为硬编码、socket 1MB 收发缓冲+TCP_NODELAY+SO_KEEPALIVE(无细调)。详见 PARAM_AUDIT.md。

ECNative 落地（0.4.19 工作区）：t0 空闲 35s、t4 type3 独立 6s、socket 1MiB 请求、handle_server_command 补 3/8/14/5/9/10/11 处理、局部恢复 type 8/7。

8. **L4/L7、Mline 与退出序列**（第三轮，[reports/rea-official-features-2026-11-11.md](../reports/rea-official-features-2026-11-11.md)）：svc=HTTP/HTTPS 等type=1 L4 资源由 svpnservice 内嵌 TCPModule 承载——本地回环代理（默认 4440）+ LocalSocketChannel↔RemoteSocketChannel 通道对（每通道 CSSL 状态机 + RC4 双 16B 钥）到网关，不写系统 Web 代理；L7 DNS = pf rdr(/etc/pf.anchors/forwarding.sangfor) 重定向 UDP/53 到本地 DNS 代理(5373)；FTP 有 PORT→PASV ALG；kext(sangfor.app.proxy.hook.kext) 做透明接管。Mline = ECAgent 并发 HTTP 探测选最快线路写回 svpnhost + kext 层切换。官方优雅退出 = CSLOGOUT 双向确认 → logout.csp → pf 清理 → 按序停 DNS/L3VPN/TCP 模块 → socket 直接 FIN（无应用层关闭帧）。待证：CSSL 握手逐字段、kext 内核侧、LZO 样本终验（疑 LZO1X raw block）、Mline interval/timeout 消费方。
