# 历史 Swift 实现审查与 Rust 修复


对 Swift 版全量审查发现的 16 个问题(按严重程度)。所有问题在 Rust 版中已修复,
源码中以 `#[FIX]` 注释标注对应位置。

## P0 —— 崩溃/挂死(必现路径)

### 1. 堆缓冲区溢出: `ECSession.readHandshakeReply`
`buf` 分配 512 字节, 但 `recv(fd, base+total, 2048-total)` 最多写 2048 字节。
确认帧一旦分两次到达(线上常态), 即写越界堆内存, 崩溃点延迟且表象随机。
**Rust**: `read_available` 动态 Vec + 分块 recv, 上限 256KB(`session.rs`)。

### 2. 100% CPU 死循环: `IPCPX.StreamDecoder.feed`
缓冲以 `0x49`('I')开头但非 "IPCP" 时, `firstIndex` 命中位置 0,
`removeFirst(0)` 零进度 → 无限循环。下行流是攻击者可控数据, 必现挂死。
**Rust**: 重同步始终至少前进 1 字节(`ipcpx.rs`, 带回归测试 `resync_never_hangs`)。

### 3. SIGPIPE 未处理
全程未设 `SO_NOSIGPIPE`/`signal(SIGPIPE, SIG_IGN)`。服务器断开后任何一次
`send` 直接杀死进程 —— 来不及清理路由, 还给网关留下半开隧道
(RESEARCH.md §2.12 的污染来源之一)。
**Rust**: 启动即忽略 SIGPIPE + 每 socket 设 SO_NOSIGPIPE 双保险(`sys.rs`)。

## P1 —— 功能失效/数据损坏

### 4. Ctrl-C 永远无法退出: `main.swift` 信号处理
信号处理器挂在 main 队列, 而 main 线程被 `client.run()` 同步阻塞,
SIGINT 又被 `SIG_IGN` —— 进程只能等 `--seconds` 自然到期, cleanup 不执行。
**Rust**: 信号处理器只置原子标志, poll 循环每轮检查后优雅清理
(已实测: 运行中发 SIGINT → "[exit] 收到 Ctrl-C" → stats → 清理 → 退出)。

### 5. 非阻塞 socket 半写破坏帧流
`readHandshakeReply` 把 socket 切成非阻塞后不复原; 此后 `sendAll` 遇 EAGAIN
在**部分写入之后**抛错 —— 前半帧已上线, 后半帧丢失, 帧流永久错位。
**Rust**: 发送期间启用非阻塞模式, 保留短写进度并用 poll 等待可写; 每次发送最多
5s, 同时受运行期限与 Ctrl-C 约束。失败即关闭通道, 避免重发半帧造成错位;
成功后恢复读侧阻塞模式(`session.rs` / `sys.rs`)。

### 6. t0 命令通道无视 TCP 分段
`run()` 按"每 40 字节一帧"硬切: 分段/粘段时错位解析, 尾部残帧直接丢弃。
**Rust**: 重组缓冲 + AABB 重同步(残帧等待后续分片)(`tunnel_client.rs`)。

### 7. `readChunk` 把所有错误当 EAGAIN
`recv` 任何错误(含 ECONNRESET)都返回 nil → 主循环对死连接无限空转。
**Rust**: 错误如实上抛, WouldBlock 才容忍(`sys::read_fd` + `session::read_chunk`)。

### 8. 跨线程数据竞争
`sockets` 字典被心跳 DispatchQueue、`asyncAfter` 全局队列、主线程三方无锁读写;
心跳闭包可能对已关闭的 fd 发送(fd 复用后发到别的连接)。
**Rust**: 单线程 poll 循环, 心跳按截止期驱动, 无线程无锁。

## P2 —— 行为缺陷

### 9. `readHandshakeReply` 固定 sleep 3s + 单次非阻塞读
确认帧晚于 3s 到达即丢失; 且把 ≤2048B 原样返回不解析帧边界。
**Rust**: poll 截止期等待 + 动态缓冲(`read_handshake_reply`)。

### 10. 多处隐式强解包
`sockets[kind]!`、`session.tunnelFD!`、`negotiatedVIP!` —— 状态异常直接崩溃。
**Rust**: 统一 `Result<T, EcError>`, 未连接/未协商显式报错。

### 11. 登录表单不做 URL 编码
`svpn_name=\(user)&...` 直接插值 —— 密码含 `&`/`=`/空格/中文时表单被破坏。
**Rust**: RFC 3986 percent-encode(`login::percent_encode`, 带测试)。

### 12. 登录错误信息正则非法
ICU 正则 `[^]]*` 非法 → `try?` 得 nil → 错误提示回退成整页 HTML。
**Rust**: 手工 `extract_between`(`login.rs`, 带测试)。

### 13. 解压路径未接入引擎
`readFrame` 支持 zip≠0 解压, 但引擎实际走的 `StreamDecoder` 不解压
—— 两条路径行为不一致, zip≠0 会话会静默收到未解压数据。
**Rust**: 解压并入 `StreamDecoder.feed`(按外层 +0x08 压缩方式字段)。

## P3 —— 健壮性/正确性细节

### 14. SEND_IP 等待缓冲裁剪丢帧
`acc.count > 65536 → removeFirst(acc.count - 4096)` 可能把跨界帧截断。
**Rust**: 不裁剪, 超过 256KB 显式放弃并报错。

### 15. hex/参数解析静默降级
`hexToPair` 失败返回 (0,0); token 非 ASCII 得空串; `parseVIP` 失败返回 0;
RSA 模数解析跳过非法字符 —— 全部以"看起来正常"的坏数据发给网关。
**Rust**: 严格解析, 出错即报(`hexutil` / `decode_session16` / `parse_ip`)。

### 16. utun AF 头按主机序解析
4 字节地址族是网络字节序, Swift 按主机序 load(打印的 af 值错 2^24 倍)。
**Rust**: `u32::from_be_bytes`(`tun.rs`)。

## 顺带发现(非缺陷, 已优化)

- `makeClientMessage` 的 `channel` 参数从未使用(Rust 版已删除);
- 保活模板解码后**不含**完整的 SANGFORSCSIPCLIENT 标记, Swift 的令牌槽
  patch 一直静默空转(网关实测不校验该槽位, 故无影响); Rust 版对找不到标记
  显式告警, 不再吞掉;
- Swift 版 `mock_gateway.py` 的 t5/t6 确认帧是早期形态(32B/type=8),
  与真实网关的 40B/type=2|1 不符, 已同步修正(端到端验证过)。


## Rust 版复审修复

- 仅清理本次成功添加的路由; dry-run 不删除请求列表中的既有路由。
  通过 Drop 覆盖配置失败、转发错误和正常退出, 重复清理不会重复删路由。
- 发送有绝对截止期并可取消; 覆盖慢接收端的短写、超时及取消测试。
- SEND_IP 等待沿用握手阶段已收字节, 避免跨阶段分片丢失。
- 数据隧道精确读取 122B ServerHello + 40B 确认, 后续业务数据留给转发循环。
- 严格校验确认魔数及完整类型字段(t5=2、t6=1); 拒绝、截断和读取失败均终止协商。

新增回归测试仅使用本地 TCP 和注入的路由操作, 不需要 root 或真实网关。

