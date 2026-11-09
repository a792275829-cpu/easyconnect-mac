# 项目结构

Rust 引擎负责认证、协议、utun 与路由；Swift 应用负责界面、凭据和网络助手。


| 文件 | 职责 |
|---|---|
| `main.rs` | 命令行入口与参数解析 |
| `health.rs` | 首轮就绪与保活应答期限 |
| `http.rs` | 系统 libcurl 连接复用 |
| `json.rs` | JSON 解析与序列化 |
| `hexutil.rs` / `error.rs` | 十六进制工具与统一错误 |
| `sys.rs` | libSystem FFI(poll/utun/信号) + SIGPIPE/SIGINT 处理 |
| `frame.rs` | AABB 命令帧 + 数据帧头 编解码 |
| `fake_tls.rs` | 82B/43B 握手常量 + JJYY clientMsg/TIMQ |
| `transform.rs` | XOR-0x40 / ZLIB / 内层 0x45 保活帧 |
| `ipcpx.rs` | IPCPX 编解码 + 流式解析 + SEND_IP + 88B 保活 |
| `session.rs` | 四通道 TCP + 握手 + 帧/poll 读 |
| `tunnel_client.rs` | 引擎: 协商/地址绑定/转发循环/心跳 |
| `tun.rs` | utun 设备(AF_SYSTEM) |
| `netconfig.rs` | ifconfig/route 封装 |
| `login.rs` | 登录链(libcurl HTTPS + RSA) + 门户预热 |
| `portal.rs` | 资源快照(白名单字段) + L3VPN 区间→CIDR 路由推导 + DNS 映射 |
| `bignum.rs` | 最小大整数 + RSA PKCS#1 v1.5 |
| `rc4.rs` | RC4(test-rc4 自检用) |
| `agent_probe.rs` | 本地 ECAgent HTTP 探测 |
| `tools/gen_vectors.py` | RSA 测试向量生成 |

macOS 入口为 `macos/ECNativeApp.swift`；进程通信见 `Bridge.swift`，权限边界见 `PrivilegedHelper.swift`，重连策略见 `ConnectionRecovery.swift`。
