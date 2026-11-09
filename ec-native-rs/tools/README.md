# 开发与诊断工具

从项目根目录 `ec-native-rs/` 执行。诊断结果统一写入 `reports/`。

## 离线工具

| 工具 | 用途 |
|---|---|
| `test_stability_mock.py` | 本地假网关六类故障注入，不需要账号、root 或真实 VPN |
| `gen_vectors.py` | 生成 RSA 回归测试向量 |
| `analyze_transport_capture.py` | 分析已保存的 TCP 抓包文本 |
| `data-channel-evidence.json`、`keepalive-evidence.json` | 协议字段与保活布局证据 |

```sh
cargo build --release
python3 tools/test_stability_mock.py
```

## 手动现场诊断

以下工具会访问真实网关、当前业务网络或已安装的助手，按需运行；不要与其他客户端争用同一 VPN 会话。

| 工具 | 用途 |
|---|---|
| `test_manual.py <手册.docx>` | 从手册在内存中读取凭据，验证真实协议；默认输出 `reports/connection-test.json` |
| `measure_connection.py --output reports/connection-timing.json` | 使用已保存凭据，记录脱敏的协议连接耗时 |
| `tun_session.py --seconds 120` | 通过已安装的 root 助手建立真实隧道，省略界面 |
| `diagnose_transport.py --client ecnative --output reports/transport.json` | 对已连接 VPN 做 TCP/TLS/HTTP 诊断 |
| `capture_transport.py --client ecnative` | 在终端用 sudo 抓取 TCP 头和时序，结果放 `reports/transport-capture-*` |
| `../macos/test_helper_live.py` | 无账号的已安装助手 IPC 检查，不登录 VPN |

具体参数运行对应工具的 `--help` 查看。`tun_session.py` 复用应用的本机凭据，不把密码写入命令行。
