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
| `capture_send_ip.py --host <网关> --seconds 90` | 在终端用 sudo 抓官方建联原始帧并离线解码 SEND_IP/clientMsg（含 AABB 帧后的附加载荷，用于 VIRTUAL_IP 帧变体验证）；也可 `--pcap <文件>` 只离线解析，结果放 `reports/sendip-capture-*` |
| `../macos/test_helper_live.py` | 无账号的已安装助手 IPC 检查，不登录 VPN |

具体参数运行对应工具的 `--help` 查看。`tun_session.py` 复用应用的本机凭据，不把密码写入命令行。

## 同一上传操作的外层 TCP 对照

`capture_upload.py` 是被动采集：由用户执行上传，不生成测速请求，不切换客户端或修改网络设置。与旧的下载诊断分开使用。

先以普通用户编译 SDK socket 采样器：

```sh
xcrun clang -Wall -Wextra -Werror tools/sample_socket_queues.c -o target/sample_socket_queues
```

连接官方客户端后在终端执行（读取 root 进程 socket 与抓包需要 sudo）：

```sh
sudo python3 tools/capture_upload.py --client easyconnect --seconds 180 --label 'official-baseline'
```

看到 `READY` 后先空闲 30 秒，再执行上传，完成后继续保持连接直到采集结束。若上传需要更久，增加 `--seconds`（最长 3600 秒）。记录上传开始/结束时间、文件大小、结果及实际客户端版本。然后断开官方、连接 ECNative，以相同网络、代理模式、文件、目标和操作重做：

```sh
sudo python3 tools/capture_upload.py --client ecnative --seconds 180 --label '填写实际运行版本'
python3 tools/analyze_upload.py reports/upload-easyconnect-时间戳
python3 tools/analyze_upload.py reports/upload-ecnative-时间戳
```

不要同时连接两个客户端。首次优先比较异常发生时的实际版本；当前源码已有未安装验证的 0.4.19 调整，不能把结果标为 0.4.18。若对照 0.4.19，应将它作为不同版本的单独一轮。`--print-plan` 无需 sudo，只输出预备命令。

输出目录权限 0700、文件 0600，包含：

- `queues.jsonl`：每 0.5 秒各 socket 的 PID/fd/代次、端点、状态、内核发送/接收缓冲占用及实际缓冲上限。
- `nettop.csv`：同一批进程的 TCP 指标（包括本机 nettop 提供的 RTT、re-tx、发送窗口），保留原始列名和单位。
- `outer.txt`：网关 TCP 头部、绝对序列号、ACK、窗口、TCP 选项、包长与时间；不输出载荷、不保存 pcap。
- `outer-status.txt`：tcpdump 丢包计数；缺包时不可将序列空洞直接解释成链路丢包。
- `metadata.json`：客户端标签、PID、接口路由、命令、起止时间及错误。
- `upload-analysis.json`：逐连接/方向重复序列字节、未确认序列跨度、零窗口、常见包长、每秒变化及内核缓冲摘要。空抓包也可生成报告。

判断保活是否被业务阻塞时，将 ECNative 日志中的 `[ka]` 入队/写完时间及 `[data-recovery]` 与以上时间轴对齐。内核发送缓冲含未发和已发未确认数据，**不是精确的未确认字节数**；抓包序列跨度也不是内核 bytes-in-flight。网关发来的零窗口约束上传，本机发出的零窗口约束下载。仅凭 88B 长度不能识别保活，包长也不能证明应用 write 边界、批量发送或压缩/加密状态。

采集固定初始 IPv4 网关、接口和 PID，适用于第一阶段稳定网络下的上传对照。全会话重连、网卡切换或引擎 PID 变化后应重新采集；不将它视作网络切换验证工具。第二阶段需另加协议/发送路径证据，第三、四阶段的真实恢复和长期运行尚未由此完成。

离线验证：`python3 tools/test_upload_analysis.py`。采样器另已用本机 TCP socket 验证端点和接收缓冲计数；真实 root VPN 采集仍需终端执行。
