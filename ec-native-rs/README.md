# ECNative

面向 Apple Silicon、macOS 13 及以上的原生 EasyConnect 客户端。Rust 引擎零第三方 crate，依赖 macOS libSystem、libz 和系统 libcurl；SwiftUI/AppKit 应用不需要 Python、Node 或浏览器运行时。

## 构建与验证

在本目录执行，需要 Rust 和 Xcode Command Line Tools：

```sh
cargo build --release
cargo test
cargo clippy --release -- -D warnings
./macos/build.sh
```

应用打包产物写入 `dist/`，版本号取自 `macos/Info.plist`。安装、凭据、网络助手与卸载说明见 [macos/README.md](macos/README.md)。

离线故障注入与恢复策略检查：

```sh
python3 tools/test_stability_mock.py
xcrun swiftc macos/ConnectionRecovery.swift macos/test_recovery.swift -o /tmp/ecnative-recovery-tests
/tmp/ecnative-recovery-tests
```

完整应用离线检查在打包期间运行，入口为 [macos/build.sh](macos/build.sh)。

## 命令行

```sh
target/release/ecnative up <host> <port> (--session-hex <32hex> | --login [--user U] [--password P]) \
  [--vip A.B.C.D] [--route CIDR]... [--seconds N] [--dry-run]
target/release/ecnative routes <rclist.xml>
target/release/ecnative connect <host> <port> [--session-hex <32hex>] [--seconds N]
target/release/ecnative test-tun [--ip A.B.C.D] [--mtu N] [--route CIDR]... [--seconds N]
target/release/ecnative test-rc4
target/release/ecnative demo-frame
target/release/ecnative probe-agent [--port N] <op> [args...]
```

`up` 不给 `--route` 时按门户资源自动推导；`--seconds 0` 为不限时。登录密码可通过 `ECNATIVE_PASSWORD` 传入。`--dry-run` 验证协议而不创建系统隧道；可加 `--probe-tcp IPv4:port` 检查授权目标。自动登录取得的会话退出时请求登出，外部传入令牌不自动登出。

兼容性排查可设置 `ECNATIVE_TIMQ_DELAY_MS=2000` 将首帧 TIMQ 诊断性延后 2 秒发送，或 `ECNATIVE_ROUTE_CLI=1` 使用 route CLI 安装路径。

## 资料与诊断

- [架构与模块职责](docs/ARCHITECTURE.md)
- [协议研究笔记](docs/RESEARCH.md)
- [版本记录与验证过程](docs/CHANGELOG.md)
- [历史代码审查与修复](docs/CODE_REVIEW.md)
- [工具说明](tools/README.md)
- [现场报告索引](reports/README.md)

`dist/` 只放发行包；测试、诊断和抓包结果统一放 `reports/`。单次协议检查或 HTTP 成功不能替代真实系统隧道及业务稳定性验证。

Clash 共存、配置片段导出与交替测速见 [共存诊断说明](docs/CLASH_COEXISTENCE.md)。
