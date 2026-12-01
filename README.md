# ECNative

ECNative 是面向 Apple Silicon Mac 的第三方 EasyConnect 测试版客户端。它使用原生 macOS 界面，可以登录网关、查看授权资源并建立 VPN 隧道。

## 安装前先确认

| 项目 | 当前支持情况 |
| --- | --- |
| Mac | Apple 芯片（arm64），macOS 13 或更新版本 |
| 登录 | 需要可用的 EasyConnect 网关地址和有权访问的账号 |
| 签名 | 安装包采用 ad-hoc 签名，尚未获得 Developer ID 签名和 Apple 公证 |
| 系统权限 | 首次连接需要 macOS 管理员授权，以安装网络助手 |

**0.4.19 已通过离线测试和打包自检。** 该版本的真实网关兼容性、实际吞吐和长期稳定性仍待现场验证。登录后如果能看到资源，请继续确认隧道已连接，并验证实际业务能否访问。 [查看 0.4.19 验证记录](https://github.com/a792275829-cpu/neweasyconnect/releases/tag/v0.4.19)

## 下载与安装

**[下载 ECNative 0.4.19（Apple Silicon DMG）](https://github.com/a792275829-cpu/neweasyconnect/releases/download/v0.4.19/ECNative-0.4.19-arm64.dmg)** · [SHA-256 校验文件](https://github.com/a792275829-cpu/neweasyconnect/releases/download/v0.4.19/ECNative-0.4.19-arm64.dmg.sha256) · [全部版本](https://github.com/a792275829-cpu/neweasyconnect/releases)

1. 打开 DMG，把 ECNative 拖到「应用程序」。
2. 打开 ECNative，填写网关地址、账号和密码。「记住密码」默认开启，密码以明文保存在本机应用配置中。只想临时登录时，可以取消勾选。
3. 首次连接时，在 macOS 系统授权窗口确认安装网络助手。连接成功后，打开一项授权资源，确认实际可访问。

如需校验下载，将 DMG 和校验文件放在同一目录，再在该目录运行以下命令。

```sh
shasum -a 256 -c ECNative-0.4.19-arm64.dmg.sha256
```

安装细节、凭据存储路径、日志和网络助手卸载步骤见 [macOS 使用说明](ec-native-rs/macos/README.md)。

## 从源码构建

客户端界面使用 SwiftUI 和 AppKit，隧道引擎使用 Rust。构建需要 Rust 和 Xcode Command Line Tools。

```sh
cd ec-native-rs
cargo test
./macos/build.sh
```

[开发与测试](ec-native-rs/README.md) · [架构](ec-native-rs/docs/ARCHITECTURE.md) · [版本记录](ec-native-rs/docs/CHANGELOG.md)
