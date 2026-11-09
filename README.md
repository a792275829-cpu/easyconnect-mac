# ECNative 工作区

Apple Silicon 原生 EasyConnect 客户端。开发与构建均在 [ec-native-rs](ec-native-rs/README.md) 内进行。

- `ec-native-rs/src/`：Rust 隧道引擎。
- `ec-native-rs/macos/`：Swift 原生应用、网络助手与打包脚本。
- `ec-native-rs/docs/`：协议研究、架构、审查与版本记录。
- `ec-native-rs/tools/`：离线回归与手动诊断工具。
- `ec-native-rs/dist/`：当前发行安装包与 SHA-256 校验文件。
- `ec-native-rs/reports/`：历次现场验证、诊断报告和抓包文本。
- `EasyConnect_7_6_7_4.dmg`：用于协议研究的官方原始安装包，保留作参考。

```sh
cd ec-native-rs
cargo test
./macos/build.sh
```

旧 `ec-native/` 目录仅剩的研究笔记已合并至 `ec-native-rs/docs/RESEARCH.md`。
