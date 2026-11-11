# ECNative macOS 原生测试版

SwiftUI/AppKit 界面，内置零第三方依赖的 Rust 引擎。应用运行时不需要 Python、Node、浏览器或开发工具。面向 Apple Silicon，最低 macOS 13。

## 构建与安装

```sh
./macos/build.sh
```

产物只有 `dist/ECNative-0.4.19-arm64.dmg`：打包全程在 `/tmp` 完成，`dist` 不留 `.app` 副本，安装后的应用位于 `/Applications/ECNative.app`。把 DMG 中的应用拖到 Applications 即可（装完记得推出磁盘映像，否则启动器会出现两个同名图标）。当前使用本机 ad-hoc 签名，尚未获得 Developer ID 签名和 Apple 公证。

## 登录与资源

从 DOCX 操作手册导入网关、账号和密码，也可以手动填写。“记住密码”默认开启，按用户选择，账号密码以明文存储在 `~/Library/Application Support/ECNative/credentials.json`，目录权限 0700、文件权限 0600；应用不再访问钥匙串。偏好设置保留网关、账号与开关。重启后自动填充，自动登录默认关闭、可手动开启。勾选状态在登录表单显示。

认证后展示网关 `/por/rclist.csp` 实时下发的可见授权资源，按资源组排列，支持搜索。点击资源卡片直接用默认浏览器打开其 HTTP/HTTPS 地址；纯网络资源点击后复制地址并提示需用对应客户端访问；右键菜单可查看全部地址或复制。资源不是安装包内置的截图或演示列表。公告区展示与官方客户端一致的本地提示文案（登录入口可点击），登录页底部也有「公告」入口。资源信息采用字段白名单，绝不把原始门户配置中的 SSO 密码派生值或会话材料发送到界面。

账号认证、资源加载、隧道就绪是独立状态。资源列表出现不代表 VPN 数据通道可转发。

## 真实隧道与授权

“真实连接”首次通过 macOS 管理员授权安装网络助手。助手由 launchd 启动，安装在 `/Library/PrivilegedHelperTools/local.ecnative.network-helper`，配置在 `/Library/LaunchDaemons/local.ecnative.network-helper.plist`。之后的连接、断开重连及重启应用复用助手，无需重复输入管理员密码。安装授权被取消时会回到连接页，不会降级到逐次提权。

助手只接受安装用户的本地 socket 请求，校验对端 UID、会话路径、0700 目录和 0600 socket，只能启动其受 root 保护副本中的内置 worker，不能传入程序、命令或环境。VPN 密码仍经会话 socket 在内存中传递。首次安装管理员密码只输入 macOS 系统窗口。停止/退出会断开本次 VPN 并清理路由，助手保持待命。

卸载助手（应用退出后，在终端执行）：

```sh
sudo launchctl bootout system/local.ecnative.network-helper
sudo rm -f /Library/LaunchDaemons/local.ecnative.network-helper.plist
sudo rm -rf /Library/PrivilegedHelperTools/local.ecnative.network-helper
```


当前已安装的官方客户端可以继续使用。测试原生引擎时应避免两客户端同时接管同一账号的网络连接。

## 断线恢复与日志

四条通道持续检测关闭和错误；首轮保活往返成功后才显示已连接。运行期间约每 31 秒发送数据保活，连续 61 秒无下行接收时先局部恢复数据通道；首次连接及局部恢复后仍须在 8 秒内确认保活。t0 接收或心跳提交后空闲约 35 秒发送命令心跳，t4 独立约每 6 秒发送会话心跳。系统休眠或长暂停后重建通道。自动重连按 2/5/10 秒退避并附加少量随机延迟，最多三次连续失败，稳定连接 60 秒后恢复预算。网络离线或状态未知时等待网络恢复，不空耗次数。主动断开或关闭自动重连会取消等待。

日志按天写入 `~/Library/Logs/ECNative/ecnative-YYYY-MM-DD.log`，文件权限 0600；可从“诊断日志”导出。VPN 结束时保留现有系统代理设置。路由已存在时核实所属接口，冲突则停止连接。

## 验证

在项目根目录执行：

```sh
cargo test
cargo clippy --release -- -D warnings
./macos/build.sh
```

打包脚本在临时目录对新应用执行签名校验、冒烟自检、凭据自检和离线 IPC 测试，再生成 DMG，不依赖已经安装的旧版本。另行运行 `python3 macos/test_bridge.py` 时默认检查 `/Applications/ECNative.app`，也可用 `ECNATIVE_TEST_APP` 指定应用路径。

已安装助手的无账号检查为 `python3 macos/test_helper_live.py`，不会登录 VPN 或弹出管理员授权。真实网关诊断见 [工具说明](../tools/README.md)；历史版本修复与现场结果统一见 [版本记录](../docs/CHANGELOG.md) 和 [报告索引](../reports/README.md)。
