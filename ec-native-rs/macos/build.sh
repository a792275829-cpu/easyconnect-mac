#!/bin/zsh
set -eu
PROJECT_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$PROJECT_DIR"
CARGO_BIN="${CARGO:-$HOME/.cargo/bin/cargo}"
"$CARGO_BIN" build --release
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' macos/Info.plist)"
mkdir -p "$PROJECT_DIR/dist"
DMG_NAME="ECNative-${VERSION}-arm64.dmg"
# 助手内嵌引擎和 worker; 两者的改动均需触发助手升级。
REVISION="$(cat target/release/ecnative macos/Bridge.swift macos/PrivilegedHelper.swift macos/ECNativeApp.swift macos/ConnectionRecovery.swift | shasum -a 256 | cut -c1-16)"
cat > macos/BuildRevision.swift <<SWIFT
// 由 macos/build.sh 生成, 请勿手改。
enum BuildInfo { static let revision = "$REVISION" }
SWIFT
# 打包全程在 /tmp 里进行, dist 只保留 DMG。
# 原因: 家目录(~ 下的 Downloads 等)删除 .app 会被系统安全层移入废纸篓而不是真正移除,
# 每个残留副本都会被 LaunchServices 注册, 启动器里就会出现两个同名应用。
WORK_DIR="$(mktemp -d /tmp/ecnative-package.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT
APP="$WORK_DIR/ECNative.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$WORK_DIR/AppIcon.iconset"
xcrun swiftc -swift-version 5 -O -target arm64-apple-macosx13.0 macos/Bridge.swift macos/PrivilegedHelper.swift macos/Credentials.swift macos/Resources.swift macos/BuildRevision.swift macos/ConnectionRecovery.swift macos/ECNativeApp.swift -o "$APP/Contents/MacOS/ECNative" -framework Network -framework SwiftUI -framework AppKit -framework SystemConfiguration
cp macos/Info.plist "$APP/Contents/Info.plist"
cp target/release/ecnative "$APP/Contents/Resources/ecnative"
xcrun swiftc macos/Icon.swift -o "$WORK_DIR/draw-icon" -framework AppKit
"$WORK_DIR/draw-icon" "$WORK_DIR/icon.png"
for SIZE in 16 32 128 256 512; do
  sips -z "$SIZE" "$SIZE" "$WORK_DIR/icon.png" --out "$WORK_DIR/AppIcon.iconset/icon_${SIZE}x${SIZE}.png" >/dev/null
  DOUBLE=$((SIZE * 2))
  sips -z "$DOUBLE" "$DOUBLE" "$WORK_DIR/icon.png" --out "$WORK_DIR/AppIcon.iconset/icon_${SIZE}x${SIZE}@2x.png" >/dev/null
done
iconutil -c icns "$WORK_DIR/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"
chmod 755 "$APP/Contents/MacOS/ECNative" "$APP/Contents/Resources/ecnative"
codesign --force --sign - "$APP/Contents/Resources/ecnative"
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"
"$APP/Contents/MacOS/ECNative" --smoke-test
"$APP/Contents/MacOS/ECNative" --credentials-self-test
ECNATIVE_TEST_APP="$APP" python3 macos/test_bridge.py
mkdir -p "$WORK_DIR/volume"
# ditto preserves the signed bundle and resource attributes.
if [[ -e "$WORK_DIR/volume/ECNative.app" ]]; then rm -rf "$WORK_DIR/volume/ECNative.app"; fi
ditto "$APP" "$WORK_DIR/volume/ECNative.app"
if [[ ! -e "$WORK_DIR/volume/Applications" ]]; then ln -s /Applications "$WORK_DIR/volume/Applications"; fi
cp macos/安装说明.txt "$WORK_DIR/volume/安装说明.txt"
hdiutil create -volname "ECNative" -srcfolder "$WORK_DIR/volume" -format UDZO -ov "$PROJECT_DIR/dist/${DMG_NAME}"
hdiutil verify "$PROJECT_DIR/dist/${DMG_NAME}"
(cd "$PROJECT_DIR/dist" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")
# 清掉历史版本遗留在 dist 里的 .app 注册记录(旧流程会在这里放一份可启动副本)。
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
  -u "$PROJECT_DIR/dist/ECNative.app" "$PROJECT_DIR/dist/.package/ECNative.app" \
     "$PROJECT_DIR/dist/.package/volume/ECNative.app" >/dev/null 2>&1 || true
