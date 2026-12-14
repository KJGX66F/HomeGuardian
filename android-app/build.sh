#!/bin/bash
# 住宅守护 · 安卓版打包脚本（原型）（纯 build-tools 手工管线，无 Gradle/AGP）
# 前置：JDK 17、Android SDK（含 build-tools 与 platform）、Go。
# 工具链定位一律环境变量优先：JAVA_HOME、ANDROID_SDK_ROOT/ANDROID_HOME、GOROOT
# 或 PATH 上的 go；GitHub Actions 的 ubuntu runner 全部现成。
# 只有本机开发环境约定路径（~/workspace/tools/…）作最后兜底。
set -e
cd "$(dirname "$0")"

# JDK：JAVA_HOME 已设则用它；没设且本机约定路径存在则兜底用它；再否则用 PATH 上的 java/javac。
if [ -z "$JAVA_HOME" ] && [ -x "$HOME/workspace/tools/jdk/bin/javac" ]; then
    export JAVA_HOME="$HOME/workspace/tools/jdk"
fi
if [ -n "$JAVA_HOME" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi

# Android SDK：ANDROID_SDK_ROOT / ANDROID_HOME 优先，本机约定路径兜底。
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [ -z "$SDK" ] && [ -d "$HOME/workspace/tools/android-sdk" ]; then
    SDK="$HOME/workspace/tools/android-sdk"
fi
if [ -z "$SDK" ] || [ ! -d "$SDK" ]; then
    echo "找不到 Android SDK：请设置 ANDROID_SDK_ROOT 或 ANDROID_HOME" >&2
    exit 1
fi
# build-tools 取已安装的最高版本；platform 优先 android-34，没有就取最高的。
BT="$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
if [ ! -f "$ANDROID_JAR" ]; then
    ANDROID_JAR="$(ls "$SDK"/platforms/*/android.jar | sort -V | tail -1)"
fi
echo "SDK=$SDK BT=$BT JAR=$ANDROID_JAR"

# Go：GOROOT/bin/go → PATH 上的 go → 本机约定路径。
GO_BIN=""
if [ -n "$GOROOT" ] && [ -x "$GOROOT/bin/go" ]; then
    GO_BIN="$GOROOT/bin/go"
elif command -v go >/dev/null 2>&1; then
    GO_BIN="$(command -v go)"
elif [ -x "$HOME/workspace/tools/go/bin/go" ]; then
    GO_BIN="$HOME/workspace/tools/go/bin/go"
else
    echo "找不到 Go：请设置 GOROOT 或把 go 放进 PATH" >&2
    exit 1
fi

# 0) 构建 Go 服务二进制（GOOS=android / arm64），作为 .so 放入 APK 的 lib 目录
# v44：安卓连接层换 usque 引擎进进程，无 Mihomo 外部内核进 APK；
# 依赖走独立 android.mod 隔离，电脑版 go.mod 不动。
echo "== 构建 Go 服务 =="
(cd .. && CGO_ENABLED=0 GOOS=android GOARCH=arm64 "$GO_BIN" build -modfile=android.mod -trimpath -tags timetzdata -ldflags "-s -w" -o android-app/native/libhomeguardian.so .)
mkdir -p build/lib/arm64-v8a
cp native/libhomeguardian.so build/lib/arm64-v8a/libhomeguardian.so
rm -f build/lib/arm64-v8a/libmihomo.so
ls -la build/lib/arm64-v8a/

# 1) 编译资源 + 链接出基础 APK
echo "== aapt2 compile/link =="
rm -rf build/gen build/classes build/dex
mkdir -p build/gen build/classes build/dex
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/base.apk \
    -I "$ANDROID_JAR" \
    --manifest AndroidManifest.xml \
    --java build/gen \
    build/res.zip

# 2) 编译 Java（连同 aapt2 生成的 R.java）
echo "== javac =="
javac -source 8 -target 8 -encoding UTF-8 \
    -cp "$ANDROID_JAR" \
    -d build/classes \
    $(find src build/gen -name '*.java')

# 3) 转 dex
echo "== d8 =="
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 \
    --output build/dex \
    $(find build/classes -name '*.class')

# 4) 把 dex 与原生库塞进 APK
echo "== 组装 =="
cp build/base.apk build/unsigned.apk
(cd build/dex && zip -q ../unsigned.apk classes.dex)
(cd build && zip -q unsigned.apk lib/arm64-v8a/libhomeguardian.so)

# 交付 APK 文件名带版本号（避免下载目录重名）：VERSION 单一来源 = AndroidManifest 的 versionName 去掉 -prototype 后缀。
VERSION="${VERSION:-$(sed -n 's/.*android:versionName="\([0-9.]*\)-prototype".*/\1/p' AndroidManifest.xml | head -1)}"
[ -n "$VERSION" ] || VERSION="0.0.0"
APK_OUT="build/HomeGuardian-Android-v${VERSION}-prototype.apk"

# 5) 对齐 + 签名
# 签名钥匙只从环境变量来，绝不进仓库（仓库里没有任何 keystore 文件）：
#   KEYSTORE_FILE  钥匙文件路径。CI 由 workflow 把 Secrets 里的 base64 解码到
#                  临时目录后注入；本地缺省指向仓库之外的正式发布钥匙。
#   KEYSTORE_PASS / KEY_PASS  钥匙库密码 / 钥匙密码（只走环境变量，不落盘不回显）
#   KEY_ALIAS      别名，缺省 freenodepanel
echo "== zipalign / apksigner =="
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
KEYSTORE_FILE="${KEYSTORE_FILE:-$HOME/workspace/tools/release-keystore/freevpngatepanel-prototype.keystore}"
KEY_ALIAS="${KEY_ALIAS:-freevpngatepanel}"
if [ ! -f "$KEYSTORE_FILE" ]; then
    echo "找不到签名钥匙：$KEYSTORE_FILE" >&2
    echo "请用 KEYSTORE_FILE 指定发布钥匙路径；CI 需配置 ANDROID_KEYSTORE_BASE64 Secret。" >&2
    exit 1
fi
if [ -z "$KEYSTORE_PASS" ] || [ -z "$KEY_PASS" ]; then
    echo "缺少签名密码：请通过环境变量 KEYSTORE_PASS / KEY_PASS 提供（CI 走 Secrets）" >&2
    exit 1
fi
"$BT/apksigner" sign \
    --ks "$KEYSTORE_FILE" --ks-pass "pass:$KEYSTORE_PASS" --key-pass "pass:$KEY_PASS" \
    --ks-key-alias "$KEY_ALIAS" \
    --out "$APK_OUT" \
    build/aligned.apk

echo "== 完成 =="
ls -la "$APK_OUT"
"$BT/apksigner" verify --print-certs "$APK_OUT"
"$BT/aapt2" dump badging "$APK_OUT"
sha256sum "$APK_OUT"
