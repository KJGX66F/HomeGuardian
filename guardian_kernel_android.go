//go:build android

package main

import _ "embed"

// 内置 Mihomo 内核（官方 v1.19.34 android-arm64-v8），首次开启释放到数据目录。
// assets/ 不进 git，正式构建时由 CI 拉取官方包后嵌入。

//go:embed assets/mihomo-android-arm64-v8-v1.19.34.gz
var embeddedKernelGz []byte

var embeddedKernelZip []byte
