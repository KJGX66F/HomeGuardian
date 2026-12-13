//go:build windows

package main

import _ "embed"

// 内置 Mihomo 内核（官方 v1.19.34 windows-amd64-compatible，GOAMD64=v1
// 兼容构建，老 CPU/无 AVX2 也能跑；无后缀 amd64 是 v3 构建需 AVX2，
// 2026-12-13 真机启动即崩 0xc0000005 后改用兼容版作默认），首次开启时
// 释放到缓存目录，不再联网下载。assets/ 不进 git，正式构建时由 CI 拉取官方包后嵌入。

//go:embed assets/mihomo-windows-amd64-compatible-v1.19.34.zip
var embeddedKernelZip []byte

var embeddedKernelGz []byte
