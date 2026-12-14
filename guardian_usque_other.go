//go:build !android

package main

// v44：usque 引擎只用于安卓连接层；电脑版保持 Mihomo（已验证），
// 非安卓平台以下函数为空实现，warpStart 不会走到 androidWarpStart。

import "fmt"

func usqueEngineActive() bool { return false }

func stopUsqueEngine() {}

func androidWarpStart() error {
	return fmt.Errorf("usque 引擎仅安卓可用")
}
