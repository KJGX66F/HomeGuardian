//go:build !android

package main

// v47：安卓住宅链/端点全测仅安卓；电脑版保持 Mihomo 路线不动。

import "fmt"

func androidHomeStart(cc string, pinned bool, prefIP string) error {
	return fmt.Errorf("安卓住宅链仅安卓可用")
}

func stopAndroidHome() {}

func androidEndpointFullTest() {}
