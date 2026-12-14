//go:build !android

package main

import (
	"fmt"
	"os"
	"time"
)

// 非安卓无 VpnService，全机接管走桌面 TUN/系统代理（guardian_mode.go）。
func vpnRequestFd(timeout time.Duration, cancel chan struct{}) (*os.File, error) {
	return nil, fmt.Errorf("当前平台没有安卓 VPN 服务")
}
