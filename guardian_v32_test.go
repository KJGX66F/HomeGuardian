package main

import (
	"strings"
	"testing"
	"time"
)

// v32：安卓 TUN 用 gvisor 用户态栈（fd 模式），不写 device 名。
func TestAndroidTunGvisorV32(t *testing.T) {
	y := androidTunYAMLBlock()
	if !strings.Contains(y, "stack: gvisor") {
		t.Fatalf("安卓 TUN 应使用 gvisor 栈:\n%s", y)
	}
	if strings.Contains(y, "stack: system") || strings.Contains(y, "device:") {
		t.Fatalf("安卓 TUN 不应使用 system 栈/device 名:\n%s", y)
	}
}

// v32：DNS 配置带显式 listen，供接管真流量验证向内核 DNS 发真解析。
func TestDNSListenForVerifyV32(t *testing.T) {
	b := buildDNSBlockState(routeSmart, true, false)
	if !strings.Contains(b, "listen: 127.0.0.1:1053") {
		t.Fatalf("DNS 块缺 listen:\n%s", b)
	}
}

// v32：取消信号能打断接管等待（断开/退出不等 opMu 干等）。
func TestOpCancelV32(t *testing.T) {
	ch := opCancelChan()
	if opCancelled(ch) {
		t.Fatal("新取消通道不应已取消")
	}
	cancelPendingOps()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("cancelPendingOps 后旧通道应关闭")
	}
	if !opCancelled(ch) {
		t.Fatal("取消后 opCancelled 应为 true")
	}
	// 取消后新通道是干净的，下一次连接不受影响
	if opCancelled(opCancelChan()) {
		t.Fatal("取消后新通道不应已取消")
	}
}

// v32：面板退出文案安卓改准 + 完整退出桥，版本 v32。
func TestPanelExitAndroidV32(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{"住宅守护 v61.8.25", "AndroidBridge.exitApp", "VPN 已拆除、网络已恢复", "完全退出"} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 v32 元素 %q", want)
		}
	}
}

// v32：接管阶段文案进状态（vpnPhase/vpnVerified/exiting）。
func TestStatusVpnPhaseV32(t *testing.T) {
	st := guardianStatus()
	for _, k := range []string{"vpnPhase", "vpnVerified", "exiting", "vpnWant", "vpnOn"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("状态缺字段 %s", k)
		}
	}
}
