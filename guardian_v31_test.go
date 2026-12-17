package main

import (
	"os"
	"strings"
	"testing"
)

// v32 安卓全机接管：TUN 配置带 file-descriptor 3、MTU1280、DNS 劫持，
// 与 Java Builder 的 gateway/DNS 一致。
func TestAndroidTunYAML(t *testing.T) {
	y := androidTunYAMLBlock()
	for _, want := range []string{
		"enable: true", "file-descriptor: 3", "mtu: 1280",
		"dns-hijack: [any:53]", "172.19.0.1/30", "auto-route: false",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("安卓 TUN 配置缺 %q:\n%s", want, y)
		}
	}
	// 有 fd 时 tunYAMLBlock 必须生成启用块（热重载不冲掉 TUN）
	guardian.mu.Lock()
	old := guardian.tunFd
	f, _ := os.Open(os.DevNull)
	guardian.tunFd = f
	guardian.mu.Unlock()
	defer func() {
		guardian.mu.Lock()
		guardian.tunFd = old
		guardian.mu.Unlock()
		f.Close()
	}()
	if got := tunYAMLBlock(); !strings.Contains(got, "file-descriptor: 3") {
		t.Fatalf("有 TUN fd 时配置应带 file-descriptor，got:\n%s", got)
	}
}

// v32 安卓状态文案只说全机接管真实状态，绝不写系统代理已接管。
func TestModeStatusAndroid(t *testing.T) {
	cases := []struct {
		mode           string
		warpOn, homeOn bool
		vpnOn          bool
		want           string
	}{
		{"sysproxy", false, false, false, "全机接管（VPN）"},
		{"sysproxy", true, false, true, "全机接管已开启"},
		{"tun", true, true, true, "全机接管已开启"},
		{"sysproxy", true, false, false, "全机接管未开启"},
		{"port", true, false, false, "仅代理端口"},
	}
	for _, c := range cases {
		got := modeStatusTextAndroid(c.mode, c.warpOn, c.homeOn, c.vpnOn)
		if !strings.Contains(got, c.want) {
			t.Fatalf("modeStatusTextAndroid(%+v) = %q, want %q", c, got, c.want)
		}
		if strings.Contains(got, "系统代理已接管") {
			t.Fatalf("安卓文案不许误写系统代理已接管: %q", got)
		}
	}
}

// v32 面板安卓说明更新为全机接管用法，旧误导文案清除。
func TestPanelAndroidVpnNote(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{"全机接管", "VPN 图标", "住宅守护 v61.8.10", "vpnOn"} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 v32 元素 %q", want)
		}
	}
	for _, stale := range []string{"还不是全机接管", "全机接管（TUN/VpnService）是下一步"} {
		if strings.Contains(html, stale) {
			t.Fatalf("面板残留旧安卓说明 %q", stale)
		}
	}
}
