package main

import (
	"os"
	"strings"
	"testing"
)

// v61.8.11 退出后其他 VPN 连不上：退出同步拆除接管、恢复清死地址、
// 启动清理异常退出残留代理。
func TestV616ExitRestoresProxy(t *testing.T) {
	g, _ := os.ReadFile("guardian.go")
	if !strings.Contains(string(g), "releaseTakeover()\n\tclearLogsOnExit()") {
		t.Fatal("退出必须同步 releaseTakeover 再清日志/结束进程")
	}
	w, _ := os.ReadFile("guardian_sysproxy_windows.go")
	for _, want := range []string{"sysProxyCleanupStale", "127.0.0.1:17890", `regSet("ProxyServer", "REG_SZ", "")`} {
		if !strings.Contains(string(w), want) {
			t.Fatalf("windows 代理恢复缺 %q", want)
		}
	}
	m, _ := os.ReadFile("main.go")
	if !strings.Contains(string(m), "sysProxyCleanupStale()") {
		t.Fatal("启动必须清理残留代理")
	}
	if guardianVersion != "v61.8.25" {
		t.Fatalf("版本应 v61.8.25，实际 %s", guardianVersion)
	}
}
