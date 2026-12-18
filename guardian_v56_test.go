package main

import (
	"os"
	"strings"
	"testing"
)

func TestV56BaselineRollback(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	masque := []frontProxy{
		{Name: "IPv6·H3 [::1]:443", Block: "  - name: x", Kind: "masque"},
		{Name: "IPv6·H2 [::1]:443", Block: "  - name: z", Kind: "masque"},
	}
	yaml := buildGuardianYAML(masque, nil, nil, "s")
	for _, bad := range []string{"WARP聚合", "load-balance", "mtu: 1400"} {
		if strings.Contains(yaml, bad) {
			t.Fatalf("yaml must not contain %q (v56 baseline)", bad)
		}
	}
	if !strings.Contains(yaml, "- \"WARP连接\"") {
		t.Fatal("exit group must include single-endpoint WARP group")
	}
	// 减负保留
	for _, want := range []string{"log-level: warning", "find-process-mode: off", "sniffer:"} {
		if !strings.Contains(yaml, want) {
			t.Fatalf("yaml missing slimming %q", want)
		}
	}
	b, _ := os.ReadFile("guardian_masque.go")
	for _, bad := range []string{"ip-stack:", "mtu: 1400"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("masque config must not contain %q (v29 baseline)", bad)
		}
	}
	if !strings.Contains(string(b), "mtu: 1280") {
		t.Fatal("masque mtu must be 1280")
	}
	// 断开秒响应 + DNS DoH 保留
	o, _ := os.ReadFile("guardian_op.go")
	if !strings.Contains(string(o), "300 * time.Millisecond") {
		t.Fatal("disconnect fast-stop missing")
	}
	d, _ := os.ReadFile("guardian_v53.go")
	if !strings.Contains(string(d), "DoH") {
		t.Fatal("DNS DoH fix missing")
	}
	// 安卓版本号同步 57（未重打）
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `versionCode="61825"`) || !strings.Contains(string(m), "0.61.8.25") {
		t.Fatal("android version not synced to 57")
	}
}
