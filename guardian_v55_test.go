package main

import (
	"os"
	"strings"
	"testing"
)

// v55 减负保留（日志/嗅探/进程）；MTU1400 与聚合已于 v56 回退。
func TestV55SlimmingKept(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	masque := []frontProxy{{Name: "IPv6·H3 a:443", Block: "  - name: a", Kind: "masque"}}
	yaml := buildGuardianYAML(masque, nil, nil, "s")
	for _, want := range []string{"log-level: warning", "find-process-mode: off", "sniffer:", "enable: false"} {
		if !strings.Contains(yaml, want) {
			t.Fatalf("yaml missing %q", want)
		}
	}
	b, _ := os.ReadFile("guardian_vpn.go")
	if !strings.Contains(string(b), "mtu: 1280") {
		t.Fatal("android TUN mtu must stay 1280")
	}
}
