package main

import (
	"os"
	"strings"
	"testing"
)

func TestV53VersionAndDNSReloadWiring(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("版本应 v61，得到 %s/%s", guardianVersion, guardianVersionLabel)
	}
	src, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "scheduleDNSReadyReload()") {
		t.Fatal("连接连通后应后台切 DoH 防污染")
	}
	v53, err := os.ReadFile("guardian_v53.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reloadGuardianConfigLocked", "/cache/dns/flush", "setDNSTunnelReady(true)"} {
		if !strings.Contains(string(v53), want) {
			t.Fatalf("v53 应含 %s", want)
		}
	}
	ready := buildDNSBlockState(routeSmart, true, false)
	if !strings.Contains(ready, "nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]") ||
		!strings.Contains(ready, "respect-rules: true") || !strings.Contains(ready, "ipv6: false") {
		t.Fatal("ready 态应 DoH 经隧道且关站点 AAAA")
	}
}
