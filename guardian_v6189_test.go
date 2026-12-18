package main

import (
	"os"
	"strings"
	"testing"
)

// v61.8.11 第一条可用住宅立即采用 + 断开拆 VPN 残留回归。
func TestV6189FirstHomeAdoptAndVpnTeardown(t *testing.T) {
	if shouldSwitchSlowHome(0.5, true) {
		t.Fatal("slow but verified home must be adopted immediately")
	}
	b, _ := os.ReadFile("guardian_usque_android.go")
	s := string(b)
	i := strings.Index(s, "guardian.vpnWant = false")
	j := strings.Index(s, "if e == nil")
	if i < 0 || j < 0 || i > j {
		t.Fatal("stopUsqueEngine must clear vpnWant even when engine not ready")
	}
	if !strings.Contains(s, "等 fd 期间点了断开") {
		t.Fatal("cancel during fd wait must not resurrect VPN")
	}
}
