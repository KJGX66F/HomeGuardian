package main

import (
	"os"
	"strings"
	"testing"
)

func TestV57EndpointSwitch(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	t.Setenv("FVG_DATA_DIR", t.TempDir())
	mixed := []masqueEndpoint{
		{"47.236.6.10", 8883, "投稿中继"},
		{"162.159.198.2", 443, "优选"}, // 官方段必须剔除
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
	}
	// IPv4：只显示 IPv4 且补齐不只剩 1 条
	v4, note := supplementEndpointsForPref(mixed, endpointSetting{AccountType: "warp", IPPref: "v4"})
	for _, ep := range v4 {
		if endpointHostFamily(ep.Host) != "v4" || isOfficialWarpHost(ep.Host) {
			t.Fatalf("v4 pool contains %s", ep.addr())
		}
	}
	if len(v4) < 4 || note == "" {
		t.Fatalf("v4 supplement len=%d note=%q", len(v4), note)
	}
	// IPv6：IPv6 为主 + IPv4 兜底（v61.8.11，无 IPv6 连通时不全灭）
	v6, _ := supplementEndpointsForPref(mixed, endpointSetting{AccountType: "warp", IPPref: "v6"})
	// v61：IPv6 多前缀快照常驻合并，不再只有订阅 1 条
	if len(v6) < 10 {
		t.Fatalf("v6 pool=%v", v6)
	}
	if countIPv4Endpoints(v6) < 4 {
		t.Fatalf("v6 pool must keep IPv4 fallback: %v", v6)
	}
	// 自动：混合且 IPv4 补齐
	auto, _ := supplementEndpointsForPref(mixed, endpointSetting{AccountType: "warp", IPPref: "auto"})
	hasV4, hasV6 := false, false
	for _, ep := range auto {
		if endpointHostFamily(ep.Host) == "v4" {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	if !hasV4 || !hasV6 {
		t.Fatalf("auto pool not mixed: %v", auto)
	}
	// 当前标记与模式不一致时清除
	if currentEndpointForPref("IPv6·H3 [2602:fc59::1]:443", "v4") != "" {
		t.Fatal("mismatched current must clear")
	}
	if currentEndpointForPref("IPv6·H3 [2602:fc59::1]:443", "v6") == "" {
		t.Fatal("matched current must keep")
	}
	// 切换清旧 rank/结果/手动标记
	guardian.mu.Lock()
	guardian.endpointRank = []endpointRankItem{{Name: "IPv6·H3 [2602:fc59::1]:443", Current: true}}
	guardian.warpResults = []string{"旧结果"}
	guardian.manualEndpoint = "IPv6·H3 [2602:fc59::1]:443"
	guardian.warpOn = false
	guardian.warpFront = "IPv6·H3 [2602:fc59::1]:443"
	guardian.mu.Unlock()
	clearEndpointRankForPref("v4")
	guardian.mu.Lock()
	cleared := guardian.endpointRank == nil && guardian.warpResults == nil &&
		guardian.manualEndpoint == "" && guardian.warpFront == ""
	guardian.mu.Unlock()
	if !cleared {
		t.Fatal("switch must clear stale rank/results/current")
	}
	// 接线：ippref 清理+刷新，未连接刷新写 rank
	g, _ := os.ReadFile("guardian.go")
	if !strings.Contains(string(g), "clearEndpointRankForPref(setting.IPPref)") {
		t.Fatal("ippref must clear rank on switch")
	}
	r, _ := os.ReadFile("guardian_refresh.go")
	if !strings.Contains(string(r), "endpointRankFromPool(eps, nil") {
		t.Fatal("disconnected refresh must publish rank")
	}
	// 安卓版本号同步 57（未重打）
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `versionCode="61825"`) || !strings.Contains(string(m), "0.61.8.25") {
		t.Fatal("android version not synced to 57")
	}
}
