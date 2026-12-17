package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v41：官方段 162.159.192.0/20 永不入选。真机 v40 选中
// 162.159.198.2:500 数据面被 RST；优选订阅/快照混有官方段、
// 旧版还另加官方兜底，竞速假通就入选。
func TestV41OfficialWarpFiltered(t *testing.T) {
	for _, h := range []string{"162.159.198.2", "162.159.198.1", "162.159.192.1", "162.159.204.9"} {
		if !isOfficialWarpHost(h) {
			t.Fatalf("%s 应判官方段", h)
		}
	}
	for _, h := range []string{"47.236.6.10", "203.0.113.2", "2602:fc59:b0:64::a29f:c602", "162.159.191.1", "162.159.208.1"} {
		if isOfficialWarpHost(h) {
			t.Fatalf("%s 不应判官方段", h)
		}
	}
	eps := filterOfficialEndpoints([]masqueEndpoint{
		{"162.159.198.2", 500, "优选"},
		{"47.236.6.10", 8883, "投稿中继"},
		{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"},
	})
	if len(eps) != 2 {
		t.Fatalf("过滤后应剩投稿+IPv6: %v", eps)
	}
	for _, ep := range builtinEndpoints("warp") {
		if isOfficialWarpHost(ep.Host) {
			t.Fatalf("内置快照仍含官方段: %v", ep)
		}
	}
	names := []string{
		"优选·H2 162.159.198.2:500",
		"官方兜底·H3 162.159.198.2:8443",
		"投稿中继·H3 47.236.6.10:8883（第三方）",
		"IPv6·H3 [2602:fc59:b0:64::a29f:c602]:443",
	}
	for _, n := range planWarpRaceCandidates(names, "auto", "优选·H2 162.159.198.2:500", "优选·H2 162.159.198.2:500", true) {
		if endpointNameIsOfficial(n) {
			t.Fatalf("竞速规划混入官方端点: %s", n)
		}
	}
	h3, h2 := planWarpCandidates(names, "auto", "", "")
	for _, n := range append(h3, h2...) {
		if endpointNameIsOfficial(n) {
			t.Fatalf("候选规划混入官方端点: %s", n)
		}
	}
	src, _ := os.ReadFile("guardian_masque.go")
	if strings.Contains(string(src), `"官方兜底"}`) || strings.Contains(string(src), "162.159.198.2\", port") {
		t.Fatal("masqueFronts 不应再加官方兜底")
	}
}

// v41：上次成功记忆是官方段则清除且不保存新的官方记忆。
func TestV41LastGoodOfficialCleared(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	os.MkdirAll(guardianDir(), 0o700)
	os.WriteFile(filepath.Join(guardianDir(), "warp-last-good.json"),
		[]byte(`{"name":"优选·H2 162.159.198.2:500","delay":300}`), 0o600)
	if lg := loadLastGood(); lg.Name != "" {
		t.Fatalf("官方记忆应清除: %+v", lg)
	}
	if _, err := os.Stat(lastGoodFile()); !os.IsNotExist(err) {
		t.Fatal("官方记忆文件应删除")
	}
	saveLastGood("优选·H2 162.159.198.2:500", 300)
	if _, err := os.Stat(lastGoodFile()); !os.IsNotExist(err) {
		t.Fatal("官方端点不应保存为上次成功")
	}
	saveLastGood("投稿中继·H3 47.236.6.10:8883（第三方）", 500)
	if lg := loadLastGood(); lg.Name == "" {
		t.Fatal("非官方记忆应保留")
	}
}

func TestV41Version(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("版本未升 v44: %s %s", guardianVersion, guardianVersionLabel)
	}
}
