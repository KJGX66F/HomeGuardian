package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v61 回归：观众单段全灭（188.114.96-99 H2 重置/H3 超时）时，
// 池子必须有跨段/跨前缀兜底且首波竞速就跨段；安卓 H2 不被截断。
func TestV59DiverseEndpoints(t *testing.T) {
	if guardianVersion != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
	t.Setenv("FVG_DATA_DIR", t.TempDir())
	// 观众池形态：投稿中继 1 条 + 188.114 一段，优选官方段被过滤
	viewer := []masqueEndpoint{
		{"47.236.6.10", 8883, "投稿中继"},
		{"188.114.96.1", 443, "优选快照"},
		{"188.114.97.1", 443, "优选快照"},
		{"188.114.98.1", 443, "优选快照"},
		{"188.114.99.1", 443, "优选快照"},
		{"162.159.198.2", 443, "优选"}, // 官方段必须剔除
	}
	auto, note := supplementEndpointsForPref(viewer, endpointSetting{AccountType: "warp", IPPref: "auto"})
	if note == "" {
		t.Fatal("supplement note empty")
	}
	segs := map[string]bool{}
	v6segs := map[string]bool{}
	for _, ep := range auto {
		if isOfficialWarpHost(ep.Host) {
			t.Fatalf("official endpoint in pool: %s", ep.addr())
		}
		segs[endpointSegment(ep.Host)] = true
		if endpointHostFamily(ep.Host) == "v6" {
			v6segs[endpointSegment(ep.Host)] = true
		}
	}
	if len(v6segs) < 6 {
		t.Fatalf("v6 prefixes=%d want >=6 pool=%v", len(v6segs), auto)
	}
	if len(segs) < 8 {
		t.Fatalf("segments=%d want >=8", len(segs))
	}
	// 单段全灭模拟：188.114.96-99 全部失败后仍有其它段可试
	var survivors []masqueEndpoint
	for _, ep := range auto {
		if !strings.HasPrefix(ep.Host, "188.114.") {
			survivors = append(survivors, ep)
		}
	}
	if len(survivors) < 10 {
		t.Fatalf("survivors after 188.114 segment death=%d", len(survivors))
	}
	// 首波竞速跨段：计划前 16 条里至少 4 个不同段/前缀
	var names []string
	for _, ep := range expandEndpointAltPorts(auto) {
		names = append(names, ep.Label+"·H3 "+ep.addr(), ep.Label+"·H2 "+ep.addr())
	}
	planned := planWarpRaceCandidates(names, "auto", "", "", true)
	waveSegs := map[string]bool{}
	hasH2 := false
	for _, n := range planned[:16] {
		host := endpointAddr(n)
		if i := strings.LastIndex(host, ":"); i > 0 {
			host = host[:i]
		}
		waveSegs[endpointSegment(host)] = true
		if strings.Contains(n, "·H2 ") {
			hasH2 = true
		}
	}
	if len(waveSegs) < 4 || !hasH2 {
		t.Fatalf("first wave segs=%d hasH2=%v planned=%v", len(waveSegs), hasH2, planned[:16])
	}
	// 安卓交错：12 次截断内 H2 占一半且第二位就是 H2
	var eps []masqueEndpoint
	for i := 0; i < 20; i++ {
		eps = append(eps, masqueEndpoint{Host: "188.114.97.1", Port: 443 + i, Label: "优选快照"})
	}
	specs := interleaveAttemptSpecs(eps)
	if len(specs) != maxUsqueAttempts {
		t.Fatalf("attempts=%d", len(specs))
	}
	h2 := 0
	for _, sp := range specs {
		if sp.h2 {
			h2++
		}
	}
	if h2 != len(specs)/2 || !specs[1].h2 {
		t.Fatalf("h2=%d second=%v specs=%v", h2, specs[1], specs)
	}
	// 注册超时封顶：总预算 75s，单步不叠加数分钟
	if registerTotalBudget > 90*time.Second || registerStep1Timeout > 15*time.Second ||
		registerStep2Timeout > 20*time.Second || registerStep2Attempts > 2 {
		t.Fatal("register timeouts not capped")
	}
	b, _ := os.ReadFile("guardian_masque.go")
	for _, want := range []string{"registerTotalBudget", "diversifyEndpointOrder(eps)", "congestion-controller: bbr", "bbr-profile: standard", "mtu: 1280"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("masque missing %q", want)
		}
	}
	a, _ := os.ReadFile("guardian_usque_android.go")
	// v61.8.11 起尝试计划改 planWarpAttempts（多主机 H3 先行，
	// H2 plain 随后），取代旧 H3/H2 交错截断。
	if !strings.Contains(string(a), "planWarpAttempts(eps") {
		t.Fatal("android attempts must use planWarpAttempts")
	}
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `versionCode="61825"`) || !strings.Contains(string(m), "0.61.8.25") {
		t.Fatal("android version not 59")
	}
}

// v61 慢节点兜底 + 自定义端点保存反馈回归（真机 0.4Mbps 被踢全灭、
// 观众自定义端点保存无效）。
func TestV59SlowHomeFallbackAndManualEndpoint(t *testing.T) {
	// 慢但有下一条：先试下一条；最后一条慢：接受不判死
	if shouldSwitchSlowHome(0.4, true) || shouldSwitchSlowHome(0.4, false) {
		t.Fatal("slow home switch logic")
	}
	b, _ := os.ReadFile("guardian_home_android.go")
	for _, want := range []string{"bestSlow", "回退最快慢节点", "速度慢但能用", "记为兜底先试下一条"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("android home missing %q", want)
		}
	}
	// 自定义端点校验：官方段拒绝明说、正常接受、格式错误计数
	acc, off, inv := validateManualEndpoints("188.114.97.1:443\n162.159.198.2:443\nbadline\n")
	if acc != 1 || off != 1 || inv != 1 {
		t.Fatalf("validate acc=%d off=%d inv=%d", acc, off, inv)
	}
	// 手填/自定义优先于优选/投稿
	if candidatePriority("手动·H3 188.114.97.1:443", "", "") >= candidatePriority("优选·H3 188.114.98.1:443", "", "") {
		t.Fatal("manual endpoint must outrank preferred")
	}
	if candidatePriority("自定义·H3 188.114.97.1:443", "", "") >= candidatePriority("投稿中继·H3 47.236.6.10:8883", "", "") {
		t.Fatal("custom endpoint must outrank relay")
	}
	// 自定义订阅保存后不被旧缓存盖住
	m, _ := os.ReadFile("guardian_masque.go")
	if !strings.Contains(string(m), "len(setting.Subs) == 0") {
		t.Fatal("custom subs must bypass stale cache")
	}
	g, _ := os.ReadFile("guardian.go")
	if !strings.Contains(string(g), "manualOfficialRejected") {
		t.Fatal("save handler must report official rejection")
	}
}
