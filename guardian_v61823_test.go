package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.25 官方段进自动模式兜底：自动计划尾部含官方段、
// 手动 IPv6 不含、手动 IPv4 含；官方段成功可记 last-success
// 且下次优先；订阅官方端点仍过滤。
func TestV61823AndroidAutoOfficialTail(t *testing.T) {
	eps := []masqueEndpoint{
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
		{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"},
		{"188.114.97.1", 443, "优选快照"},
		{"188.114.98.1", 443, "优选快照"},
		{"188.114.99.1", 443, "优选快照"},
		{"188.114.96.1", 443, "优选快照"},
		{"188.114.97.1", 4443, "优选快照"},
		{"47.236.6.10", 8883, "投稿中继"},
	}
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com"}, "auto", "")
	if plan[0].EP.Host != eps[0].Host || plan[0].H2 {
		t.Fatalf("自动模式首条应仍为 IPv6 H3 成功路径: %+v", plan[0])
	}
	var total time.Duration
	official := 0
	for _, sp := range plan {
		total += sp.Timeout
		if sp.EP.Label == officialSegLabel {
			official++
		}
	}
	// v61.8.25：自动模式官方段提前到 H3/H2 主段之后保底，
	// 不再钉尾部（位置断言见 guardian_v61825_test.go）
	if official != 2 {
		t.Fatalf("自动+有IPv6 官方段应 2 条，实际 %d", official)
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒预算", total)
	}
	// 手动 IPv4（无 IPv6 主机）：尾部 4 条
	var v4eps []masqueEndpoint
	for _, ep := range eps {
		if !isIPv6Host(ep.Host) {
			v4eps = append(v4eps, ep)
		}
	}
	v4Plan := planWarpAttempts(v4eps, []string{"www.cloudflare.com"}, "v4", "")
	official = 0
	for i, sp := range v4Plan {
		if sp.EP.Label == officialSegLabel {
			official++
			if i < len(v4Plan)-4 {
				t.Fatalf("手动 IPv4 官方段应在尾部 4 条内，第 %d 条出现", i)
			}
		}
	}
	if official != 4 {
		t.Fatalf("手动 IPv4 官方段应尾部 4 条，实际 %d", official)
	}
	// 手动 IPv6：不含官方段
	for _, sp := range planWarpAttempts(eps, []string{"www.cloudflare.com"}, "v6", "") {
		if sp.EP.Label == officialSegLabel {
			t.Fatal("手动 IPv6 计划不应含官方段")
		}
	}
}

func TestV61823AndroidLastGoodOfficialFirst(t *testing.T) {
	eps := []masqueEndpoint{
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
		{"188.114.97.1", 443, "优选快照"},
	}
	lg := "官方段·H2 162.159.199.3:8443 SNI=www.google.com"
	plan := planWarpAttempts(eps, nil, "auto", lg)
	if plan[0].EP.Label != officialSegLabel || plan[0].EP.Host != "162.159.199.3" ||
		plan[0].EP.Port != 8443 || !plan[0].H2 || plan[0].SNI != "www.google.com" {
		t.Fatalf("上次成功官方段应排最前原样优先: %+v", plan[0])
	}
	// 手动 IPv6 时上次成功官方段也不插队
	plan = planWarpAttempts(eps, nil, "v6", lg)
	for _, sp := range plan {
		if sp.EP.Label == officialSegLabel {
			t.Fatal("手动 IPv6 不应出现官方段（含上次成功）")
		}
	}
	// 解析拒绝订阅名与段外地址
	if _, ok := parseOfficialSegName("优选·H3 162.159.198.2:443"); ok {
		t.Fatal("订阅官方端点名不应被解析为官方段条目")
	}
	if _, ok := parseOfficialSegName("官方段·H3 188.114.97.1:443"); ok {
		t.Fatal("段外地址不应被解析为官方段条目")
	}
	sp, ok := parseOfficialSegName("官方段·H3 162.159.198.2:443")
	if !ok || sp.H2 || sp.SNI != defaultWarpSNI {
		t.Fatalf("无 SNI 后缀应回默认名: %+v ok=%v", sp, ok)
	}
}

func TestV61823WindowsRaceAutoOfficialTail(t *testing.T) {
	var names []string
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1"} {
		for _, p := range []int{443, 4443} {
			names = append(names, "优选快照·H3 "+h+":"+itoa(p), "优选快照·H2 "+h+":"+itoa(p))
		}
	}
	names = append(names, "IPv6·H3 [2602:fc59:b0:64::a29f:c602]:443")
	names = append(names, "优选·H3 162.159.198.2:443") // 订阅官方，仍过滤
	official := []string{
		"官方段·H2 162.159.198.2:443 SNI=www.google.com",
		"官方段·H3 162.159.199.1:8443 SNI=www.cloudflare.com",
	}
	names = append(names, official...)
	normal := len(names) - len(official) - 1 // 减订阅官方 1 条

	for _, pref := range []string{"auto", "v4"} {
		planned := planWarpRaceCandidates(names, pref, "", "", true)
		want := normal + len(official)
		if pref == "v4" {
			want-- // 手动 IPv4 本就过滤 IPv6 正常条目
		}
		if len(planned) != want {
			t.Fatalf("%s 计划应保留全部正常端点+官方段尾部，实际 %d", pref, len(planned))
		}
		for i, n := range planned {
			if strings.HasPrefix(n, "优选·") {
				t.Fatalf("%s 订阅官方端点应被过滤: %s", pref, n)
			}
			// v61.8.25：自动提前到第二波，手动 IPv4 仍钉尾部
			if pref == "v4" && isOfficialSegName(n) && i < len(planned)-len(official) {
				t.Fatalf("%s 官方段应钉尾部，第 %d 条出现（共 %d）", pref, i, len(planned))
			}
		}
	}
	for _, n := range planWarpRaceCandidates(names, "v6", "", "", true) {
		if isOfficialSegName(n) {
			t.Fatal("手动 IPv6 竞速计划不应含官方段")
		}
	}
	// 上次成功官方段优先级仅次于手动
	if p := candidatePriority(official[0], "", official[0]); p != 1 {
		t.Fatalf("上次成功官方段优先级应为 1，实际 %d", p)
	}
	if p := candidatePriority(official[0], "", ""); p != 95 {
		t.Fatalf("普通官方段优先级应为最低档 95，实际 %d", p)
	}
}

func TestV61823LastGoodOfficialAllowed(t *testing.T) {
	t.Setenv("FVG_DATA_DIR", t.TempDir())
	saveLastGood("官方段·H2 162.159.198.2:443 SNI=www.google.com", 321)
	if lg := loadLastGood(); lg.Name != "官方段·H2 162.159.198.2:443 SNI=www.google.com" || lg.Delay != 321 {
		t.Fatalf("官方段条目应可记为上次成功: %+v", lg)
	}
	saveLastGood("优选·H3 162.159.198.2:443", 100)
	if lg := loadLastGood(); strings.HasPrefix(lg.Name, "优选·") {
		t.Fatalf("订阅官方端点不应记为上次成功: %+v", lg)
	}
	// 生成侧接线：自动/手动 IPv4 生成、手动 IPv6 不生成
	src, err := os.ReadFile("guardian_masque.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "officialSegAllowed(loadEndpointSetting().ipPref())") {
		t.Fatal("masqueFronts 官方段生成条件未接自动模式")
	}
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
	m, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), `android:versionCode="61825"`) ||
		!strings.Contains(string(m), `android:versionName="0.61.8.25-prototype"`) {
		t.Fatal("android 版本未同步 v61.8.25")
	}
}
