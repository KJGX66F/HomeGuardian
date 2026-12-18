package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.25 自动模式官方段没轮到修复：
// 电脑版根因——官方段钉计划尾部，pickWarpLocked 按
// 48+官方段条数整段截断，快照变体 >48 条时官方段落在
// 截断线外被切掉（真机自动模式失败明细 30 条全是 188
// 快照、无一条官方段）。修：自动模式官方段提前到第二波，
// 截断改 capWarpPlanned 保底保留官方段。
// 安卓同病预防：自动模式官方段提前到 H3/H2 主段之后，
// 不等串行预算烧完。手动模式行为不变。
func TestV61824WindowsAutoOfficialSecondWave(t *testing.T) {
	// 模拟真机池：188 快照大量变体（>48 条）+ 投稿中继 1 条
	var names []string
	for _, h := range []string{"188.114.96.1", "188.114.96.10", "188.114.97.1", "188.114.97.10",
		"188.114.98.1", "188.114.98.10", "188.114.99.1", "188.114.99.10"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			names = append(names,
				"优选快照·H3 "+h+":"+itoa(p),
				"优选快照·H2 "+h+":"+itoa(p),
				"优选快照·H2 "+h+":"+itoa(p)+" SNI=one.one.one.one",
				"优选快照·H2 "+h+":"+itoa(p)+" SNI=www.cloudflare.com")
		}
	}
	names = append(names, "投稿中继·H3 47.236.6.10:8883")
	official := []string{
		"官方段·H2 162.159.198.2:443 SNI=www.google.com",
		"官方段·H3 162.159.199.1:8443 SNI=www.cloudflare.com",
		"官方段·H2 162.159.199.3:443 SNI=www.google.com",
		"官方段·H3 162.159.198.5:4443 SNI=www.cloudflare.com",
		"官方段·H2 162.159.198.7:443 SNI=www.google.com",
		"官方段·H3 162.159.199.9:8095 SNI=www.cloudflare.com",
	}
	names = append(names, official...)

	planned := capWarpPlanned(planWarpRaceCandidates(names, "auto", "", "", false), 48)
	// v61.8.25：首波 16 条含前 3 条官方段并行试（冷启动
	// 不等第二波）；位置细断言见 guardian_v61825_test.go
	front := 0
	for _, n := range planned[:16] {
		if isOfficialSegName(n) {
			front++
		}
	}
	if front != 3 {
		t.Fatalf("首波应含 3 条官方段，实际 %d", front)
	}
	// 第二波（16-31）内官方段全部被尝试到
	got := 0
	for i, n := range planned {
		if isOfficialSegName(n) {
			got++
			if i >= 32 {
				t.Fatalf("官方段应在第二波内，第 %d 条出现（共 %d）", i, len(planned))
			}
		}
	}
	if got != len(official) {
		t.Fatalf("截断后官方段应全部保留 %d 条，实际 %d（计划 %d 条）", len(official), got, len(planned))
	}
	// 正常端点截断到 48
	normal := 0
	for _, n := range planned {
		if !isOfficialSegName(n) {
			normal++
		}
	}
	if normal != 48 {
		t.Fatalf("正常端点应截断到 48，实际 %d", normal)
	}

	// 手动 IPv4：官方段仍钉尾部，但截断保底保留
	planned = capWarpPlanned(planWarpRaceCandidates(names, "v4", "", "", false), 48)
	got = 0
	for i, n := range planned {
		if isOfficialSegName(n) {
			got++
			if i < len(planned)-len(official) {
				t.Fatalf("手动 IPv4 官方段应钉尾部，第 %d 条出现", i)
			}
		}
	}
	if got != len(official) {
		t.Fatalf("手动 IPv4 截断后官方段应全部保留，实际 %d", got)
	}
	// 手动 IPv6：无官方段
	for _, n := range planWarpRaceCandidates(names, "v6", "", "", true) {
		if isOfficialSegName(n) {
			t.Fatal("手动 IPv6 不应含官方段")
		}
	}
}

func TestV61824AndroidAutoOfficialEarly(t *testing.T) {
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
	var total, beforeOfficial time.Duration
	official := 0
	for _, sp := range plan {
		total += sp.Timeout
		if sp.EP.Label == officialSegLabel {
			official++
		} else if official == 0 {
			beforeOfficial += sp.Timeout
		}
		if sp.Fragment && official == 0 {
			t.Fatal("官方段应在分片握手之前保底试到")
		}
	}
	if official != 2 {
		t.Fatalf("自动+有IPv6 官方段应 2 条，实际 %d", official)
	}
	// 主段全灭后立即轮到：官方段前串行预算不超过 H3+H2 主段
	if beforeOfficial > 48*time.Second {
		t.Fatalf("官方段前串行预算 %v 太长，保底轮不到", beforeOfficial)
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒预算", total)
	}
	// 自动+无 IPv6：官方段 4 条同样提前
	var v4eps []masqueEndpoint
	for _, ep := range eps {
		if !isIPv6Host(ep.Host) {
			v4eps = append(v4eps, ep)
		}
	}
	official = 0
	for _, sp := range planWarpAttempts(v4eps, []string{"www.cloudflare.com"}, "auto", "") {
		if sp.EP.Label == officialSegLabel {
			official++
		}
		if sp.Fragment && official == 0 {
			t.Fatal("自动无IPv6 官方段应在分片握手之前")
		}
	}
	if official != 4 {
		t.Fatalf("自动无IPv6 官方段应 4 条，实际 %d", official)
	}
	// 手动 IPv4：行为不变，官方段钉尾部 4 条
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
}

func TestV61824Version(t *testing.T) {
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
