package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.25 冷启动第一次自动连不上修复：用户 v61.8.25 自动
// 第一次失败、第二次经官方段·H2 162.159.199.8:443 连通。
// 冷启动竞速预算被死路耗掉，官方段第二波轮到已超时。
// 双平台自动模式官方段进第一波/计划前段并行或靠前试，
// 手动模式不变，截断保底仍成立。
func TestV61825WindowsAutoOfficialFirstWave(t *testing.T) {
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
	front, total, normal := 0, 0, 0
	for i, n := range planned {
		if isOfficialSegName(n) {
			total++
			if i < 16 {
				front++
			}
			if i >= 22 {
				t.Fatalf("官方段应全在首波+紧跟其后，第 %d 条出现", i)
			}
		} else {
			normal++
		}
	}
	if front != 3 {
		t.Fatalf("自动首波 16 条应含 3 条官方段，实际 %d", front)
	}
	if total != len(official) || normal != 48 {
		t.Fatalf("截断保底：官方段 %d/%d 正常 %d/48", total, len(official), normal)
	}
	// 手动 IPv6 无官方段；手动 IPv4 仍钉尾部
	for _, n := range planWarpRaceCandidates(names, "v6", "", "", true) {
		if isOfficialSegName(n) {
			t.Fatal("手动 IPv6 不应含官方段")
		}
	}
	v4 := capWarpPlanned(planWarpRaceCandidates(names, "v4", "", "", false), 48)
	for i, n := range v4 {
		if isOfficialSegName(n) && i < len(v4)-len(official) {
			t.Fatalf("手动 IPv4 官方段应钉尾部，第 %d 条出现", i)
		}
	}
}

func TestV61825AndroidAutoOfficialFront(t *testing.T) {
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
	if plan[0].EP.Host != eps[0].Host || plan[0].EP.Label == officialSegLabel {
		t.Fatalf("首条应仍为正常成功路径: %+v", plan[0])
	}
	official, firstAt := 0, -1
	var before time.Duration
	for i, sp := range plan {
		if sp.EP.Label == officialSegLabel {
			official++
			if firstAt < 0 {
				firstAt = i
			}
			if i >= 10 {
				t.Fatalf("自动官方段应在计划前段，第 %d 条出现", i)
			}
		} else if official == 0 {
			before += sp.Timeout
		}
	}
	if official != 2 || firstAt != 1 || before > 4*time.Second {
		t.Fatalf("自动+IPv6 官方段 %d 条首现 %d 前置预算 %v", official, firstAt, before)
	}
	// 自动无 IPv6：4 条同样在前段
	var v4eps []masqueEndpoint
	for _, ep := range eps {
		if !isIPv6Host(ep.Host) {
			v4eps = append(v4eps, ep)
		}
	}
	official = 0
	for i, sp := range planWarpAttempts(v4eps, []string{"www.cloudflare.com"}, "auto", "") {
		if sp.EP.Label == officialSegLabel {
			official++
			if i >= 10 {
				t.Fatalf("自动无IPv6 官方段应在前段，第 %d 条", i)
			}
		}
	}
	if official != 4 {
		t.Fatalf("自动无IPv6 官方段应 4 条，实际 %d", official)
	}
	// 手动 IPv6 无官方段；手动 IPv4 尾部不变
	for _, sp := range planWarpAttempts(eps, nil, "v6", "") {
		if sp.EP.Label == officialSegLabel {
			t.Fatal("手动 IPv6 不应含官方段")
		}
	}
	v4Plan := planWarpAttempts(v4eps, nil, "v4", "")
	for i, sp := range v4Plan {
		if sp.EP.Label == officialSegLabel && i < len(v4Plan)-4 {
			t.Fatalf("手动 IPv4 官方段应尾部，第 %d 条", i)
		}
	}
}

func TestV61825Version(t *testing.T) {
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
