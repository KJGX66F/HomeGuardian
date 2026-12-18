package main

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// 官方段回归：生成尝试合法（198/199、尾数 1-10、端口/SNI
// 池内、标签正确）；安卓无 IPv6 尾部 4 条、自动有 IPv6 尾部
// 2 条、手动 IPv6 不加；电脑版竞速自动/手动 IPv4 入计划尾部
// 不挤正常端点、手动 IPv6 不入、优先级最低；订阅官方端点
// 仍被过滤。
func TestV61821OfficialTestAttempts(t *testing.T) {
	specs := officialSegAttempts(6, rand.New(rand.NewSource(11)).Intn)
	if len(specs) != 6 {
		t.Fatalf("应生成 6 条，实际 %d", len(specs))
	}
	for i, sp := range specs {
		ok := false
		for _, p := range officialSegPrefixes {
			if strings.HasPrefix(sp.EP.Host, p) {
				ok = true
				octet := sp.EP.Host[len(p):]
				if octet == "" || octet == "0" || len(octet) > 2 {
					t.Fatalf("最后一位应 1-10，实际 %s", sp.EP.Host)
				}
			}
		}
		if !ok || !isOfficialWarpHost(sp.EP.Host) {
			t.Fatalf("主机应在官方段 198/199 内: %s", sp.EP.Host)
		}
		if sp.EP.Label != officialSegLabel {
			t.Fatalf("标签应为 %s，实际 %s", officialSegLabel, sp.EP.Label)
		}
		if wantH2 := i%2 == 0; sp.H2 != wantH2 {
			t.Fatalf("第 %d 条 H2 应为 %v（交错）", i, wantH2)
		}
		for _, s := range warpRandomSNIs {
			if strings.Contains(s, "microsoft") {
				t.Fatalf("SNI 池禁止 microsoft 相关域名: %s", s)
			}
		}
	}
	if !isOfficialSegName("官方段·H2 162.159.198.2:443 SNI=www.google.com") {
		t.Fatal("官方段条目名应被识别")
	}
	if isOfficialSegName("优选·H3 162.159.198.2:443") {
		t.Fatal("订阅官方端点不应被当测试条目")
	}
}

func TestV61821AndroidPlanTailOnlyNoIPv6(t *testing.T) {
	var eps []masqueEndpoint
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
		"188.114.96.10", "188.114.97.10", "188.114.98.10", "188.114.99.10"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			eps = append(eps, masqueEndpoint{Host: h, Port: p, Label: "优选快照"})
		}
	}
	eps = append(eps, masqueEndpoint{Host: "47.236.6.10", Port: 8883, Label: "投稿中继"})
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com"}, "auto", "")
	var total time.Duration
	official := 0
	for _, sp := range plan {
		total += sp.Timeout
		if sp.EP.Label == officialSegLabel {
			official++
		}
		if sp.Fragment && official == 0 {
			t.Fatal("v61.8.25 自动官方段应在分片前保底试到")
		}
	}
	if official != 4 {
		t.Fatalf("自动无IPv6 官方段应 4 条，实际 %d", official)
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒", total)
	}
	// 自动 + 有 IPv6：尾部 2 条官方段兜底（v61.8.25）
	withV6 := append([]masqueEndpoint{{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"}}, eps...)
	autoPlan := planWarpAttempts(withV6, []string{"www.cloudflare.com"}, "auto", "")
	official = 0
	for _, sp := range autoPlan {
		if sp.EP.Label == officialSegLabel {
			official++
		}
		if sp.Fragment && official == 0 {
			t.Fatal("v61.8.25 自动官方段应在分片前保底试到")
		}
	}
	if official != 2 {
		t.Fatalf("自动+有IPv6 官方段应 2 条，实际 %d", official)
	}
	// 手动 IPv6：不加官方段
	for _, sp := range planWarpAttempts(withV6, []string{"www.cloudflare.com"}, "v6", "") {
		if sp.EP.Label == officialSegLabel {
			t.Fatal("手动 IPv6 时不应加官方段")
		}
	}
}

func TestV61821WindowsRaceTailAndFilter(t *testing.T) {
	var names []string
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
		"188.114.96.10", "188.114.97.10", "188.114.98.10", "188.114.99.10"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			names = append(names, "优选快照·H3 "+h+":"+itoa(p), "优选快照·H2 "+h+":"+itoa(p))
		}
	}
	// 订阅混入的官方端点（无测试标签）必须仍被过滤
	names = append(names, "优选·H3 162.159.198.2:443", "优选·H2 162.159.199.1:443")
	var testNames []string
	for _, sp := range officialSegAttempts(6, rand.New(rand.NewSource(5)).Intn) {
		proto := "H3"
		if sp.H2 {
			proto = "H2"
		}
		testNames = append(testNames, officialSegLabel+"·"+proto+" "+sp.EP.addr()+" SNI="+sp.SNI)
	}
	names = append(names, testNames...)

	planned := planWarpRaceCandidates(names, "v4", "", "", false)
	// 不挤正常端点：64 条正常全保留 + 6 条官方段尾部
	if len(planned) != 64+len(testNames) {
		t.Fatalf("计划应保留全部正常端点+官方段尾部，实际 %d", len(planned))
	}
	for i, n := range planned {
		if strings.HasPrefix(n, "优选·") {
			t.Fatalf("订阅官方端点应被过滤: %s", n)
		}
		if isOfficialSegName(n) && i < len(planned)-len(testNames) {
			t.Fatalf("官方段应钉尾部，第 %d 条出现（共 %d）", i, len(planned))
		}
	}
	for _, tn := range testNames {
		found := false
		for _, n := range planned {
			if n == tn {
				found = true
			}
		}
		if !found {
			t.Fatalf("官方段条目应在计划尾部被测到: %s", tn)
		}
	}
	// 自动 + 有 IPv6：官方段进第一波（v61.8.25 冷启动修复，
	// 前 3 条散插首波 16 条内，其余紧跟其后）
	autoPlanned := planWarpRaceCandidates(names, "auto", "", "", true)
	front := 0
	for i, n := range autoPlanned {
		if isOfficialSegName(n) {
			if i < 16 {
				front++
			}
			if i >= 22 {
				t.Fatalf("自动模式官方段应在首波及紧跟其后，第 %d 条出现（共 %d）", i, len(autoPlanned))
			}
		}
	}
	if front == 0 {
		t.Fatal("自动模式首波应含官方段")
	}
	// 手动 IPv6：不入计划
	for _, n := range planWarpRaceCandidates(names, "v6", "", "", true) {
		if isOfficialSegName(n) {
			t.Fatal("手动 IPv6 时官方段不应入计划")
		}
	}
	if p := candidatePriority(testNames[0], "", ""); p != 95 {
		t.Fatalf("官方段优先级应最低档 95，实际 %d", p)
	}
	// filterOfficialEndpoints 本身不动：订阅官方端点仍剔除
	kept := filterOfficialEndpoints([]masqueEndpoint{
		{"162.159.198.2", 443, "优选"}, {"188.114.97.1", 443, "优选快照"},
	})
	if len(kept) != 1 || kept[0].Host != "188.114.97.1" {
		t.Fatalf("filterOfficialEndpoints 应仍剔除官方段: %+v", kept)
	}
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
}
