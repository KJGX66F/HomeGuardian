package main

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// v61.8.25 IPv4 随机化回归：固定 188.114 端点被整段重置时，
// 随机最后一位/端口/SNI 组合必须合法、去重、确定性可注入；
// 无 IPv6 时尝试计划以 IPv4 H2+随机化为主且靠前；电脑版竞速
// 随机条目必须进前三波（48 条内），不能垫底被截断。
func TestV61821RandomizedAttempts(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	specs := randomizedIPv4Attempts(8, rng.Intn)
	if len(specs) != 8 {
		t.Fatalf("应生成 8 条随机尝试，实际 %d", len(specs))
	}
	seen := map[string]bool{}
	for i, sp := range specs {
		okPrefix := false
		for _, p := range warpIPv4Prefixes {
			if strings.HasPrefix(sp.EP.Host, p) {
				okPrefix = true
				octet := sp.EP.Host[len(p):]
				if octet == "1" || octet == "10" || len(octet) != 1 || octet < "2" || octet > "9" {
					t.Fatalf("最后一位应 2-9 避开 .1/.10，实际 %s", sp.EP.Host)
				}
			}
		}
		if !okPrefix {
			t.Fatalf("主机不在 188.114 四前缀内: %s", sp.EP.Host)
		}
		okPort := false
		for _, p := range warpMasquePorts {
			if sp.EP.Port == p {
				okPort = true
			}
		}
		if !okPort {
			t.Fatalf("端口不在 MASQUE 池内: %d", sp.EP.Port)
		}
		okSNI := false
		for _, s := range warpRandomSNIs {
			if sp.SNI == s {
				okSNI = true
			}
			if strings.Contains(s, "microsoft") {
				t.Fatalf("SNI 池禁止 microsoft 相关域名: %s", s)
			}
		}
		if !okSNI {
			t.Fatalf("SNI 不在随机池内: %s", sp.SNI)
		}
		if sp.EP.Label != randomIPv4Label {
			t.Fatalf("标签应为 %s，实际 %s", randomIPv4Label, sp.EP.Label)
		}
		if wantH2 := i%2 == 0; sp.H2 != wantH2 {
			t.Fatalf("第 %d 条 H2 应为 %v（H2/H3 交错）", i, wantH2)
		}
		key := sp.EP.addr() + "/" + sp.SNI
		if seen[key] {
			t.Fatalf("随机组合重复: %s", key)
		}
		seen[key] = true
	}
	// 确定性注入：同种子同结果
	a := randomizedIPv4Attempts(6, rand.New(rand.NewSource(7)).Intn)
	b := randomizedIPv4Attempts(6, rand.New(rand.NewSource(7)).Intn)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("同种子结果不一致: %+v vs %+v", a[i], b[i])
		}
	}
	if poolHasWarpIPv4([]masqueEndpoint{{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"}}) {
		t.Fatal("纯 IPv6 池不应生成随机 IPv4")
	}
}

func TestV61821PlanNoIPv6MostlyIPv4(t *testing.T) {
	var eps []masqueEndpoint
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
		"188.114.96.10", "188.114.97.10", "188.114.98.10", "188.114.99.10"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			eps = append(eps, masqueEndpoint{Host: h, Port: p, Label: "优选快照"})
		}
	}
	eps = append(eps, masqueEndpoint{Host: "47.236.6.10", Port: 8883, Label: "投稿中继"})
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com"}, "auto", "")
	randCount, h2OrRand, firstRand := 0, 0, -1
	var total time.Duration
	for i, sp := range plan {
		total += sp.Timeout
		if isIPv6Host(sp.EP.Host) {
			t.Fatalf("无 IPv6 计划不应有 IPv6: %s", sp.EP.Host)
		}
		if sp.EP.Label == randomIPv4Label {
			randCount++
			if firstRand < 0 {
				firstRand = i
			}
		}
		if sp.H2 || sp.EP.Label == randomIPv4Label {
			h2OrRand++
		}
	}
	if randCount != 4 {
		t.Fatalf("无 IPv6 时随机化尝试应 4 条（v61.8.25 让 2 条给官方段），实际 %d", randCount)
	}
	if h2OrRand*2 <= len(plan) {
		t.Fatalf("H2+随机化应占多数，实际 %d/%d", h2OrRand, len(plan))
	}
	// v61.8.25 自动官方段提前到主段之后、随机化之前保底，
	// 随机化顺位后移 4 条
	if firstRand < 0 || firstRand > 14 {
		t.Fatalf("随机化应靠前（前 15 条内开始），实际第 %d 条", firstRand)
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒预算", total)
	}
}

func TestV61821PlanWithIPv6KeepsFront(t *testing.T) {
	eps := []masqueEndpoint{
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
		{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"},
		{"188.114.97.1", 443, "优选快照"},
		{"188.114.98.1", 443, "优选快照"},
		{"188.114.99.1", 443, "优选快照"},
		{"188.114.96.1", 443, "优选快照"},
		{"188.114.97.1", 4443, "优选快照"},
	}
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com"}, "v6", "")
	if plan[0].EP.Host != eps[0].Host || plan[0].H2 {
		t.Fatalf("首条应仍为 IPv6 H3 成功路径: %+v", plan[0])
	}
	randCount := 0
	for _, sp := range plan {
		if sp.EP.Label == randomIPv4Label {
			randCount++
		}
	}
	if randCount != 4 {
		t.Fatalf("有 IPv6 时随机化尝试应 4 条，实际 %d", randCount)
	}
}

func TestV61821WindowsRaceRandomFronts(t *testing.T) {
	var names []string
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
		"188.114.96.10", "188.114.97.10", "188.114.98.10", "188.114.99.10"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			names = append(names, "优选快照·H3 "+h+":"+itoa(p), "优选快照·H2 "+h+":"+itoa(p))
		}
	}
	for _, sp := range randomizedIPv4Attempts(8, rand.New(rand.NewSource(3)).Intn) {
		proto := "H3"
		if sp.H2 {
			proto = "H2"
		}
		names = append(names, randomIPv4Label+"·"+proto+" "+sp.EP.addr()+" SNI="+sp.SNI)
	}
	planned := planWarpRaceCandidates(names, "v4", "", "", false)
	firstRand := -1
	for i, n := range planned {
		if strings.HasPrefix(n, randomIPv4Label+"·") {
			firstRand = i
			break
		}
	}
	if firstRand < 0 || firstRand >= 16 {
		t.Fatalf("电脑版随机条目应进首波（16 条内），实际第 %d 条", firstRand)
	}
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
}
