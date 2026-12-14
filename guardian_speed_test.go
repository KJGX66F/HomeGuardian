package main

import (
	"fmt"
	"testing"
	"time"
)

func TestPlanWarpCandidatesPref(t *testing.T) {
	names := []string{
		"优选·H3 203.0.113.2:443",
		"IPv6·H3 [2602:fc59:b0:64::a29f:c602]:443",
		"投稿中继·H3 47.236.6.10:8883（第三方）",
		"官方兜底·H3 162.159.198.2:8443",
		"IPv6·H2 [2602:fc59:b0:64::a29f:c602]:443",
		"优选·H2 203.0.113.2:443",
	}
	h3, h2 := planWarpCandidates(names, "auto", "", "")
	if len(h3) != 3 || len(h2) != 2 {
		t.Fatalf("auto h3=%v h2=%v", h3, h2)
	}
	// 自动模式 IPv6 优先（真机 IPv4 全超时）
	if endpointFamily(h3[0]) != "v6" {
		t.Fatalf("auto 应 IPv6 在前: %v", h3)
	}
	for _, n := range append(h3, h2...) {
		if endpointNameIsOfficial(n) {
			t.Fatalf("v41 官方端点应被过滤: %v", n)
		}
	}
	h3, _ = planWarpCandidates(names, "v4", "", "")
	for _, n := range h3 {
		if endpointFamily(n) != "v4" {
			t.Fatalf("v4 模式混入 v6: %v", h3)
		}
	}
	h3, _ = planWarpCandidates(names, "v6", "", "")
	if len(h3) != 1 || endpointFamily(h3[0]) != "v6" {
		t.Fatalf("v6 模式: %v", h3)
	}
	// 手动/上次最快排最前
	h3, _ = planWarpCandidates(names, "auto", "优选·H3 203.0.113.2:443", "")
	if h3[0] != "优选·H3 203.0.113.2:443" {
		t.Fatalf("手动端点应最前: %v", h3)
	}
	h3, _ = planWarpCandidates(names, "auto", "", "投稿中继·H3 47.236.6.10:8883（第三方）")
	if h3[0] != "投稿中继·H3 47.236.6.10:8883（第三方）" {
		t.Fatalf("上次最快应最前: %v", h3)
	}
}

func TestRaceDelayPicksFastestNotFirst(t *testing.T) {
	// 第一个通的 3000ms，稍后通的 400ms 应胜出；死端点超时不拖住
	test := func(name string) (int, error) {
		switch name {
		case "slow-first":
			time.Sleep(50 * time.Millisecond)
			return 3000, nil
		case "fast-later":
			time.Sleep(200 * time.Millisecond)
			return 400, nil
		default:
			time.Sleep(5 * time.Second)
			return 0, fmt.Errorf("timeout")
		}
	}
	start := time.Now()
	alive, _ := raceDelay([]string{"slow-first", "fast-later", "dead"}, 8000, 600*time.Millisecond, test, nil)
	if len(alive) == 0 || alive[0].name != "fast-later" || alive[0].delay != 400 {
		t.Fatalf("应选最快 fast-later: %+v", alive)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("死端点拖住了竞速: %v", time.Since(start))
	}
}

func TestRaceDelayAllDead(t *testing.T) {
	test := func(name string) (int, error) { return 0, fmt.Errorf("refused") }
	alive, all := raceDelay([]string{"a", "b"}, 1000, time.Second, test, nil)
	if len(alive) != 0 || len(all) != 2 {
		t.Fatalf("alive=%v all=%v", alive, all)
	}
}

func TestRankEndpointsRecommended(t *testing.T) {
	all := []delayRes{
		{name: "b", delay: 1200},
		{name: "a", delay: 400},
		{name: "dead", err: fmt.Errorf("x"), elapsed: 8 * time.Second},
	}
	rank := rankEndpoints(all, 8000, "b")
	if len(rank) != 3 || rank[0].Name != "a" || !rank[0].Recommended {
		t.Fatalf("推荐应是最快 a: %+v", rank)
	}
	if !rank[1].Current || rank[2].OK {
		t.Fatalf("当前/失败标记错: %+v", rank)
	}
}

func TestShouldSwitchFaster(t *testing.T) {
	if !shouldSwitchFaster(3050, 400) {
		t.Fatal("3050->400 应切")
	}
	if shouldSwitchFaster(500, 400) {
		t.Fatal("小幅波动不应切")
	}
	if shouldSwitchFaster(0, 400) || shouldSwitchFaster(1000, 0) {
		t.Fatal("无效延迟不应切")
	}
}

func TestNormalizeIPPref(t *testing.T) {
	if normalizeIPPref("IPv6") != "v6" || normalizeIPPref("v4") != "v4" || normalizeIPPref("") != "auto" {
		t.Fatal("ipPref 规范化错")
	}
}
