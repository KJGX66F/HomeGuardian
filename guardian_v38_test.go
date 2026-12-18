package main

// v38 真机 v37：卡「端点通了，正在真流量验证…」，gstatic 被国内
// DNS 解析成国内 IP 58.63.233.34，探活经隧道拨国内 IP 不通。
// 修复：探活域名 DNS 走国外 DoH、规则固定出口组、多目标并行探活
// 整体 4 秒硬上限、失败原因进状态/BUG 报告。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// v40 取代 v38：探活改 IP 直连，DNS 里绝不能有直连国外 DNS
// （bootstrap 只国内 DNS；ready 态 DoH 经隧道，见 v40 测试）。
func TestV38ProbeDNSNotPolluted(t *testing.T) {
	boot := buildDNSBlockState(routeSmart, false, false)
	if strings.Contains(boot, "8.8.8.8") || strings.Contains(boot, "dns-query") {
		t.Fatalf("bootstrap 不许直连国外 DNS:\n%s", boot)
	}
	for _, target := range probeTargets {
		if strings.Contains(target, "gstatic") || strings.Contains(target, "google") {
			t.Fatalf("探活目标不许用域名（DNS 污染）：%s", target)
		}
	}
}

// 探活 IP 规则固定出口组：三种分流模式都不误伤。
func TestV38ProbeRulesExitGroup(t *testing.T) {
	for _, mode := range []string{routeSmart, routeGlobal, routeDirect} {
		r := buildRouteRules(mode)
		for _, ip := range probeIPs {
			want := "IP-CIDR," + ip + "/32," + guardianExitGroup + ",no-resolve"
			if !strings.Contains(r, want) {
				t.Fatalf("mode=%s 缺探活 IP 规则 %q", mode, want)
			}
		}
		if !strings.Contains(r, "DOMAIN,cp.cloudflare.com,"+guardianFrontTestGroup) {
			t.Fatalf("mode=%s 缺前置诊断规则", mode)
		}
	}
}

// 多目标并行：一个目标挂住、另一个通，立刻成功不等挂住的。
func TestV38ProbeParallelFirstSuccess(t *testing.T) {
	start := time.Now()
	r := probeTargetsParallel(context.Background(), probeTargets, 4*time.Second,
		func(ctx context.Context, target string) (int, error) {
			if strings.Contains(target, "1.0.0.1") {
				return 200, nil
			}
			<-ctx.Done()
			return 0, ctx.Err()
		})
	if !r.OK {
		t.Fatalf("任一目标通应成功：%+v", r)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("首个成功应立刻返回，耗时 %s", time.Since(start))
	}
}

// 全部挂住：整体硬超时返回失败原因，不卡死；单次上限 ≤4 秒。
func TestV38ProbeHardTimeout(t *testing.T) {
	if probeTimeout > 4*time.Second {
		t.Fatalf("probeTimeout=%s，应 ≤4s", probeTimeout)
	}
	start := time.Now()
	r := probeTargetsParallel(context.Background(), probeTargets, 300*time.Millisecond,
		func(ctx context.Context, target string) (int, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		})
	if r.OK || !strings.Contains(r.Err, "超时") {
		t.Fatalf("全挂应超时失败并带原因：%+v", r)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("探活不应超过硬上限太多，耗时 %s", time.Since(start))
	}
}

// 失败原因分类 + 进 BUG 报告；连接全程 90 秒硬上限不变。
func TestV38ProbeFailureInBugReport(t *testing.T) {
	if connectBudget != 90*time.Second {
		t.Fatalf("connectBudget=%s，应保持 90s 硬上限", connectBudget)
	}
	if got := classifyProbeError(errors.New("dial tcp: connection reset by peer")); !strings.Contains(got, "重置") {
		t.Fatalf("重置分类错：%s", got)
	}
	guardian.mu.Lock()
	oldErr, oldTarget := guardian.lastProbeError, guardian.lastProbeTarget
	guardian.lastProbeError = "1.1.1.1：连接被重置（隧道数据面不通）"
	guardian.lastProbeTarget = ""
	guardian.mu.Unlock()
	defer func() {
		guardian.mu.Lock()
		guardian.lastProbeError, guardian.lastProbeTarget = oldErr, oldTarget
		guardian.mu.Unlock()
	}()
	report := buildBugReportWithTimeout(bugReportTimeout)
	if !strings.Contains(report, "lastProbeError") || !strings.Contains(report, "连接被重置") {
		t.Fatal("BUG 报告应含探活失败原因")
	}
	partial := partialBugReport(time.Second)
	if !strings.Contains(partial, "最近探活失败") || !strings.Contains(partial, "连接被重置") {
		t.Fatal("部分 BUG 报告也应含探活失败原因")
	}
	st := guardianStatus()
	if st["lastProbeError"] == "" || st["version"] != "v61.8.25" {
		t.Fatalf("状态应含探活原因与 v41：%v %v", st["lastProbeError"], st["version"])
	}
}
