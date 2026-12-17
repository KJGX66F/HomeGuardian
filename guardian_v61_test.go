package main

import (
	"strings"
	"testing"
	"time"
)

// v61：兜底/部分 BUG 报告必须含版本、端点池组成、当前协议/端点、
// 最近端点失败明细（wait7541 的兜底报告缺这些定不了性），且脱敏。
func TestV61PartialBugReportHasEndpointDetail(t *testing.T) {
	setEndpointInfo("端点池：投稿中继 1条 + IPv6 24条；IPv4 多段快照兜底")
	guardian.mu.Lock()
	oldRank, oldFront, oldProto := guardian.endpointRank, guardian.warpFront, guardian.warpProto
	guardian.endpointRank = []endpointRankItem{
		{Name: "IPv6·H3 [2602:fc59:b0:64::a29f:c702]:443", OK: false, Note: "超时（端点被墙或 UDP/TCP 被丢弃）"},
		{Name: "优选快照·H2 188.114.96.1:443", OK: false, Note: "拨号失败（被重置或握手错误）"},
	}
	guardian.warpFront = "IPv6·H3 [2602:fc59:b0:64::a29f:c702]:443"
	guardian.warpProto = "h3"
	guardian.mu.Unlock()
	defer func() {
		guardian.mu.Lock()
		guardian.endpointRank, guardian.warpFront, guardian.warpProto = oldRank, oldFront, oldProto
		guardian.mu.Unlock()
	}()

	r := partialBugReport(time.Second)
	for _, want := range []string{
		"版本：v61.8.10", "端点池：投稿中继 1条", "当前协议：h3",
		"当前端点：IPv6·H3", "最近端点失败明细",
		"188.114.96.1:443：拨号失败", "已脱敏",
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("部分报告应含 %q，实际:\n%s", want, r)
		}
	}
}

// v61：面板本地兜底报告靠 lastStatus 带端点明细并脱敏。
func TestV61PanelFallbackHasEndpointDetail(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"lastStatus=d", "最近端点失败明细", "d.endpointInfo",
		"d.warpProto", "d.warpFront", "d.endpointRank",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板兜底报告应含 %q", want)
		}
	}
}

// v61.2：恢复 v60 逻辑，首次注册/导入后回首页一键连接；一键住宅
// 失败保持 WARP 可用并提示去住宅页手动刷新、手动连接。
func TestV61FirstRegisterGoesHomeOneClick(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"function gotoPage(page)",
		"hideWelcome();gotoPage('home')",
		"if(wasFirst)gotoPage('home')",
		"点大按钮一键连接（WARP + 住宅）",
		"connectAllHomeSeen",
		"当前为纯 WARP 模式，如需住宅IP，请去住宅页手动刷新住宅IP，再手动连接",
		`id="homeWarn"`, ".home-warn{",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("首次注册后应回首页一键连接，面板应含 %q", want)
		}
	}
	if strings.Contains(html, "gotoPage('warp')") {
		t.Fatal("不应再跳 WARP 页")
	}
}

// v61 追加：顶部延迟与列表当前行同源同值（4002 vs 2239 不一致修复）。
func TestV61WarpDelaySyncsRank(t *testing.T) {
	guardian.mu.Lock()
	oldRank, oldFront, oldDelay := guardian.endpointRank, guardian.warpFront, guardian.warpDelay
	guardian.warpFront = "IPv6·H3 [2a14:7583:f764:64::a29f:c602]:443"
	guardian.endpointRank = []endpointRankItem{
		{Name: guardian.warpFront, Delay: 2239, OK: true, Current: true, Note: "延迟 2239ms"},
		{Name: "优选快照·H3 188.114.96.1:443", OK: false, Note: "拨号失败"},
	}
	guardian.syncWarpDelayLocked(4002)
	gotDelay, gotRank := guardian.warpDelay, guardian.endpointRank[0]
	guardian.endpointRank, guardian.warpFront, guardian.warpDelay = oldRank, oldFront, oldDelay
	guardian.mu.Unlock()
	if gotDelay != 4002 || gotRank.Delay != 4002 || gotRank.Note != "延迟 4002ms" || !gotRank.Current {
		t.Fatalf("延迟应同步为 4002，实际 warpDelay=%d rank=%+v", gotDelay, gotRank)
	}
}
