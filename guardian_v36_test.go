package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// v36 真机 v35 断不开根因：①面板点断开只改 JS 变量不刷 DOM，
// 开关等轮询才灭，守卫 4 秒过期后端没清完开关被拨回去；
// ②竞速 select 取消与结果同时就绪随机选结果，断开后测速继续
// 跑并刷 66% 进度；③H3 竞速取消后还新开 H2 竞速；
// ④homeStop 同步测出口最长堵断开接口 8 秒。
// v36：面板立刻灭开关清进度+守卫 15 秒、竞速取消优先、
// 已取消旧流程不许写进度、H2 前查取消、测出口后台、
// forceStopAll 3 秒内必返回、BUG 超时出本地兜底报告必出文件。

// 竞速中强制断开：测速函数永久挂住（模拟死端点），断开后
// raceDelay 必须立刻返回，forceStopAll 3 秒内完成且状态全清。
func TestV36ForceStopDuringRace(t *testing.T) {
	prepareConnectOp()
	guardian.mu.Lock()
	guardian.warpStarting, guardian.warpPct, guardian.warpPhase = true, 66, "正在并行测速 H2兜底端点 第 8/12 条…"
	guardian.mu.Unlock()

	raceDone := make(chan struct{})
	go func() {
		raceDelay([]string{"a", "b", "c"}, 8000, time.Second,
			func(n string) (int, error) {
				<-currentOpContext().Done() // 挂到取消为止
				return 0, errors.New("cancelled")
			},
			func(done, total, best int) { setWarpProgress(66, "正在并行测速…") })
		close(raceDone)
	}()
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	forceStopAll()
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("forceStopAll 应 3 秒内完成，实际 %s", el)
	}
	select {
	case <-raceDone:
	case <-time.After(3 * time.Second):
		t.Fatal("竞速在断开后应立刻停，不许继续测速")
	}
	guardian.mu.Lock()
	on, starting, pct, phase := guardian.warpOn, guardian.warpStarting, guardian.warpPct, guardian.warpPhase
	guardian.mu.Unlock()
	if on || starting || pct != 0 || phase != "" {
		t.Fatalf("断开后状态应全清：on=%v starting=%v pct=%d phase=%q", on, starting, pct, phase)
	}
	// 已取消旧流程再写进度不许复活
	setWarpProgress(66, "正在并行测速 H2兜底端点 第 8/12 条…")
	setHomeProgress(66, "正在拨号…")
	guardian.mu.Lock()
	pct, phase = guardian.warpPct, guardian.warpPhase
	guardian.mu.Unlock()
	if pct != 0 || phase != "" {
		t.Fatalf("旧流程进度回调不许复活：pct=%d phase=%q", pct, phase)
	}
	// 断开后立刻可重连，新一轮不受旧取消影响，进度能正常写
	prepareConnectOp()
	if opErr() != nil {
		t.Fatal("断开后应可立即重连")
	}
	setWarpProgress(42, "正在并行测速…")
	guardian.mu.Lock()
	pct = guardian.warpPct
	guardian.mu.Unlock()
	if pct != 42 {
		t.Fatalf("重连后进度应可写，pct=%d", pct)
	}
	forceStopAll()
	endConnectOp()
}

// BUG 必出文件：后端生成卡住也 ≤超时出部分报告；面板超时走
// 本地兜底报告分享/保存，不只弹失败提示。
func TestV36BugReportAlwaysFile(t *testing.T) {
	if bugReportTimeout > 5*time.Second {
		t.Fatalf("bugReportTimeout=%s，应 ≤5s（面板 8 秒兜底）", bugReportTimeout)
	}
	old := buildBugReportFn
	buildBugReportFn = func() string { select {} }
	defer func() { buildBugReportFn = old }()
	start := time.Now()
	r := buildBugReportWithTimeout(200 * time.Millisecond)
	if time.Since(start) > 3*time.Second || !strings.Contains(r, "部分") {
		t.Fatalf("生成卡住应立刻出部分报告：%q", r)
	}
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	s := renderGuardianPanel(string(b))
	for _, want := range []string{
		"住宅守护 v61.8.10", "renderStoppedUI", "forceStopFetch", "15000",
		"localFallbackBugReport", "本地兜底报告",
		"AndroidBridge.shareBugReport(localFallbackBugReport())",
		"住宅守护-BUG报告-本地兜底.txt", "8000",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("面板缺 v36 元素 %q", want)
		}
	}
	// 断开不许再停在「正在断开」等后端：本地立刻灭开关
	for _, banned := range []string{"stopGuardUntil=Date.now()+4000", "生成超时/失败：先点断开"} {
		if strings.Contains(s, banned) {
			t.Fatalf("面板不应再有旧断开/BUG 逻辑 %q", banned)
		}
	}
	// 后端结构钉死：H2 竞速前查取消、homeStop 测出口后台
	g, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	gs := string(g)
	// v37 改 H3/H2 首波并行：每波开始前查取消，断开不再开新一波
	if !strings.Contains(gs, "planWarpRaceCandidates") || !strings.Contains(gs, "waveStart < len(planned)") {
		t.Fatal("pickWarpLocked 应 H3/H2 并行分波且每波查取消")
	}
	hs := gs[strings.Index(gs, "func homeStop()"):]
	hs = hs[:strings.Index(hs, "\n// guardianShutdownAll")]
	if strings.Index(hs, "go func()") < 0 || strings.Index(hs, "go func()") > strings.Index(hs, "fetchExitIPBackground()") {
		t.Fatal("homeStop 测出口应后台做，不堵断开接口")
	}
}
