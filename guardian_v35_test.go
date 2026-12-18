package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v35 复现结论（本地推理证据）：旧 tryUseWarp 在 88% 后串行
// probeOnce(6s) → fetchExitIP(8s) → DNS 热重载（PUT /configs +
// 3 个 switch 控制请求，各 8s）→ 再 probeOnce(6s) → 降级再重载
// （又是 4 个控制请求）→ applyTakeover（安卓等 VPN 权限最长 60s
// + 内核重启 + verifyTunTraffic 两轮）→ runSelfCheck。进度文案
// 直到测出口完成才离开 88%，任一步慢/失败重试（最多 3 条端点
// 各来一遍）都表现为卡 88%。v35：探活通即接管，出口后台测，
// DNS 重载链移出连接路径。本测试钉死简化后的结构。
func TestV35ConnectPathSimplified(t *testing.T) {
	b, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "func tryUseWarp")
	end := strings.Index(s[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("找不到 tryUseWarp")
	}
	body := s[start : start+end]
	for _, banned := range []string{"fetchExitIP()", "reloadGuardianConfigLocked()", "degradeDNSLocked()", "正在测出口 IP"} {
		if strings.Contains(body, banned) {
			t.Fatalf("tryUseWarp 连接路径不应再阻塞于 %q（v35 简化）", banned)
		}
	}
	for _, want := range []string{"probeOnceDetailedFor(a.name)", "applyTakeover()", "go measureWarpExitIPAsync", "正在接管流量"} {
		if !strings.Contains(body, want) {
			t.Fatalf("tryUseWarp 缺 v35 逻辑 %q", want)
		}
	}
	// 家宽路径同样：出口后台测
	if !strings.Contains(s, "go measureHomeExitIPAsync") {
		t.Fatal("家宽出口应后台异步测")
	}
}

// v35：出口测失败不影响已连接——后台测写回前校验连接仍开着且
// 同一端点；断开后旧结果不复活/串写。fetchExitIPBackground 在
// 本机无内核时必然失败（混合端口无监听），正好模拟测失败：
// 函数应安静返回、状态不变。
func TestV35ExitMeasureFailureKeepsConnected(t *testing.T) {
	guardian.mu.Lock()
	guardian.warpOn, guardian.warpFront, guardian.warpExitIP = true, "v35-test-front", ""
	guardian.homeOn, guardian.currentHome, guardian.exitIP = true, "v35-test-home", ""
	guardian.mu.Unlock()
	done := make(chan struct{})
	go func() {
		measureWarpExitIPAsync("v35-test-front")
		measureHomeExitIPAsync("v35-test-home")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("后台测出口不应无限挂住")
	}
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if !guardian.warpOn || !guardian.homeOn {
		t.Fatal("出口测失败不应把已连接状态拖回失败")
	}
	if guardian.warpExitIP != "" && guardian.warpFront != "v35-test-front" {
		t.Fatal("出口结果串写到别的端点")
	}
	guardian.warpOn, guardian.homeOn = false, false
}

// v35：BUG 生成硬超时——生成卡住也 ≤超时出部分报告。
func TestV35BugReportTimeout(t *testing.T) {
	if bugReportTimeout > 10*time.Second {
		t.Fatalf("bugReportTimeout=%s，应 ≤10s", bugReportTimeout)
	}
	old := buildBugReportFn
	buildBugReportFn = func() string { select {} } // 模拟生成永久卡住
	defer func() { buildBugReportFn = old }()
	start := time.Now()
	r := buildBugReportWithTimeout(200 * time.Millisecond)
	if time.Since(start) > 3*time.Second {
		t.Fatal("BUG 生成超时后应立刻出部分报告")
	}
	for _, want := range []string{"部分", "版本：v61.8.25", "已脱敏"} {
		if !strings.Contains(r, want) {
			t.Fatalf("部分报告缺 %q: %s", want, r)
		}
	}
	// 正常生成走完整报告
	buildBugReportFn = func() string { return "完整报告" }
	if got := buildBugReportWithTimeout(time.Second); got != "完整报告" {
		t.Fatalf("正常生成应返回完整报告，got %q", got)
	}
}

// v35：断开不复活回归 + 面板 BUG 请求硬超时 + 版本同步。
func TestV35DisconnectAndPanel(t *testing.T) {
	prepareConnectOp()
	forceStopAll()
	if opErr() == nil {
		t.Fatal("断开后旧流程应看到取消，不复活")
	}
	prepareConnectOp()
	if opErr() != nil {
		t.Fatal("断开后应可立即重连（新一轮 context 正常）")
	}
	endConnectOp()
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	s := renderGuardianPanel(string(b))
	for _, want := range []string{"住宅守护 v61.8.25", "fetchBugReport", "AbortController", "8000", "本地兜底报告"} {
		if !strings.Contains(s, want) {
			t.Fatalf("面板缺 v35 元素 %q", want)
		}
	}
}
