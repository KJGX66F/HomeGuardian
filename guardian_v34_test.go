package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v34：断开后旧流程不复活——forceStopAll 保留已取消 context，
// opErr 仍报取消；旧流程收尾 endConnectOpFor 不清新一轮重连 context。
func TestV34ForceStopKeepsCancelledContext(t *testing.T) {
	prepareConnectOp()
	forceStopAll()
	if opErr() == nil {
		t.Fatal("forceStopAll 后 opErr 应仍为取消，旧流程才不会复活连接")
	}
	// 用户重连：新一轮 context 正常
	newCtx := prepareConnectOp()
	if opErr() != nil {
		t.Fatalf("重连新一轮不应被旧取消影响: %v", opErr())
	}
	// 旧流程迟到收尾：不能清掉新一轮
	guardian.mu.Lock()
	oldCtx := guardian.opCtx
	guardian.mu.Unlock()
	_ = oldCtx
	// 模拟旧 ctx 收尾（用一个已取消的独立 ctx）
	prepareConnectOp()
	endConnectOpFor(newCtx)
	if opErr() != nil {
		t.Fatal("旧流程 endConnectOpFor 不应取消新一轮连接")
	}
	endConnectOp()
	_ = time.Now
}

// v34：面板断开守卫 + BUG 安卓保存分享 + 阶段推进文案齐全。
func TestV34PanelElements(t *testing.T) {
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	s := renderGuardianPanel(string(b))
	for _, want := range []string{
		"住宅守护 v61.8.10", "stopGuardUntil", "正在断开", "已断开",
		"AndroidBridge.shareBugReport", "正在生成 BUG 报告",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("面板缺 v34 元素 %q", want)
		}
	}
	g, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"正在接管流量", "switchExitBackground"} {
		if !strings.Contains(string(g), want) {
			t.Fatalf("guardian.go 缺 v34 逻辑 %q", want)
		}
	}
	j, err := os.ReadFile("android-app/src/com/kjgx/homeguardian/MainActivity.java")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"shareBugReport", "saveAndShareBug", "BUG 报告已保存到"} {
		if !strings.Contains(string(j), want) {
			t.Fatalf("MainActivity 缺 v34 BUG 分享 %q", want)
		}
	}
}
