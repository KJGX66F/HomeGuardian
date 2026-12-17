package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v33：连接全程 90 秒预算，单步超时达标（测出口 ≤15 秒）。
func TestV33Timeouts(t *testing.T) {
	if connectBudget != 90*time.Second {
		t.Fatalf("connectBudget=%v want 90s", connectBudget)
	}
	if exitIPTimeout > 15*time.Second || probeTimeout > 15*time.Second || ctrlTimeout > 15*time.Second {
		t.Fatalf("单步超时超标 probe=%v exit=%v ctrl=%v", probeTimeout, exitIPTimeout, ctrlTimeout)
	}
	if maxWarpVerifyTries > 3 {
		t.Fatalf("逐个验证端点上限 %d 太多，会叠加卡死", maxWarpVerifyTries)
	}
}

// v33：断开取消 context 立刻打断等待；重连 prepare 新一轮不受旧取消影响。
func TestV33CancelAndReconnect(t *testing.T) {
	ctx := prepareConnectOp()
	cancelPendingOps()
	select {
	case <-ctx.Done():
	default:
		t.Fatal("cancelPendingOps 后连接 context 应立即取消")
	}
	if opErr() != errOpCancelled {
		t.Fatalf("opErr=%v want cancelled", opErr())
	}
	ctx2 := prepareConnectOp()
	if opErr() != nil {
		t.Fatalf("重连新一轮不应被旧取消影响: %v", opErr())
	}
	select {
	case <-ctx2.Done():
		t.Fatal("新一轮 context 不应已取消")
	default:
	}
	endConnectOp()
	if opErr() != nil {
		t.Fatal("endConnectOp 后应回 Background")
	}
}

// v33：forceStopAll 不等 opMu——连接流程占着锁时断开也立刻清状态。
func TestV33ForceStopNotBlockedByOpMu(t *testing.T) {
	guardian.mu.Lock()
	guardian.warpOn, guardian.homeOn = true, true
	guardian.warpStarting, guardian.homeStarting = true, true
	guardian.mu.Unlock()
	guardian.opMu.Lock() // 模拟连接流程占锁
	done := make(chan struct{})
	go func() { forceStopAll(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		guardian.opMu.Unlock()
		t.Fatal("forceStopAll 被 opMu 堵住超过3秒")
	}
	guardian.opMu.Unlock()
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.warpOn || guardian.homeOn || guardian.warpStarting || guardian.homeStarting {
		t.Fatal("强制断开后状态应回未连接")
	}
}

// v33：面板连接中可点断开、退出不等 Go（安卓立刻 Java 桥）。
func TestV33PanelDisconnectExit(t *testing.T) {
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	html := renderGuardianPanel(string(b))
	for _, want := range []string{"住宅守护 v61.8.10", "warpOn||warpStarting", "homeOn||homeStarting", "点击断开", "AndroidBridge.exitApp(); return"} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 v33 元素 %q", want)
		}
	}
	for _, bad := range []string{"正在连接中，稍等", "if(warpStarting||homeStarting) return"} {
		if strings.Contains(html, bad) {
			t.Fatalf("面板仍有连接中不可点逻辑 %q", bad)
		}
	}
}
