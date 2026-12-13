package main

import (
	"os"
	"testing"
	"time"
)

func resetStoreForTest(t *testing.T) {
	t.Helper()
	st.mu.Lock()
	st.nodes, st.source, st.updatedAt, st.fromCache, st.err = nil, "", time.Time{}, false, ""
	st.gen = 0
	st.mu.Unlock()
}

func TestClearStoreDeletesCache(t *testing.T) {
	t.Setenv("FVG_CACHE_DIR", t.TempDir())
	resetStoreForTest(t)
	b, err := os.ReadFile("testdata/offline.csv")
	if err != nil {
		t.Fatal(err)
	}
	saveCache(string(b), "jsdelivr-cdn", time.Now())
	st.mu.Lock()
	st.nodes = []Node{{ID: 1, Host: "vpn12345", HasConfig: true}}
	st.source = "jsdelivr-cdn"
	st.mu.Unlock()

	clearStore()

	st.mu.RLock()
	total, src := len(st.nodes), st.source
	st.mu.RUnlock()
	if total != 0 || src != "" {
		t.Errorf("after clear: total=%d source=%q, want 0/empty", total, src)
	}
	csvPath, metaPath := cachePaths()
	if _, err := os.Stat(csvPath); !os.IsNotExist(err) {
		t.Errorf("cache csv should be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
		t.Errorf("cache meta should be deleted, stat err=%v", err)
	}
	if _, _, _, err := loadCache(); err == nil {
		t.Error("loadCache after clear should error")
	}
}

func TestRefreshDoesNotWriteBackAfterClear(t *testing.T) {
	t.Setenv("FVG_CACHE_DIR", t.TempDir())
	resetStoreForTest(t)

	genAtStart := currentGen()
	clearStore() // 拉源期间用户清除了列表

	res := loadResult{nodes: []Node{{ID: 1, Host: "vpn12345", HasConfig: true}}, source: "test", fetchedAt: time.Now()}
	if _, ok := applyRefreshResult(genAtStart, res); ok {
		t.Fatal("stale refresh should be discarded after clear")
	}
	st.mu.RLock()
	total := len(st.nodes)
	st.mu.RUnlock()
	if total != 0 {
		t.Errorf("total=%d want 0 (no write-back after clear)", total)
	}

	// 正常路径：代次没变时可以写回
	gen2 := currentGen()
	if _, ok := applyRefreshResult(gen2, res); !ok {
		t.Fatal("fresh refresh should apply")
	}
	st.mu.RLock()
	total = len(st.nodes)
	st.mu.RUnlock()
	if total != 1 {
		t.Errorf("total=%d want 1 after fresh apply", total)
	}
}

func TestAutoExitHeartbeat(t *testing.T) {
	resetHeartbeat()
	defer resetHeartbeat()
	t0 := time.Unix(1700000000, 0)

	// 开关关：多久没心跳都不退
	recordHeartbeat(false, t0)
	if shouldAutoExit(t0.Add(time.Hour)) {
		t.Error("autoExit off should never exit")
	}

	// 开关开：90 秒内不退，超过约 90 秒退
	recordHeartbeat(true, t0)
	if shouldAutoExit(t0.Add(89 * time.Second)) {
		t.Error("within timeout should not exit")
	}
	if !shouldAutoExit(t0.Add(91 * time.Second)) {
		t.Error("past timeout should exit")
	}

	// 刷新恢复心跳：新心跳后不再退
	recordHeartbeat(true, t0.Add(91*time.Second))
	if shouldAutoExit(t0.Add(92 * time.Second)) {
		t.Error("heartbeat resumed (refresh) should not exit")
	}

	// 关开关后不退
	recordHeartbeat(false, t0.Add(92*time.Second))
	if shouldAutoExit(t0.Add(time.Hour)) {
		t.Error("turned off should not exit")
	}
}

func TestAutoExitWatcherUsesInjectedExit(t *testing.T) {
	resetHeartbeat()
	defer resetHeartbeat()
	oldExit, oldNow := exitProcess, hbNow
	defer func() { exitProcess, hbNow = oldExit, oldNow }()

	exited := make(chan struct{}, 1)
	exitProcess = func() { exited <- struct{}{} }
	now := time.Unix(1700000000, 0)
	hbNow = func() time.Time { return now }

	recordHeartbeat(true, now)
	go heartbeatWatcher()
	now = now.Add(100 * time.Second) // 模拟心跳停了 100 秒

	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher should call exitProcess after heartbeat timeout")
	}
}
