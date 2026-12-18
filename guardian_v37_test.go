package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// v37 真机 v36：断开成功、BUG 兜底出文件，但断开后拨开关不能再打开；
// 后端仍在 H2 兜底测速。根因是重连立刻替换全局 opCtx，旧竞速改看
// 新 context 后复活占 opMu，新连接排队且面板被旧轮询拨回。
// 同时安卓连接慢：H3 48 条串行超时后才 H2、IPv6 无路由仍优先、
// 单条 8 秒。v37 队列化重连 + H3/H2 首波并行早停。

func TestV37DisconnectReconnectLoop(t *testing.T) {
	for cycle := 0; cycle < 2; cycle++ {
		oldStarted := make(chan struct{})
		oldDone := make(chan struct{})
		submitConnectOp("warp", func() error {
			close(oldStarted)
			<-currentOpContext().Done()
			time.Sleep(80 * time.Millisecond) // 旧竞速收尾窗口
			close(oldDone)
			return errOpCancelled
		}, func(string) {})
		<-oldStarted
		forceStopAll()
		newRan := make(chan error, 1)
		submitConnectOp("warp", func() error {
			select {
			case <-oldDone:
			default:
				return errors.New("新连接在旧流程退出前就启动了")
			}
			if err := opErr(); err != nil {
				return err
			}
			guardian.mu.Lock()
			guardian.warpOn = true
			guardian.warpStarting = false
			guardian.mu.Unlock()
			newRan <- nil
			return nil
		}, func(e string) { newRan <- errors.New(e) })
		// 排队期间面板状态应立刻是 starting，拨开关有反应
		guardian.mu.Lock()
		starting := guardian.warpStarting
		guardian.mu.Unlock()
		if !starting {
			t.Fatal("断开后重连排队期间 warpStarting 应为 true")
		}
		select {
		case err := <-newRan:
			if err != nil {
				t.Fatalf("第 %d 轮重连失败: %v", cycle+1, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("第 %d 轮重连 3 秒内没启动", cycle+1)
		}
		forceStopAll()
		// 等 manager 把 opActive 清掉再下一轮
		deadline := time.Now().Add(2 * time.Second)
		for {
			guardian.mu.Lock()
			active := guardian.opActive
			guardian.mu.Unlock()
			if !active {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("断开后 opActive 没复位")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	endConnectOp()
}

func TestV37RaceCandidatesParallelH3H2(t *testing.T) {
	names := []string{
		"优选·H3 203.0.113.2:443", "优选·H3 203.0.113.1:443",
		"优选·H2 203.0.113.2:443", "优选·H2 203.0.113.1:443",
		"IPv6·H3 [2602:fc59:b0:64::a29f:c602]:443",
		"IPv6·H2 [2602:fc59:b0:64::a29f:c602]:443",
		"投稿中继·H3 47.236.6.10:8883（第三方）",
		"投稿中继·H2 47.236.6.10:8883（第三方）",
		"官方兜底·H3 162.159.198.2:8443", "官方兜底·H2 162.159.198.2:8443",
	}
	// 无全球 IPv6：auto 跳过 v6，首波同时有 H3 与 H2
	got := planWarpRaceCandidates(names, "auto", "", "", false)
	for _, n := range got {
		if endpointFamily(n) == "v6" {
			t.Fatalf("无 IPv6 路由时不应测 v6: %v", got)
		}
	}
	if endpointProto(got[0]) != "h3" || endpointProto(got[1]) != "h2" {
		t.Fatalf("首波应 H3/H2 交错并行: %v", got[:2])
	}
	// 上次成功最前，同地址另一协议紧跟
	got = planWarpRaceCandidates(names, "auto", "", "优选·H2 203.0.113.1:443", true)
	if got[0] != "优选·H2 203.0.113.1:443" || got[1] != "优选·H3 203.0.113.1:443" {
		t.Fatalf("上次成功应秒连优先: %v", got[:2])
	}
}

func TestV37RaceEarlyStop(t *testing.T) {
	start := time.Now()
	alive, _ := raceDelay([]string{"dead", "alive"}, 4000, 0, func(n string) (int, error) {
		if n == "alive" {
			time.Sleep(30 * time.Millisecond)
			return 700, nil
		}
		time.Sleep(3 * time.Second)
		return 0, errors.New("timeout")
	}, nil)
	if len(alive) != 1 || alive[0].name != "alive" {
		t.Fatalf("早停应返回首个活端点: %+v", alive)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("早停不应等死端点: %s", time.Since(start))
	}
}

func TestV37PanelAndStructure(t *testing.T) {
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	s := renderGuardianPanel(string(b))
	for _, want := range []string{
		"住宅守护 v61.8.25", "startGuardUntil", "startGuardScope='warp'",
		"正在重新连接…", "document.getElementById('swWarp').classList.add('on')",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("面板缺 v37 元素 %q", want)
		}
	}
	g, _ := os.ReadFile("guardian.go")
	gs := string(g)
	for _, want := range []string{"planWarpRaceCandidates", "waveSize = 16", "timeoutMs := 4000", "正在用上次成功端点秒连"} {
		if !strings.Contains(gs, want) {
			t.Fatalf("连接路径缺 v37 优化 %q", want)
		}
	}
	if strings.Contains(gs, "alive, all := race(h3") {
		t.Fatal("不应再 H3 串行竞速完才 H2")
	}
	m, _ := os.ReadFile("guardian_masque.go")
	ms := string(m)
	for _, want := range []string{"handshake-timeout: 5", "loadFreshEndpointCache", "fetchMasqueEndpointsForce"} {
		if !strings.Contains(ms, want) {
			t.Fatalf("MASQUE/端点池缺 v37 优化 %q", want)
		}
	}
}
