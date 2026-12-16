package main

// 连接自检（v25）：WARP 明明连着 360ms，ping0.cc 却
// ERR_CONNECTION_CLOSED，用户只看到"看不了"。连接后自动经本地
// 混合端口测国内站（应直连）+ 国外站（应走隧道），面板明说哪边
// 不通、为什么、怎么一键修，不再让用户猜。

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type selfCheckState struct {
	Running   bool   `json:"running"`
	Repairing bool   `json:"repairing"` // v28 自动修复序列进行中
	Done      bool   `json:"done"`
	CNOK      bool   `json:"cnOK"`
	ForeignOK bool   `json:"foreignOK"`
	Note      string `json:"note"`
	At        string `json:"at"`
}

// probeViaProxy 经本地混合端口发真请求（分流规则生效：国内直连、
// 国外走隧道），返回是否拿到正常 HTTP 响应。
func probeViaProxy(rawURL string, timeout time.Duration) bool {
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort()))}
	c := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	ctx, cancel := opContextTimeout(timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

// selfCheckNote 把自检结果翻译成人话 + 一键修复指引。
func selfCheckNote(cnOK, foreignOK bool, mode string) string {
	switch {
	case cnOK && foreignOK:
		return "自检通过：国内站直连通、国外站经隧道通，发消息和开国外网站都应该正常"
	case cnOK && !foreignOK:
		if normalizeTakeoverMode(mode) == takeoverTUN {
			return "自检：国内通、国外不通——多半是虚拟网卡（TUN）接管的问题。点「一键修复：切系统代理」再试"
		}
		return "自检：国内通、国外不通——隧道出口或 DNS 有问题。点「一键修复：切系统代理+智能分流」，或换个端点再试"
	case !cnOK && foreignOK:
		return "自检：国外通、国内不通——分流把国内流量也塞进隧道了。点「一键修复：切系统代理+智能分流」"
	default:
		return "自检：国内国外都不通——先点「一键恢复网络」确认原网络正常，再重新开启连接"
	}
}

func probeSelfCheck() (bool, bool) {
	cnOK := probeViaProxy("https://www.baidu.com/", probeTimeout)
	foreignOK := probeOnce() // v38 多目标并行，整体 4 秒硬上限
	return cnOK, foreignOK
}

func setSelfCheckNote(note string, repairing bool) {
	guardian.mu.Lock()
	guardian.selfCheck.Running = true
	guardian.selfCheck.Repairing = repairing
	guardian.selfCheck.Done = false
	guardian.selfCheck.Note = note
	guardian.mu.Unlock()
}

func finishSelfCheck(cnOK, foreignOK bool, prefix string) {
	note := selfCheckNote(cnOK, foreignOK, currentTakeoverMode())
	if prefix != "" {
		note = prefix + "；" + note
	}
	guardian.mu.Lock()
	guardian.selfCheck = selfCheckState{
		Done: true, CNOK: cnOK, ForeignOK: foreignOK,
		Note: note, At: time.Now().Format("15:04:05"),
	}
	guardian.mu.Unlock()
}

// runSelfCheck 后台跑一轮自检（不阻塞连接流程）。v28：失败自动跑
// 修复序列（每条连接只自动跑一轮，防死循环），逐步在面板显示进程。
func runSelfCheck() {
	guardian.mu.Lock()
	if guardian.selfCheck.Running {
		guardian.mu.Unlock()
		return
	}
	guardian.selfCheck = selfCheckState{Running: true, Note: "正在自检：测国内站 + 国外站连通性…"}
	guardian.mu.Unlock()
	go func() {
		cnOK, foreignOK := probeSelfCheck()
		if cnOK && foreignOK {
			finishSelfCheck(cnOK, foreignOK, "")
			return
		}
		guardian.mu.Lock()
		auto := !guardian.selfCheckAutoRepairDone && (guardian.warpOn || guardian.homeOn)
		if auto {
			guardian.selfCheckAutoRepairDone = true
		}
		guardian.mu.Unlock()
		if auto {
			repairSelfCheckSequence()
			return
		}
		finishSelfCheck(cnOK, foreignOK, "")
	}()
}

// repairSelfCheckSequence 自动修复序列（v28）：
// ①切系统代理+智能分流 → 复测；②DNS 降级普通 UDP → 复测；
// ③换推荐端点真拨验证 → 复测。每步面板显示进程，通了就停。
func repairSelfCheckSequence() {
	setSelfCheckNote("自检没通过，自动修复 1/3：切系统代理 + 智能分流…", true)
	switchTakeoverMode(takeoverSysProxy)
	switchRouteMode(routeSmart)
	time.Sleep(800 * time.Millisecond)
	if cnOK, foreignOK := probeSelfCheck(); cnOK && foreignOK {
		finishSelfCheck(cnOK, foreignOK, "自动修复完成（切系统代理+智能分流）")
		return
	}

	setSelfCheckNote("自动修复 2/3：DNS 降级普通 UDP（国内直连兜底）…", true)
	guardian.opMu.Lock()
	degradeDNSLocked()
	guardian.opMu.Unlock()
	time.Sleep(500 * time.Millisecond)
	if cnOK, foreignOK := probeSelfCheck(); cnOK && foreignOK {
		finishSelfCheck(cnOK, foreignOK, "自动修复完成（DNS 降级普通 UDP）")
		return
	}

	setSelfCheckNote("自动修复 3/3：换推荐端点真拨验证…", true)
	if switchToRecommendedEndpoint() {
		if cnOK, foreignOK := probeSelfCheck(); cnOK && foreignOK {
			finishSelfCheck(cnOK, foreignOK, "自动修复完成（已换推荐端点）")
			return
		}
	}
	cnOK, foreignOK := probeSelfCheck()
	finishSelfCheck(cnOK, foreignOK, "自动修复三步都试过了仍不通：可点「一键恢复网络」确认原网络，或导入备份密钥/换账户再试")
}

// switchToRecommendedEndpoint 换到推荐列表里非当前的最快端点并真流量
// 验证，失败切回。opMu 在函数内获取。
func switchToRecommendedEndpoint() bool {
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	guardian.mu.Lock()
	current, homeOn := guardian.warpFront, guardian.homeOn
	rank := append([]endpointRankItem{}, guardian.endpointRank...)
	guardian.mu.Unlock()
	if current == "" || homeOn {
		return false
	}
	for _, it := range rank {
		if it.Name == current || it.Delay <= 0 {
			continue
		}
		if err := guardian.switchWarp(it.Name); err != nil {
			continue
		}
		guardian.switchFront(it.Name)
		guardian.switchExit(guardianWarpGroup)
		if probeOnce() {
			exitIP := fetchExitIP() // v35：锁外测，持锁测出口会堵状态/BUG 接口
			guardian.mu.Lock()
			guardian.warpFront = it.Name
			guardian.syncWarpDelayLocked(it.Delay)
			guardian.warpExitIP = exitIP
			guardian.mu.Unlock()
			saveLastGood(it.Name, it.Delay)
			return true
		}
		guardian.switchWarp(current)
		guardian.switchFront(current)
		guardian.switchExit(guardianWarpGroup)
	}
	return false
}

// fixSysProxySmart 一键修复按钮：直接跑完整自动修复序列并显示进程。
func fixSysProxySmart() string {
	guardian.mu.Lock()
	on := guardian.warpOn || guardian.homeOn
	running := guardian.selfCheck.Running
	if on && !running {
		guardian.selfCheck = selfCheckState{Running: true, Repairing: true, Note: "自动修复准备中…"}
		guardian.selfCheckAutoRepairDone = true
	}
	guardian.mu.Unlock()
	if !on {
		note1, _ := switchTakeoverMode(takeoverSysProxy)
		note2 := switchRouteMode(routeSmart)
		return fmt.Sprintf("已一键修复：%s；%s。开启连接后会自动自检", note1, note2)
	}
	if running {
		return "自检/自动修复正在进行中，稍等看结果"
	}
	go repairSelfCheckSequence()
	return "正在自动修复：切系统代理+智能分流 → DNS 降级 → 换推荐端点，进程看首页自检行"
}
