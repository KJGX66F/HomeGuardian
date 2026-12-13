package main

// 手动刷新（v24）：端点列表/家宽节点都有明确的刷新按钮，不再只能等
// 自动加载。刷新全程报进程（进度条 + 第 x/N 条）；连接中刷新不中断
// 当前连接，新结果更好只提示切换，由用户点「用这个」决定。

import (
	"fmt"
	"time"
)

func setEpRefresh(pct int, phase string) {
	guardian.mu.Lock()
	if pct >= 0 {
		if pct > 100 {
			pct = 100
		}
		guardian.epRefreshPct = pct
	}
	if phase != "" {
		guardian.epRefreshPhase = phase
	}
	guardian.mu.Unlock()
}

// refreshEndpointsAsync 手动刷新端点：已连接时全池并行测速更新推荐
// 列表（不断当前连接）；未连接时重新拉取端点订阅列表。
// 返回 false 表示已在刷新中。
func refreshEndpointsAsync() bool {
	guardian.mu.Lock()
	if guardian.epRefreshing {
		guardian.mu.Unlock()
		return false
	}
	guardian.epRefreshing = true
	guardian.epRefreshPct = 3
	guardian.epRefreshPhase = "正在刷新端点列表…"
	guardian.epRefreshNote = ""
	warpOn := guardian.warpOn
	names := append([]string{}, guardian.masqueNames...)
	current, curDelay := guardian.warpFront, guardian.warpDelay
	guardian.mu.Unlock()

	go func() {
		defer func() {
			guardian.mu.Lock()
			guardian.epRefreshing = false
			guardian.epRefreshPct = 100
			guardian.mu.Unlock()
		}()
		if !warpOn || len(names) == 0 {
			setEpRefresh(30, "正在重新拉取端点订阅列表…")
			eps := fetchMasqueEndpoints()
			note := fmt.Sprintf("端点列表已刷新（共 %d 条），开启连接①时自动并行测速推荐最快的", len(eps))
			guardian.mu.Lock()
			guardian.epRefreshNote = note
			guardian.epRefreshPhase = note
			guardian.mu.Unlock()
			return
		}
		pref := loadEndpointSetting().ipPref()
		h3, h2 := planWarpCandidates(names, pref, "", loadLastGood().Name)
		cands := append(append([]string{}, h3...), h2...)
		setEpRefresh(8, fmt.Sprintf("正在并行测速全部端点（共 %d 条），当前连接不断…", len(cands)))
		alive, all := raceDelay(cands, 8000, 2500*time.Millisecond,
			func(n string) (int, error) { return guardian.delayTestTimeout(n, 8000) },
			func(done, total, best int) {
				msg := fmt.Sprintf("正在测速端点 第 %d/%d 条", done, total)
				if best > 0 {
					msg += fmt.Sprintf("，目前最快 %dms", best)
				}
				setEpRefresh(8+84*done/total, msg+"…")
			})
		// 当前端点若不在本轮结果里，合并进来保证列表里有「当前」
		hasCurrent := false
		for _, r := range all {
			if r.name == current {
				hasCurrent = true
			}
		}
		if !hasCurrent && current != "" {
			all = append(all, delayRes{name: current, delay: curDelay})
		}
		note := "端点测速完成，推荐列表已更新"
		if len(alive) > 0 && alive[0].name != current && (curDelay == 0 || alive[0].delay < curDelay) {
			note = fmt.Sprintf("刷新完成：发现更快端点 %s（%dms，当前 %dms），点列表里「用这个」切换，当前连接不断", alive[0].name, alive[0].delay, curDelay)
		} else if len(alive) > 0 {
			note = fmt.Sprintf("刷新完成：当前端点 %s（%dms）仍是最快推荐，不用换", current, curDelay)
		}
		guardian.mu.Lock()
		guardian.endpointRank = rankEndpoints(all, 8000, current)
		guardian.epRefreshNote = note
		guardian.epRefreshPhase = note
		guardian.lastRetest = time.Now()
		guardian.mu.Unlock()
	}()
	return true
}

// refreshHomeNodesAsync 手动刷新家宽节点池：重新拉取 vpngate 列表，
// 完成后各国家节点数与推荐更新；连接②开着也不中断（新节点下次
// 开启/自动接上时用）。返回 false 表示已在刷新中。
func refreshHomeNodesAsync() bool {
	guardian.mu.Lock()
	if guardian.homeRefreshing {
		guardian.mu.Unlock()
		return false
	}
	guardian.homeRefreshing = true
	guardian.homeRefreshPhase = "正在重新拉取家宽节点列表（vpngate.net）…"
	guardian.homeRefreshNote = ""
	guardian.mu.Unlock()

	go func() {
		err := refresh()
		st.mu.RLock()
		total := len(st.nodes)
		st.mu.RUnlock()
		note := fmt.Sprintf("家宽节点已刷新（共 %d 条，%s 更新），各国家数量与推荐已更新", total, time.Now().Format("15:04:05"))
		if err != nil {
			note = "家宽节点刷新失败（" + err.Error() + "），先用现有列表，稍后再点刷新"
		}
		guardian.mu.Lock()
		guardian.homeRefreshing = false
		guardian.homeRefreshNote = note
		guardian.homeRefreshPhase = note
		guardian.mu.Unlock()
	}()
	return true
}
