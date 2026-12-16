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
		if isAndroid() {
			// v47 安卓端点全测：全部 H3/H2 并行真握手，每条延迟/
			// 失败原因，进度 x/N，推荐最快，当前连接不断。
			androidEndpointFullTest()
			return
		}
		if !warpOn || len(names) == 0 {
			// v57：未连接刷新也要更新列表（旧版只拉池子不写 rank，
			// 切换模式后列表永远是旧的）。按新模式重拉+重排显示，
			// 未测行标未测，开启连接①时并行测速。
			setEpRefresh(30, "正在重新拉取端点订阅列表…")
			eps := expandEndpointAltPorts(fetchMasqueEndpointsForce())
			pref := loadEndpointSetting().ipPref()
			rank := endpointRankFromPool(eps, nil, currentEndpointForPref(current, pref))
			note := fmt.Sprintf("端点列表已按%s刷新（共 %d 条），开启连接①时自动并行测速推荐最快的",
				map[string]string{"auto": "自动模式", "v4": "IPv4", "v6": "IPv6"}[pref], len(eps))
			guardian.mu.Lock()
			guardian.endpointRank = rank
			guardian.warpResults = nil
			guardian.frontResults = nil
			guardian.epRefreshNote = note
			guardian.epRefreshPhase = note
			guardian.mu.Unlock()
			return
		}
		pref := loadEndpointSetting().ipPref()
		// v57 对齐手机全测：扩端口变体全进池、全量并行测速、
		// 列表完整排序（不再截断 32 条、不再早停只测一部分）
		cands := planWarpRaceCandidates(names, pref, "", loadLastGood().Name, hasGlobalIPv6())
		setEpRefresh(8, fmt.Sprintf("正在并行测速全部端点（共 %d 条），当前连接不断…", len(cands)))
		alive, all := raceDelay(cands, 4000, 6*time.Second, // v57 全测等齐结果
			func(n string) (int, error) { return guardian.delayTestTimeout(n, 4000) },
			func(done, total, best int) {
				msg := fmt.Sprintf("正在测速端点 第 %d/%d 条", done, total)
				if best > 0 {
					msg += fmt.Sprintf("，目前最快 %dms", best)
				}
				setEpRefresh(8+84*done/total, msg+"…")
			})
		// v57：只保留当前模式的结果；当前端点与模式不一致时不合并、
		// 不标当前（连接本身不中断）。一致且不在本轮结果里才合并。
		{
			var filtered []delayRes
			for _, r := range all {
				if pref == "auto" || endpointFamily(r.name) == pref {
					filtered = append(filtered, r)
				}
			}
			all = filtered
		}
		hasCurrent := false
		for _, r := range all {
			if r.name == current {
				hasCurrent = true
			}
		}
		if !hasCurrent && currentEndpointForPref(current, pref) != "" {
			all = append(all, delayRes{name: current, delay: curDelay})
		}
		// v60：刷新后当前端点延迟用本轮实测同步（旧值 1261 与列表 522 不一致）
		for _, r := range alive {
			if r.name == current && r.delay > 0 {
				curDelay = r.delay
				guardian.mu.Lock()
				guardian.syncWarpDelayLocked(r.delay)
				guardian.mu.Unlock()
			}
		}
		// v54 真下载测 Mbps 选优（延迟低≠快）：最快 3 条测吞吐，
		// 按吞吐自动切换主端点（聚合出口不受影响，住宅开着不切前置）
		tpNote := ""
		if len(alive) > 0 {
			if picked, summary := desktopThroughputPick(alive); summary != "" {
				tpNote = summary
				guardian.mu.Lock()
				homeOn := guardian.homeOn
				guardian.mu.Unlock()
				if picked != "" && picked != current && !homeOn {
					guardian.switchWarp(picked)
					guardian.switchFront(picked)
					guardian.mu.Lock()
					guardian.manualEndpoint = picked
					guardian.warpFront = picked
					for _, r := range alive {
						if r.name == picked {
							guardian.syncWarpDelayLocked(r.delay)
							curDelay = r.delay
						}
					}
					guardian.mu.Unlock()
					saveLastGood(picked, curDelay)
					current = picked
					tpNote += "，已自动切换主端点"
				}
			}
		}
		// v57 测完自动切最快（真下载选优没切时按延迟最快切），
		// 当前标记与推荐同步；住宅开着不切前置。
		if len(alive) > 0 && alive[0].name != current && shouldAutoSwitchEndpoint(alive[0].name, current, alive[0].delay, curDelay) {
			guardian.mu.Lock()
			homeOn := guardian.homeOn
			guardian.mu.Unlock()
			if !homeOn {
				guardian.switchWarp(alive[0].name)
				guardian.switchFront(alive[0].name)
				guardian.mu.Lock()
				guardian.manualEndpoint = alive[0].name
				guardian.warpFront = alive[0].name
				guardian.syncWarpDelayLocked(alive[0].delay)
				guardian.mu.Unlock()
				saveLastGood(alive[0].name, alive[0].delay)
				current = alive[0].name
				curDelay = alive[0].delay
				if tpNote == "" {
					tpNote = fmt.Sprintf("已自动切换到最快端点 %s（%dms）", current, curDelay)
				}
			}
		}
		note := fmt.Sprintf("端点全测完成（%d/%d 通），推荐列表已更新", len(alive), len(all))
		if tpNote != "" {
			note += "；" + tpNote
		} else if len(alive) > 0 && alive[0].name == current {
			note += fmt.Sprintf("；当前端点 %s（%dms）仍是最快推荐，不用换", current, curDelay)
		}
		guardian.mu.Lock()
		guardian.endpointRank = rankEndpoints(all, 4000, currentEndpointForPref(current, pref))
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
		homeOn, cc, curIP := guardian.homeOn, guardian.country, guardian.currentIP
		guardian.mu.Unlock()
		// v48 安卓：刷新测速完自动切同国最快家宽，不用手动断开再选
		if isAndroid() && err == nil && homeOn && cc != "" {
			nodes := filtered(cc, "tcp", true, 0)
			var best *Node
			curPing := 0
			for i := range nodes {
				if nodes[i].IP == curIP {
					curPing = nodes[i].Ping
				}
				if best == nil && nodes[i].HasConfig && nodes[i].Ping > 0 {
					best = &nodes[i]
				}
			}
			if best != nil && shouldAutoSwitchHome(best.IP, curIP, best.Ping, curPing) {
				engineLogf("家宽刷新完成：自动切换到最快节点 %s（延迟约 %dms，当前 %s 约 %dms）…", best.IP, best.Ping, curIP, curPing)
				homeStop()
				if herr := homeStart(cc, false, best.IP); herr != nil {
					engineLogf("自动切换家宽失败：%v，点住宅开关重拨", herr)
				}
			}
		}
	}()
	return true
}
