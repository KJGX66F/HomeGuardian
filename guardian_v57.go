package main

// v57 只修端点切换（真机 v56：切自动/IPv4/IPv6 池子数量变、
// 列表始终旧的同一条 IPv6 不刷新；IPv4 池只剩投稿中继 1 条）。
// 根因：
//  1. /ippref 只存设置不刷新，刷新（未连接）只拉池子不更新
//     endpointRank，面板列表永远是上次连接的旧结果。
//  2. 优选 IPv4 订阅全是官方段 162.159.192.0/20（v41 禁用，
//     真机被 RST），过滤后 IPv4 只剩投稿中继 1 条。
// 修法：切换立刻清旧 rank/结果并按新模式重拉+重排显示；
// IPv4 不足时用上次缓存 + 内置快照（188.114.96-99.1 非官方段
// WARP 边缘）补齐并在面板说明来源。速度基线不动：无 BBR、
// MTU1280、单端点、断开秒响应、DNS 修复保留。

import (
	"encoding/json"
	"os"
	"strings"
)

// endpointHostFamily 端点主机是 IPv4 还是 IPv6。
func endpointHostFamily(host string) string {
	if strings.Contains(host, ":") {
		return "v6"
	}
	return "v4"
}

// filterEndpointsByPref 按模式筛端点：v4 只留 IPv4、v6 只留
// IPv6、auto 混合。官方段一律剔除（v41）。
func filterEndpointsByPref(eps []masqueEndpoint, pref string) []masqueEndpoint {
	pref = normalizeIPPref(pref)
	var out []masqueEndpoint
	for _, ep := range eps {
		if isOfficialWarpHost(ep.Host) {
			continue
		}
		if pref != "auto" && endpointHostFamily(ep.Host) != pref {
			continue
		}
		out = append(out, ep)
	}
	return out
}

// builtinIPv4Snapshot 内置 IPv4 快照：188.114.96-99.1 是 WARP
// 边缘 anycast（非官方禁用段），MASQUE 443 可达性由测速验证，
// 测不通的在列表里标失败，不会假通入选。
func builtinIPv4Snapshot() []masqueEndpoint {
	return []masqueEndpoint{
		{"188.114.97.1", 443, "优选快照"},
		{"188.114.98.1", 443, "优选快照"},
		{"188.114.99.1", 443, "优选快照"},
		{"188.114.96.1", 443, "优选快照"},
	}
}

func countIPv4Endpoints(list []masqueEndpoint) int {
	n := 0
	for _, ep := range list {
		if endpointHostFamily(ep.Host) == "v4" {
			n++
		}
	}
	return n
}

// cachedEndpointsForSetting 上次缓存端点（不限年龄，拉取失败兜底）。
func cachedEndpointsForSetting(setting endpointSetting) []masqueEndpoint {
	b, err := os.ReadFile(endpointCacheFile())
	if err != nil {
		return nil
	}
	var cache endpointCache
	if json.Unmarshal(b, &cache) != nil || cache.Account != setting.AccountType {
		return nil
	}
	return cache.Endpoints
}

// ensureIPv4Fallback v61.5：池中 IPv4 少于 target 时从 sources 依次
// 补齐（去重、官方段 162.159.192.0/20 一律剔除）。观众反馈订阅
// 拉取失败后缓存全是 IPv6、无 IPv6 连通的网络 H2/H3 全 unreachable：
// 自动+普通账户已有快照兜底，但 ZT 账户旧逻辑直接返回、IPv6 模式
// 只留 IPv6，两条路都可能一池子全 IPv6。现在任何模式/账户池中
// 都保证有 IPv4 兜底条目，连接计划再决定试的顺序（见
// planWarpRaceCandidates / orderEndpointsForPref）。
func ensureIPv4Fallback(out []masqueEndpoint, target int, sources ...[]masqueEndpoint) ([]masqueEndpoint, bool) {
	if countIPv4Endpoints(out) >= target {
		return out, false
	}
	seen := map[string]bool{}
	for _, ep := range out {
		seen[ep.addr()] = true
	}
	added := false
	for _, list := range sources {
		for _, ep := range filterEndpointsByPref(list, "v4") {
			if countIPv4Endpoints(out) >= target {
				return out, added
			}
			if seen[ep.addr()] {
				continue
			}
			seen[ep.addr()] = true
			out = append(out, ep)
			added = true
		}
	}
	return out, added
}

// orderEndpointsForPref 安卓候选顺序：自动/IPv4 模式 IPv4 在前、
// IPv6 在后（v42 真机 IPv6·H3 数据面挂起）；IPv6 模式 IPv6 优先，
// 但 IPv4 兜底插入第 4 条 IPv6 之后，保证安卓 12 次握手尝试
// （6 条端点 × H3/H2）内一定轮到 IPv4，无 IPv6 连通时不全灭。
func orderEndpointsForPref(eps []masqueEndpoint, pref string) []masqueEndpoint {
	var v4, v6 []masqueEndpoint
	for _, ep := range eps {
		if endpointHostFamily(ep.Host) == "v6" {
			v6 = append(v6, ep)
		} else {
			v4 = append(v4, ep)
		}
	}
	if normalizeIPPref(pref) != "v6" {
		return append(v4, v6...)
	}
	if len(v6) <= 4 {
		return append(v6, v4...)
	}
	out := append([]masqueEndpoint{}, v6[:4]...)
	out = append(out, v4...)
	return append(out, v6[4:]...)
}

// supplementEndpointsForPref 模式过滤 + IPv4 补齐：IPv4 少于 4 条
// 时依次用上次缓存、内置快照补，返回补齐说明（面板显示来源）。
func supplementEndpointsForPref(eps []masqueEndpoint, setting endpointSetting) ([]masqueEndpoint, string) {
	pref := setting.ipPref()
	out := filterEndpointsByPref(eps, pref)
	if setting.AccountType == "zt" {
		// v61.5：ZT 不合并普通 WARP 多段快照（不是同一服务），
		// 但 IPv4 兜底不能缺：缓存偏科全 IPv6 时用 ZT 内置快照补。
		out, added := ensureIPv4Fallback(out, 4,
			cachedEndpointsForSetting(setting), builtinEndpoints("zt"))
		if added {
			return out, "内置快照补齐（ZT IPv4兜底）"
		}
		return out, ""
	}
	// v59：多段/多前缀快照常驻合并，首次连接不只押一段
	// （观众 188.114 一段全灭即第一步连不上）。
	merged := mergeDiverseSnapshot(out, setting)
	mergedAdded := len(merged) > len(out)
	out = merged
	if pref == "v6" {
		// v61.5：IPv6 模式也保留 IPv4 兜底条目（优先试 IPv6，
		// 无 IPv6 连通全 unreachable 时连接计划自动轮到 IPv4）。
		var note string
		if mergedAdded {
			note = "多前缀快照兜底"
		}
		var added bool
		out, added = ensureIPv4Fallback(out, 4,
			builtinIPv4Snapshot(), builtinEndpoints(setting.AccountType))
		if added {
			if note != "" {
				note += "+"
			}
			note += "IPv4兜底（无IPv6连通时自动试）"
		}
		return out, note
	}
	countV4 := countIPv4Endpoints
	if countV4(out) >= 4 {
		return out, "多段快照兜底（单段被拦自动跨段）"
	}
	seen := map[string]bool{}
	for _, ep := range out {
		seen[ep.addr()] = true
	}
	var notes []string
	addFrom := func(list []masqueEndpoint, note string) {
		added := 0
		for _, ep := range filterEndpointsByPref(list, "v4") {
			if countV4(out) >= 8 {
				break
			}
			if seen[ep.addr()] {
				continue
			}
			seen[ep.addr()] = true
			out = append(out, ep)
			added++
		}
		if added > 0 {
			notes = append(notes, note)
		}
	}
	// 上次缓存（不限年龄，拉取失败/优选被过滤时兜底）
	if b, err := os.ReadFile(endpointCacheFile()); err == nil {
		var cache endpointCache
		if json.Unmarshal(b, &cache) == nil && cache.Account == setting.AccountType {
			addFrom(cache.Endpoints, "上次缓存补齐")
		}
	}
	addFrom(builtinIPv4Snapshot(), "内置快照补齐（优选订阅为官方段已禁用）")
	addFrom(builtinEndpoints(setting.AccountType), "内置快照补齐")
	if len(notes) == 0 {
		return out, ""
	}
	return out, strings.Join(notes, "+")
}

// clearEndpointRankForPref 切换模式立刻清旧列表/结果；当前端点
// 与新模式不一致时清当前/手动标记（已连接不中断，只清标记）。
func clearEndpointRankForPref(pref string) {
	pref = normalizeIPPref(pref)
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	guardian.endpointRank = nil
	guardian.warpResults = nil
	guardian.frontResults = nil
	guardian.epRefreshNote = "已切换端点模式，正在按新模式重新拉取测速…"
	if pref != "auto" {
		if guardian.manualEndpoint != "" && endpointFamily(guardian.manualEndpoint) != pref {
			guardian.manualEndpoint = ""
		}
		if !guardian.warpOn && guardian.warpFront != "" && endpointFamily(guardian.warpFront) != pref {
			guardian.warpFront = ""
			guardian.warpDelay = 0
			guardian.warpExitIP = ""
		}
	}
}

// currentEndpointForPref 当前端点与模式一致才标「当前」，否则不标。
func currentEndpointForPref(current, pref string) string {
	if current == "" {
		return ""
	}
	if p := normalizeIPPref(pref); p != "auto" && endpointFamily(current) != p {
		return ""
	}
	return current
}

// syncEndpointRankCurrent 自动切换完成后把列表「当前」标记同步到
// 新端点，推荐与当前不再对不上（手机图推荐 702 当前仍 824）。
func syncEndpointRankCurrent(name string) {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	for i := range guardian.endpointRank {
		guardian.endpointRank[i].Current = guardian.endpointRank[i].Name == name
	}
}
