package main

// v59 首次连接真修（2026-12-15 观众电脑版 v58 第一步连不上）：
// 根因：IPv4 池实际只有投稿中继 1 条 + 内置快照 188.114.96-99.1
// 一段（优选订阅全是官方段被 v41 过滤），观众网络把这一段
// H2 重置/H3 超时就全军覆没；无全球 IPv6 时 IPv6 池又被跳过，
// 首次默认连接等于只押一段。
// 修法：
//  1. 多段/多前缀内置快照常驻合并进池（不只 IPv4 不足时补），
//     IPv6 九个前缀 + IPv4 一段多主机多端口，优选/投稿仍优先
//     排前，快照只作跨段兜底；官方段 162.159.192.0/20 继续禁选。
//  2. 竞速计划按段/前缀轮转，首波就跨段跨协议，单段全灭时
//     同一波里已有其它段在测，不等整波超时才换段。
//  3. 安卓 usqueAttempts 真交错 H3/H2（旧代码注释写交错、实际
//     全 H3 排前再截断 8 次，H2 兜底一次轮不到），截断保留 H2。
//  4. 注册超时封顶：旧版三域名 ×（25s + 3×40s）叠加最坏数分钟
//     像卡死；新版总预算封顶，单步超时缩短、重试减一。
// Windows Mihomo/BBR 标准档/MTU1280/单端点不变。

import (
	"net"
	"strings"
	"time"
)

// diverseBuiltinEndpoints 多段/多前缀内置快照（2026-12-15 按投稿
// IPv6 订阅与既有快照整理）：测不通的在列表标失败，不假通入选。
func diverseBuiltinEndpoints() []masqueEndpoint {
	var out []masqueEndpoint
	// IPv4：188.114.96-99 段多主机（.1 为 anycast 入口，.10 备选主机）
	for _, host := range []string{
		"188.114.97.1", "188.114.98.1", "188.114.99.1", "188.114.96.1",
		"188.114.97.10", "188.114.98.10", "188.114.96.10", "188.114.99.10",
	} {
		out = append(out, masqueEndpoint{host, 443, "优选快照"})
	}
	// IPv6：九个前缀（美/芬/德/英/荷/马来），每前缀 c602/c702 两台
	for _, prefix := range []string{
		"2602:fc59:b0:64::a29f", "2602:fc59:11:64::a29f", "2602:fc59:20:64::a29f",
		"2a14:7583:f764:64::a29f", "2001:67c:2960:6464::a29f", "2001:67c:2b0:db32::a29f",
		"2a00:1098:2c::5:a29f", "2a00:1098:2b::1:a29f", "2402:4e20:b00b:7fff:64:ff9b:a29f",
	} {
		out = append(out, masqueEndpoint{prefix + ":c602", 443, "IPv6快照"})
		out = append(out, masqueEndpoint{prefix + ":c702", 443, "IPv6快照"})
	}
	return out
}

// endpointSegment 端点所属段/前缀键：IPv4 取 /24，IPv6 取前四组，
// 轮转排序用，同一段被拦时其它段能进首波。
func endpointSegment(host string) string {
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		parts := strings.Split(host, ".")
		if len(parts) == 4 {
			return strings.Join(parts[:3], ".")
		}
		return host
	}
	parts := strings.Split(host, ":")
	if len(parts) > 4 {
		parts = parts[:4]
	}
	return strings.Join(parts, ":")
}

// diversifyEndpointOrder 按段/前缀轮转重排：每轮每段取一条，
// 保序（优选/投稿在前仍先取），首波候选跨段分布。
func diversifyEndpointOrder(eps []masqueEndpoint) []masqueEndpoint {
	queues := map[string][]masqueEndpoint{}
	var segOrder []string
	for _, ep := range eps {
		seg := endpointSegment(ep.Host)
		if _, ok := queues[seg]; !ok {
			segOrder = append(segOrder, seg)
		}
		queues[seg] = append(queues[seg], ep)
	}
	var out []masqueEndpoint
	for len(out) < len(eps) {
		progress := false
		for _, seg := range segOrder {
			if q := queues[seg]; len(q) > 0 {
				out = append(out, q[0])
				queues[seg] = q[1:]
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	return out
}

// mergeDiverseSnapshot 把多段快照合并进池（去重、按模式过滤、
// 官方段剔除），订阅端点保序在前，快照跨段兜底在后轮转。
func mergeDiverseSnapshot(eps []masqueEndpoint, setting endpointSetting) []masqueEndpoint {
	if setting.AccountType == "zt" {
		return eps
	}
	seen := map[string]bool{}
	for _, ep := range eps {
		seen[ep.addr()] = true
	}
	out := append([]masqueEndpoint{}, eps...)
	for _, ep := range filterEndpointsByPref(diverseBuiltinEndpoints(), setting.ipPref()) {
		if !seen[ep.addr()] {
			seen[ep.addr()] = true
			out = append(out, ep)
		}
	}
	return out
}

// attemptSpec 一次握手尝试（端点 + 协议），安卓 usque 共用。
type attemptSpec struct {
	ep masqueEndpoint
	h2 bool
}

// interleaveAttemptSpecs H3/H2 真交错：每条端点 H3 紧跟自己的 H2，
// 截断后 H2 兜底必在列（旧版全 H3 排前截断，UDP 被丢全灭）。
// 上限 12 次：6 条端点 × 双协议，单次 8 秒最坏约 96 秒内有结论，
// 实际首个成功即停。
const maxUsqueAttempts = 12

func interleaveAttemptSpecs(eps []masqueEndpoint) []attemptSpec {
	var out []attemptSpec
	for _, ep := range eps {
		out = append(out, attemptSpec{ep, false}, attemptSpec{ep, true})
		if len(out) >= maxUsqueAttempts {
			break
		}
	}
	if len(out) > maxUsqueAttempts {
		out = out[:maxUsqueAttempts]
	}
	return out
}

// validateManualEndpoints 保存手填端点时给明确反馈：官方段
// 162.159.192.0/20 被禁选会静默消失，观众以为保存无效；
// 现在保存接口回报接受/官方段拒绝/格式错误条数，面板直接提示。
func validateManualEndpoints(text string) (accepted, officialRejected, invalid int) {
	for _, ln := range strings.Split(text, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		ep, ok := parseEndpointLine(ln)
		if !ok {
			invalid++
			continue
		}
		if isOfficialWarpHost(ep.Host) {
			officialRejected++
			continue
		}
		accepted++
	}
	return
}

// 注册超时封顶（v59）：三域名顺序试，总预算 75 秒封顶，
// 单步 12/15 秒、第二步最多重试 2 次，不再叠加数分钟像卡死。
const (
	registerTotalBudget   = 75 * time.Second
	registerStep1Timeout  = 12 * time.Second
	registerStep2Timeout  = 15 * time.Second
	registerStep2Attempts = 2
)
