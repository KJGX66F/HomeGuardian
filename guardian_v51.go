package main

// v51 住宅门禁放宽（电脑版不动）：
// v50 出口+DNS 双门禁太严，真机住宅全被挡、连接不了，且 BUG
// 报告被端点列表截断看不到日志尾部。v51：出口 trace 实测到
// 住宅 IP 就算连通，DNS 只记录不挡；出口测不到重试 2 次再换
// 节点；候选 TCP 优先（v48 TCP 曾真通 4.8MB），UDP 后试。

import "fmt"

// orderHomeCandidatesV51 候选排序：手动指定最前；其余 TCP 全部
// 在前、UDP 在后（组内保持原序）。v48 TCP 数据面真通，UDP
// 数据面在真机多次不通，不再让 UDP 抢名额。
func orderHomeCandidatesV51(nodes []Node, prefIP string) []Node {
	var pref, tcp, udp []Node
	for _, n := range nodes {
		switch {
		case prefIP != "" && n.IP == prefIP:
			pref = append(pref, n)
		case n.Proto == "udp":
			udp = append(udp, n)
		default:
			tcp = append(tcp, n)
		}
	}
	out := append([]Node{}, pref...)
	out = append(out, tcp...)
	out = append(out, udp...)
	return out
}

// homeGateVerdictV51 放宽门禁：只看出口 trace——测到 IP 且不是
// WARP 出口就算连通。DNS 不再参与判定（调用方只记日志），避免
// DNS 一时不通把能用的住宅节点全挡掉。返回空串=过门禁。
func homeGateVerdictV51(exitIP, warpExitIP string, traceErr error) string {
	if traceErr != nil {
		return fmt.Sprintf("出口实测失败（%v）", traceErr)
	}
	if exitIP == "" {
		return "出口实测无 IP"
	}
	if warpExitIP != "" && exitIP == warpExitIP {
		return fmt.Sprintf("出口仍是 WARP 出口 %s，住宅链没接管流量", exitIP)
	}
	return ""
}

// homeTraceRetries 出口测不到的重试次数（初测 + 重试 2 次 = 共 3 测）。
const homeTraceRetries = 2
