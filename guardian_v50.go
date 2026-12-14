package main

// v50 住宅真通门禁（电脑版不动）：
// v49 真机纯 WARP 110Mbps（BBR 生效），但住宅拨上后出口 IP 没
// 实测到、Google 搜索打不开，面板却已报「已连通」——假连接。
// 根因：连接②在 OpenVPN 握手成功后立刻置 homeOn，出口 trace 是
// 异步的、失败只记日志不拆链；UDP 优先后数据面不通的节点也被
// 当成连通。v50 改同步门禁：trace 实测到住宅出口 IP 且经家宽
// DNS 能解析，才算连通；不过门禁自动拆链换下一条（UDP 全败
// 自然落到 TCP 候选），日志逐条写原因。候选排序保证 TCP 兜底
// 名额，不让 8 条全是 UDP。

import "fmt"

// orderHomeCandidatesV50 候选排序：手动指定最前；其余 UDP 与 TCP
// 交替（UDP 先），保证前 8 条里 TCP 兜底至少占一半名额——UDP
// 数据面全军覆没时不用等整批拨完才轮到 TCP。
func orderHomeCandidatesV50(nodes []Node, prefIP string) []Node {
	var pref, udp, tcp []Node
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
	for i := 0; i < len(udp) || i < len(tcp); i++ {
		if i < len(udp) {
			out = append(out, udp[i])
		}
		if i < len(tcp) {
			out = append(out, tcp[i])
		}
	}
	return out
}

// homeGateVerdict 住宅门禁判定：出口 trace 必须测到 IP、且不能
// 还是 WARP 出口（链没真接管流量）；DNS 经家宽必须能解析
// （搜索打不开多半死在这里）。返回空串=过门禁。
func homeGateVerdict(exitIP, warpExitIP string, traceErr, dnsErr error) string {
	if traceErr != nil {
		return fmt.Sprintf("出口实测失败（%v）", traceErr)
	}
	if exitIP == "" {
		return "出口实测无 IP"
	}
	if warpExitIP != "" && exitIP == warpExitIP {
		return fmt.Sprintf("出口仍是 WARP 出口 %s，住宅链没接管流量", exitIP)
	}
	if dnsErr != nil {
		return fmt.Sprintf("经家宽 DNS 解析失败（%v），网页会打不开", dnsErr)
	}
	return ""
}
