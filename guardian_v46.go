package main

// v46 四修（真机 v45 反馈）：
//  1. 端点明明测了列表仍显示未测：刷新端点时 publishEndpointRank
//     传 nil 结果整表覆盖，把已测延迟冲掉。改为合并旧列表已测
//     结果 + 当前端点实测延迟，刷新不再冲掉。
//  2. BUG 报告复制/导出：安卓复制走系统剪贴板桥（ClipboardManager），
//     导出分享文件 Uri 而不是整段文本（大文本分享易失败）。
//  3. 连接后信息发不出：全局 TUN 把国内消息应用也塞进隧道，
//     国内服务对 WARP 出口不友好。智能分流下国内消息/支付类
//     App 直连绕过 VPN；日志记录流量分类与丢弃原因。
//  4. 住宅链式：审计纯 Go OpenVPN 库——n0madic/go-openvpn 为
//     AGPL-3.0 且成熟度未经 VPN Gate 实测，veepin 的 OpenVPN
//     在 internal 包不可引用。硬接会引入许可证义务且无法保证
//     真通，本版如实标注卡点与备选，不假装。

// mergeEndpointResults 把旧列表已测结果合并进新结果：新结果优先，
// 旧的已测通/失败保留，避免刷新整表覆盖成「未测」。
func mergeEndpointResults(old []endpointRankItem, results map[string]delayRes) map[string]delayRes {
	out := map[string]delayRes{}
	for _, it := range old {
		if it.OK {
			out[it.Name] = delayRes{name: it.Name, delay: it.Delay}
		}
	}
	for k, v := range results {
		out[k] = v
	}
	return out
}

// packetClass 流量分类（日志诊断信息发不出：看 TCP/UDP/DNS 占比
// 与丢弃原因，而不是只有总字节）。
func packetClass(pkt []byte) string {
	proto, dstPort, _, ok := packetProtoPorts(pkt)
	if !ok {
		return "other"
	}
	switch {
	case proto == 17 && dstPort == 443:
		return "quic-drop"
	case proto == 17 && dstPort == 53:
		return "dns"
	case proto == 17:
		return "udp"
	case proto == 6:
		return "tcp"
	default:
		return "other"
	}
}

// androidHomeChainNoteV46 住宅卡点更新说明（审计结论）。
const androidHomeChainNoteV46 = "安卓住宅链式还没接上：已审计纯 Go OpenVPN 客户端库，可用的为 AGPL 许可证且未经 VPN Gate 节点实测，硬接无法保证真通还会带来许可证义务。当前安卓先纯 WARP 全机接管（连接①），住宅出口请用电脑版；备选是引入 AGPL 库并开源对应部分，或等 MIT 库成熟后再接"
