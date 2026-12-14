package main

// v48 安卓两件事（真机 v47 反馈）：
//  1. 住宅连上出口实测通、网页却 ERR_CONNECTION_ABORTED：出口
//     trace 是小包，网页大包回程 MSS 没钳——服务器按 ~1460 发段，
//     套 WARP+OpenVPN 双层隧道超 MTU 被丢/重置。修法：住宅链
//     双向 MSS 钳到 1000（出站 SYN + 回程 SYN-ACK），纯 WARP
//     回程也钳 1160；NAT 校验和按 IP 总长度算（TUN 包尾填充
//     不再算进校验和）；住宅流量单独计数进日志定位回包。
//  2. 测速完自动切换最快，不用手动断开再选：端点全测完成自动
//     选最快（已连接且明显更快时自动重连切换，住宅一并恢复；
//     未连接设为下次优先）；家宽刷新完成自动切到同国最快节点
//     （已连接时自动重拨）。手动点选保留，手动选过的不被自动
//     覆盖当轮结果之外的选择。

import "fmt"

// homeMSSClamp 住宅链双向 MSS 上限：双层隧道开销大，1000 保大包
// 不超路径 MTU。纯 WARP 用 tcpMSSClamp(1160)。
const homeMSSClamp = 1160 // v49 回调：v48 真机回包通畅，1000 偏保守

// shouldAutoSwitchEndpoint 端点全测后是否自动切换：v57 按用户
// 规则测完切最快，只要最快比当前快就切（702 vs 824 也切），
// 推荐与当前标记保持同步，不再让用户手动断开再选。
func shouldAutoSwitchEndpoint(bestName, current string, bestDelay, curDelay int) bool {
	if bestName == "" || bestName == current {
		return false
	}
	if curDelay <= 0 {
		return true
	}
	return bestDelay < curDelay
}

// endpointAutoSummary v48 全测完成总结：自动切换语义，不再让用户
// 手动断开再选。
func endpointAutoSummary(total, ok int, bestName string, bestDelay int, current string, curDelay int, warpOn bool) string {
	if total == 0 {
		return "端点列表为空，检查网络后刷新再试"
	}
	if ok == 0 {
		return fmt.Sprintf("端点全测完成（%d 条）：全部握手失败，检查网络后重试；当前连接不受影响", total)
	}
	if bestName == current && current != "" {
		return fmt.Sprintf("端点全测完成（%d/%d 通）：当前端点 %s（%dms）仍是最快，不用换", ok, total, current, bestDelay)
	}
	if warpOn && shouldAutoSwitchEndpoint(bestName, current, bestDelay, curDelay) {
		return fmt.Sprintf("端点全测完成（%d/%d 通）：最快 %s（%dms，当前 %dms），正在自动切换到最快端点…", ok, total, bestName, bestDelay, curDelay)
	}
	if warpOn {
		return fmt.Sprintf("端点全测完成（%d/%d 通）：最快 %s（%dms），与当前 %dms 差距不大，保持当前连接不断", ok, total, bestName, bestDelay, curDelay)
	}
	return fmt.Sprintf("端点全测完成（%d/%d 通）：已自动选最快端点 %s（%dms），开启连接①直接用它", ok, total, bestName, bestDelay)
}

// shouldAutoSwitchHome 家宽刷新后是否自动切最快节点：已连接、
// 同国最快不是当前节点、且延迟明显更低（< 当前一半）时切。
// reach 为 VPN Gate 报告延迟（ms），0 表示未知不切。
func shouldAutoSwitchHome(bestIP, currentIP string, bestReach, curReach int) bool {
	if bestIP == "" || bestIP == currentIP {
		return false
	}
	if bestReach <= 0 || curReach <= 0 {
		return false
	}
	return bestReach*2 < curReach
}
