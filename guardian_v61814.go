package main

// v61.8.14 电脑版住宅假连通修复（2026-12-18 用户真机证据）：
// 面板报住宅已连通 100%、出口 JP，浏览器 ERR_CONNECTION_CLOSED；
// 日志 OpenVPN ws closed 反复、经家宽地址拨号超时。
// 根因：连接时与中途 tick 的真流量验证只探 IP 字面量
// （1.1.1.1 trace，不查 DNS），域名/DNS 路径死了探不出来，
// IP 探活通就报连通、永不降级。浏览器走域名，恰好死在没测的路。
// 修法（只动 Windows 路径，安卓保持原探活）：
//  1. 住宅验证 = IP 探活 + 域名探活（经 mixed 端口、与浏览器
//     相同的出口选择+DNS 路径）双通才算连通；
//  2. 验证不过换下一条家宽，最多验 3 条；
//  3. 中途 tick 同样双探，连续失败走 failover，全不过降级
//     回纯 WARP（homeOn=false + 红色提示文案），不长期假报。
// 另：链式加速保存时统计并显示解析出的前置节点数。

import (
	"fmt"
	"time"
)

// homeDomainTargets 域名探活目标：任一 204 即域名路径通。
// cp.cloudflare.com 与 www.google.com 并行，单点被家宽国家
// 拦截不误杀。
var homeDomainTargets = []string{
	"https://cp.cloudflare.com/generate_204",
	"https://www.google.com/generate_204",
}

// 可注入的探活实现（测试替换）。
var (
	homeIPProbe     = func() probeResult { return probeOnceDetailed() }
	homeDomainProbe = func(timeout time.Duration) probeResult {
		return probeTargetsParallel(currentOpContext(), homeDomainTargets, timeout, probeViaMixedPort)
	}
)

// homeDomainConnectTimeout 连接时域名探活超时（v61.8.20）：
// 链式路径（本地代理→节点→OpenVPN 家宽→目标）延迟高，
// 用户真机 US家宽拨通 1349ms 却被 4 秒探活判死。连接时
// 单独放宽到 10 秒并重试一次；全局 probeTimeout 不动，
// WARP 竞速与 tick 中途双探保持原样，避免降级误判。
const homeDomainConnectTimeout = 10 * time.Second

// verifyHomeTraffic 住宅真流量验证（中途 tick 用）：IP 与域名
// 双通才算通，域名探活保持 probeTimeout 不重试。
// 返回失败原因（人话），通了返回空串。
func verifyHomeTraffic() string {
	if pr := homeIPProbe(); !pr.OK {
		return "IP 探活不通（" + pr.Err + "）"
	}
	if pr := homeDomainProbe(probeTimeout); !pr.OK {
		return "域名流量不通（" + pr.Err + "）"
	}
	return ""
}

// verifyHomeTrafficConnect 连接时住宅真流量验证：IP 探活保持
// 原样，域名探活放宽到 homeDomainConnectTimeout 并重试一次
// （链式高延迟路径首次常超时、第二次通）。
func verifyHomeTrafficConnect() string {
	if pr := homeIPProbe(); !pr.OK {
		return "IP 探活不通（" + pr.Err + "）"
	}
	pr := homeDomainProbe(homeDomainConnectTimeout)
	if !pr.OK {
		pr = homeDomainProbe(homeDomainConnectTimeout)
	}
	if !pr.OK {
		return "域名流量不通（" + pr.Err + "）"
	}
	return ""
}

// maxHomeVerifyTries 连接时最多真验证几条家宽节点。
const maxHomeVerifyTries = 3

// degradeHomeToWarp 住宅全灭降级：homeOn=false，回纯 WARP 并
// 给红色提示文案；①没开则停内核恢复系统代理，不留死代理。
// 调用方须持有 opMu（tick/failover 路径）。
func (g *guardianState) degradeHomeToWarp() {
	g.mu.Lock()
	warpOn := g.warpOn
	g.homeOn = false
	g.currentHome = ""
	g.exitIP = ""
	g.backups = nil
	g.failStreak = 0
	g.lastProbeOK = false
	if warpOn {
		g.lastError = "当前为纯 WARP 模式，如需住宅IP，请去住宅页手动刷新住宅IP，再手动连接"
	} else {
		g.lastError = "住宅节点全不通，已断开。如需住宅IP，请去住宅页手动刷新住宅IP，再手动连接"
	}
	g.mu.Unlock()
	if warpOn {
		g.switchExit(guardianWarpGroup)
	} else {
		stopKernelLocked()
		sysProxyRestore()
	}
}

// countChainNodes 统计链式加速订阅解析出的前置节点数。
// 返回节点数与给面板看的人话；订阅链接本身不回显。
func countChainNodes(sub string) (int, string) {
	if sub == "" {
		return 0, ""
	}
	txt, err := guardianFetchText(sub)
	if err != nil {
		return 0, "订阅拉取失败（" + err.Error() + "），链式加速暂不可用"
	}
	sampled, total := parseFrontProxiesWithTotal(txt, 40)
	n := len(sampled)
	if n == 0 {
		return 0, "未解析出节点：只支持 Clash 格式订阅（ss/vmess/vless/trojan）"
	}
	if total > n {
		return n, fmt.Sprintf("已解析 %d 条节点，抽样测速 %d 条（ss/vmess/vless/trojan）", total, n)
	}
	return n, fmt.Sprintf("已解析 %d 条节点（ss/vmess/vless/trojan）", n)
}
