package main

// v61.8.19 电脑版家宽拨号测速多地址兜底：
// v61.8.18 只修了 alt 前置测速，pickHomeLocked 家宽节点测速
// 仍只测 1.1.1.1/cdn-cgi/trace。用户经 v2rayN 本地前置拨家宽时，
// 1.1.1.1 被分流规则直连拦死，家宽全灭报「无一真通」。
// 修法：家宽测速复用前置的多地址列表，单地址 4 秒封顶、
// 最坏 3 地址共 12 秒（原单地址 8 秒），总截止 50 秒不变；
// MASQUE 端点竞速测速与住宅真流量双探验证保持原样。

// homeDelayTest 家宽节点测速：多地址兜底，任一通算活。
func homeDelayTest(name string, fn delayTestFn) (int, error) {
	return delayTestMultiURLs(name, 4000, frontDelayURLs, fn)
}

// homeFailureSummary 家宽全灭失败明细汇总（截断防超长），
// 写进 lastError 后兜底 BUG 报告也能看到逐条原因。
func homeFailureSummary(lines []string) string {
	return summarizeFrontFailures(lines, 300)
}
