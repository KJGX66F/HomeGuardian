package main

// v61.8.18 电脑版前置测速多地址兜底：
// 旧版 alt 前置（机场订阅节点/本地代理）延迟测试只测
// 1.1.1.1/cdn-cgi/trace。用户 v2rayN 分流把 1.1.1.1 直连
// （绕过大陆白名单），直连被拦，活节点全判死，住宅拒绝开启。
// 修法：前置测速依次试多个地址，任一成功算活；MASQUE 端点
// 竞速测速保持原样，不影响 WARP 成功路径。

import (
	"fmt"
	"strings"
)

// frontDelayURLs 前置测速地址（顺序即尝试顺序）：
// 域名地址走节点分流的代理规则，IP 字面量 trace 最后兜底。
var frontDelayURLs = []string{
	"https://www.google.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
	"https://1.1.1.1/cdn-cgi/trace",
}

// delayTestFn 单地址延迟测试函数（可注入，回归测试用）。
type delayTestFn func(name string, timeoutMs int, testURL string) (int, error)

// delayTestMultiURLs 依次试多个地址，首个成功即返回其延迟；
// 全失败返回最后一个错误（带地址，便于 BUG 报告定位）。
func delayTestMultiURLs(name string, timeoutMs int, urls []string, fn delayTestFn) (int, error) {
	var lastErr error
	for _, u := range urls {
		d, err := fn(name, timeoutMs, u)
		if err == nil {
			return d, nil
		}
		lastErr = fmt.Errorf("%s: %w", u, err)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无测速地址")
	}
	return 0, lastErr
}

// parallelDelayURLs 并发测一批前置，每条多地址兜底。
// timeoutMs 为单地址超时；收集截止按地址数放大。
func (g *guardianState) parallelDelayURLs(names []string, timeoutMs int, urls []string) ([]delayRes, []string) {
	collectMs := timeoutMs*len(urls) + 3000
	return g.parallelDelayReportWith(names, timeoutMs, collectMs, func(n string) (int, error) {
		return delayTestMultiURLs(n, timeoutMs, urls, g.delayTestURL)
	})
}

// summarizeFrontFailures 前置全灭时汇总每条失败原因，截断防超长。
func summarizeFrontFailures(lines []string, maxRunes int) string {
	s := strings.Join(lines, "；")
	r := []rune(s)
	if len(r) > maxRunes {
		s = string(r[:maxRunes]) + "…（其余见日志）"
	}
	return s
}
