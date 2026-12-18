package main

// v61.8.12 IPv4 随机化（2026-12-17 真机报告 + 观众 #12/#13）：
// 用户网络把 188.114.96-99 固定端点（.1/.10、443/4443/8443/
// 8095、默认名/换名）整段重置，靠 IPv6 才连得上；无 IPv6
// 路由的观众 IPv4 候选又太少。GitHub 同类软件
// （singbox-launcher/LxBox）没有第四块地址，招是随机化：
// 前缀 + 随机最后一位 + 随机 MASQUE 端口 + 随机 SNI，固定
// 组合太好认，随机组合躲检测。双平台共用本文件生成器：
// 安卓进 planWarpAttempts 尝试计划，电脑版进 masqueFronts
// 前置条目（Mihomo sni 字段可写，随机 SNI 一并带上）。

import (
	"math/rand/v2"
	"strconv"
	"strings"
)

// 188.114 四前缀是现有 IPv4 池的全部地盘（官方段继续禁用）。
var warpIPv4Prefixes = []string{
	"188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
}

// MASQUE 端口池（同类软件 masque_ports）。
var warpMasquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}

// 随机 SNI 池。禁止 microsoft.com 相关域名（用户硬规则：
// 不向该域名发送任何数据，SNI 也不写）。
var warpRandomSNIs = []string{
	"www.cloudflare.com",
	"cdn.jsdelivr.net",
	"aws.amazon.com",
	"www.google.com",
	"www.bing.com",
	"www.apple.com",
	"www.wikipedia.org",
}

const randomIPv4Label = "随机IPv4"

// warpRandIntn 随机源，测试可注入确定性实现。
var warpRandIntn = rand.IntN

// poolHasWarpIPv4 池里有 188.114 端点才生成随机尝试，
// 纯自定义/纯 IPv6 池不凭空造端点。
func poolHasWarpIPv4(eps []masqueEndpoint) bool {
	for _, ep := range eps {
		for _, p := range warpIPv4Prefixes {
			if strings.HasPrefix(ep.Host, p) {
				return true
			}
		}
	}
	return false
}

// randomizedIPv4Attempts 生成 n 条随机化尝试：前缀随机、
// 最后一位 2-9（避开固定池已试的 .1/.10）、端口/SNI 随机，
// H2/H3 交错（H2 先行，TCP 重置与 UDP 丢弃各占一半机会），
// 组合去重。intn 为 nil 用全局随机源。
func randomizedIPv4Attempts(n int, intn func(int) int) []warpAttemptSpec {
	if intn == nil {
		intn = warpRandIntn
	}
	var out []warpAttemptSpec
	seen := map[string]bool{}
	for tries := 0; len(out) < n && tries < n*20; tries++ {
		host := warpIPv4Prefixes[intn(len(warpIPv4Prefixes))] + strconv.Itoa(2+intn(8))
		port := warpMasquePorts[intn(len(warpMasquePorts))]
		sni := warpRandomSNIs[intn(len(warpRandomSNIs))]
		h2 := len(out)%2 == 0
		key := host + ":" + strconv.Itoa(port) + "/" + sni
		if h2 {
			key += "/h2"
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		timeout := warpH3AttemptTimeout
		if h2 {
			timeout = warpH2AttemptTimeout
		}
		out = append(out, warpAttemptSpec{
			EP:      masqueEndpoint{Host: host, Port: port, Label: randomIPv4Label},
			H2:      h2,
			SNI:     sni,
			Timeout: timeout,
		})
	}
	return out
}
