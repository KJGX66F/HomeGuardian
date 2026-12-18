package main

// v61.8.13 官方段尾部测试（2026-12-18）：188.114 整段被用户
// 网络重置、随机化也躲不过，官方段 162.159.198/199 随机化
// 尾部尝试在用户手动 IPv4 实测连通。v61.8.23 起正式放行：
// 自动模式与手动 IPv4 的计划尾部都追加官方段随机化条目作
// 最后兜底（手动 IPv6 不加，尊重用户选择）；成功后可记为
// last-success 下次优先。订阅/快照/手动里的官方端点仍被
// filterOfficialEndpoints 过滤——放行的只有这里生成的条目
// （标签「官方段」），v41 禁令对订阅来源不变。

import (
	"strconv"
	"strings"
)

// 官方 MASQUE 主机段（同类软件 masque_h3_hosts 所在 /24）。
var officialSegPrefixes = []string{"162.159.198.", "162.159.199."}

const officialSegLabel = "官方段"

// isOfficialSegName 是否本版生成的官方段条目（电脑版条目名
// 「官方段·H2/H3 地址 SNI=域名」）。订阅里的官方端点没有
// 这个标签，仍按 v41 过滤。
func isOfficialSegName(name string) bool {
	return len(name) > len(officialSegLabel) &&
		name[:len(officialSegLabel)] == officialSegLabel &&
		name[len(officialSegLabel):len(officialSegLabel)+len("·")] == "·"
}

// officialSegAttempts 生成 n 条官方段随机化尝试：198/199 前缀
// 随机、最后一位 1-10、端口/SNI 随机（同 v61.8.12 池，SNI
// 禁 microsoft 相关），H2/H3 交错，组合去重。
func officialSegAttempts(n int, intn func(int) int) []warpAttemptSpec {
	if intn == nil {
		intn = warpRandIntn
	}
	var out []warpAttemptSpec
	seen := map[string]bool{}
	for tries := 0; len(out) < n && tries < n*20; tries++ {
		host := officialSegPrefixes[intn(len(officialSegPrefixes))] + strconv.Itoa(1+intn(10))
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
			EP:      masqueEndpoint{Host: host, Port: port, Label: officialSegLabel},
			H2:      h2,
			SNI:     sni,
			Timeout: timeout,
		})
	}
	return out
}

// officialSegAllowed 官方段兜底是否进计划：自动/手动 IPv4 进，
// 手动 IPv6 不进（用户明确只要 IPv6 时不塞 IPv4 条目）。
func officialSegAllowed(pref string) bool {
	return normalizeIPPref(pref) != "v6"
}

// parseOfficialSegName 把上次成功的官方段条目名解析回尝试规格，
// 下次连接排最前优先试（随机生成的名字下次不会再生成一模一样
// 的，不解析回来 last-success 就永远对不上）。格式：
// 「官方段·H2 162.159.198.2:443 SNI=域名」，SNI 可缺省（默认名）。
func parseOfficialSegName(name string) (warpAttemptSpec, bool) {
	if !isOfficialSegName(name) {
		return warpAttemptSpec{}, false
	}
	rest := name[len(officialSegLabel)+len("·"):]
	fields := strings.Fields(rest)
	if len(fields) < 2 || (fields[0] != "H2" && fields[0] != "H3") {
		return warpAttemptSpec{}, false
	}
	h2 := fields[0] == "H2"
	host, portStr, ok := strings.Cut(fields[1], ":")
	if !ok {
		return warpAttemptSpec{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return warpAttemptSpec{}, false
	}
	inSeg := false
	for _, p := range officialSegPrefixes {
		if strings.HasPrefix(host, p) {
			inSeg = true
		}
	}
	if !inSeg {
		return warpAttemptSpec{}, false
	}
	sni := defaultWarpSNI
	for _, f := range fields[2:] {
		if strings.HasPrefix(f, "SNI=") && len(f) > len("SNI=") {
			sni = f[len("SNI="):]
		}
	}
	timeout := warpH3AttemptTimeout
	if h2 {
		timeout = warpH2AttemptTimeout
	}
	return warpAttemptSpec{
		EP:      masqueEndpoint{Host: host, Port: port, Label: officialSegLabel},
		H2:      h2,
		SNI:     sni,
		Timeout: timeout,
	}, true
}
