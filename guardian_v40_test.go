package main

// v40 真机 v39：卡真流量验证，国外 DNS 直连被污染
// （www.google.com AAAA --> [2001::1] from udp://8.8.8.8:53）。
// 修复：探活/测速/出口 IP 全走 1.1.1.1 trace IP 直连不查 DNS；
// bootstrap 只用国内 DNS；ready 态 DoH 经隧道解析。

import (
	"net"
	"net/url"
	"strings"
	"testing"
)

// 探活目标全是 IP 字面量 trace，不依赖域名解析。
func TestV40ProbeTargetsIPLiteral(t *testing.T) {
	if len(probeTargets) < 2 {
		t.Fatal("探活目标至少两个（主+备用）")
	}
	for _, target := range probeTargets {
		u, err := url.Parse(target)
		if err != nil || net.ParseIP(u.Hostname()) == nil {
			t.Fatalf("探活目标必须是 IP 字面量：%s", target)
		}
		if !strings.HasSuffix(u.Path, "/cdn-cgi/trace") {
			t.Fatalf("探活目标应是 trace 接口：%s", target)
		}
	}
	if traceURL != "https://1.1.1.1/cdn-cgi/trace" {
		t.Fatalf("traceURL=%s", traceURL)
	}
}

// trace 解析：ip=/warp= 提取；无 ip 字段无效（劫持页不算通）。
func TestV40ParseTrace(t *testing.T) {
	ip, warp := parseTrace("fl=123\nh=1.1.1.1\nip=104.28.215.171\nwarp=on\n")
	if ip != "104.28.215.171" || warp != "on" {
		t.Fatalf("parseTrace=%q %q", ip, warp)
	}
	ip, warp = parseTrace("ip=36.14.180.163\nwarp=off\n")
	if ip != "36.14.180.163" || warp != "off" {
		t.Fatalf("家宽出口 parseTrace=%q %q", ip, warp)
	}
	if ip, _ := parseTrace("<html>劫持页</html>"); ip != "" {
		t.Fatalf("无 ip 字段应无效，得到 %q", ip)
	}
}

// bootstrap/降级零国外 DNS 直连；ready 态 DoH 经隧道（respect-rules）。
func TestV40NoDirectForeignDNS(t *testing.T) {
	for _, tc := range []struct {
		ready, degraded bool
	}{{false, false}, {true, true}} {
		b := buildDNSBlockState(routeSmart, tc.ready, tc.degraded)
		if strings.Contains(b, "8.8.8.8") || strings.Contains(b, "dns-query") {
			t.Fatalf("ready=%v degraded=%v 不许直连国外 DNS:\n%s", tc.ready, tc.degraded, b)
		}
		if !strings.Contains(b, "nameserver: [223.5.5.5, 119.29.29.29]") {
			t.Fatalf("bootstrap 应只用国内 DNS:\n%s", b)
		}
	}
	ready := buildDNSBlockState(routeSmart, true, false)
	if !strings.Contains(ready, "respect-rules: true") ||
		!strings.Contains(ready, "nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]") {
		t.Fatalf("ready 态 DoH 应经隧道解析:\n%s", ready)
	}
	if strings.Contains(ready, "nameserver: [8.8.8.8") || strings.Contains(ready, "fallback-nameserver") {
		t.Fatalf("ready 态不许国外 UDP 直连/fallback 直连:\n%s", ready)
	}
	// 国内域名 policy 保留国内 DNS（智能分流国内直连要解析）
	if !strings.Contains(ready, `"+.cn": [223.5.5.5, 119.29.29.29]`) {
		t.Fatal("ready 态国内域名 policy 应保留")
	}
}

// 探活 IP 规则走出口组且排在 MATCH 前；版本同步 v40。
func TestV40ProbeIPRulesAndVersion(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("版本未升 v44: %s %s", guardianVersion, guardianVersionLabel)
	}
	r := buildRouteRules(routeDirect)
	ruleAt := strings.Index(r, "IP-CIDR,1.1.1.1/32,"+guardianExitGroup)
	matchAt := strings.Index(r, "MATCH,DIRECT")
	if ruleAt < 0 || matchAt < 0 || ruleAt > matchAt {
		t.Fatalf("探活 IP 规则应在 MATCH 前:\n%s", r)
	}
}
