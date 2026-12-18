package main

import "testing"

// v61.8.11（#12）：无 IPv6 路由时剔除全部 IPv6，尝试计划里
// 不许再出现 IPv6，IPv4 多段主机都要轮到。
func TestV61821DropIPv6WhenNoRoute(t *testing.T) {
	var eps []masqueEndpoint
	for _, h := range []string{"2602:fc59:b0:64::a29f:c602", "2a14:7583:f764:64::a29f:c602", "2402:4e20:b00b:7fff:64:ff9b:a29f:c602"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			eps = append(eps, masqueEndpoint{Host: h, Port: p, Label: "IPv6"})
		}
	}
	for _, h := range []string{"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1"} {
		for _, p := range []int{443, 4443, 8443, 8095} {
			eps = append(eps, masqueEndpoint{Host: h, Port: p, Label: "优选快照"})
		}
	}
	filtered := dropIPv6Endpoints(eps)
	for _, ep := range filtered {
		if isIPv6Host(ep.Host) {
			t.Fatalf("过滤后不应有 IPv6: %s", ep.Host)
		}
	}
	plan := planWarpAttempts(filtered, []string{"www.cloudflare.com"}, "auto", "")
	hosts := map[string]bool{}
	for _, sp := range plan {
		if isIPv6Host(sp.EP.Host) {
			t.Fatalf("尝试计划不应有 IPv6: %s", sp.EP.Host)
		}
		hosts[sp.EP.Host] = true
	}
	if len(hosts) < 4 {
		t.Fatalf("IPv4 四段主机应全部轮到，实际 %d 台: %v", len(hosts), hosts)
	}
	// 池里只有 IPv6 时原样返回，不制造空池
	onlyV6 := eps[:4]
	if got := dropIPv6Endpoints(onlyV6); len(got) != len(onlyV6) {
		t.Fatalf("只有 IPv6 时应原样返回，实际 %d 条", len(got))
	}
}
