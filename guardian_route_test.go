package main

import (
	"strings"
	"testing"
)

func TestRouteRulesSmart(t *testing.T) {
	r := buildRouteRules(routeSmart)
	for _, want := range []string{
		"DOMAIN,cp.cloudflare.com," + guardianFrontTestGroup,
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,cn,DIRECT",
		"DOMAIN-SUFFIX,qq.com,DIRECT",
		"DOMAIN-SUFFIX,baidu.com,DIRECT",
		"MATCH," + guardianExitGroup,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("smart rules missing %q", want)
		}
	}
	// 国内直连必须排在 MATCH 之前，否则分流无效
	if strings.Index(r, "DOMAIN-SUFFIX,cn,DIRECT") > strings.Index(r, "MATCH,") {
		t.Error("cn direct rule must come before MATCH")
	}
	// 不依赖在线规则集/geodata
	for _, bad := range []string{"GEOIP", "GEOSITE", "RULE-SET"} {
		if strings.Contains(r, bad) {
			t.Errorf("smart rules must be offline, found %s", bad)
		}
	}
}

func TestRouteRulesGlobalDirect(t *testing.T) {
	g := buildRouteRules(routeGlobal)
	if !strings.Contains(g, "MATCH,"+guardianExitGroup) || strings.Contains(g, "DOMAIN-SUFFIX,cn") {
		t.Error("global mode should MATCH exit without cn direct")
	}
	d := buildRouteRules(routeDirect)
	if !strings.Contains(d, "MATCH,DIRECT") {
		t.Error("direct mode should MATCH DIRECT")
	}
	// 未知模式回退智能分流
	if normalizeRouteMode("bogus") != routeSmart || normalizeRouteMode("") != routeSmart {
		t.Error("unknown route mode must fall back to smart")
	}
}

func TestDNSBlock(t *testing.T) {
	smart := buildDNSBlock(routeSmart)
	for _, want := range []string{
		"direct-nameserver: [223.5.5.5, 119.29.29.29]",
		"default-nameserver: [223.5.5.5, 119.29.29.29]",
		"nameserver: [223.5.5.5, 119.29.29.29, 8.8.8.8, 1.1.1.1]",
		`"+.cn": [223.5.5.5, 119.29.29.29]`,
		`"+.qq.com": [223.5.5.5, 119.29.29.29]`,
	} {
		if !strings.Contains(smart, want) {
			t.Errorf("smart DNS missing %q", want)
		}
	}
	direct := buildDNSBlock(routeDirect)
	if strings.Contains(direct, "dns-query") {
		t.Error("direct mode DNS should be domestic only")
	}
}

func TestGuardianYAMLHasSmartRoute(t *testing.T) {
	routeModeVar.Store(routeSmart)
	defer routeModeVar.Store(routeSmart)
	y := buildGuardianYAML(nil, nil, nil, "s")
	for _, want := range []string{"rules:\n", "DOMAIN-SUFFIX,cn,DIRECT", "nameserver-policy:", "MATCH," + guardianExitGroup} {
		if !strings.Contains(y, want) {
			t.Errorf("YAML missing %q", want)
		}
	}
}

func TestHomePreloadCounts(t *testing.T) {
	st.mu.Lock()
	old := st.nodes
	st.nodes = []Node{
		{ID: 1, Country: "JP", Class: "residential", Proto: "tcp", HasConfig: true, IP: "1.2.3.4", Operator: "KDDI", Ping: 80},
		{ID: 2, Country: "JP", Class: "residential", Proto: "tcp", HasConfig: true, IP: "1.2.3.5"},
		{ID: 3, Country: "US", Class: "residential", Proto: "udp", HasConfig: true, IP: "5.6.7.8"},
		{ID: 4, Country: "KR", Class: "datacenter", Proto: "tcp", HasConfig: true, IP: "9.9.9.9"},
	}
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		st.nodes = old
		st.mu.Unlock()
	}()

	p := homePreloadStatus()
	if p["loading"] != false {
		t.Error("preload with nodes should not be loading")
	}
	countries := p["countries"].([]homeCountryPreload)
	byCC := map[string]homeCountryPreload{}
	for _, c := range countries {
		byCC[c.CC] = c
	}
	if byCC["JP"].Count != 2 || !strings.Contains(byCC["JP"].Recommended, "1.2.3.4") {
		t.Errorf("JP preload wrong: %+v", byCC["JP"])
	}
	if byCC["US"].Count != 0 {
		t.Errorf("US udp-only should count 0 tcp, got %+v", byCC["US"])
	}
	if byCC["KR"].Count != 0 {
		t.Errorf("KR datacenter should count 0, got %+v", byCC["KR"])
	}
	// 五个固定国家都在，未开启也不空
	for _, cc := range []string{"JP", "US", "KR", "GB", "DE"} {
		if _, ok := byCC[cc]; !ok {
			t.Errorf("preload missing country %s", cc)
		}
	}
}
