package main

import (
	"strings"
	"testing"
	"time"
)

func TestV61814VerifyHomeTrafficRequiresDomain(t *testing.T) {
	oldIP, oldDom := homeIPProbe, homeDomainProbe
	defer func() { homeIPProbe, homeDomainProbe = oldIP, oldDom }()
	// IP 通、域名不通 = 假连通场景，必须判不通
	homeIPProbe = func() probeResult { return probeResult{OK: true} }
	homeDomainProbe = func(time.Duration) probeResult { return probeResult{Err: "超时无响应"} }
	if why := verifyHomeTraffic(); !strings.Contains(why, "域名流量不通") {
		t.Fatalf("IP通域名不通应判不通，得 %q", why)
	}
	homeIPProbe = func() probeResult { return probeResult{Err: "超时无响应"} }
	if why := verifyHomeTraffic(); !strings.Contains(why, "IP 探活不通") {
		t.Fatalf("IP不通应判不通，得 %q", why)
	}
	homeIPProbe = func() probeResult { return probeResult{OK: true} }
	homeDomainProbe = func(time.Duration) probeResult { return probeResult{OK: true} }
	if why := verifyHomeTraffic(); why != "" {
		t.Fatalf("双通应通过，得 %q", why)
	}
	if maxHomeVerifyTries != 3 {
		t.Fatalf("验证上限应为3，得 %d", maxHomeVerifyTries)
	}
}

func TestV61814DegradeHomeToWarp(t *testing.T) {
	guardian.mu.Lock()
	guardian.homeOn = true
	guardian.warpOn = true
	guardian.currentHome = "JP家宽-01"
	guardian.exitIP = "1.2.3.4"
	guardian.mu.Unlock()
	guardian.degradeHomeToWarp()
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.homeOn {
		t.Fatal("降级后 homeOn 不得为 true")
	}
	if !strings.Contains(guardian.lastError, "当前为纯 WARP 模式，如需住宅IP，请去住宅页手动刷新住宅IP，再手动连接") {
		t.Fatalf("降级文案不对：%q", guardian.lastError)
	}
	guardian.warpOn = false
}

func TestV61814ChainNodeCount(t *testing.T) {
	yaml := "proxies:\n  - name: a\n    type: ss\n    server: 1.2.3.4\n    port: 443\n  - name: b\n    type: vless\n    server: 5.6.7.8\n    port: 443\n  - name: c\n    type: hysteria2\n    server: 9.9.9.9\n    port: 443\n"
	if n := len(parseFrontProxies(yaml, 20)); n != 2 {
		t.Fatalf("应解析2条（hysteria2不支持），得 %d", n)
	}
	if n, note := countChainNodes(""); n != 0 || note != "" {
		t.Fatalf("空订阅应0条无文案，得 %d %q", n, note)
	}
}
