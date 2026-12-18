package main

import (
	"strings"
	"testing"
	"time"
)

// v61.8.25：连接时域名探活 10 秒 + 重试一次；中途 tick 保持
// probeTimeout 不重试。链式高延迟路径首次超时、第二次通判活。
func TestV61820ConnectDomainProbeRetry(t *testing.T) {
	oldIP, oldDom := homeIPProbe, homeDomainProbe
	defer func() { homeIPProbe, homeDomainProbe = oldIP, oldDom }()
	homeIPProbe = func() probeResult { return probeResult{OK: true} }

	var timeouts []time.Duration
	calls := 0
	homeDomainProbe = func(timeout time.Duration) probeResult {
		timeouts = append(timeouts, timeout)
		calls++
		if calls == 1 {
			return probeResult{Err: "整体超时 10s"}
		}
		return probeResult{OK: true}
	}
	if why := verifyHomeTrafficConnect(); why != "" {
		t.Fatalf("第一次超时第二次通应判活，得 %q", why)
	}
	if calls != 2 {
		t.Fatalf("连接时应重试一次共 2 次，得 %d", calls)
	}
	for _, to := range timeouts {
		if to != homeDomainConnectTimeout {
			t.Fatalf("连接时域名探活超时应为 10s，得 %v", to)
		}
	}

	// 两次都超时才判死
	calls = 0
	homeDomainProbe = func(timeout time.Duration) probeResult {
		calls++
		return probeResult{Err: "整体超时 10s"}
	}
	if why := verifyHomeTrafficConnect(); !strings.Contains(why, "域名流量不通") {
		t.Fatalf("两次超时应判不通，得 %q", why)
	}
	if calls != 2 {
		t.Fatalf("判死前应试 2 次，得 %d", calls)
	}
}

func TestV61820TickDomainProbeUnchanged(t *testing.T) {
	oldIP, oldDom := homeIPProbe, homeDomainProbe
	defer func() { homeIPProbe, homeDomainProbe = oldIP, oldDom }()
	homeIPProbe = func() probeResult { return probeResult{OK: true} }

	var got time.Duration
	calls := 0
	homeDomainProbe = func(timeout time.Duration) probeResult {
		got = timeout
		calls++
		return probeResult{Err: "超时无响应"}
	}
	if why := verifyHomeTraffic(); !strings.Contains(why, "域名流量不通") {
		t.Fatalf("中途域名不通应判不通，得 %q", why)
	}
	if calls != 1 {
		t.Fatalf("中途不应重试，得 %d 次", calls)
	}
	if got != probeTimeout {
		t.Fatalf("中途域名探活应保持 probeTimeout %v，得 %v", probeTimeout, got)
	}
	if probeTimeout != 4*time.Second {
		t.Fatalf("全局 probeTimeout 不应被改动，得 %v", probeTimeout)
	}
}
