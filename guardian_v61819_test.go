package main

import (
	"errors"
	"strings"
	"testing"
)

func TestV61819HomeDelayMultiURL(t *testing.T) {
	// 1.1.1.1 被直连规则拦死、域名地址通 → 家宽判活
	var tried []string
	fn := func(name string, timeoutMs int, u string) (int, error) {
		tried = append(tried, u)
		if timeoutMs != 4000 {
			t.Fatalf("单地址超时应 4000，got %d", timeoutMs)
		}
		if strings.Contains(u, "1.1.1.1") {
			return 0, errors.New("direct blocked")
		}
		return 456, nil
	}
	d, err := homeDelayTest("JP家宽-01", fn)
	if err != nil || d != 456 {
		t.Fatalf("多地址兜底应判活 d=%d err=%v", d, err)
	}
	if len(tried) == 0 || !strings.Contains(tried[0], "google") {
		t.Fatalf("应先测域名地址 tried=%v", tried)
	}
	// 全地址失败 → 判死，错误带最后地址
	fnAll := func(name string, timeoutMs int, u string) (int, error) {
		return 0, errors.New("dead")
	}
	if _, err := homeDelayTest("JP家宽-01", fnAll); err == nil ||
		!strings.Contains(err.Error(), "1.1.1.1") {
		t.Fatalf("全失败应判死且带地址 err=%v", err)
	}
}

func TestV61819HomeFailureSummary(t *testing.T) {
	lines := []string{
		"JP家宽-01：超时无响应（耗时 12.0s，https://1.1.1.1/cdn-cgi/trace: delay HTTP 503）",
		"JP家宽-02：拨号失败（耗时 0.3s，delay HTTP 503）",
	}
	s := homeFailureSummary(lines)
	if !strings.Contains(s, "JP家宽-01") || !strings.Contains(s, "JP家宽-02") ||
		!strings.Contains(s, "503") {
		t.Fatalf("汇总应含逐条原因 %q", s)
	}
	long := homeFailureSummary([]string{strings.Repeat("长", 500)})
	if len([]rune(long)) > 320 || !strings.Contains(long, "其余见日志") {
		t.Fatalf("汇总应截断 len=%d", len([]rune(long)))
	}
}
