package main

import (
	"errors"
	"strings"
	"testing"
)

func TestV61818MultiURLFallback(t *testing.T) {
	// 第一地址失败、第二成功 → 判活，返回第二地址延迟
	fn := func(name string, timeoutMs int, u string) (int, error) {
		if strings.Contains(u, "google") {
			return 0, errors.New("blocked")
		}
		return 123, nil
	}
	d, err := delayTestMultiURLs("前置-01", 4000, frontDelayURLs, fn)
	if err != nil || d != 123 {
		t.Fatalf("兜底应判活 d=%d err=%v", d, err)
	}
	// 全失败 → 判死，错误带最后地址
	fnAll := func(name string, timeoutMs int, u string) (int, error) {
		return 0, errors.New("dead")
	}
	if _, err := delayTestMultiURLs("前置-01", 4000, frontDelayURLs, fnAll); err == nil ||
		!strings.Contains(err.Error(), "1.1.1.1") {
		t.Fatalf("全失败应判死且带地址 err=%v", err)
	}
	// 地址顺序：域名在前，IP trace 最后
	if !strings.Contains(frontDelayURLs[0], "google") ||
		!strings.Contains(frontDelayURLs[len(frontDelayURLs)-1], "1.1.1.1") {
		t.Fatalf("地址顺序不对 %v", frontDelayURLs)
	}
}

func TestV61818SummarizeFrontFailures(t *testing.T) {
	lines := []string{"前置-01：超时", "前置-02：拨号失败"}
	s := summarizeFrontFailures(lines, 300)
	if !strings.Contains(s, "前置-01") || !strings.Contains(s, "前置-02") {
		t.Fatalf("汇总应含每条失败 %q", s)
	}
	long := summarizeFrontFailures([]string{strings.Repeat("长", 500)}, 300)
	if len([]rune(long)) > 320 || !strings.Contains(long, "其余见日志") {
		t.Fatalf("汇总应截断 len=%d", len([]rune(long)))
	}
}
