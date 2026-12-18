package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.11 回归（2026-12-17 真机 BUG 报告 v61.8.4）：
// H3 多台 handshake_failure/超时，H2 plain 仍 400。标准库与
// 手写帧同为 400，请求形态排除；旧计划 H2 只试前 3 台，
// IPv6 c602 与备用端口没轮到，400 响应内容被丢弃看不到真因。
// 新计划 H2 扩到 6 台（IPv6 优先、投稿中继垫底）+ 备用端口，
// 400 诊断（响应头/正文脱敏）带进错误。
func TestV6185AttemptPlanCoverage(t *testing.T) {
	eps := []masqueEndpoint{
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
		{"47.236.6.10", 8883, "投稿中继"},
		{"188.114.97.1", 443, "优选快照"},
		{"188.114.98.1", 443, "优选快照"},
		{"188.114.99.1", 443, "优选快照"},
		{"188.114.96.1", 443, "优选快照"},
		{"188.114.97.10", 443, "优选快照"},
		{"188.114.98.10", 443, "优选快照"},
		{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"},
		{"2602:fc59:b0:64::a29f:c702", 8443, "IPv6"},
		{"188.114.97.1", 4443, "优选快照"},
		{"188.114.98.1", 8095, "优选快照"},
	}
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com"}, "auto", "")
	var total time.Duration
	h2Default := map[string]bool{}
	altPort, frag := 0, 0
	firstH2 := -1
	for i, sp := range plan {
		total += sp.Timeout
		// v61.8.25 官方段进前段，H2 主段首条仍应为 IPv6（官方段除外）
		if sp.H2 && firstH2 < 0 && sp.EP.Label != officialSegLabel {
			firstH2 = i
		}
		if sp.H2 && sp.SNI == defaultWarpSNI && !sp.Fragment {
			if sp.EP.Port == 443 || sp.EP.Port == 8883 {
				h2Default[sp.EP.Host] = true
			} else {
				altPort++
			}
		}
		if sp.Fragment {
			frag++
			if sp.Timeout != warpFragmentAttemptTimeout {
				t.Fatalf("分片尝试超时应为 %v，实际 %v", warpFragmentAttemptTimeout, sp.Timeout)
			}
		}
	}
	if !h2Default["2602:fc59:b0:64::a29f:c602"] {
		t.Fatal("H2 必须试到 IPv6 c602（NAT64 到 162.159.198.2），旧计划没轮到")
	}
	if len(h2Default) < 6 {
		t.Fatalf("H2 默认名应覆盖至少 6 台主机，实际 %d", len(h2Default))
	}
	if altPort == 0 {
		t.Fatal("计划应含 H2 备用端口尝试")
	}
	if frag != 2 {
		t.Fatalf("分片尝试应为 2 条，实际 %d", frag)
	}
	// H2 首条应为 IPv6（NAT64 直达官方后端优先于投稿中继）
	if firstH2 < 0 || !isIPv6Host(plan[firstH2].EP.Host) {
		t.Fatalf("H2 首条应为 IPv6 主机，实际 %+v", plan[firstH2])
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒预算", total)
	}
}

func TestV6185H2RejectDiagnostics(t *testing.T) {
	msg := formatH2RejectError(400,
		[]string{"server=cloudflare", "cf-ray=abc123-HKG"},
		"<html>400 Bad Request token=abcdefghijklmnopqrstuvwxyz0123456789ABCD</html>")
	if !strings.Contains(msg, "server responded with 400") ||
		!strings.Contains(msg, "server=cloudflare") ||
		!strings.Contains(msg, "cf-ray=") {
		t.Fatalf("诊断错误缺响应头: %s", msg)
	}
	if strings.Contains(msg, "abcdefghijklmnopqrstuvwxyz0123456789ABCD") {
		t.Fatalf("诊断正文长串未打码: %s", msg)
	}
	// 安卓 H2 路径必须抓诊断、过滤敏感头
	src, err := os.ReadFile("guardian_h2_android.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"formatH2RejectError", "set-cookie", "respBody"} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("guardian_h2_android.go 缺 %s", want)
		}
	}
	// 空 user-agent 与 usque 一致
	found := false
	for _, kv := range warpH2PlainHeaders() {
		if kv[0] == "user-agent" && kv[1] == "" {
			found = true
		}
	}
	if !found {
		t.Fatal("plain CONNECT 头缺空 user-agent")
	}
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
	m, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), `android:versionCode="61825"`) ||
		!strings.Contains(string(m), `android:versionName="0.61.8.25-prototype"`) {
		t.Fatal("android 版本未同步 v61.8.25 / 6185")
	}
}
