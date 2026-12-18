package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.11 回归（2026-12-17 真机 BUG 报告 v61.8.3）：解除钉扎后
// H2 全灭于 server responded with 400——标准库 CONNECT 带
// :scheme/:path，WARP 只认 plain CONNECT。安卓 H2 必须自写帧
// 发 plain 头；尝试计划必须多主机优先且总预算跑得完。
func TestV6184PlainConnectHeaders(t *testing.T) {
	hdrs := warpH2PlainHeaders()
	names := map[string]string{}
	for _, kv := range hdrs {
		names[kv[0]] = kv[1]
	}
	if names[":method"] != "CONNECT" || names[":authority"] != "cloudflareaccess.com:443" ||
		names["cf-connect-proto"] != "cf-connect-ip" {
		t.Fatalf("plain CONNECT 头不对: %v", hdrs)
	}
	for _, banned := range []string{":scheme", ":path", ":protocol"} {
		if _, ok := names[banned]; ok {
			t.Fatalf("plain CONNECT 不能带 %s（服务端回 400）", banned)
		}
	}
	android, err := os.ReadFile("guardian_usque_android.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(android), "dialWarpH2Plain") {
		t.Fatal("安卓连接路径未用 plain CONNECT H2")
	}
	home, err := os.ReadFile("guardian_home_android.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(home), "dialWarpH2Plain") {
		t.Fatal("安卓全测 H2 未用 plain CONNECT")
	}
}

func TestV6184AttemptPlan(t *testing.T) {
	var eps []masqueEndpoint
	hosts := []string{"2602:fc59:b0:64::a29f:c702", "47.236.6.10", "188.114.97.1",
		"188.114.98.1", "188.114.99.1", "188.114.96.1", "188.114.97.10", "188.114.98.10"}
	for _, h := range hosts {
		eps = append(eps, masqueEndpoint{h, 443, "优选"})
	}
	for _, h := range hosts[:4] {
		eps = append(eps, masqueEndpoint{h, 4443, "优选"})
	}
	plan := planWarpAttempts(eps, []string{"www.cloudflare.com", "one.one.one.one"}, "auto", "")
	if len(plan) == 0 || plan[0].H2 || plan[0].EP.Host != hosts[0] {
		t.Fatalf("首条应为候选第一台 H3: %+v", plan[0])
	}
	h3Hosts := map[string]bool{}
	var total time.Duration
	seenFragment, seenAltH2 := false, false
	for i, sp := range plan {
		total += sp.Timeout
		// v61.8.25：官方段插进计划前段（第 2 条），其余前段仍 H3 多主机
		if i < 8 && sp.EP.Label != officialSegLabel {
			if sp.H2 {
				t.Fatalf("前段非官方段应全 H3 多主机，第 %d 条是 H2", i)
			}
			h3Hosts[sp.EP.Host] = true
		}
		if sp.Fragment {
			seenFragment = true
		}
		if sp.H2 && sp.SNI == "www.cloudflare.com" {
			seenAltH2 = true
		}
	}
	if len(h3Hosts) < 6 {
		t.Fatalf("H3 应覆盖 6 台不同主机，实际 %d", len(h3Hosts))
	}
	if !seenFragment || !seenAltH2 {
		t.Fatal("计划应含换名 H2 与分片握手兜底")
	}
	if total > 90*time.Second {
		t.Fatalf("计划总超时 %v 超 90 秒预算（旧版分片轮不到）", total)
	}
}

func TestV6184CapsuleRoundTrip(t *testing.T) {
	pkt := []byte{0x45, 0, 0, 28, 1, 2, 3}
	buf := appendH2DatagramCapsule(nil, pkt)
	buf = appendH2DatagramCapsule(buf, []byte{0x60, 9})
	ct, payload, consumed, ok := parseH2Capsule(buf)
	if !ok || ct != 0 || !bytes.Equal(payload, pkt) {
		t.Fatalf("capsule 解析不对 ct=%d payload=%v ok=%v", ct, payload, ok)
	}
	ct, payload, _, ok = parseH2Capsule(buf[consumed:])
	if !ok || ct != 0 || !bytes.Equal(payload, []byte{0x60, 9}) {
		t.Fatal("第二条 capsule 解析不对")
	}
	if _, _, _, ok := parseH2Capsule(buf[:2]); ok {
		t.Fatal("截断 capsule 不应解析成功")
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
