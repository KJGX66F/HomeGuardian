package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestOrderHomeCandidatesV50(t *testing.T) {
	nodes := []Node{
		{IP: "1.1.1.1", Proto: "udp"}, {IP: "2.2.2.2", Proto: "udp"},
		{IP: "3.3.3.3", Proto: "udp"}, {IP: "4.4.4.4", Proto: "udp"},
		{IP: "5.5.5.5", Proto: "tcp"}, {IP: "6.6.6.6", Proto: "tcp"},
	}
	out := orderHomeCandidatesV50(nodes, "")
	if out[0].Proto != "udp" || out[1].Proto != "tcp" || out[2].Proto != "udp" || out[3].Proto != "tcp" {
		t.Fatalf("UDP/TCP 应交替保 TCP 兜底名额: %+v", out)
	}
	out = orderHomeCandidatesV50(nodes, "6.6.6.6")
	if out[0].IP != "6.6.6.6" {
		t.Fatalf("手动指定应最前: %+v", out)
	}
}

func TestHomeGateVerdict(t *testing.T) {
	if v := homeGateVerdict("60.1.2.3", "104.28.1.1", nil, nil); v != "" {
		t.Fatalf("真通应过门禁: %s", v)
	}
	if v := homeGateVerdict("", "104.28.1.1", errors.New("timeout"), nil); !strings.Contains(v, "出口实测失败") {
		t.Fatalf("trace 失败应拦: %s", v)
	}
	if v := homeGateVerdict("104.28.1.1", "104.28.1.1", nil, nil); !strings.Contains(v, "WARP 出口") {
		t.Fatalf("出口仍 WARP 应拦: %s", v)
	}
	if v := homeGateVerdict("60.1.2.3", "104.28.1.1", nil, errors.New("dns timeout")); !strings.Contains(v, "DNS") {
		t.Fatalf("DNS 不通应拦: %s", v)
	}
}

func TestV50WiringAndVersion(t *testing.T) {
	if guardianVersion != "v61.8.10" {
		t.Fatalf("guardianVersion = %s, want v51", guardianVersion)
	}
	b, err := os.ReadFile("guardian_home_android.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dnsViaHome", "guardian.exitIP = exitIP", "未过真通门禁"} { // v51 门禁/排序已升级，见 guardian_v51_test.go
		if !strings.Contains(string(b), want) {
			t.Fatalf("guardian_home_android.go 缺 v50 接线 %s", want)
		}
	}
	m, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), `android:versionCode="61810"`) || !strings.Contains(string(m), "0.61.8.10-prototype") {
		t.Fatal("manifest 版本未升 v61")
	}
}
