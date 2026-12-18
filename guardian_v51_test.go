package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestOrderHomeCandidatesV51TCPFirst(t *testing.T) {
	nodes := []Node{
		{IP: "1.1.1.1", Proto: "udp"}, {IP: "2.2.2.2", Proto: "tcp"},
		{IP: "3.3.3.3", Proto: "udp"}, {IP: "4.4.4.4", Proto: "tcp"},
	}
	out := orderHomeCandidatesV51(nodes, "")
	if out[0].Proto != "tcp" || out[1].Proto != "tcp" || out[2].Proto != "udp" || out[3].Proto != "udp" {
		t.Fatalf("TCP 应全部优先于 UDP: %+v", out)
	}
	out = orderHomeCandidatesV51(nodes, "3.3.3.3")
	if out[0].IP != "3.3.3.3" {
		t.Fatalf("手动指定应最前: %+v", out)
	}
}

func TestHomeGateVerdictV51Relaxed(t *testing.T) {
	if v := homeGateVerdictV51("60.1.2.3", "104.28.1.1", nil); v != "" {
		t.Fatalf("出口通应过门禁（DNS 不挡）: %s", v)
	}
	if v := homeGateVerdictV51("", "104.28.1.1", errors.New("timeout")); !strings.Contains(v, "出口实测失败") {
		t.Fatalf("trace 失败应拦: %s", v)
	}
	if v := homeGateVerdictV51("104.28.1.1", "104.28.1.1", nil); !strings.Contains(v, "WARP 出口") {
		t.Fatalf("出口仍 WARP 应拦: %s", v)
	}
	if homeTraceRetries != 2 {
		t.Fatalf("出口重试应为 2 次: %d", homeTraceRetries)
	}
}

func TestBugReportLogFirstV51(t *testing.T) {
	b, err := os.ReadFile("guardian_privacy.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	logIdx := strings.Index(s, "最近日志与节点失败原因（优先看这里，脱敏）")
	stateIdx := strings.Index(s, "--- 连接状态（端点列表已精简）---")
	if logIdx < 0 || stateIdx < 0 || logIdx > stateIdx {
		t.Fatal("BUG 报告应日志在前、连接状态在后")
	}
	if !strings.Contains(s, "trimEndpointRankForReport") {
		t.Fatal("BUG 报告端点列表应精简")
	}
}

func TestV51WiringAndVersion(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version = %s/%s, want v61", guardianVersion, guardianVersionLabel)
	}
	b, err := os.ReadFile("guardian_home_android.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"orderHomeCandidatesV51", "homeGateVerdictV51", "homeTraceRetries", "DNS 只记录不挡"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("guardian_home_android.go 缺 v51 接线 %s", want)
		}
	}
	m, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), `android:versionCode="61825"`) || !strings.Contains(string(m), "0.61.8.25-prototype") {
		t.Fatal("manifest 版本未升 v61")
	}
}
