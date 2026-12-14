package main

import (
	"os"
	"strings"
	"testing"
)

// v42 真机 v41：永远卡 88% 真流量验证，IPv6·H3 探活 TCP 已匹配
// 出口选择拨 1.1.1.1 等但无完成下文，数据面挂起。
func TestV42AndroidSkipsProbe(t *testing.T) {
	if warpProbeBlocking(true) {
		t.Fatal("安卓不应阻塞探活")
	}
	if !warpProbeBlocking(false) {
		t.Fatal("桌面应保持探活")
	}
	src, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"warpProbeBlocking(isAndroid())",
		"v42安卓跳过探活直达接管",
		"正在请求 VPN 权限接管",
		"v42接管结果",
		"TUN后流量",
		"androidTryOrder(alive)",
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("guardian.go 缺 v42 逻辑: %s", want)
		}
	}
}

func TestV42AndroidTryOrderH2First(t *testing.T) {
	alive := []delayRes{
		{name: "IPv6·H3 [2602:fc59:11:64::a29f:c602]:443", delay: 100},
		{name: "优选·H3 1.2.3.4:443", delay: 200},
		{name: "投稿中继·H2 5.6.7.8:443", delay: 300},
		{name: "IPv6·H2 [2602:fc59:11:64::a29f:c603]:443", delay: 400},
	}
	out := androidTryOrder(alive)
	if endpointProto(out[0].name) != "h2" || endpointProto(out[1].name) != "h2" {
		t.Fatalf("H2 应优先: %v", out)
	}
	if !strings.Contains(out[3].name, "IPv6·H3") {
		t.Fatalf("IPv6·H3 应最后: %v", out)
	}
}

func TestV42Version(t *testing.T) {
	if guardianVersion == "" || guardianVersionLabel == "" {
		t.Fatal("版本标签为空")
	}
}
