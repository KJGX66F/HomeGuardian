package main

import (
	"fmt"
	"strings"
	"testing"
)

// v61.8.25 链式加速订阅取样：300 条前 20 保底，抽样不得含保底、
// 覆盖后段、条数=40；信息节点跳过；小订阅全取。
func TestV61815FrontSamplingSkipsFallback(t *testing.T) {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&b, "  - name: 内置·保底-%02d\n    type: vless\n    server: 104.16.0.%d\n    port: 443\n", i, i)
	}
	regions := []string{"香港", "日本", "美国", "新加坡", "台湾"}
	for i := 0; i < 280; i++ {
		fmt.Fprintf(&b, "  - name: %s-%02d\n    type: vless\n    server: 203.0.%d.%d\n    port: 443\n",
			regions[i%len(regions)], i, i/250, i%250+1)
	}
	out, total := parseFrontProxiesWithTotal(b.String(), 40)
	if total != 280 {
		t.Fatalf("合格总数应为 280（保底已跳过），得 %d", total)
	}
	if len(out) != 40 {
		t.Fatalf("抽样应为 40 条，得 %d", len(out))
	}
	for _, f := range out {
		if strings.Contains(f.Block, "保底") || strings.Contains(f.Block, "104.16.") {
			t.Fatalf("抽样混入保底节点: %s", f.Block)
		}
	}
	// 覆盖后段：最后一条抽样应来自表尾附近（server 第 3 段 >=1 或末区节点）
	joined := ""
	for _, f := range out {
		joined += f.Block + "\n"
	}
	if !strings.Contains(joined, "203.0.1.") {
		t.Fatal("抽样未覆盖后段节点")
	}
	if out[0].Name != "前置-01" || out[39].Name != "前置-40" {
		t.Fatalf("改名序号不对: %s %s", out[0].Name, out[39].Name)
	}
}

func TestV61815FrontSamplingSmallAndInfo(t *testing.T) {
	yaml := "proxies:\n" +
		"  - name: 剩余流量 100GB\n    type: ss\n    server: 1.1.1.1\n    port: 443\n" +
		"  - name: 到期时间 2027-01-01\n    type: ss\n    server: 1.1.1.2\n    port: 443\n" +
		"  - name: 官网 example.com\n    type: trojan\n    server: 1.1.1.3\n    port: 443\n" +
		"  - name: 香港-01\n    type: vless\n    server: 203.0.0.1\n    port: 443\n" +
		"  - name: 日本-01\n    type: vmess\n    server: 203.0.0.2\n    port: 443\n"
	out, total := parseFrontProxiesWithTotal(yaml, 40)
	if total != 2 || len(out) != 2 {
		t.Fatalf("小订阅应全取 2 条（信息节点跳过），total=%d len=%d", total, len(out))
	}
}
