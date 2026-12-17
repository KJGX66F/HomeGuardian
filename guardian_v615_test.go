package main

import (
	"fmt"
	"strings"
	"testing"
)

// v61.8.10 回归：订阅拉取失败、缓存 25 条 IPv6 时，proxy group
// 「前置测试」引用不存在节点「前置-01」。根因：flow 风格 / name
// 不在首行的订阅条目改名失败，组引用与 proxies 定义对不上；
// 缓存重复端点还会产生重名定义。修复后组引用必须全部有定义。
func TestV615FrontGroupRefsExist(t *testing.T) {
	if guardianVersion != "v61.8.10" {
		t.Fatalf("version=%s", guardianVersion)
	}
	// flow 风格 + name 不在首行 + 正常风格
	sub := "proxies:\n" +
		"  - {name: \"flow节点\", type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: x}\n" +
		"  - type: vless\n    name: \"后置名\"\n    server: 5.6.7.8\n    port: 443\n    uuid: 00000000-0000-0000-0000-000000000001\n" +
		"  - name: \"正常\"\n    type: trojan\n    server: 9.9.9.9\n    port: 443\n    password: x\n"
	alt := parseFrontProxies(sub, 20)
	if len(alt) != 3 {
		t.Fatalf("alt=%d %+v", len(alt), alt)
	}
	for _, f := range alt {
		if !strings.Contains(f.Block, "name: \""+f.Name+"\"") {
			t.Fatalf("改名未落入 Block %s:\n%s", f.Name, f.Block)
		}
	}
	// 缓存 25 条 IPv6（含重复）模拟 masque 条目
	var masque []frontProxy
	for i := 0; i < 25; i++ {
		host := fmt.Sprintf("2602:fc59:b0:64::a29f:c%03d", 600+i%20) // 5 条重复
		name := fmt.Sprintf("IPv6·H3 [%s]:443", host)
		masque = append(masque, frontProxy{Name: name, Kind: "masque",
			Block: fmt.Sprintf("  - name: %q\n    type: masque\n    server: %q\n    port: 443", name, host)})
	}
	// 名实不符条目（旧 bug 形态）必须被剔除
	alt = append(alt, frontProxy{Name: "前置-99", Kind: "alt",
		Block: "  - name: \"别的名\"\n    type: ss\n    server: 2.2.2.2\n    port: 443"})
	y := buildGuardianYAML(masque, alt, nil, "s")
	// 前置测试组每个成员都必须在 proxies 有定义
	groups := y[strings.Index(y, "proxy-groups:"):]
	proxies := y[:strings.Index(y, "proxy-groups:")]
	for _, want := range []string{"前置-01", "前置-02", "前置-03"} {
		if !strings.Contains(groups, "- \""+want+"\"") {
			t.Fatalf("组缺 %s\n%s", want, groups)
		}
		if !strings.Contains(proxies, "name: \""+want+"\"") {
			t.Fatalf("proxies 缺定义 %s\n%s", want, proxies)
		}
	}
	if strings.Contains(y, "前置-99") {
		t.Fatal("名实不符条目未剔除")
	}
	// 重名定义只剩一份
	if n := strings.Count(proxies, "c600]:443\""); n != 1 {
		t.Fatalf("重复端点定义 %d 份", n)
	}
}
