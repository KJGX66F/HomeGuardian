package main

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

const sampleFrontYAML = `mixed-port: 7890
proxies:
  - name: "占位"
    type: ss
    server: 0.0.0.0
    port: 1
    cipher: aes-256-gcm
    password: '123456'
  - name: "日本 01"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    network: ws
    tls: true
    ws-opts:
      path: /ws
      headers:
        Host: example.com
  - name: "微软伪装"
    type: anytls
    server: 5.6.7.8
    port: 443
    password: x
    sni: docs.microsoft.com
  - name: "hy2"
    type: hysteria2
    server: 9.9.9.9
    port: 443
    password: x
proxy-groups:
  - name: "auto"
    type: url-test
`

func TestParseFrontProxies(t *testing.T) {
	pool := parseFrontProxies(sampleFrontYAML, 30)
	if len(pool) != 1 {
		t.Fatalf("应只保留 1 条 TCP 前置，实际 %d: %+v", len(pool), pool)
	}
	if pool[0].Name != "前置-01" {
		t.Fatalf("改名失败: %s", pool[0].Name)
	}
	if !strings.Contains(pool[0].Block, "ws-opts") || !strings.Contains(pool[0].Block, "Host: example.com") {
		t.Fatalf("嵌套字段丢失:\n%s", pool[0].Block)
	}
	if strings.Contains(pool[0].Block, "microsoft") {
		t.Fatalf("不应包含 microsoft 节点")
	}
}

func TestBuildGuardianYAML(t *testing.T) {
	front := parseFrontProxies(sampleFrontYAML, 30)
	home := []homeEntry{{Name: "JP家宽-01 1.1.1.1", IP: "1.1.1.1", Country: "JP",
		Block: "  - name: \"JP家宽-01 1.1.1.1\"\n    type: openvpn\n    dialer-proxy: \"前置自动\""}}
	y := buildGuardianYAML(front, nil, home, "secret123")
	for _, want := range []string{"mixed-port: 17890", "external-controller: 127.0.0.1:19090",
		"前置自动", "家宽守护", "WARP连接", "出口选择", "MATCH,出口选择", "dialer-proxy"} {
		if !strings.Contains(y, want) {
			t.Fatalf("YAML 缺 %q\n%s", want, y)
		}
	}
}

func TestExtractOVPNBlock(t *testing.T) {
	cfg := "client\n<ca>\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n</ca>\n<key>\nK\n</key>\n"
	if got := extractOVPNBlock(cfg, "ca"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Fatalf("ca 提取失败: %q", got)
	}
	if got := extractOVPNBlock(cfg, "cert"); got != "" {
		t.Fatalf("不存在的块应为空: %q", got)
	}
}

func TestClassifyDialError(t *testing.T) {
	cases := map[string]string{
		"connect-ip: failed to create client connection: tls: first record does not look like a TLS handshake": "被干扰",
		"context deadline exceeded": "超时",
		"connection refused":        "拒绝",
		"":                          "无错误原文",
	}
	for raw, want := range cases {
		if got := classifyDialError(raw); !strings.Contains(got, want) {
			t.Errorf("classifyDialError(%q)=%q, want contains %q", raw, got, want)
		}
	}
}

func TestParseEndpointLineV17(t *testing.T) {
	ep, ok := parseEndpointLine("162.159.198.2:500@官方优选 | 162.159.198.2 | 500")
	if !ok || ep.Host != "162.159.198.2" || ep.Port != 500 {
		t.Fatalf("v4 解析失败: %+v %v", ep, ok)
	}
	ep, ok = parseEndpointLine("[2602:fc59:b0:64::a29f:c602]:443@美国")
	if !ok || ep.addr() != "[2602:fc59:b0:64::a29f:c602]:443" {
		t.Fatalf("v6 解析失败: %+v %v", ep, ok)
	}
	if _, ok := parseEndpointLine("乱写的"); ok {
		t.Fatal("坏行不应解析成功")
	}
}

func TestEndpointSourcesAccountType(t *testing.T) {
	warp := endpointSources(endpointSetting{AccountType: "warp", Links: defaultEndpointLinks()})
	for _, src := range warp {
		if strings.Contains(src.URL, "zt-") {
			t.Fatalf("个人 WARP 不应混入 ZT 端点: %s", src.URL)
		}
	}
	zt := endpointSources(endpointSetting{AccountType: "zt", Links: defaultEndpointLinks()})
	if len(zt) == 0 || !strings.Contains(zt[0].URL, "zt-ipv4") {
		t.Fatalf("ZT 账号应使用 zt 链接: %+v", zt)
	}
	if len(builtinEndpoints("warp")) == 0 || len(builtinEndpoints("zt")) == 0 {
		t.Fatal("内置快照不应为空")
	}
}

func TestEnsureGuardianPortsChangesWhenOccupied(t *testing.T) {
	// 占住默认混合端口，模拟旧版孤儿内核
	ln, err := net.Listen("tcp", "127.0.0.1:17890")
	if err != nil {
		t.Skipf("默认端口已被占用，跳过: %v", err)
	}
	defer ln.Close()
	defer setGuardianPorts(guardianDefaultMixedPort, guardianDefaultCtrlPort, guardianDefaultDNSPort)
	note := ensureGuardianPorts()
	if mixedPort() == guardianDefaultMixedPort {
		t.Fatalf("端口被占时应换端口，仍是 %d", mixedPort())
	}
	if !portFree(mixedPort()) || !portFree(ctrlPort()) {
		t.Fatalf("换到的端口应可用: %d/%d", mixedPort(), ctrlPort())
	}
	if !strings.Contains(note, "已换到新端口") {
		t.Fatalf("应有人话说明，实际: %s", note)
	}
	// YAML 应使用新端口
	y := buildGuardianYAML(nil, nil, nil, "s")
	if !strings.Contains(y, "mixed-port: "+strconv.Itoa(mixedPort())) {
		t.Fatalf("YAML 未使用新端口:\n%s", y)
	}
}

func TestProgressClamp(t *testing.T) {
	setWarpProgress(150, "x")
	setHomeProgress(-5, "y")
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.warpPct != 100 {
		t.Fatalf("warpPct 应钳制到 100，实际 %d", guardian.warpPct)
	}
	if guardian.homePct < 0 || guardian.homePct > 100 {
		t.Fatalf("homePct 越界: %d", guardian.homePct)
	}
	guardian.warpPct, guardian.homePct = 0, 0
}
