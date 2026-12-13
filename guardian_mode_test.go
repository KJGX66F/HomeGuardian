package main

import (
	"strings"
	"testing"
)

func TestNormalizeTakeoverMode(t *testing.T) {
	cases := map[string]string{
		"tun": takeoverTUN, " TUN ": takeoverTUN,
		"port": takeoverPort, "sysproxy": takeoverSysProxy,
		"": takeoverSysProxy, "乱写的": takeoverSysProxy,
	}
	for in, want := range cases {
		if got := normalizeTakeoverMode(in); got != want {
			t.Errorf("normalizeTakeoverMode(%q)=%q want %q", in, got, want)
		}
	}
}

func TestGuardianYAMLTunBlock(t *testing.T) {
	y := buildGuardianYAML(nil, nil, nil, "s")
	for _, want := range []string{
		"tun:", "enable: false", "stack: mixed", "auto-route: true",
		"auto-detect-interface: true", "dns-hijack: [any:53]", "strict-route: false", "mtu: 1280",
		"IP-CIDR,127.0.0.0/8,DIRECT", "IP-CIDR,192.168.0.0/16,DIRECT",
		"MATCH,出口选择",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("YAML 缺 %q\n%s", want, y)
		}
	}
	// TUN 默认必须关：链路没通时不能先劫全机流量
	if strings.Contains(y, "tun:\n  enable: true") {
		t.Fatal("TUN 默认不应开启")
	}
}

func TestTakeoverModePersistAndSwitchIdle(t *testing.T) {
	defer setTakeoverMode(takeoverSysProxy)
	note, err := switchTakeoverMode("tun")
	if err != nil {
		t.Fatal(err)
	}
	if currentTakeoverMode() != takeoverTUN || loadTakeoverMode() != takeoverTUN {
		t.Fatalf("模式未持久化: %s / %s", currentTakeoverMode(), loadTakeoverMode())
	}
	if !strings.Contains(note, "虚拟网卡") {
		t.Fatalf("切换说明应提虚拟网卡: %s", note)
	}
	if _, err := switchTakeoverMode("port"); err != nil {
		t.Fatal(err)
	}
	if currentTakeoverMode() != takeoverPort {
		t.Fatal("切到仅端口失败")
	}
	note = recoverNetwork()
	if !strings.Contains(note, "已恢复网络") {
		t.Fatalf("恢复网络说明不对: %s", note)
	}
}
