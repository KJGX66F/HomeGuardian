package main

import (
	"encoding/base64"
	"testing"
)

func TestParseFreeSub(t *testing.T) {
	plain := "vless://uuid@1.2.3.4:443?security=reality#%F0%9F%87%B8%F0%9F%87%AC%20Singapore%2001\nss://abc@5.6.7.8:8388#Japan%2001\ngarbage line\n"
	nodes := parseFreeSub(base64.StdEncoding.EncodeToString([]byte(plain)), false, "test")
	if len(nodes) != 2 {
		t.Fatalf("want 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Protocol != "vless" || nodes[0].Server != "1.2.3.4:443" {
		t.Fatalf("bad first node: %+v", nodes[0])
	}
	if nodes[1].Name != "Japan 01" {
		t.Fatalf("bad name: %q", nodes[1].Name)
	}
	// 明文也兼容
	if got := parseFreeSub(plain, true, "test"); len(got) != 2 || !got[0].Suspect {
		t.Fatalf("plain parse failed: %+v", got)
	}
}
