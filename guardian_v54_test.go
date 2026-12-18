package main

import (
	"os"
	"strings"
	"testing"
)

// v54 真下载选点保留（单端点切换）；聚合已于 v56 关闭。
func TestV54ThroughputPickKept(t *testing.T) {
	if guardianVersion != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
	b, _ := os.ReadFile("guardian_masque.go")
	if !strings.Contains(string(b), "expandEndpointAltPorts") {
		t.Fatal("alt ports not wired")
	}
	b, _ = os.ReadFile("guardian_refresh.go")
	if !strings.Contains(string(b), "desktopThroughputPick") {
		t.Fatal("throughput pick not wired in refresh")
	}
	b, _ = os.ReadFile("guardian_route.go")
	if !strings.Contains(string(b), "speed.cloudflare.com") {
		t.Fatal("speed domain rule missing")
	}
}
