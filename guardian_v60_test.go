package main

import (
	"os"
	"strings"
	"testing"
)

func TestV60ThroughputSteadyAndDelaySync(t *testing.T) {
	for file, wants := range map[string][]string{
		"guardian_v54.go":     {"len(tops) < 5", "800*time.Millisecond", "steadyBytes"},
		"guardian_refresh.go": {"guardian.syncWarpDelayLocked(r.delay)", "saveLastGood(picked, curDelay)"},
		"guardian_masque.go":  {"congestion-controller: bbr", "cwnd: 64", "mtu: 1280"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Fatalf("%s missing %s", file, w)
			}
		}
		if strings.Contains(string(b), "ip-stack") && file == "guardian_masque.go" {
			// 内层 ip-stack 只允许注释提及，配置块不得写
			if strings.Contains(string(b), "ip-stack:") {
				t.Fatal("double BBR ip-stack back")
			}
		}
	}
}
