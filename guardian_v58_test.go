package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestV58Final(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	b, _ := os.ReadFile("guardian_masque.go")
	for _, want := range []string{"congestion-controller: bbr", "cwnd: 64", "bbr-profile: standard", "mtu: 1280"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("masque missing %q", want)
		}
	}
	if strings.Contains(string(b), "ip-stack:") {
		t.Fatal("inner ip-stack must stay default cubic")
	}
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `versionCode="61810"`) || !strings.Contains(string(m), "0.61.8.10") {
		t.Fatal("android version not 58")
	}
	// DNS UDP 端口被占时自愈换端口，YAML 用新端口
	conn, err := net.ListenPacket("udp", "127.0.0.1:1053")
	if err != nil {
		t.Skipf("1053 already occupied: %v", err)
	}
	defer conn.Close()
	defer setGuardianPorts(guardianDefaultMixedPort, guardianDefaultCtrlPort, guardianDefaultDNSPort)
	note := ensureGuardianPorts()
	if guardianDNSPort() == guardianDefaultDNSPort || !udpPortFree(guardianDNSPort()) {
		t.Fatalf("dns port not healed: %d note=%s", guardianDNSPort(), note)
	}
	if note == "" {
		t.Fatal("port heal must produce panel note")
	}
	y := buildGuardianYAML(nil, nil, nil, "s")
	if !strings.Contains(y, "listen: 127.0.0.1:"+strconv.Itoa(guardianDNSPort())) {
		t.Fatalf("yaml dns listen not healed port:\n%s", y)
	}
}
