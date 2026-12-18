package main

import (
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
)

func TestV48Version(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version = %s/%s, want v51", guardianVersion, guardianVersionLabel)
	}
}

// synAckPacket 构造带 MSS 选项的 IPv4 TCP SYN-ACK 包。
func synAckPacket(mss int) []byte {
	pkt := make([]byte, 20+24)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], net.ParseIP("93.184.216.34").To4())
	copy(pkt[16:20], net.ParseIP("172.16.0.2").To4())
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 443)
	binary.BigEndian.PutUint16(tcp[2:4], 50000)
	tcp[12] = 6 << 4
	tcp[13] = 0x12 // SYN+ACK
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:24], uint16(mss))
	return pkt
}

func TestV48HomeMSSClampBothWays(t *testing.T) {
	pkt := synAckPacket(1460)
	if !clampTCPMSSValue(pkt, homeMSSClamp) {
		t.Fatal("SYN-ACK MSS 未钳制，回程大包会超双层隧道 MTU")
	}
	if got := int(binary.BigEndian.Uint16(pkt[42:44])); got != homeMSSClamp {
		t.Fatalf("MSS = %d, want %d", got, homeMSSClamp)
	}
	if clampTCPMSSValue(synAckPacket(900), homeMSSClamp) {
		t.Fatal("已小于上限的 MSS 不应改动")
	}
}

func TestV48NATChecksumIgnoresPadding(t *testing.T) {
	pkt := synAckPacket(1460)
	padded := append(append([]byte{}, pkt...), 0xde, 0xad, 0xbe, 0xef)
	if !rewriteIPv4Addr(padded, false, net.ParseIP("172.16.0.99")) {
		t.Fatal("NAT 改写失败")
	}
	// 按总长度校验 TCP 校验和自洽（伪头+段求和为 0xffff）
	seg := padded[20:44]
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], padded[12:16])
	copy(pseudo[4:8], padded[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
	if sum := inetChecksum(append(pseudo, seg...)); sum != 0 {
		t.Fatalf("TCP 校验和不自洽 sum=%04x，包尾填充被算进去了", sum)
	}
}

func TestV48AutoSwitchDecisions(t *testing.T) {
	if !shouldAutoSwitchEndpoint("b", "a", 742, 1690) {
		t.Fatal("明显更快应自动切换")
	}
	if !shouldAutoSwitchEndpoint("b", "a", 702, 824) {
		t.Fatal("v58 测完切最快：702 vs 824 应自动切换")
	}
	if shouldAutoSwitchEndpoint("a", "a", 100, 100) {
		t.Fatal("当前最快不应切换")
	}
	if s := endpointAutoSummary(50, 22, "b", 742, "a", 1690, true); !strings.Contains(s, "自动切换") {
		t.Fatalf("已连接总结应说自动切换：%s", s)
	}
	if s := endpointAutoSummary(50, 22, "b", 742, "", 0, false); !strings.Contains(s, "已自动选最快") {
		t.Fatalf("未连接总结应说已自动选最快：%s", s)
	}
	if !shouldAutoSwitchHome("1.1.1.1", "2.2.2.2", 6, 50) {
		t.Fatal("家宽明显更快应自动切换")
	}
	if shouldAutoSwitchHome("1.1.1.1", "2.2.2.2", 40, 50) {
		t.Fatal("家宽差距不大不应切换")
	}
}

func TestV48Wiring(t *testing.T) {
	home, _ := os.ReadFile("guardian_home_android.go")
	for _, want := range []string{"autoSwitchEndpoint", "endpointAutoSummary", "homeMSSClamp", "downPkts"} {
		if !strings.Contains(string(home), want) {
			t.Fatalf("guardian_home_android.go 缺 %s", want)
		}
	}
	refresh, _ := os.ReadFile("guardian_refresh.go")
	if !strings.Contains(string(refresh), "shouldAutoSwitchHome") {
		t.Fatal("家宽刷新未接自动切换")
	}
	manifest, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(manifest), `android:versionCode="61825"`) ||
		!strings.Contains(string(manifest), "0.61.8.25-prototype") {
		t.Fatal("manifest 版本未升 v61")
	}
}
