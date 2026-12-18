package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
)

// v45 真流量修复 + 端点列表 + 日志 + 住宅卡点说明。
func TestV45RealTrafficAndList(t *testing.T) {
	if guardianVersion != "v61.8.25" {
		t.Fatalf("版本未升 v46: %s", guardianVersion)
	}
	// UDP443 丢弃、UDP53 保留、TCP443 保留
	udp443 := makeIPv4Packet(17, 12345, 443)
	if !shouldDropQUIC(udp443) {
		t.Fatal("UDP443 应丢弃逼回退 TCP")
	}
	if shouldDropQUIC(makeIPv4Packet(17, 12345, 53)) {
		t.Fatal("UDP53 DNS 不应丢弃")
	}
	if shouldDropQUIC(makeIPv4Packet(6, 12345, 443)) {
		t.Fatal("TCP443 不应丢弃")
	}
	// MSS 钳制
	syn := makeSYNPacket(1460)
	if !clampTCPMSS(syn) {
		t.Fatal("SYN MSS 1460 应钳制")
	}
	if got := int(syn[20+20+2])<<8 | int(syn[20+20+3]); got != tcpMSSClamp {
		t.Fatalf("MSS=%d want %d", got, tcpMSSClamp)
	}
	// 地址去前缀
	if stripAddrPrefix("172.16.0.2/32") != "172.16.0.2" {
		t.Fatal("stripAddrPrefix 失败")
	}
	// 端点列表：来源/协议/延迟/推荐/当前
	eps := []masqueEndpoint{
		{Host: "1.2.3.4", Port: 443, Label: "优选"},
		{Host: "2602:fc59::1", Port: 443, Label: "IPv6"},
	}
	results := map[string]delayRes{
		"IPv6·H3 [2602:fc59::1]:443": {name: "IPv6·H3 [2602:fc59::1]:443", delay: 973},
		"优选·H3 1.2.3.4:443":          {name: "优选·H3 1.2.3.4:443", err: fmt.Errorf("timeout")},
	}
	rank := endpointRankFromPool(eps, results, "IPv6·H3 [2602:fc59::1]:443")
	if len(rank) != 4 {
		t.Fatalf("端点列表应 4 行，got %d", len(rank))
	}
	if !rank[0].Current || !rank[0].Recommended || rank[0].Delay != 973 {
		t.Fatalf("当前端点应排第一且推荐带延迟: %+v", rank[0])
	}
	// 日志内存环有内容
	kernelLogMem.Clear()
	engineLogf("测试日志 %d", 45)
	if !strings.Contains(kernelLogMem.String(), "测试日志 45") {
		t.Fatal("engineLogf 未写内存日志环")
	}
	kernelLogMem.Clear()
	// 住宅卡点说明不假装
	if !strings.Contains(androidHomeChainNote, "OpenVPN") {
		t.Fatal("住宅卡点说明缺 OpenVPN 核心说明")
	}
	// Java：无 IPv6 路由、DNS 经隧道
	java, err := os.ReadFile("android-app/src/com/kjgx/homeguardian/GuardianVpnService.java")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(java), `addRoute("::", 0)`) {
		t.Fatal("v45 TUN 不应再加 IPv6 默认路由（黑洞）")
	}
	for _, want := range []string{`"1.1.1.1"`, `"1.0.0.1"`, "setBlocking(true)"} {
		if !strings.Contains(string(java), want) {
			t.Fatalf("VpnService 缺 %q", want)
		}
	}
	// 引擎接线：丢 QUIC、钳 MSS、端点列表、出口实测
	eng, err := os.ReadFile("guardian_usque_android.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"shouldDropQUIC", "clampTCPMSS", "publishEndpointRank", "measureExitIPViaTunnel", "engineLogf"} {
		if !strings.Contains(string(eng), want) {
			t.Fatalf("引擎缺 v45 接线 %q", want)
		}
	}
	manifest, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `android:versionCode="61825"`) {
		t.Fatal("Manifest 版本未升 53")
	}
}

func makeIPv4Packet(proto byte, srcPort, dstPort int) []byte {
	pkt := make([]byte, 20+8)
	pkt[0] = 0x45
	pkt[9] = proto
	binary.BigEndian.PutUint16(pkt[20:], uint16(srcPort))
	binary.BigEndian.PutUint16(pkt[22:], uint16(dstPort))
	return pkt
}

func makeSYNPacket(mss int) []byte {
	pkt := make([]byte, 20+24)
	pkt[0] = 0x45
	pkt[9] = 6
	copy(pkt[12:16], []byte{172, 16, 0, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:], 12345)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = 6 << 4 // 头长 24
	tcp[13] = 0x02   // SYN
	tcp[20] = 2      // MSS 选项
	tcp[21] = 4
	binary.BigEndian.PutUint16(tcp[22:], uint16(mss))
	return pkt
}
