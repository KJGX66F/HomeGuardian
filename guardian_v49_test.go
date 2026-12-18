package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestV49VersionAndManifest(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version = %s/%s, want v51", guardianVersion, guardianVersionLabel)
	}
	manifest, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `android:versionCode="61825"`) ||
		!strings.Contains(string(manifest), `android:versionName="0.61.8.25-prototype"`) {
		t.Fatal("manifest 版本未升 v61")
	}
	if homeMSSClamp != 1160 {
		t.Fatalf("homeMSSClamp = %d, want 1160（v50 回调）", homeMSSClamp)
	}
}

func TestV49ExpandAltPorts(t *testing.T) {
	eps := []masqueEndpoint{
		{Host: "1.2.3.4", Port: 443, Label: "优选"},
		{Host: "1.2.3.4", Port: 4443, Label: "优选"},
		{Host: "2602:fc59::1", Port: 443, Label: "IPv6"},
	}
	out := expandEndpointAltPorts(eps)
	// 1.2.3.4 补 8443/8095（4443 已有不重复），IPv6 补三端口
	if len(out) != 3+2+3 {
		t.Fatalf("expanded = %d, want 8: %v", len(out), out)
	}
	seen := map[string]bool{}
	for _, ep := range out {
		if seen[ep.addr()] {
			t.Fatalf("重复端点 %s", ep.addr())
		}
		seen[ep.addr()] = true
	}
	if !isAltEndpointPort(4443) || isAltEndpointPort(443) {
		t.Fatal("isAltEndpointPort 判定错")
	}
	// 扩端口在列表里只出 H3 行，不留未测
	rank := endpointRankFromPool(out, nil, "")
	for _, it := range rank {
		if strings.Contains(it.Name, ":4443") && strings.Contains(it.Name, "·H2 ") {
			t.Fatalf("扩端口不应有 H2 行：%s", it.Name)
		}
	}
}

func TestV49ThroughputPick(t *testing.T) {
	results := map[string]delayRes{
		"优选·H3 1.1.1.1:443":  {name: "a", delay: 700},
		"优选·H3 2.2.2.2:4443": {name: "b", delay: 750},
		"优选·H3 3.3.3.3:443":  {name: "c", delay: 900},
		"优选·H3 4.4.4.4:443":  {name: "d", delay: 1200},
		"优选·H2 1.1.1.1:443":  {name: "e", delay: 100},
		"优选·H3 5.5.5.5:443":  {name: "f", err: errors.New("timeout")},
	}
	top := topHandshakeEndpoints(results, 3)
	if len(top) != 3 || top[0] != "优选·H3 1.1.1.1:443" || top[1] != "优选·H3 2.2.2.2:4443" {
		t.Fatalf("top3 = %v", top)
	}
	// 延迟最低的被 QoS 限速，真下载选吞吐最高的
	picked, mbps := pickByThroughput([]endpointThroughput{
		{Name: top[0], Mbps: 3.2}, {Name: top[1], Mbps: 28.5}, {Name: top[2], Mbps: 12},
	})
	if picked != top[1] || mbps != 28.5 {
		t.Fatalf("picked = %s %.1f", picked, mbps)
	}
	if p, _ := pickByThroughput(nil); p != "" {
		t.Fatal("无吞吐数据应回退延迟选优")
	}
	if !strings.Contains(throughputSummary(nil, "", 0), "按握手延迟") {
		t.Fatal("回退文案缺失")
	}
}

func TestV49HomeOrderAndSlowSwitch(t *testing.T) {
	nodes := []Node{
		{IP: "1.1.1.1", Proto: "tcp"},
		{IP: "2.2.2.2", Proto: "udp"},
		{IP: "3.3.3.3", Proto: "tcp"},
		{IP: "4.4.4.4", Proto: "udp"},
	}
	out := orderHomeCandidates(nodes, "")
	if out[0].Proto != "udp" || out[1].Proto != "udp" || out[2].Proto != "tcp" {
		t.Fatalf("UDP 应优先：%v", out)
	}
	out = orderHomeCandidates(nodes, "3.3.3.3")
	if out[0].IP != "3.3.3.3" {
		t.Fatalf("手动指定应最前：%v", out)
	}
	if shouldSwitchSlowHome(0.5, true) || shouldSwitchSlowHome(0.5, false) ||
		shouldSwitchSlowHome(12, true) || shouldSwitchSlowHome(0, true) {
		t.Fatal("慢换判定错")
	}
}

func dnsResponseForTest(qname string, ttl uint32, ip net.IP) []byte {
	msg := buildDNSQuery(0x1234, qname)
	msg[2], msg[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(msg[6:8], 1)
	msg = append(msg, 0xc0, 0x0c, 0, 1, 0, 1)
	var ttlB [4]byte
	binary.BigEndian.PutUint32(ttlB[:], ttl)
	msg = append(msg, ttlB[:]...)
	msg = append(msg, 0, 4)
	msg = append(msg, ip.To4()...)
	return msg
}

func TestV49DNSCache(t *testing.T) {
	c := newDNSCache()
	now := time.Now()
	resp := dnsResponseForTest("www.youtube.com", 300, net.IPv4(142, 250, 1, 1))
	c.put(resp, now)
	q := buildDNSQuery(0x9999, "www.youtube.com")
	got, hit := c.get(q, now.Add(time.Minute))
	if !hit {
		t.Fatal("缓存应命中")
	}
	if binary.BigEndian.Uint16(got[0:2]) != 0x9999 {
		t.Fatal("响应事务 ID 应改成本次查询")
	}
	if ips := parseDNSAnswersA(got); len(ips) != 1 || ips[0].String() != "142.250.1.1" {
		t.Fatalf("A 记录解析错：%v", ips)
	}
	if _, hit := c.get(q, now.Add(10*time.Minute)); hit {
		t.Fatal("过期不应命中")
	}
	if _, hit := c.get(buildDNSQuery(1, "other.example"), now); hit {
		t.Fatal("未缓存域名不应命中")
	}
	hits, misses, _ := c.stats()
	if hits != 1 || misses != 2 {
		t.Fatalf("stats hits=%d misses=%d", hits, misses)
	}
	// 即将过期预取名单
	c.put(dnsResponseForTest("soon.example", 40, net.IPv4(1, 2, 3, 4)), now)
	found := false
	for _, n := range c.expiringSoon(now) {
		if n == "soon.example" {
			found = true
		}
	}
	if !found {
		t.Fatal("expiringSoon 应含 soon.example")
	}
}

func TestV49DNSReplyPacket(t *testing.T) {
	// 构造 TUN 出站 DNS 查询包：10.0.0.2:53000 -> 1.1.1.1:53
	query := buildDNSQuery(0x2222, "example.com")
	pkt := make([]byte, 20+8+len(query))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], net.IPv4(10, 0, 0, 2).To4())
	copy(pkt[16:20], net.IPv4(1, 1, 1, 1).To4())
	binary.BigEndian.PutUint16(pkt[20:22], 53000)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	copy(pkt[28:], query)

	payload, src, dst, ok := udpDNSPayload(pkt)
	if !ok || src != 53000 || dst != 53 || len(payload) != len(query) {
		t.Fatalf("udpDNSPayload = %v %d %d", ok, src, dst)
	}
	resp := dnsResponseForTest("example.com", 120, net.IPv4(93, 184, 1, 1))
	reply := buildDNSReplyPacket(pkt, resp)
	if reply == nil {
		t.Fatal("reply 为空")
	}
	if net.IP(reply[12:16]).String() != "1.1.1.1" || net.IP(reply[16:20]).String() != "10.0.0.2" {
		t.Fatal("reply 源/目的未交换")
	}
	if binary.BigEndian.Uint16(reply[20:22]) != 53 || binary.BigEndian.Uint16(reply[22:24]) != 53000 {
		t.Fatal("reply 端口未交换")
	}
	if inetChecksum(reply[:20]) != 0 {
		t.Fatal("reply IP 校验和错")
	}
}

func TestV49Wiring(t *testing.T) {
	files := map[string][]string{
		"guardian_v49_android.go":                               {"usqueQUICConfig", "measureEndpointThroughput", "measureHomeThroughput", "warpDialUDP", "dnsPrefetchLoop", "guardianDNSCache"},
		"guardian_home_android.go":                              {"expandEndpointAltPorts", "topHandshakeEndpoints", "pickByThroughput", "orderHomeCandidates", "shouldSwitchSlowHome", "warpDialUDP"},
		"guardian_usque_android.go":                             {"usqueQUICConfig", "dnsCacheLookup", "dnsCacheStore", "dnsPrefetchLoop"},
		"third_party/quic-go/internal/congestion/bbr_sender.go": {"NewBBRSender", "bbrProbeGains"},
		"third_party/quic-go/PATCHES.md":                        {"BBR", "MIT"},
		"android.mod":                                           {"replace github.com/quic-go/quic-go => ./third_party/quic-go"},
	}
	for f, wants := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, want := range wants {
			if !strings.Contains(string(b), want) {
				t.Fatalf("%s 缺接线 %s", f, want)
			}
		}
	}
}
