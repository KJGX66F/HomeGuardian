package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

func TestV47Version(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("version = %s/%s, want v51", guardianVersion, guardianVersionLabel)
	}
	manifest, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `android:versionCode="61810"`) ||
		!strings.Contains(string(manifest), `android:versionName="0.61.8.10-prototype"`) {
		t.Fatal("manifest 版本不是 59 / 0.61.8.10-prototype")
	}
}

// 造一个 TCP SYN 包验证 NAT 改写后校验和自洽（校验和重算为 0）。
func buildTCPPacket(src, dst net.IP) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	pkt[32] = 5 << 4
	pkt[33] = 0x02
	// 先用改写函数把校验和算对（改成自身地址）
	rewriteIPv4Addr(pkt, true, src)
	return pkt
}

func TestV47NATRewriteChecksums(t *testing.T) {
	acct := net.ParseIP("172.16.0.2")
	home := net.ParseIP("10.211.1.5")
	dst := net.ParseIP("1.1.1.1")
	pkt := buildTCPPacket(acct, dst)
	if inetChecksum(pkt[:20]) != 0 {
		t.Fatal("初始 IP 头校验和不自洽")
	}
	if !rewriteIPv4Addr(pkt, true, home) {
		t.Fatal("源地址改写失败")
	}
	if !net.IP(pkt[12:16]).Equal(home) {
		t.Fatalf("源地址 = %v, want %v", net.IP(pkt[12:16]), home)
	}
	if inetChecksum(pkt[:20]) != 0 {
		t.Fatal("改写后 IP 头校验和不自洽")
	}
	// TCP 校验和自洽：伪头+段重算为 0
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	if inetChecksum(append(pseudo, pkt[20:]...)) != 0 {
		t.Fatal("改写后 TCP 校验和不自洽")
	}
	// 回包方向：目的地址 NAT 回账户
	if !rewriteIPv4Addr(pkt, false, acct) || !net.IP(pkt[16:20]).Equal(acct) {
		t.Fatal("目的地址改写失败")
	}
	if inetChecksum(pkt[:20]) != 0 {
		t.Fatal("回包 IP 头校验和不自洽")
	}
	if rewriteIPv4Addr([]byte{0x60}, true, home) {
		t.Fatal("非法包不应改写成功")
	}
}

func TestV47ClassifyHomeDialError(t *testing.T) {
	cases := map[string]string{
		"dial tcp: i/o timeout":       "超时",
		"connection refused":          "拒绝连接",
		"AUTH_FAILED":                 "拒绝登录",
		"openvpn: TLS handshake: EOF": "TLS 握手失败",
		"server selected cipher XXX":  "加密算法",
		"已取消（用户断开/退出）":                "已取消",
	}
	for in, want := range cases {
		if got := classifyHomeDialError(errors.New(in)); !strings.Contains(got, want) {
			t.Fatalf("classify(%q) = %q, want 含 %q", in, got, want)
		}
	}
}

func TestV47EndpointTestSummary(t *testing.T) {
	if s := endpointTestSummary(50, 0, "", 0, "x"); !strings.Contains(s, "全部握手失败") {
		t.Fatal(s)
	}
	if s := endpointTestSummary(50, 30, "a", 100, "a"); !strings.Contains(s, "仍是最快") {
		t.Fatal(s)
	}
	if s := endpointTestSummary(50, 30, "b", 100, "a"); !strings.Contains(s, "用这个") {
		t.Fatal(s)
	}
}

// 接线检查：安卓 homeStart 走住宅链、刷新走全测、forceStopAll 先拆住宅。
func TestV47Wiring(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if g := read("guardian.go"); !strings.Contains(g, "return androidHomeStart(cc, pinned, prefIP)") ||
		!strings.Contains(g, "stopAndroidHome()") {
		t.Fatal("guardian.go 安卓住宅接线缺失")
	}
	if r := read("guardian_refresh.go"); !strings.Contains(r, "androidEndpointFullTest()") {
		t.Fatal("刷新未接端点全测")
	}
	if o := read("guardian_op.go"); !strings.Contains(o, "stopAndroidHome()") {
		t.Fatal("forceStopAll 未先拆住宅链")
	}
	if h := read("guardian_home_android.go"); !strings.Contains(h, "StartRaw") ||
		!strings.Contains(h, "warpDial") || !strings.Contains(h, "handshakeEndpoint") {
		t.Fatal("安卓住宅链/全测实现缺失")
	}
	if n := read("THIRD_PARTY_NOTICES.md"); !strings.Contains(n, "govpn") || !strings.Contains(n, "MIT") {
		t.Fatal("govpn 署名缺失")
	}
	if _, err := os.Stat("third_party/govpn/LICENSE"); err != nil {
		t.Fatal("govpn LICENSE 缺失")
	}
	if _, err := os.Stat("third_party/govpn/PATCHES.md"); err != nil {
		t.Fatal("govpn PATCHES.md 缺失")
	}
	if m := read("android.mod"); !strings.Contains(m, "replace github.com/bclswl0827/govpn => ./third_party/govpn") {
		t.Fatal("android.mod govpn replace 缺失")
	}
}
