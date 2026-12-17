package main

import (
	"os"
	"strings"
	"testing"
)

// v44 安卓 usque 引擎：连接层换进进程核心，电脑版不动，住宅二期标注。
func TestV44UsqueAndroidWiring(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("版本未升 v46: %s %s", guardianVersion, guardianVersionLabel)
	}
	eng, err := os.ReadFile("guardian_usque_android.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Diniboy1123/usque/api", "ConnectTunnel", "vpnRequestFd",
		"filterOfficialEndpoints", "stopUsqueEngine", "WritePacketBuffer",
		"ReadPacketZeroCopy",
	} {
		if !strings.Contains(string(eng), want) {
			t.Fatalf("usque 引擎缺 %q", want)
		}
	}
	// 安卓引擎不得再起 Mihomo 外部进程/混合端口探活
	for _, banned := range []string{"startKernelLocked", "delayTest", "mixedPort()"} {
		if strings.Contains(string(eng), banned) {
			t.Fatalf("usque 引擎不应含 %q", banned)
		}
	}
	main, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"androidWarpStart()", "androidHomeStart", `"warpV4"`, `"warpV6"`,
	} {
		if !strings.Contains(string(main), want) {
			t.Fatalf("guardian.go 缺 v44 接线 %q", want)
		}
	}
	op, err := os.ReadFile("guardian_op.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(op), "stopUsqueEngine()") {
		t.Fatal("forceStopAll 未停 usque 引擎，断开/退出不完整")
	}
	java, err := os.ReadFile("android-app/src/com/kjgx/homeguardian/GuardianVpnService.java")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"warpV4"`, `"1.1.1.1"`, "addDisallowedApplication"} {
		if !strings.Contains(string(java), want) {
			t.Fatalf("VpnService 缺 v44 元素 %q", want)
		}
	}
	manifest, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `android:versionCode="61810"`) ||
		!strings.Contains(string(manifest), `android:versionName="0.61.8.10-prototype"`) {
		t.Fatal("AndroidManifest 版本未升 53/0.47.0")
	}
	if _, err := os.Stat("THIRD_PARTY_NOTICES.md"); err != nil {
		t.Fatal("缺第三方署名 THIRD_PARTY_NOTICES.md")
	}
	if _, err := os.Stat("android.mod"); err != nil {
		t.Fatal("缺 android.mod（安卓依赖隔离，电脑版 go.mod 不动）")
	}
}
