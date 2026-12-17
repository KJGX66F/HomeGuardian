package main

import (
	"os"
	"strings"
	"testing"
)

// v61.8.10 回归（2026-12-17 真机 BUG 报告）：H2/换 SNI/分片尝试全灭于
// x509 公钥钉扎 mismatch——服务端在这些路径出示的不是账户钉的 MASQUE
// 公钥。兜底尝试必须解除钉扎，主力默认名 H3 保持钉扎。
func TestV6184FallbackUnpins(t *testing.T) {
	masque, err := os.ReadFile("guardian_masque.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(masque), "if h2 || sni != defaultWarpSNI") ||
		!strings.Contains(string(masque), "skip-cert-verify: true") {
		t.Fatal("Windows H2/换SNI 条目未解除钉扎")
	}
	android, err := os.ReadFile("guardian_usque_android.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(android), "c.VerifyPeerCertificate = nil") {
		t.Fatal("安卓兜底尝试未解除钉扎")
	}
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("version=%s", guardianVersion)
	}
	m, err := os.ReadFile("android-app/AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), `android:versionCode="61810"`) ||
		!strings.Contains(string(m), `android:versionName="0.61.8.10-prototype"`) {
		t.Fatal("android 版本未同步 v61.8.10 / 6185")
	}
}
