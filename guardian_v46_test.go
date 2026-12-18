package main

import (
	"os"
	"strings"
	"testing"
)

// v46 四修：延迟合并、报告复制导出、国内应用直连、住宅审计标注。
func TestV46(t *testing.T) {
	if guardianVersion != "v61.8.25" {
		t.Fatalf("版本未升 v46: %s", guardianVersion)
	}
	// 1 刷新合并旧已测，不冲成未测；新结果优先
	old := []endpointRankItem{{Name: "A", OK: true, Delay: 988}, {Name: "B", OK: true, Delay: 500}}
	merged := mergeEndpointResults(old, map[string]delayRes{"B": {name: "B", delay: 600}})
	if merged["A"].delay != 988 || merged["B"].delay != 600 {
		t.Fatalf("合并错误: %+v", merged)
	}
	// 3 流量分类
	mk := func(proto byte, port int) []byte {
		p := make([]byte, 28)
		p[0] = 0x45
		p[9] = proto
		p[22] = byte(port >> 8)
		p[23] = byte(port)
		return p
	}
	if packetClass(mk(17, 443)) != "quic-drop" || packetClass(mk(17, 53)) != "dns" ||
		packetClass(mk(17, 8000)) != "udp" || packetClass(mk(6, 443)) != "tcp" {
		t.Fatal("流量分类错误")
	}
	// 2/3 Java 与面板接线
	for path, wants := range map[string][]string{
		"android-app/src/com/kjgx/homeguardian/MainActivity.java":       {"copyText", "ClipboardManager", "EXTRA_STREAM", "FLAG_GRANT_READ_URI_PERMISSION"},
		"android-app/src/com/kjgx/homeguardian/GuardianVpnService.java": {"com.tencent.mm", "addDisallowedApplication"},
		"guardian_panel.html": {"AndroidBridge.copyText"},
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Fatalf("%s 缺 %q", path, w)
			}
		}
	}
	// 4 住宅审计标注含 AGPL 与备选
	if !strings.Contains(androidHomeChainNoteV46, "AGPL") || !strings.Contains(androidHomeChainNoteV46, "备选") {
		t.Fatal("住宅卡点说明缺审计结论")
	}
}
