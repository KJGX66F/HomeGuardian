package main

import (
	"os"
	"strings"
	"testing"
)

// v61.8.25：安卓不支持订阅直填，面板隐藏订阅输入框与
// 「显示/隐藏订阅」按钮，只留总开关/本地端口/钉死/保存；
// 电脑版元素保留不变。
func TestV61821AndroidChainPanelHidesSub(t *testing.T) {
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	for _, want := range []string{
		`document.getElementById('gSub').style.display='none'`,
		`document.getElementById('btnSubEye').style.display='none'`,
		`document.getElementById('chainPortHint').style.display='none'`,
		"安卓版填本地代理端口（Clash/FlClash 开启后填它的端口，住宅经它拨号）。",
		// 电脑版元素仍在（默认显示，仅安卓隐藏）
		`id="gSub"`, `id="btnSubEye"`, `id="gLocalPort"`, `id="swChain"`, `id="gPinned"`, `id="btnSaveChain"`,
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("面板缺 %q", want)
		}
	}
	if strings.Contains(h, "订阅直填不支持") {
		t.Fatal("安卓文案不应再提订阅直填不支持")
	}
}
