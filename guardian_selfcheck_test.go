package main

import (
	"strings"
	"testing"
)

// v25：自检结果人话 + 一键修复指引；TUN 模式国外不通要指明 TUN。
func TestSelfCheckNoteV25(t *testing.T) {
	if n := selfCheckNote(true, true, takeoverSysProxy); !strings.Contains(n, "自检通过") {
		t.Fatalf("全通应报通过: %s", n)
	}
	if n := selfCheckNote(true, false, takeoverTUN); !strings.Contains(n, "虚拟网卡") || !strings.Contains(n, "一键修复") {
		t.Fatalf("TUN 国外不通应指明 TUN 并给修复: %s", n)
	}
	if n := selfCheckNote(false, true, takeoverSysProxy); !strings.Contains(n, "国内不通") {
		t.Fatalf("国内不通应说明: %s", n)
	}
	if n := selfCheckNote(false, false, takeoverSysProxy); !strings.Contains(n, "一键恢复网络") {
		t.Fatalf("全不通应指引恢复网络: %s", n)
	}
}

// v25：上次最快端点按地址匹配回当前池子，秒连不全测。
func TestResolveLastGoodNameV25(t *testing.T) {
	names := []string{"IPv6·H3 [2602:fc59:b0:64::a29f:c702]:443", "优选·H3 162.159.198.2:443"}
	if got := resolveLastGoodName(names, "IPv6·H3 [2602:fc59:b0:64::a29f:c702]:443"); got != names[0] {
		t.Fatalf("精确匹配失败: %s", got)
	}
	// 来源标签变了、地址没变：按地址匹配
	if got := resolveLastGoodName(names, "投稿中继·H3 [2602:fc59:b0:64::a29f:c702]:443"); got != names[0] {
		t.Fatalf("按地址匹配失败: %s", got)
	}
	if got := resolveLastGoodName(names, ""); got != "" {
		t.Fatalf("空应返回空: %s", got)
	}
}

// v25 面板：删重复大按钮只留开关；住宅信息排在节点列表上方；
// 切换国家/模式有确认弹窗；自检 UI 在。
func TestPanelV25(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, gone := range []string{`id="btnWarp"`, `id="btnHome"`, `id="wState"`, `id="hState"`} {
		if strings.Contains(html, gone) {
			t.Fatalf("面板仍有重复控件 %s", gone)
		}
	}
	for _, want := range []string{"swWarp", "swHome", "btnSelfCheck", "btnFixSysProxy", "selfCheckLine", "请先断开住宅守护再切换"} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 %s", want)
		}
	}
	stats := strings.Index(html, `id="hExitIP"`)
	preload := strings.Index(html, `id="homePreloadBox"`)
	if stats < 0 || preload < 0 || stats > preload {
		t.Fatal("住宅信息排应在各国家节点列表上方")
	}
	// DNS 关 IPv6 + TUN MTU 与 MASQUE 对齐（国外站 ERR_CONNECTION_CLOSED 修复）
	y := buildGuardianYAML(nil, nil, nil, "s")
	for _, want := range []string{"ipv6: false", "fallback-nameserver", "mtu: 1280", "strict-route: false"} {
		if !strings.Contains(y, want) {
			t.Fatalf("YAML 缺 %q", want)
		}
	}
}
