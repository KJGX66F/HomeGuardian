package main

import (
	"strings"
	"testing"
	"time"
)

// v26：按国家分类只显示选中国、连接中锁定、图标、竞速失败分类。
func TestPanelV26(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"/guardian-icon.png", "请先断开住宅守护再切换", "homeLocked",
		"只显示该国", "已选优先", "homeFallbackNote",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 v26 元素 %q", want)
		}
	}
	if strings.Contains(html, "会先断开当前住宅，再重新连接") {
		t.Fatal("v26 应去掉弹窗断开重连逻辑，改为锁定")
	}
	if len(guardianIconPNG) < 1000 || string(guardianIconPNG[1:4]) != "PNG" {
		t.Fatal("guardian_icon.png 未正确嵌入")
	}
}

func TestHomeStartLockedV26(t *testing.T) {
	guardian.mu.Lock()
	oldOn, oldCC := guardian.homeOn, guardian.country
	guardian.homeOn, guardian.country = true, "JP"
	guardian.mu.Unlock()
	defer func() {
		guardian.mu.Lock()
		guardian.homeOn, guardian.country = oldOn, oldCC
		guardian.mu.Unlock()
	}()
	err := homeStart("US", false)
	if err == nil || !strings.Contains(err.Error(), "请先断开住宅守护再切换") {
		t.Fatalf("连接中切换国家应被锁定拒绝，got %v", err)
	}
	if err := homeStart("JP", false); err != nil {
		t.Fatalf("同国家重复开启应直接返回，got %v", err)
	}
}

func TestClassifyHomeFailureV26(t *testing.T) {
	if got := classifyHomeFailure(delayRes{elapsed: 8 * time.Second}); !strings.Contains(got, "超时") {
		t.Fatalf("耗满应判超时，got %q", got)
	}
	if got := classifyHomeFailure(delayRes{elapsed: 300 * time.Millisecond}); !strings.Contains(got, "拨号失败") {
		t.Fatalf("快速失败应判拨号失败，got %q", got)
	}
}

func TestPreloadNodesByCountryV26(t *testing.T) {
	st.mu.Lock()
	old := st.nodes
	st.nodes = []Node{
		{ID: 1, Country: "JP", Class: "residential", Proto: "tcp", HasConfig: true, IP: "1.2.3.4", Operator: "KDDI", Ping: 80},
		{ID: 2, Country: "JP", Class: "residential", Proto: "tcp", HasConfig: true, IP: "1.2.3.5"},
		{ID: 3, Country: "KR", Class: "residential", Proto: "tcp", HasConfig: true, IP: "2.3.4.5"},
	}
	st.mu.Unlock()
	defer func() { st.mu.Lock(); st.nodes = old; st.mu.Unlock() }()
	p := homePreloadStatus()
	byCC := map[string]homeCountryPreload{}
	for _, c := range p["countries"].([]homeCountryPreload) {
		byCC[c.CC] = c
	}
	if len(byCC["JP"].Nodes) != 2 || !byCC["JP"].Nodes[0].Recommended {
		t.Fatalf("JP 节点明细错误 %+v", byCC["JP"])
	}
	if len(byCC["KR"].Nodes) != 1 || byCC["KR"].Nodes[0].IP != "2.3.4.5" {
		t.Fatalf("KR 节点明细错误 %+v", byCC["KR"])
	}
}
