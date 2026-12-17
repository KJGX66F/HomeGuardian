package main

import (
	"strings"
	"testing"
)

// v27：窗口标题、面板标题、版本标签单点同步，不再漏改旧版本号。
func TestGuardianVersionSyncV29(t *testing.T) {
	if guardianVersion != "v61.8.10" {
		t.Fatalf("guardianVersion = %s, want v51", guardianVersion)
	}
	if windowTitle != "住宅守护 v61.8.10" {
		t.Fatalf("windowTitle = %q, want 住宅守护 v61", windowTitle)
	}
	if !strings.Contains(guardianVersionLabel, guardianVersion) {
		t.Fatalf("版本标签 %q 应包含 %s", guardianVersionLabel, guardianVersion)
	}
	rendered := renderGuardianPanel(guardianPanelHTML)
	if !strings.Contains(rendered, guardianVersionLabel) {
		t.Fatal("面板渲染后应包含当前版本标签")
	}
	for _, stale := range []string{"__GUARDIAN_VERSION_LABEL__", "v20", "v24 修复版", "v23 分流版", "v22 加速版", "v25", "v26", "v27", "v28"} {
		if strings.Contains(rendered, stale) {
			t.Fatalf("面板残留旧版本字符串 %q", stale)
		}
	}
	// 刷新按钮齐全（用户反馈找不到加载/刷新按钮）
	for _, id := range []string{"btnEpRefresh", "btnHomeRefresh", "btnRefreshStatus", "btnAcctRefresh", "btnLogRefresh"} {
		if !strings.Contains(rendered, id) {
			t.Fatalf("面板缺刷新按钮 %s", id)
		}
	}
	if strings.Contains(guardianMutexName, guardianVersion) {
		t.Fatal("单实例锁名不应带版本号，否则升级时新旧版本会同时跑")
	}
}

// v25：接管开关选择与实际状态文案一致，未连接明说连接后生效。
func TestModeStatusTextV24(t *testing.T) {
	cases := []struct {
		mode                     string
		warpOn, homeOn           bool
		tunOn, sysProxyOn, admin bool
		want                     string
	}{
		{"tun", false, false, false, false, true, "已选择「虚拟网卡（TUN）」，连接后生效"},
		{"tun", false, false, false, false, false, "需要管理员权限"},
		{"sysproxy", false, false, false, false, false, "已选择「系统代理」，连接后生效"},
		{"tun", true, false, true, false, true, "已接管全机流量"},
		{"tun", true, false, false, true, false, "实际由系统代理接管"},
		{"port", true, false, false, false, false, "仅代理端口"},
		{"sysproxy", true, false, false, true, false, "系统代理已接管"},
	}
	for _, c := range cases {
		got := modeStatusText(c.mode, c.warpOn, c.homeOn, c.tunOn, c.sysProxyOn, c.admin)
		if !strings.Contains(got, c.want) {
			t.Fatalf("modeStatusText(%+v) = %q, want contains %q", c, got, c.want)
		}
	}
	if !takeoverActualMatches("tun", true, false) || takeoverActualMatches("tun", false, true) {
		t.Fatal("TUN 实际匹配判断错误")
	}
	if !takeoverActualMatches("port", false, false) || takeoverActualMatches("port", false, true) {
		t.Fatal("仅端口实际匹配判断错误")
	}
	if !takeoverActualMatches("sysproxy", false, true) || takeoverActualMatches("sysproxy", true, false) {
		t.Fatal("系统代理实际匹配判断错误")
	}
}
