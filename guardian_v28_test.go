package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v28：DNS 死循环修复——未通隧道零 DoH、国内 UDP 打头、不走规则；
// 隧道真通后 DoH 只作后备且 fallback 回国内 UDP；降级回到普通 UDP。
func TestDNSBootstrapNoDoHDeadlockV28(t *testing.T) {
	boot := buildDNSBlockState(routeSmart, false, false)
	for _, want := range []string{
		"respect-rules: false",
		"default-nameserver: [223.5.5.5, 119.29.29.29]",
		"proxy-server-nameserver: [223.5.5.5, 119.29.29.29]",
		"nameserver: [223.5.5.5, 119.29.29.29]",
		"fallback-nameserver: [223.5.5.5, 119.29.29.29]",
	} {
		if !strings.Contains(boot, want) {
			t.Fatalf("bootstrap DNS 缺 %q:\n%s", want, boot)
		}
	}
	// v40：bootstrap 零国外 DNS（直连国外 UDP/DoH 在真机被污染），
	// 探活走 IP 直连不需要解析。
	if strings.Contains(boot, "nameserver: [223.5.5.5, 119.29.29.29, https://") {
		t.Fatal("隧道未通时主 nameserver 绝不能用国外 DoH（死循环真因）")
	}

	ready := buildDNSBlockState(routeSmart, true, false)
	if !strings.Contains(ready, "respect-rules: true") {
		t.Fatal("隧道真通后应 respect-rules")
	}
	if !strings.Contains(ready, "nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]") {
		t.Fatalf("ready 态应 DoH 经隧道解析:\n%s", ready)
	}
	if strings.Contains(ready, "fallback-nameserver") {
		t.Fatal("ready 态不设 fallback（直连查询会吃污染结果）")
	}

	degraded := buildDNSBlockState(routeSmart, true, true)
	if strings.Contains(degraded, "nameserver: [223.5.5.5, 119.29.29.29, https://") || !strings.Contains(degraded, "respect-rules: false") {
		t.Fatal("降级态主 nameserver 应零 DoH 且不走规则")
	}
}

// v28：重置保留端点缓存 + 上次最快端点，卸载全删；后果文案同步说明。
func TestResetKeepsEndpointCacheV28(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir := guardianDir()
	os.MkdirAll(dir, 0o700)
	for _, name := range []string{"endpoints-cache.json", "warp-last-good.json", "warp-accounts.json", "endpoint.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := resetToFirstRun(); err != nil {
		t.Fatalf("重置失败: %v", err)
	}
	for _, name := range []string{"endpoints-cache.json", "warp-last-good.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("重置应保留 %s（非敏感，免从零测速）", name)
		}
	}
	for _, name := range []string{"warp-accounts.json", "endpoint.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("重置应删除 %s", name)
		}
	}
	if !strings.Contains(resetConsequenceText, "端点缓存和上次最快端点") || !strings.Contains(resetConsequenceText, "保留") {
		t.Fatal("重置后果文案应说明保留端点缓存")
	}
	if err := uninstallGuardian(); err != nil {
		t.Fatalf("卸载失败: %v", err)
	}
	for _, name := range []string{"endpoints-cache.json", "warp-last-good.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("卸载应全删 %s", name)
		}
	}
}

// v28 面板：注册真拨验证文案、一键修复序列、重置保留说明齐全。
func TestPanelV28(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		guardianVersionLabel, "端点缓存和上次最快端点", "自动修复（系统代理+DNS降级+换端点）",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺文案 %q", want)
		}
	}
	if strings.Contains(html, "v27") || strings.Contains(html, "v28") {
		t.Fatal("面板残留旧版本")
	}
}
