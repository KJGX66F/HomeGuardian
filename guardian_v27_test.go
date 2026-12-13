package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v27：首次打开判定、重置清数据、路径校验、后果文案、欢迎提示与危险区。
func TestFirstRunAndResetWipe(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	// 无账户 = 首次打开
	if !isFirstRun() {
		t.Fatal("无账户时应判定为首次打开")
	}
	// 导入假账户后不再是首次
	a := fakeAccount(t)
	e := warpAccountEntry{ID: "x", Name: "账户甲", Account: a}
	b := []byte(`{"private_key":"` + a.PrivateKey + `","endpoint_pub_key":"` + a.PublicKey + `","ipv4":"172.16.0.2"}`)
	_ = e
	if n, err := importWarpAccounts(string(b), "", true); err != nil || n != 1 {
		t.Fatalf("导入假账户失败 n=%d err=%v", n, err)
	}
	if isFirstRun() {
		t.Fatal("有账户后不应再判定首次打开")
	}

	// 造设置/缓存/内核假文件
	dir := guardianDir()
	for _, name := range []string{"endpoint.json", "config.yaml", "mihomo.log", "subscription.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kernel := filepath.Join(dir, "mihomo-v1.19.34-compatible.exe")
	if err := os.WriteFile(kernel, []byte("kernel"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 重置：账户/设置/缓存全清，内核保留，回到首次状态
	if err := resetToFirstRun(); err != nil {
		t.Fatalf("重置失败: %v", err)
	}
	if !isFirstRun() {
		t.Fatal("重置后应回到首次打开状态")
	}
	for _, name := range []string{"warp-accounts.json", "masque.json", "endpoint.json", "config.yaml", "subscription.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("重置后 %s 应被删除", name)
		}
	}
	if _, err := os.Stat(kernel); err != nil {
		t.Fatal("重置应保留内核 exe（不是用户数据）")
	}

	// 卸载：连内核一起清
	if err := uninstallGuardian(); err != nil {
		t.Fatalf("卸载清理失败: %v", err)
	}
	if _, err := os.Stat(kernel); !os.IsNotExist(err) {
		t.Fatal("卸载后内核 exe 应被删除")
	}
}

func TestWipeRefusesWrongDir(t *testing.T) {
	base := t.TempDir()
	// 不是 HomeIPHunter/guardian 的目录一律拒绝，且不删里面文件
	victim := filepath.Join(base, "Documents")
	os.MkdirAll(victim, 0o755)
	keep := filepath.Join(victim, "keep.txt")
	os.WriteFile(keep, []byte("keep"), 0o644)
	if err := wipeGuardianDataDir(victim, false); err == nil {
		t.Fatal("错误目录应拒绝清理")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("拒绝时绝不能删用户文件")
	}
	for _, bad := range []string{"/", base, filepath.Join(base, "HomeIPHunter"), filepath.Join(base, "Other", "guardian")} {
		if err := validateGuardianDataDir(bad); err == nil {
			t.Fatalf("路径 %s 应被拒绝", bad)
		}
	}
	good := filepath.Join(base, "HomeIPHunter", "guardian")
	os.MkdirAll(good, 0o700)
	if err := validateGuardianDataDir(good); err != nil {
		t.Fatalf("自家数据目录应通过校验: %v", err)
	}
}

func TestConsequenceTextsAndPanelV27(t *testing.T) {
	for _, want := range []string{"删除全部 WARP 账户密钥", "系统代理恢复", "找不回来", "重新注册", "导出密钥备份"} {
		if !strings.Contains(resetConsequenceText, want) {
			t.Fatalf("重置后果文案缺 %q", want)
		}
	}
	for _, want := range []string{"删除全部 WARP 账户密钥", "数据目录", "程序随即退出", "exe 文件本身需要你在退出后手动删除", "导出密钥备份"} {
		if !strings.Contains(uninstallConsequenceText, want) {
			t.Fatalf("卸载后果文案缺 %q", want)
		}
	}
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"welcomeMask", "btnWelcomeRegister", "btnWelcomeImport", "btnWelcomeLater",
		"第一次打开住宅守护", "注册新 WARP 账户", "导入已有密钥", "稍后再说",
		"btnResetFirst", "btnUninstall", "危险区", "重置为首次打开", "卸载住宅守护",
		"我已备份", "acctSwitchHint", "设为当前", "先断开",
		"已注册并保存", "下次打开直接用",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺 v27 元素/文案 %q", want)
		}
	}
	// 不再悄悄自动注册：面板不能再调 ensure 触发注册，也不能写自动注册
	if strings.Contains(html, "accounts/ensure") || strings.Contains(html, "自动注册第一个") || strings.Contains(html, "第一次打开自动注册") {
		t.Fatal("面板仍残留悄悄自动注册逻辑/文案")
	}
}
