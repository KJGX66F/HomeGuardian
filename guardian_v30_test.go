package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v30 安卓内核路径：HG_KERNEL_PATH 指向 nativeLibraryDir 的 libmihomo.so 时
// kernelPath 必须用它，ensureKernel 只查不释放、不删文件。
func TestExternalKernelPath(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, "libmihomo.so")
	if err := os.WriteFile(kp, make([]byte, 2<<20), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HG_KERNEL_PATH", kp)
	if got := kernelPath(); got != kp {
		t.Fatalf("kernelPath = %s, want %s", got, kp)
	}
	if err := ensureKernel(); err != nil {
		t.Fatalf("ensureKernel 外置内核应通过: %v", err)
	}
	if _, err := os.Stat(kp); err != nil {
		t.Fatalf("外置内核不许被删: %v", err)
	}
	// 内核缺失要人话报错提示覆盖安装，不许去下载/释放
	t.Setenv("HG_KERNEL_PATH", filepath.Join(dir, "nope.so"))
	if err := ensureKernel(); err == nil || !strings.Contains(err.Error(), "覆盖安装") {
		t.Fatalf("内核缺失应提示覆盖安装，got %v", err)
	}
}

// v30 手机界面：响应式断点/底部导航/正圆按钮/安卓说明齐全
func TestPanelMobileLayout(t *testing.T) {
	html := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"@media (max-width:720px)", "aspect-ratio:1/1", "order:2",
		"mhead", "androidNote", "全机接管", "VPN 权限",
		"HomeIPHunter-Android", "住宅守护 v61.8.10",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("面板缺手机版元素 %q", want)
		}
	}
}
