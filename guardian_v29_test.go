package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v29 首次流程判定：注册→连接验证→自检→住宅→完成
func TestFirstGuideStepV29(t *testing.T) {
	ok := selfCheckState{Done: true, CNOK: true, ForeignOK: true}
	bad := selfCheckState{Done: true, CNOK: true, ForeignOK: false}
	cases := []struct {
		firstRun, warpOn, starting, homeOn bool
		sc                                 selfCheckState
		want                               int
	}{
		{true, false, false, false, selfCheckState{}, 1},
		{false, false, false, false, selfCheckState{}, 2},
		{false, false, true, false, selfCheckState{}, 2},
		{false, true, false, false, selfCheckState{}, 3},
		{false, true, false, false, bad, 3},
		{false, true, false, false, ok, 4},
		{false, true, false, true, ok, 5},
	}
	for _, c := range cases {
		if got := firstGuideStep(c.firstRun, c.warpOn, c.starting, c.homeOn, c.sc); got != c.want {
			t.Fatalf("firstGuideStep(%+v)=%d want %d", c, got, c.want)
		}
	}
	if len(firstGuideSteps) != 5 {
		t.Fatal("首次引导应为 5 步")
	}
}

// v29 零日志默认开；关掉写文件、切回删文件；内存日志环形上限
func TestZeroLogV29(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	// UserCacheDir 在 Linux 走 XDG_CACHE_HOME；guardianDir 随之进临时目录
	if !zeroLogEnabled() {
		t.Fatal("零日志应默认开")
	}
	logPath := filepath.Join(guardianDir(), "mihomo.log")
	os.WriteFile(logPath, []byte("old"), 0o600)
	setZeroLog(true)
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("切回零日志应删除已有日志文件")
	}
	setZeroLog(false)
	if zeroLogEnabled() {
		t.Fatal("关掉后应为诊断模式")
	}
	f, err := kernelLogWriter()
	if err != nil || f == nil {
		t.Fatalf("诊断模式应返回日志文件: %v", err)
	}
	f.Close()
	setZeroLog(true)
	f, err = kernelLogWriter()
	if err != nil || f != nil {
		t.Fatalf("零日志模式不应写文件: f=%v err=%v", f, err)
	}
	kernelLogMem.Write([]byte(strings.Repeat("x", kernelLogMemCap+1000)))
	if kernelLogMem.Len() > kernelLogMemCap {
		t.Fatal("内存日志应有上限")
	}
	kernelLogMem.Clear()
	if kernelLogMem.Len() != 0 {
		t.Fatal("清理后内存日志应为空")
	}
	if !strings.Contains(privacyNoteText, "不收集") || !strings.Contains(privacyNoteText, "运营方能看到") {
		t.Fatal("隐私文案应含不收集与诚实说明")
	}
}

// v29 导出文件名：带账户名+日期，不再 warp-account (1)
func TestExportFileNameV29(t *testing.T) {
	now := time.Date(2026, 12, 13, 20, 0, 0, 0, time.Local)
	if got := exportFileName("test", false, now); got != "住宅守护-WARP-test-20261213.json" {
		t.Fatalf("got %q", got)
	}
	if got := exportFileName("", true, now); got != "住宅守护-WARP-全部账户-20261213.json" {
		t.Fatalf("got %q", got)
	}
	if got := exportFileName("a/b:c", false, now); strings.ContainsAny(got, "/:") {
		t.Fatalf("文件名应清洗非法字符: %q", got)
	}
}

// v29 BUG 报告脱敏：密钥/订阅/Token/PEM/长串都不许出现
func TestSanitizeForReportV29(t *testing.T) {
	raw := `{"private_key":"SECRETPRIVKEY123456","token":"abc123token"} Authorization: Bearer deadbeefcafe ` +
		"-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIExample\n-----END EC PRIVATE KEY----- " +
		"https://user:pass123@example.com/sub?token=tokvalue123 " + strings.Repeat("A", 80)
	out := sanitizeForReport(raw)
	for _, leak := range []string{"SECRETPRIVKEY123456", "abc123token", "deadbeefcafe", "MHQCAQEEIExample", "pass123", "tokvalue123", strings.Repeat("A", 80)} {
		if strings.Contains(out, leak) {
			t.Fatalf("脱敏后仍含 %q: %s", leak, out)
		}
	}
	report := buildBugReport()
	if !strings.Contains(report, "住宅守护 BUG 报告") || !strings.Contains(report, "已脱敏") {
		t.Fatal("BUG 报告应含标题与脱敏说明")
	}
	for _, e := range loadWarpAccounts().Accounts {
		if e.Account.PrivateKey != "" && strings.Contains(report, e.Account.PrivateKey) {
			t.Fatal("BUG 报告绝不能含私钥")
		}
	}
}

// v29 面板元素：引导卡/零日志开关/BUG按钮/隐私文案齐全
func TestPanelV29Elements(t *testing.T) {
	rendered := renderGuardianPanel(guardianPanelHTML)
	for _, want := range []string{
		"guideCard", "第一次使用引导", "swZeroLog", "本机零日志模式（默认开）",
		"不收集、不上传", "运营方能看到连接记录", "btnBugLog", "一键抓取BUG报告",
		"btnBugCopy", "exportSave", "bugReportSave", "临时开启诊断日志",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("面板缺 %q", want)
		}
	}
	if strings.Contains(rendered, "warp-account.json") {
		t.Fatal("面板不应再走旧导出文件名")
	}
}
