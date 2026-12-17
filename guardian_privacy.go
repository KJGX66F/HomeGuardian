package main

// v29：首次使用引导 + 本机零日志 + BUG 报告。
// 零日志口径说准：软件不收集、不上传、没有我们的服务器，密钥只存本机；
// 日志默认只放内存、不写文件、退出清理。流量经过的 WARP/家宽节点
// 运营方能看到连接记录，这不是本软件能保证的，面板文案诚实写明。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const privacyNoteText = "本机零日志：本软件不收集、不上传任何数据，没有我们的服务器；WARP 账户密钥只保存在这台电脑上。" +
	"零日志模式默认开：不写日志文件、不留连接历史，日志只在内存里临时显示，退出自动清理。" +
	"诚实说明：流量会经过 Cloudflare WARP 和家宽节点，运营方能看到连接记录——本软件保证的是自己不记录、不收集，不吹绝对匿名。"

// ---------- 零日志设置（默认开） ----------

type privacySetting struct {
	ZeroLog   *bool `json:"zeroLog,omitempty"`
	GuideDone bool  `json:"guideDone,omitempty"`
}

func privacyFile() string { return filepath.Join(guardianDir(), "privacy.json") }

func loadPrivacySetting() privacySetting {
	var s privacySetting
	if b, err := os.ReadFile(privacyFile()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func savePrivacySetting(s privacySetting) {
	os.MkdirAll(guardianDir(), 0o700)
	b, _ := json.MarshalIndent(s, "", " ")
	tmp := privacyFile() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, privacyFile())
	}
}

// zeroLogEnabled 默认开；用户在日志页临时关掉 = 诊断日志写文件。
func zeroLogEnabled() bool {
	s := loadPrivacySetting()
	return s.ZeroLog == nil || *s.ZeroLog
}

func setZeroLog(on bool) {
	s := loadPrivacySetting()
	s.ZeroLog = &on
	savePrivacySetting(s)
	if on {
		// 切回零日志：立刻删已有日志文件，内存日志保留当前会话供查看
		os.Remove(filepath.Join(guardianDir(), "mihomo.log"))
	}
}

// ---------- 内存日志（零日志模式不落盘） ----------

const kernelLogMemCap = 256 << 10

type memLogBuffer struct {
	mu         sync.Mutex
	buf        []byte
	pending    []byte // v61.8.9 未凑满一行的残片
	spamSeen   bool   // v61.8.9 已留过一条 IPv6 不可达警告
	spamHidden int    // v61.8.9 已合并的同类警告数
}

var kernelLogMem = &memLogBuffer{}

func (m *memLogBuffer) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// v61.8.9 按行去重：IPv6 不可达警告连续刷屏只留第一条，
	// 其余合并计数，避免挤掉 256KB 缓冲里的有用日志。
	m.pending = append(m.pending, p...)
	for {
		i := indexByte(m.pending, '\n')
		if i < 0 {
			break
		}
		line := string(m.pending[:i+1])
		m.pending = m.pending[i+1:]
		if isUnreachableSpamLine(line) {
			if m.spamSeen {
				m.spamHidden++
				continue
			}
			m.spamSeen = true
			m.buf = append(m.buf, line...)
			continue
		}
		if m.spamHidden > 0 {
			m.buf = append(m.buf, []byte(fmt.Sprintf("（同类 IPv6 不可达警告已合并 %d 条）\n", m.spamHidden))...)
			m.spamHidden = 0
		}
		m.spamSeen = false
		m.buf = append(m.buf, line...)
	}
	if len(m.buf) > kernelLogMemCap {
		m.buf = append([]byte{}, m.buf[len(m.buf)-kernelLogMemCap:]...)
	}
	return len(p), nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func (m *memLogBuffer) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.buf) + string(m.pending)
}

func (m *memLogBuffer) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.buf)
}

func (m *memLogBuffer) Since(offset int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if offset < 0 || offset > len(m.buf) {
		offset = 0
	}
	return string(m.buf[offset:])
}

func (m *memLogBuffer) Clear() {
	m.mu.Lock()
	m.buf = nil
	m.pending = nil
	m.spamSeen = false
	m.spamHidden = 0
	m.mu.Unlock()
}

// kernelLogWriter 内核 stdout/stderr 去向：永远进内存；零日志关（诊断）
// 时同时写文件。返回 writer 与需要关闭的文件（可为 nil）。
func kernelLogWriter() (*os.File, error) {
	kernelLogMem.Clear()
	if zeroLogEnabled() {
		os.Remove(filepath.Join(guardianDir(), "mihomo.log"))
		return nil, nil
	}
	f, err := os.Create(filepath.Join(guardianDir(), "mihomo.log"))
	if err != nil {
		return nil, err
	}
	return f, nil
}

// clearLogsOnExit 退出清理：零日志模式删日志文件并清内存。
func clearLogsOnExit() {
	if zeroLogEnabled() {
		os.Remove(filepath.Join(guardianDir(), "mihomo.log"))
		kernelLogMem.Clear()
	}
}

// ---------- 首次引导进度（第 x/5 步） ----------

// firstGuideStep 纯判定：1 注册/导入 → 2 连接 WARP 验证 →
// 3 自检国内+国外 → 4 开住宅看家宽出口 → 5 完成（重开不用重新注册）。
func firstGuideStep(firstRun, warpOn, warpStarting, homeOn bool, sc selfCheckState) int {
	switch {
	case firstRun:
		return 1
	case homeOn:
		return 5
	case warpOn && sc.Done && sc.CNOK && sc.ForeignOK:
		return 4
	case warpOn:
		return 3
	default:
		return 2
	}
}

var firstGuideSteps = []string{
	"注册或导入 WARP 账户（免费，不用邮箱）",
	"连接 WARP 并自动真拨验证（看延迟和出口 IP）",
	"自检国内站 + 国外站都通",
	"拨住宅守护开关，看家宽出口 IP",
	"完成：关掉重开不用重新注册，直接连接",
}

func firstGuideStatus() map[string]interface{} {
	guardian.mu.Lock()
	warpOn, warpStarting, homeOn, sc := guardian.warpOn, guardian.warpStarting, guardian.homeOn, guardian.selfCheck
	guardian.mu.Unlock()
	fr := isFirstRun()
	step := firstGuideStep(fr, warpOn, warpStarting, homeOn, sc)
	done := loadPrivacySetting().GuideDone
	if step == 5 && !done {
		s := loadPrivacySetting()
		s.GuideDone = true
		savePrivacySetting(s)
		done = true
	}
	return map[string]interface{}{
		"step": step, "total": 5, "steps": firstGuideSteps,
		"show": fr || !done, "done": done,
	}
}

// ---------- 导出文件名 ----------

func sanitizeFileNamePart(s string) string {
	s = strings.TrimSpace(s)
	for _, c := range []string{"/", "\\", ":", "*", "?", "\"", "<", ">", "|", "\n", "\r", "\t"} {
		s = strings.ReplaceAll(s, c, "-")
	}
	s = strings.Trim(s, ".-")
	if s == "" {
		s = "账户"
	}
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return s
}

func exportFileName(accountName string, all bool, now time.Time) string {
	date := now.Format("20060102")
	if all {
		return "住宅守护-WARP-全部账户-" + date + ".json"
	}
	return "住宅守护-WARP-" + sanitizeFileNamePart(accountName) + "-" + date + ".json"
}

func bugReportFileName(now time.Time) string {
	return "住宅守护-BUG报告-" + now.Format("20060102-150405") + ".txt"
}

// ---------- BUG 报告（脱敏） ----------

var (
	reBearer   = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-]+`)
	reSecretKV = regexp.MustCompile(`(?i)("(?:private_?key|secret|token|password|uuid)"\s*:\s*")[^"]*(")`)
	rePEM      = regexp.MustCompile(`(?s)-----BEGIN [^-]+-----.*?-----END [^-]+-----`)
	reLongB64  = regexp.MustCompile(`[A-Za-z0-9+/]{60,}={0,2}`)
	reURLCred  = regexp.MustCompile(`(?i)(https?://)[^/\s:@]+:[^/\s:@]+@`)
	reSubQuery = regexp.MustCompile(`(?i)([?&](?:token|key|secret|uuid|password)=)[^&\s]+`)
)

// sanitizeForReport 脱敏：已知密钥/订阅/控制密钥逐字替换 + 通用模式兜底。
// 报告绝不含密钥，这是给用户发给别人看的。
func sanitizeForReport(text string) string {
	secrets := []string{}
	for _, e := range loadWarpAccounts().Accounts {
		secrets = append(secrets, e.Account.PrivateKey, e.Account.PublicKey)
	}
	if s := loadGuardianSub(); s != "" {
		secrets = append(secrets, s)
	}
	guardian.mu.Lock()
	if guardian.ctrlSecret != "" {
		secrets = append(secrets, guardian.ctrlSecret)
	}
	guardian.mu.Unlock()
	for _, s := range secrets {
		if len(s) >= 8 {
			text = strings.ReplaceAll(text, s, "")
		}
	}
	return sanitizePatterns(text)
}

// sanitizePatterns 通用模式脱敏（不读文件、不拿锁，部分报告也能用）。
func sanitizePatterns(text string) string {
	text = rePEM.ReplaceAllString(text, "")
	text = reBearer.ReplaceAllString(text, "${1}")
	text = reSecretKV.ReplaceAllString(text, "${1}${2}")
	text = reURLCred.ReplaceAllString(text, "${1}@")
	text = reSubQuery.ReplaceAllString(text, "${1}")
	text = reLongB64.ReplaceAllString(text, "")
	return text
}

// trimEndpointRankForReport v51：报告里端点列表只留前 10 条
// （当前/推荐/最快都在前面），其余截断并注明总数，防报告过长
// 被聊天截断、日志尾部看不到。
func trimEndpointRankForReport(rank []endpointRankItem) []endpointRankItem {
	if len(rank) <= 10 {
		return rank
	}
	out := append([]endpointRankItem{}, rank[:10]...)
	out = append(out, endpointRankItem{Name: fmt.Sprintf("…其余 %d 条端点已精简（完整列表看面板）", len(rank)-10)})
	return out
}

func buildBugReport() string {
	// v61.8.9 状态锁忙不死等：连接操作持锁时报告生成曾拖到超时
	// 走兜底。最多等约 1 秒，拿不到也照常出报告（状态字段为空）。
	locked := false
	for i := 0; i < 20 && !locked; i++ {
		locked = guardian.mu.TryLock()
		if !locked {
			time.Sleep(50 * time.Millisecond)
		}
	}
	st := map[string]interface{}{
		"warpOn": guardian.warpOn, "warpStarting": guardian.warpStarting,
		"warpPhase": guardian.warpPhase, "warpPct": guardian.warpPct,
		"warpFront": guardian.warpFront, "warpDelay": guardian.warpDelay,
		"warpExitIP": guardian.warpExitIP, "warpError": guardian.warpError,
		"homeOn": guardian.homeOn, "homeStarting": guardian.homeStarting,
		"homePhase": guardian.homePhase, "homePct": guardian.homePct,
		"currentHome": guardian.currentHome, "exitIP": guardian.exitIP,
		"lastError": guardian.lastError, "kernelExit": guardian.kernelExit,
		"frontCount": guardian.frontCount, "failovers": guardian.failovers,
		"selfCheck": guardian.selfCheck, "warpResults": guardian.warpResults,
		"homeRank": guardian.homeRank, "endpointRank": trimEndpointRankForReport(guardian.endpointRank),
		"homeFallbackNote": guardian.homeFallbackNote,
		"lastProbeError":   guardian.lastProbeError, "lastProbeTarget": guardian.lastProbeTarget,
		"probeDiag": guardian.probeDiag, "warpProto": guardian.warpProto,
	}
	if locked {
		guardian.mu.Unlock()
	} else {
		st["stateLockBusy"] = "状态锁忙，连接状态字段可能为空"
	}
	store := loadWarpAccounts()
	curName, curTail := "", ""
	if cur := store.current(); cur != nil {
		curName, curTail = cur.Name, keyTail(cur.Account.PrivateKey)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "住宅守护 BUG 报告\n生成时间：%s\n版本：%s（%s/%s）\n", time.Now().Format("2006-01-02 15:04:05"), guardianVersionLabel, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "首次打开状态：%v；账户数：%d；当前账户：%s（密钥尾号 %s）\n", isFirstRun(), len(store.Accounts), curName, curTail)
	fmt.Fprintf(&b, "接管模式：%s；分流模式：%s；零日志：%v；管理员：%v\n", currentTakeoverMode(), currentRouteMode(), zeroLogEnabled(), isAdmin())
	fmt.Fprintf(&b, "MASQUE 注册状态：%s\n端点池：%s\n", getMasqueRegStatus(), getEndpointInfo())
	// v51 日志尾部优先：最近日志与每条节点失败原因放最前面，
	// 连接状态/端点列表放后面并精简，避免报告被截断看不到关键。
	fmt.Fprintf(&b, "\n--- 最近日志与节点失败原因（优先看这里，脱敏）---\n%s\n", kernelLogTailFull())
	if j, err := json.MarshalIndent(st, "", " "); err == nil {
		fmt.Fprintf(&b, "\n--- 连接状态（端点列表已精简）---\n%s\n", j)
	}
	b.WriteString("\n说明：本报告已脱敏，不含密钥/订阅链接。\n")
	return sanitizeForReport(b.String())
}

// bugReportTimeout v35：BUG 生成硬超时。真机 v34 点抓取一直
// 「正在生成」无结果——生成是同步的、面板 fetch 又没超时，任一步
// 慢/堵用户就干等。超时也出部分报告，保存+分享必有反应；生成在
// 独立 goroutine，不被连接锁（opMu）堵住。
const bugReportTimeout = 5 * time.Second // v36：后端 5 秒必出，面板 8 秒兜底，留足余量

var buildBugReportFn = buildBugReport // 测试可替换以模拟生成卡住

func buildBugReportWithTimeout(timeout time.Duration) string {
	ch := make(chan string, 1)
	go func() { ch <- buildBugReportFn() }()
	select {
	case r := <-ch:
		return r
	case <-time.After(timeout):
		return partialBugReport(timeout)
	}
}

// partialBugReport 超时部分报告：不读账户文件、不阻塞拿连接锁，
// 但 v61 起必须含版本/端点池组成/当前协议与端点/最近端点失败明细
// （wait7541 的兜底报告缺这些，维护者定不了性），只做模式脱敏。
func partialBugReport(timeout time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "住宅守护 BUG 报告（部分：完整生成超过 %s 已超时，先出这份）\n", timeout)
	fmt.Fprintf(&b, "生成时间：%s\n版本：%s（%s/%s）\n", time.Now().Format("2006-01-02 15:04:05"), guardianVersionLabel, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "端点池：%s\n", getEndpointInfo())
	if guardian.mu.TryLock() {
		fmt.Fprintf(&b, "当前协议：%s；当前端点：%s；延迟：%dms；出口：%s\n",
			guardian.warpProto, guardian.warpFront, guardian.warpDelay, guardian.warpExitIP)
		fmt.Fprintf(&b, "最近探活失败：%s；最近探活成功目标：%s；WARP 阶段：%s %d%%；WARP 错误：%s；最近错误：%s\n",
			guardian.lastProbeError, guardian.lastProbeTarget, guardian.warpPhase, guardian.warpPct, guardian.warpError, guardian.lastError)
		b.WriteString("--- 最近端点失败明细 ---\n")
		fails := 0
		for _, it := range guardian.endpointRank {
			if it.OK {
				continue
			}
			fmt.Fprintf(&b, "%s：%s\n", it.Name, it.Note)
			fails++
			if fails >= 30 {
				break
			}
		}
		if fails == 0 {
			b.WriteString("（无端点失败记录，可能是还没刷新测速）\n")
		} else if total := len(guardian.endpointRank); total > fails {
			fmt.Fprintf(&b, "（端点共 %d 条，失败明细先列 %d 条）\n", total, fails)
		}
		if len(guardian.warpResults) > 0 {
			b.WriteString("--- 端点测速结果 ---\n" + strings.Join(guardian.warpResults, "\n") + "\n")
		}
		b.WriteString("--- 探活诊断 ---\n" + strings.Join(guardian.probeDiag, "\n") + "\n")
		guardian.mu.Unlock()
	} else {
		b.WriteString("（状态锁忙，端点明细暂缺，请完全退出重开后再抓一次完整报告）\n")
	}
	b.WriteString("\n--- 最近内核日志（脱敏）---\n")
	b.WriteString(tailLines(kernelLogMem.String(), 60))
	b.WriteString("\n说明：本报告已脱敏，不含密钥/订阅链接。完整报告生成超时本身也是线索，请把这份发给维护者。\n")
	return sanitizePatterns(b.String())
}

// kernelLogTailFull 报告用日志尾（比面板多几行，仍脱敏后发出）
func kernelLogTailFull() string {
	text := kernelLogMem.String()
	if strings.TrimSpace(text) == "" {
		if tail, err := readFileTail(filepath.Join(guardianDir(), "mihomo.log"), 64<<10); err == nil {
			text = tail
		}
	}
	if strings.TrimSpace(text) == "" {
		return "（无日志）"
	}
	return tailLines(text, 60)
}
