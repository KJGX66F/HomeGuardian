package main

// 本机守护版（原型，2026-12-12）：双层链式守护。
// 前置层（默认免费池 / 用户订阅）+ 家宽层（VPN Gate 疑似住宅 TCP 节点），
// Mihomo 内核独立二进制运行，家宽节点用 dialer-proxy 指向前置组。
// 守护进程盯主家宽节点：10–15 秒真流量探活，连续失败 2 次切预热备用并补位；
// 钉死模式只报状态不换 IP。真机已验证：直连拨号失败、付费机场前置链式可通；
// 免费前置池稳定性未验证，面板状态会区分前置来源。

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	guardianDefaultMixedPort = 17890
	guardianDefaultCtrlPort  = 19090
	guardianDefaultDNSPort   = 1053
	guardianHomeGroup        = "家宽守护"
	guardianFrontGroup       = "前置自动"
	guardianFrontTestGroup   = "前置测试"
	guardianWarpGroup        = "WARP连接"
	guardianExitGroup        = "出口选择"
	mihomoVersion            = "v1.19.34"
	// 内嵌官方包 mihomo-windows-amd64-compatible.exe 的 SHA-256（zip 从官方
	// release 下载，2026-12-13 核对；compatible = GOAMD64=v1 兼容构建，
	// 无后缀 amd64 是 v3 需 AVX2，真机启动即崩后改用兼容版作默认）。
	// 释放后必须对上，对不上就重释，绝不拿损坏缓存硬跑。
	embeddedKernelExeSHA256 = "5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147"
	embeddedKernelExeSize   = 61192704
	guardianDefaultFront    = "https://tian.zmxoo.xyz/subapi" // Global Access 公益订阅（用户指定）
	guardianFallbackFront   = "https://735754647.github.io/Free-Nodes/clash.yaml"
)

type guardianState struct {
	mu                      sync.Mutex
	opMu                    sync.Mutex // 串行化开/关操作，防双连接竞态
	running                 bool       // 内核在跑
	starting                bool
	warpOn                  bool
	warpStarting            bool
	warpPhase               string
	warpPct                 int
	portNote                string
	warpFront               string
	warpDelay               int
	warpExitIP              string
	warpError               string
	warpResults             []string
	endpointRank            []endpointRankItem // v22 推荐列表（延迟升序）
	manualEndpoint          string             // 用户手动点选的端点
	lastRetest              time.Time          // v22 定期复测找更快端点
	homeSuggestCC           string             // 所选国家没节点时推荐的国家
	preferredHomeIP         string             // v26 用户点选的家宽节点 IP（优先拨）
	homeFallbackNote        string             // v26 自动换国家兜底说明
	homeRank                []string           // 家宽节点延迟排序结果
	homeOn                  bool
	homeStarting            bool
	homePhase               string
	homePct                 int
	configCC                string
	masqueNames             []string
	altNames                []string
	startPending            bool // 路由已受理、goroutine 还没进 guardianStart，防轮询竞态把按钮误复位
	kernelExit              string
	lastDelayErrs           string
	pinned                  bool
	frontSource             string // user / free
	frontCount              int
	currentHome             string
	currentIP               string // 节点 IP（不是出口，面板分开显示）
	exitIP                  string // 实测出口 IP，没测到就是空，面板显示"未测"
	frontResults            []string
	sysProxyOn              bool
	takeoverMode            string // sysproxy/tun/port（v21）
	tunOn                   bool
	vpnWant                 bool               // v31 安卓：要 Java 壳弹 VPN 权限建 TUN（接管存续期间保持 true，Java 轮询拆除）
	vpnOn                   bool               // v32 安卓：全机接管真实状态（真流量验证通过才 true）
	vpnPhase                string             // v32 安卓接管阶段人话（请求权限/建TUN/重启内核/验证/已开启/已回退）
	vpnVerified             bool               // v32 TUN 真流量验证结果
	opCancel                chan struct{}      // v32 取消正在进行的开启/接管（断开/退出不等 opMu）
	opCtx                   context.Context    // v33 连接全程 context（90秒预算，断开/退出取消）
	opCancelFn              context.CancelFunc // v33 取消当前连接 context
	opGen                   int64              // v36 连接轮次：断开/重连递增，旧流程收尾不许动新一轮状态
	opActive                bool               // v37 有连接流程在跑（旧流程没完全退出前不换 context）
	opPending               []queuedConnectOp  // v37 断开后立刻重连先排队，旧流程退出后自动启动
	exiting                 bool               // v32 完整退出中
	kernelTunOn             bool               // v31 安卓：当前内核进程已带 TUN fd 启动
	tunFd                   *os.File           // v31 安卓：VpnService 传来的 TUN fd 副本
	modeNote                string
	country                 string
	backups                 []string
	failovers               int
	failStreak              int
	lastProbeOK             bool
	lastProbeError          string   // v38 最近探活失败原因（目标+错误类型），进状态/BUG报告
	lastProbeTarget         string   // v38 最近探活成功的目标
	probeDiag               []string // v39 探活诊断（端点/协议/目标/耗时/错误），进状态与BUG报告
	warpProto               string   // v39 当前端点协议 H3/H2（数据面哪种通）
	lastError               string
	startedAt               time.Time
	cmd                     *exec.Cmd
	stopCh                  chan struct{}
	homeNames               []string
	frontNames              []string
	lastMasque              []frontProxy // v23 分流切换热重载用：上次内核配置的池子
	epRefreshing            bool         // v24 手动刷新端点进程
	epRefreshPhase          string
	epRefreshPct            int
	epRefreshNote           string
	homeRefreshing          bool           // v24 手动刷新家宽节点进程
	selfCheck               selfCheckState // v25 连接自检（国内/国外连通性）
	selfCheckAutoRepairDone bool           // v28 每条连接只自动修复一轮，防死循环
	homeRefreshPhase        string
	homeRefreshNote         string
	lastAlt                 []frontProxy
	lastHome                []homeEntry
	phase                   string
	homeIPs                 map[string]string
	ctrlSecret              string
}

var guardian = &guardianState{}

// 内核端口可变：旧版孤儿占住默认端口时自动清理/换端口（v18），
// 所有引用走 mixedPort()/ctrlPort()，不要再写死常量。
var guardianMixedPortVar atomic.Int32
var guardianCtrlPortVar atomic.Int32
var guardianDNSPortVar atomic.Int32

func init() {
	guardianMixedPortVar.Store(guardianDefaultMixedPort)
	guardianCtrlPortVar.Store(guardianDefaultCtrlPort)
	guardianDNSPortVar.Store(guardianDefaultDNSPort)
}

func mixedPort() int       { return int(guardianMixedPortVar.Load()) }
func ctrlPort() int        { return int(guardianCtrlPortVar.Load()) }
func guardianDNSPort() int { return int(guardianDNSPortVar.Load()) }

func setGuardianPorts(mixed, ctrl, dns int) {
	guardianMixedPortVar.Store(int32(mixed))
	guardianCtrlPortVar.Store(int32(ctrl))
	guardianDNSPortVar.Store(int32(dns))
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func pickFreePort(start, exclude int) int {
	for p := start; p < start+200 && p < 65535; p++ {
		if p != exclude && portFree(p) {
			return p
		}
	}
	return start
}

// udpPortFree v58：DNS 是 UDP 监听，TCP 探测查不到占用（真机 1053 被
// 旧内核孤儿占住，DNS 起不来、Google 解析失败连接重置）。
func udpPortFree(port int) bool {
	conn, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func pickFreeUDPPort(start int) int {
	for p := start; p < start+200 && p < 65535; p++ {
		if udpPortFree(p) {
			return p
		}
	}
	return start
}

// ensureGuardianPorts 启动内核前确保端口可用：默认端口被占时先尝试结束
// 自家旧 mihomo 孤儿进程，杀不掉/识别不了就成对换空闲端口。
// 返回给面板看的人话说明（空 = 一切正常）。
func ensureGuardianPorts() string {
	mixed, ctrl, dns := guardianDefaultMixedPort, guardianDefaultCtrlPort, guardianDefaultDNSPort
	allFree := func() bool { return portFree(mixed) && portFree(ctrl) && udpPortFree(dns) }
	if allFree() {
		setGuardianPorts(mixed, ctrl, dns)
		return ""
	}
	if killOrphanKernelOnPorts([]int{mixed, ctrl, dns}) {
		for i := 0; i < 20; i++ {
			if allFree() {
				setGuardianPorts(mixed, ctrl, dns)
				return "旧版程序还占着端口，已自动清理旧内核，端口恢复正常"
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	newMixed, newCtrl, newDNS := mixed, ctrl, dns
	if !portFree(mixed) {
		newMixed = pickFreePort(mixed+1, ctrl)
	}
	if !portFree(ctrl) {
		newCtrl = pickFreePort(ctrl+1, newMixed)
	}
	if !udpPortFree(dns) {
		newDNS = pickFreeUDPPort(dns + 1)
	}
	setGuardianPorts(newMixed, newCtrl, newDNS)
	return fmt.Sprintf("旧版程序还占着端口且没能自动清理，已换到新端口（混合 %d / 控制 %d / DNS %d），不影响使用", newMixed, newCtrl, newDNS)
}

// cleanKernelCache 清理内核缓存文件：旧孤儿锁着 cache.db 会让新内核报
// [CacheFile] can't open cache file。删不掉也不阻塞（配置里已关 profile 存储）。
func cleanKernelCache() {
	for _, name := range []string{"cache.db", "cache.db-shm", "cache.db-wal"} {
		os.Remove(filepath.Join(guardianDir(), name))
	}
}

func guardianDir() string {
	if d := os.Getenv("FVG_DATA_DIR"); d != "" {
		g := filepath.Join(d, "guardian")
		os.MkdirAll(g, 0o700)
		return g
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	d := filepath.Join(base, "HomeIPHunter", "guardian")
	os.MkdirAll(d, 0o700)
	return d
}

func guardianSubFile() string { return filepath.Join(guardianDir(), "subscription.txt") }

func loadGuardianSub() string {
	b, err := os.ReadFile(guardianSubFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func guardianLocalPortFile() string { return filepath.Join(guardianDir(), "localport.txt") }

func loadGuardianLocalPort() string {
	b, err := os.ReadFile(guardianLocalPortFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func saveGuardianLocalPort(s string) {
	if s == "" {
		os.Remove(guardianLocalPortFile())
		return
	}
	os.WriteFile(guardianLocalPortFile(), []byte(s), 0o600)
}

// detectLocalProxyFronts 探测本机已开启的 VPN/代理软件端口（Clash/v2rayN/免费VPN 等），
// 它们没有节点链接也没关系：只要本地开了代理端口，就能当前置。
// 并行探测 + 10 秒缓存：status 接口每 2 秒轮询，串行探测会把面板卡住。
var localFrontCacheMu sync.Mutex
var localFrontCache []frontProxy
var localFrontCacheAt time.Time

func detectLocalProxyFronts() []frontProxy {
	localFrontCacheMu.Lock()
	if time.Since(localFrontCacheAt) < 10*time.Second {
		out := localFrontCache
		localFrontCacheMu.Unlock()
		return out
	}
	localFrontCacheMu.Unlock()
	ports := []int{7890, 7897, 10808, 10809, 20171, 33210, 1080, 8080, 8888, 1086, 8118, 7891, 7892}
	if p := loadGuardianLocalPort(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			ports = append([]int{n}, ports...)
		}
	}
	type hit struct{ port int }
	ch := make(chan hit, len(ports))
	seen := map[int]bool{}
	var wg sync.WaitGroup
	for _, p := range ports {
		if seen[p] || p == mixedPort() {
			continue
		}
		seen[p] = true
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), 300*time.Millisecond)
			if err != nil {
				return
			}
			conn.Close()
			ch <- hit{p}
		}(p)
	}
	go func() { wg.Wait(); close(ch) }()
	var found []int
	for h := range ch {
		found = append(found, h.port)
	}
	sort.Ints(found)
	var out []frontProxy
	for _, p := range found {
		name := fmt.Sprintf("本地代理-%d", p)
		block := fmt.Sprintf("  - name: %q\n    type: socks5\n    server: 127.0.0.1\n    port: %d\n    udp: true", name, p)
		out = append(out, frontProxy{Name: name, Block: block, Kind: "alt"})
	}
	localFrontCacheMu.Lock()
	localFrontCache, localFrontCacheAt = out, time.Now()
	localFrontCacheMu.Unlock()
	return out
}

func saveGuardianSub(s string) {
	if s == "" {
		os.Remove(guardianSubFile())
		return
	}
	os.WriteFile(guardianSubFile(), []byte(s), 0o600)
}

// ---------- 前置池：Clash YAML proxies 原样透传（改名防重名） ----------
type frontProxy struct {
	Name  string
	Block string // 已缩进好的 YAML 条目（"  - name: ..."）
	Kind  string // masque / alt（本地代理、机场订阅）
}

var reProxyName = regexp.MustCompile(`(?m)^(\s*(?:-\s*)?name:\s*).*$`)
var reProxyNameFlow = regexp.MustCompile(`name:\s*("[^"]*"|'[^']*'|[^,}\]]+)`)
var reProxyType = regexp.MustCompile(`(?m)(?:^|\s)type:\s*([a-z0-9-]+)`)

// frontInfoKeywords 信息/保底节点名关键词：这类条目不是真节点
// （机场订阅常把「内置·保底」「剩余流量」「到期时间」排在最前），
// 取样前跳过，否则前 N 条全是失效保底、真节点一条取不到
// （2026-12-18 用户 300 条订阅实锤）。
var frontInfoKeywords = []string{"保底", "剩余流量", "到期", "过期", "官网", "订阅", "续费", "流量重置"}

// parseFrontProxies 从 Clash YAML 文本提取 proxies 条目。
// 只保留能做 TCP 前置的协议（ss/vmess/vless/trojan）；跳过占位节点
// （server 0.0.0.0）、SNI 指向 microsoft.com 的节点（用户规则：
// 不向其发数据）和信息/保底节点。合格条目超过 limit 时全表均匀
// 抽样（步长抽样覆盖不同地区），不再只取前 limit 条。
func parseFrontProxies(text string, limit int) []frontProxy {
	out, _ := parseFrontProxiesWithTotal(text, limit)
	return out
}

// parseFrontProxiesWithTotal 同 parseFrontProxies，另返回抽样前
// 合格条目总数，面板文案用（已解析 X 条，抽样测速 Y 条）。
func parseFrontProxiesWithTotal(text string, limit int) ([]frontProxy, int) {
	lines := strings.Split(text, "\n")
	inProxies := false
	var entries [][]string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			entries = append(entries, cur)
			cur = nil
		}
	}
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if !inProxies {
			if trim == "proxies:" || strings.HasSuffix(trim, "proxies:") && !strings.HasPrefix(ln, " ") && !strings.HasPrefix(ln, "\t") {
				inProxies = true
			}
			continue
		}
		// 顶层新键（无缩进、非列表项）结束 proxies 段
		if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' && !strings.HasPrefix(ln, "-") {
			break
		}
		if strings.HasPrefix(trim, "- ") || trim == "-" {
			flush()
			cur = []string{ln}
		} else if len(cur) > 0 {
			cur = append(cur, ln)
		}
	}
	flush()

	// 先收集全部合格条目（保留原始块，改名在抽样后做）
	var qualified [][]string
	for _, e := range entries {
		block := strings.Join(e, "\n")
		m := reProxyType.FindStringSubmatch(block)
		if m == nil {
			continue
		}
		switch m[1] {
		case "ss", "vmess", "vless", "trojan":
		default:
			continue
		}
		if strings.Contains(block, "0.0.0.0") || strings.Contains(block, "microsoft.com") {
			continue
		}
		origName := frontOriginalName(block)
		if origName == "" {
			continue // 无 name 字段无法安全改名，跳过而非生成坏引用
		}
		info := false
		for _, kw := range frontInfoKeywords {
			if strings.Contains(origName, kw) {
				info = true
				break
			}
		}
		if info {
			continue
		}
		qualified = append(qualified, e)
	}
	total := len(qualified)

	// 全表均匀抽样：步长 = 总数/limit，覆盖前中后段不同地区
	sampled := qualified
	if limit > 0 && total > limit {
		sampled = make([][]string, 0, limit)
		for i := 0; i < limit; i++ {
			sampled = append(sampled, qualified[i*total/limit])
		}
	}

	var out []frontProxy
	for _, e := range sampled {
		name := fmt.Sprintf("前置-%02d", len(out)+1)
		// 归一化缩进：首行 "  - "，其余行统一加两空格基准
		norm := normalizeProxyBlock(e)
		if reProxyName.MatchString(norm) {
			norm = reProxyName.ReplaceAllString(norm, "${1}\""+name+"\"")
		} else if reProxyNameFlow.MatchString(norm) {
			// v61.5 flow 风格 {name: x, type: ss}: 旧改名只认行首
			// "- name:"，改名失败时组里引用"前置-01"而 proxies 里
			// 根本没有这个名字，Mihomo 报 proxy group not found。
			norm = reProxyNameFlow.ReplaceAllString(norm, "name: \""+name+"\"")
		} else {
			continue
		}
		out = append(out, frontProxy{Name: name, Block: norm, Kind: "alt"})
	}
	return out, total
}

// frontOriginalName 取条目原始 name（改名前），信息节点识别用。
func frontOriginalName(block string) string {
	if m := regexp.MustCompile(`(?m)^\s*(?:-\s*)?name:\s*(.+)$`).FindStringSubmatch(block); m != nil {
		return strings.Trim(strings.TrimSpace(m[1]), "\"'")
	}
	if m := reProxyNameFlow.FindStringSubmatch(block); m != nil {
		return strings.Trim(strings.TrimSpace(m[1]), "\"'")
	}
	return ""
}

func normalizeProxyBlock(lines []string) string {
	// 找到首行 "- " 的列位置，整体平移到 2 空格基准
	first := lines[0]
	idx := strings.Index(first, "- ")
	shift := 2 - idx
	var out []string
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		if shift >= 0 {
			out = append(out, strings.Repeat(" ", shift)+ln)
		} else {
			cut := -shift
			if len(ln) > cut && strings.TrimSpace(ln[:cut]) == "" {
				ln = ln[cut:]
			}
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// buildFrontPool 前置池分两类：MASQUE（连接①纯 WARP）与 alt
// （本地代理/机场订阅，连接②的加速前置，①没通时②也能靠它开）。
func buildFrontPool() (masque []frontProxy, alt []frontProxy) {
	masque = masqueFronts()
	if !chainEnabled() {
		return masque, nil // v61.8.16 总开关关：不加载机场订阅、不探测本地代理
	}
	alt = append(alt, detectLocalProxyFronts()...)
	if sub := loadGuardianSub(); sub != "" {
		if txt, err := guardianFetchText(sub); err == nil {
			alt = append(alt, parseFrontProxies(txt, 40)...)
		}
	}
	return masque, alt
}

func hasAltFrontConfig() bool {
	if !chainEnabled() {
		return false
	}
	return loadGuardianSub() != "" || len(detectLocalProxyFronts()) > 0
}

func guardianFetchText(u string) (string, error) {
	c := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "clash.meta")
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return string(b), err
}

// ---------- 家宽层：从现有筛选取节点，提取证书生成 openvpn 条目 ----------
func extractOVPNBlock(cfg, tag string) string {
	re := regexp.MustCompile(`(?s)<` + tag + `>\s*(.*?)\s*</` + tag + `>`)
	m := re.FindStringSubmatch(cfg)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func indentBlock(s, pad string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = pad + strings.TrimRight(lines[i], " \t\r")
	}
	return strings.Join(lines, "\n")
}

type homeEntry struct {
	Name, IP, Country, Block string
}

func buildHomeEntries(cc string, limit int) []homeEntry { return buildHomeEntriesPref(cc, limit, "") }

func buildHomeEntriesPref(cc string, limit int, preferredIP string) []homeEntry {
	nodes := filtered(cc, "tcp", true, 0)
	var out []homeEntry
	for _, n := range nodes {
		if !n.HasConfig || n.IP == "" {
			continue
		}
		ca := extractOVPNBlock(n.cfgOrig, "ca")
		cert := extractOVPNBlock(n.cfgOrig, "cert")
		key := extractOVPNBlock(n.cfgOrig, "key")
		if ca == "" || cert == "" || key == "" {
			continue
		}
		name := fmt.Sprintf("%s家宽-%02d %s", n.Country, len(out)+1, n.IP)
		var b strings.Builder
		fmt.Fprintf(&b, "  - name: %q\n", name)
		b.WriteString("    type: openvpn\n")
		fmt.Fprintf(&b, "    server: %q\n", n.IP)
		fmt.Fprintf(&b, "    port: %d\n", n.Port)
		b.WriteString("    proto: tcp\n    dev: tun\n    cipher: AES-128-CBC\n")
		b.WriteString("    data-ciphers: [AES-128-CBC]\n    auth: SHA1\n    udp: true\n")
		b.WriteString("    handshake-timeout: 15\n")
		fmt.Fprintf(&b, "    dialer-proxy: %q\n", guardianFrontGroup)
		b.WriteString("    ca: |\n" + indentBlock(ca, "      ") + "\n")
		b.WriteString("    cert: |\n" + indentBlock(cert, "      ") + "\n")
		b.WriteString("    key: |\n" + indentBlock(key, "      "))
		out = append(out, homeEntry{Name: name, IP: n.IP, Country: n.Country, Block: b.String()})
	}
	if preferredIP != "" {
		sort.SliceStable(out, func(i, j int) bool { return out[i].IP == preferredIP && out[j].IP != preferredIP })
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// buildGuardianYAML 双连接配置：出口选择组决定系统流量走哪条连接——
// ①WARP连接（纯 MASQUE，可单独用）/ ②家宽守护（dialer-proxy 经前置自动链式）。
// cp.cloudflare.com 固定走前置测试组，供逐条真拨号诊断。
func buildGuardianYAML(masque []frontProxy, alt []frontProxy, home []homeEntry, secret string) string {
	// v61.5: 组引用必须与 proxies 定义一一对应。重名（缓存重复端点）
	// 或 Block 里没有该 name（改名失败）都会让 Mihomo 报
	// proxy group '前置测试' references '前置-01' not found，整份
	// 配置加载失败。生成前去重并剔除名实不符条目。
	seen := map[string]bool{}
	valid := func(name, block string) bool {
		if name == "" || seen[name] {
			return false
		}
		if !strings.Contains(block, "name: \""+name+"\"") && !strings.Contains(block, "name: '"+name+"'") {
			return false
		}
		seen[name] = true
		return true
	}
	var m2, a2 []frontProxy
	for _, f := range masque {
		if valid(f.Name, f.Block) {
			m2 = append(m2, f)
		}
	}
	for _, f := range alt {
		if valid(f.Name, f.Block) {
			a2 = append(a2, f)
		}
	}
	masque, alt = m2, a2
	var h2 []homeEntry
	for _, h := range home {
		if valid(h.Name, h.Block) {
			h2 = append(h2, h)
		}
	}
	home = h2
	front := append(append([]frontProxy{}, masque...), alt...)
	var b strings.Builder
	fmt.Fprintf(&b, "mixed-port: %d\nallow-lan: false\nmode: rule\nipv6: true\nlog-level: warning\nfind-process-mode: off\nsniffer:\n  enable: false\n", mixedPort()) // v55 减负
	fmt.Fprintf(&b, "external-controller: 127.0.0.1:%d\nsecret: %q\n", ctrlPort(), secret)
	b.WriteString("profile:\n  store-selected: false\n  store-fake-ip: false\n")
	b.WriteString(tunYAMLBlock())
	// v23 智能分流 + DNS 分流：国内直连/国内 DNS，国外走隧道/DoH
	b.WriteString(buildDNSBlock(currentRouteMode()))
	b.WriteString("proxies:\n")
	for _, f := range front {
		b.WriteString(f.Block + "\n")
	}
	for _, h := range home {
		b.WriteString(h.Block + "\n")
	}
	group := func(name string, members []string) {
		fmt.Fprintf(&b, "  - name: %q\n    type: select\n    proxies:\n", name)
		if len(members) == 0 {
			members = []string{"DIRECT"}
		}
		for _, m := range members {
			fmt.Fprintf(&b, "      - %q\n", m)
		}
	}
	names := func(fs []frontProxy) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Name)
		}
		return out
	}
	homeNames := make([]string, len(home))
	for i, h := range home {
		homeNames[i] = h.Name
	}
	b.WriteString("proxy-groups:\n")
	group(guardianWarpGroup, names(masque))
	// v56 回v29基线：纯WARP单端点出口，不聚合（聚合实测拖速）
	group(guardianFrontGroup, names(front))
	group(guardianFrontTestGroup, names(front))
	group(guardianHomeGroup, homeNames)
	exitMembers := []string{guardianWarpGroup}
	if len(home) > 0 {
		exitMembers = append(exitMembers, guardianHomeGroup)
	}
	group(guardianExitGroup, exitMembers)
	b.WriteString("rules:\n")
	b.WriteString(buildRouteRules(currentRouteMode()))
	return b.String()
}

// ---------- Mihomo 内核：内嵌官方 release（独立二进制，GPL-3.0） ----------
// v14 自愈（2026-12-13 真机 0xc0000005）：旧版 ensureKernel 只看缓存 exe
// 大小 >1MB 就永不重释，缓存损坏/被杀毒改动/释放写一半都会启动即崩且不自愈。
// 现在：带版本号的新文件名绕开旧缓存 + 释放到临时文件、fsync、SHA-256 校验、
// 原子改名；启动冒烟（-v）或配置预检（-t）崩溃时自动删掉重释再试一次。
// externalKernelPath 安卓壳通过环境变量传入的内核路径（v30）：内核以
// libmihomo.so 随 APK 装进 nativeLibraryDir，那是安卓允许执行的位置；
// 从 App 数据目录释放执行会被 SELinux 拒（真机 permission denied）。
func externalKernelPath() string {
	return strings.TrimSpace(os.Getenv("HG_KERNEL_PATH"))
}

func kernelPath() string {
	if p := externalKernelPath(); p != "" {
		return p
	}
	// 带 compatible 后缀绕开 v14 的 v3 内核缓存（真机启动即崩那份）
	name := "mihomo-" + mihomoVersion + "-compatible"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(guardianDir(), name)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// kernelIntact 缓存内核是否完好：内嵌版必须大小+哈希全对上才算数，
// 只看大小正是 v12 之前缓存损坏永不自愈的根源。
func kernelIntact(kp string) bool {
	st, err := os.Stat(kp)
	if err != nil || st.Size() <= 1<<20 {
		return false
	}
	if len(embeddedKernelZip) == 0 {
		return true // 非 Windows 无内嵌包，下载版只查大小
	}
	if st.Size() != embeddedKernelExeSize {
		return false
	}
	sum, err := fileSHA256(kp)
	return err == nil && sum == embeddedKernelExeSHA256
}

// extractKernelZip 把 zip 里的 exe 释放到 kp：先写临时文件、fsync、校验哈希，
// 再改名就位。写一半被杀/被拦截只会留下临时文件，不会污染正式内核。
func extractKernelZip(data []byte, kp string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".exe") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		tmp := fmt.Sprintf("%s.tmp-%d", kp, os.Getpid())
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, rc); err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		if err := out.Sync(); err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return err
		}
		if len(embeddedKernelZip) > 0 && bytes.Equal(data, embeddedKernelZip) {
			sum, err := fileSHA256(tmp)
			if err != nil || sum != embeddedKernelExeSHA256 {
				os.Remove(tmp)
				return fmt.Errorf("内核释放后哈希校验失败（文件可能被杀毒软件改动）")
			}
		}
		if err := os.Rename(tmp, kp); err != nil {
			// Windows 上目标被占用时改名会失败：删掉旧的再改名
			os.Remove(kp)
			if err := os.Rename(tmp, kp); err != nil {
				os.Remove(tmp)
				return fmt.Errorf("内核就位失败：%v（旧内核可能还被占用，先退出后台再试）", err)
			}
		}
		return nil
	}
	return fmt.Errorf("内核包里没找到 exe")
}

func ensureKernel() error {
	kp := kernelPath()
	if externalKernelPath() != "" {
		// 外置内核随 APK 安装、只读：只查存在与大小，绝不释放/删除/重写
		st, err := os.Stat(kp)
		if err != nil {
			return fmt.Errorf("内置内核不见了（%s）：请覆盖安装最新版 APK 后再试", kp)
		}
		if st.Size() <= 1<<20 {
			return fmt.Errorf("内置内核文件异常（%s 只有 %d 字节）：请覆盖安装最新版 APK 后再试", kp, st.Size())
		}
		return nil
	}
	if kernelIntact(kp) {
		return nil
	}
	os.Remove(kp) // 损坏/不完整缓存直接丢弃重释
	if len(embeddedKernelZip) > 0 {
		return extractKernelZip(embeddedKernelZip, kp)
	}
	if len(embeddedKernelGz) > 0 {
		return extractKernelGz(embeddedKernelGz, kp)
	}
	arch := runtime.GOARCH
	asset := fmt.Sprintf("mihomo-%s-%s-%s.zip", runtime.GOOS, arch, mihomoVersion)
	if runtime.GOOS == "windows" && arch == "amd64" {
		// 下载兜底也用兼容构建（v1），无后缀 amd64 是 v3 需 AVX2
		asset = "mihomo-windows-amd64-compatible-" + mihomoVersion + ".zip"
	}
	if runtime.GOOS != "windows" {
		asset = fmt.Sprintf("mihomo-%s-%s-%s.gz", runtime.GOOS, arch, mihomoVersion)
		if runtime.GOOS == "android" && arch == "arm64" {
			asset = "mihomo-android-arm64-v8-" + mihomoVersion + ".gz"
		}
	}
	u := "https://github.com/MetaCubeX/mihomo/releases/download/" + mihomoVersion + "/" + asset
	c := &http.Client{Timeout: 120 * time.Second}
	resp, err := c.Get(u)
	if err != nil {
		return fmt.Errorf("内核下载失败：%v（可手动把 mihomo 放到 %s）", err, kp)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("内核下载 HTTP %d（可手动把 mihomo 放到 %s）", resp.StatusCode, kp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if strings.HasSuffix(asset, ".zip") {
		return extractKernelZip(data, kp)
	}
	if strings.HasSuffix(asset, ".gz") {
		return extractKernelGz(data, kp)
	}
	return fmt.Errorf("当前平台请手动放置内核到 %s", kp)
}

// isKernelCrash 判断是不是内核进程本身崩溃（NTSTATUS 0xc000xxxx，如
// 0xc0000005 访问冲突、0xc0000135 缺 DLL），区别于配置错误 exit status 1。
func isKernelCrash(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "0xc000")
}

func kernelCrashError(err error) error {
	return fmt.Errorf("内核程序在你电脑上启动即崩溃（%v），已自动删除缓存重新释放仍崩。常见原因：杀毒软件拦截/隔离了内核文件，或系统环境问题。内核路径：%s；请到 Windows 安全中心→病毒和威胁防护→保护历史记录看有没有拦截记录，把该文件允许/还原后再试", err, kernelPath())
}

// runKernelOnce 跑一次内核命令；若进程崩溃，自动删缓存重释后重试一次。
func runKernelOnce(args ...string) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, kernelPath(), args...)
		applyHidden(cmd)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			return string(out), nil
		}
		if !isKernelCrash(err) {
			return string(out), err
		}
		if attempt == 1 {
			return string(out), kernelCrashError(err)
		}
		if externalKernelPath() != "" {
			return string(out), fmt.Errorf("内核启动失败（%v）：请覆盖安装最新版 APK 后再试", err)
		}
		// 崩溃自愈：缓存内核可能损坏/被改动，删掉重新释放再试
		os.Remove(kernelPath())
		if e := ensureKernel(); e != nil {
			return string(out), fmt.Errorf("内核崩溃后重新释放失败：%v", e)
		}
	}
	return "", fmt.Errorf("内核运行失败")
}

// runKernelPrecheck 配置预检（v31）：安卓带 TUN fd 时把 fd 作为 fd 3
// 附上再跑 -t，避免配置里 file-descriptor: 3 在预检进程里无效。
func runKernelPrecheck(cfgPath string) (string, error) {
	guardian.mu.Lock()
	tunFd := guardian.tunFd
	guardian.mu.Unlock()
	if tunFd == nil {
		return runKernelOnce("-t", "-d", guardianDir(), "-f", cfgPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, kernelPath(), "-t", "-d", guardianDir(), "-f", cfgPath)
	applyHidden(cmd)
	cmd.ExtraFiles = []*os.File{tunFd}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ---------- external-controller API ----------
func (g *guardianState) ctrl(method, path string, body any) (int, []byte, error) {
	return g.ctrlCtx(currentOpContext(), method, path, body)
}

// ctrlBackground 不挂连接 context 的控制请求（断开后切回出口等收尾动作，
// 连接 context 已取消时也要发得出，且不清除它防旧流程复活）。
func (g *guardianState) ctrlBackground(method, path string, body any) (int, []byte, error) {
	return g.ctrlCtx(context.Background(), method, path, body)
}

func (g *guardianState) ctrlCtx(parent context.Context, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", ctrlPort(), path), rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.ctrlSecret)
	req.Header.Set("Content-Type", "application/json")
	// v33：控制接口挂连接 context + 8 秒硬超时（delay 测速单独放宽），
	// 断开/退出立刻打断，不再单次干等 35 秒。
	timeout := ctrlTimeout
	if strings.Contains(path, "/delay?") {
		// v37：delay API 的 timeout 参数就是单端点上限，HTTP 层只多给
		// 1.5 秒余量。旧版固定 15 秒，死端点能把竞速拖到远超测速超时。
		timeout = 15 * time.Second
		if u, err := url.Parse(path); err == nil {
			if ms, err := strconv.Atoi(u.Query().Get("timeout")); err == nil && ms > 0 {
				timeout = time.Duration(ms)*time.Millisecond + 1500*time.Millisecond
			}
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req = req.WithContext(ctx)
	c := &http.Client{Timeout: timeout}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, nil
}

func (g *guardianState) switchHome(name string) error {
	code, _, err := g.ctrl("PUT", "/proxies/"+url.PathEscape(guardianHomeGroup), map[string]string{"name": name})
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("切换家宽节点 HTTP %d", code)
	}
	return nil
}

func (g *guardianState) switchFront(name string) error {
	code, _, err := g.ctrl("PUT", "/proxies/"+url.PathEscape(guardianFrontGroup), map[string]string{"name": name})
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("切换前置 HTTP %d", code)
	}
	return nil
}

// delayTest 经内核 API 测某节点延迟（会触发其拨号，兼作预热）
func (g *guardianState) delayTest(name string) (int, error) {
	return g.delayTestTimeout(name, 12000)
}

func (g *guardianState) delayTestTimeout(name string, timeoutMs int) (int, error) {
	return g.delayTestURL(name, timeoutMs, traceURL)
}

func (g *guardianState) delayTestURL(name string, timeoutMs int, testURL string) (int, error) {
	q := url.Values{"timeout": {strconv.Itoa(timeoutMs)}, "url": {testURL}}
	code, b, err := g.ctrl("GET", "/proxies/"+url.PathEscape(name)+"/delay?"+q.Encode(), nil)
	if err != nil {
		return 0, err
	}
	if code >= 300 {
		return 0, fmt.Errorf("delay HTTP %d %s", code, strings.TrimSpace(string(b)))
	}
	var j struct {
		Delay int `json:"delay"`
	}
	if json.Unmarshal(b, &j) != nil || j.Delay <= 0 {
		return 0, fmt.Errorf("delay 无结果")
	}
	return j.Delay, nil
}

// probeOnce 见 guardian_probe.go（v38 多目标并行探活）。

func fetchExitIP() string { return fetchExitIPCtx(currentOpContext()) }

// fetchExitIPBackground 断开收尾测出口用，不挂已取消的连接 context。
func fetchExitIPBackground() string { return fetchExitIPCtx(context.Background()) }

func fetchExitIPCtx(parent context.Context) string {
	// v40：出口 IP 改 IP 直连 trace，不查域名（api.ipify.org 的
	// DNS 在用户网络被污染，测出口永远测不到）。1.1.1.1 不通试
	// 1.0.0.1，各分一半超时。
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort()))}
	for _, target := range []string{traceURL, traceURLBackup} {
		ctx, cancel := context.WithTimeout(parent, exitIPTimeout/2)
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
		req, _ := http.NewRequestWithContext(ctx, "GET", target, nil)
		resp, err := c.Do(req)
		if err != nil {
			cancel()
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if ip, _ := parseTrace(string(b)); ip != "" {
			return ip
		}
	}
	return ""
}

// measureWarpExitIPAsync v35：出口 IP 后台测。连接成功后异步测，
// 测到才填面板；失败重试一次仍失败就留空（面板显示未测），绝不
// 把已连通状态拖回失败。写回前校验仍是同一端点且连接还开着，
// 断开/换端点后旧结果不许复活/串写。
func measureWarpExitIPAsync(front string) {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		ip := fetchExitIPBackground()
		if ip == "" {
			continue
		}
		guardian.mu.Lock()
		if guardian.warpOn && guardian.warpFront == front {
			guardian.warpExitIP = ip
		}
		guardian.mu.Unlock()
		return
	}
}

// measureHomeExitIPAsync 同上，家宽出口后台测。
func measureHomeExitIPAsync(home string) {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		ip := fetchExitIPBackground()
		if ip == "" {
			continue
		}
		guardian.mu.Lock()
		if guardian.homeOn && guardian.currentHome == home {
			guardian.exitIP = ip
		}
		guardian.mu.Unlock()
		return
	}
}

// ---------- 双连接生命周期（v17，用户定版） ----------
// 连接①「WARP 连接」：纯 MASQUE，可单独使用，连通接管系统代理。
// 连接②「住宅守护」：①成功后开启（或有本地代理/机场前置时也可开），
// 家宽链式出口。关②不影响①；关①时②自动停并恢复系统代理。
// 两条连接共用一个 Mihomo 内核，出口选择组决定系统流量走哪条。

func (g *guardianState) switchGroup(group, name string) error {
	code, _, err := g.ctrl("PUT", "/proxies/"+url.PathEscape(group), map[string]string{"name": name})
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("切换 %s HTTP %d", group, code)
	}
	return nil
}

func (g *guardianState) switchWarp(name string) error {
	return g.switchGroup(guardianWarpGroup, name)
}

func (g *guardianState) switchExit(name string) error {
	return g.switchGroup(guardianExitGroup, name)
}

func (g *guardianState) switchExitBackground(name string) error {
	code, _, err := g.ctrlBackground("PUT", "/proxies/"+url.PathEscape(guardianExitGroup), map[string]string{"name": name})
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("切换 %s HTTP %d", guardianExitGroup, code)
	}
	return nil
}

// startKernelLocked 确保内核在跑且配置含所需家宽国家。opMu 必须已持有。
// 配置不合用（国家变了/之前没家宽）时重启内核，①的已选端点尽量保留。
func startKernelLocked(cc string, needHome bool, which string, pref ...string) error {
	prefIP := ""
	if len(pref) > 0 {
		prefIP = pref[0]
	}
	guardian.mu.Lock()
	running := guardian.running
	configCC := guardian.configCC
	hasHome := len(guardian.homeNames) > 0
	prefInConfig := prefIP == ""
	for _, ip := range guardian.homeIPs {
		if ip == prefIP {
			prefInConfig = true
		}
	}
	guardian.mu.Unlock()
	if running && (!needHome || (hasHome && configCC == cc && prefInConfig)) {
		return nil
	}
	if running {
		stopKernelLocked()
	}
	setStartProgress(which, 10, "正在准备内核…")
	if err := ensureKernel(); err != nil {
		return err
	}
	if _, err := runKernelOnce("-v"); err != nil {
		if isKernelCrash(err) || strings.Contains(err.Error(), "启动即崩溃") {
			return err
		}
		return fmt.Errorf("内核冒烟测试失败：%v", err)
	}
	// 端口自愈：旧版孤儿占端口是 v17 真机未连通的真因，先清理/换端口再起内核
	if note := ensureGuardianPorts(); note != "" {
		guardian.mu.Lock()
		guardian.portNote = note
		guardian.mu.Unlock()
		setStartProgress(which, 15, note+"…")
	}
	cleanKernelCache()
	setStartProgress(which, 20, "正在拉端点池与家宽节点…")
	masque, alt := buildFrontPool()
	if len(masque) == 0 && len(alt) == 0 {
		if isFirstRun() {
			return fmt.Errorf("还没有 WARP 账户：请先注册新账户或导入已有密钥，再开启连接")
		}
		return fmt.Errorf("WARP 账户不可用且没探测到本地代理：检查网络后重试，或先打开 VPN/机场再开")
	}
	home := buildHomeEntriesPref(cc, 16, prefIP)
	if needHome && len(home) == 0 {
		suggest := homeCountrySuggest(cc)
		guardian.mu.Lock()
		guardian.homeSuggestCC = suggest
		guardian.mu.Unlock()
		if suggest != "" {
			return fmt.Errorf("%s暂时没有可用的家宽 TCP 节点（来源 vpngate.net），%s有节点，点下面一键切换", countryLabel(cc), countryLabel(suggest))
		}
		return fmt.Errorf("没有可用的家宽 TCP 节点（来源 vpngate.net），先等列表刷新完再试")
	}
	guardian.mu.Lock()
	guardian.homeSuggestCC = ""
	guardian.mu.Unlock()
	return spawnKernelLocked(masque, alt, home, cc, "", "", needHome, which)
}

// kernelPortConnectable v43：TCP 能连上即端口已监听（单次 400ms 上限）。
func kernelPortConnectable(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// waitKernelReady v43：轮询 check，任一端口可连即就绪；硬超时到点
// 立刻返回未就绪（不再 40×8 秒叠加）；ctx 取消/内核退出立刻返回。
func waitKernelReady(ctx context.Context, timeout time.Duration, check func() (bool, string), exited func() string) (bool, string) {
	deadline := time.Now().Add(timeout)
	for {
		if ok, via := check(); ok {
			return true, via
		}
		if exited != nil && exited() != "" {
			return false, "内核已退出:" + exited()
		}
		if ctx != nil && ctx.Err() != nil {
			return false, "已取消"
		}
		if !time.Now().Before(deadline) {
			return false, "超时"
		}
		wait := 200 * time.Millisecond
		if remain := time.Until(deadline); remain < wait {
			wait = remain
		}
		if ctx != nil {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return false, "已取消"
			}
		} else {
			time.Sleep(wait)
		}
	}
}

// spawnKernelLocked 用给定池子写配置并启动内核、等 API 就绪（v32 抽取）：
// 完整启动与安卓接管快速重启共用；接管重启复用已验证池子，不重拉
// 端点池/家宽列表，TUN 黑洞窗口压到最短。opMu 已持有、内核未在跑。
func spawnKernelLocked(masque, alt []frontProxy, home []homeEntry, cc, warpFrontSel, currentHomeSel string, needHome bool, which string) error {
	secretBytes := make([]byte, 16)
	rand.Read(secretBytes)
	secret := hex.EncodeToString(secretBytes)
	cfg := buildGuardianYAML(masque, alt, home, secret)
	cfgPath := filepath.Join(guardianDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return err
	}
	// v32：带 TUN fd 时不跑预检——预检进程碰 fd 可能扰乱 TUN 状态，
	// 且接管窗口要压短；配置由同一生成器产出，启动后 API 回读验证。
	guardian.mu.Lock()
	hasTunFd := guardian.tunFd != nil
	guardian.mu.Unlock()
	if out, err := func() (string, error) {
		if hasTunFd {
			return "", nil
		}
		return runKernelPrecheck(cfgPath)
	}(); err != nil {
		if strings.Contains(err.Error(), "启动即崩溃") {
			return err
		}
		return fmt.Errorf("内核配置预检失败：%v；%s", err, tailLines(out, 3))
	}
	setStartProgress(which, 30, "正在启动内核…")
	cmd := exec.Command(kernelPath(), "-d", guardianDir(), "-f", cfgPath)
	applyHidden(cmd)
	// v31 安卓全机接管：TUN fd 作为子进程 fd 3 继承，配置
	// tun.file-descriptor: 3 由内核接管 VpnService 的 TUN。
	guardian.mu.Lock()
	tunFd := guardian.tunFd
	guardian.mu.Unlock()
	if tunFd != nil {
		cmd.ExtraFiles = []*os.File{tunFd}
	}
	// v29 本机零日志：默认日志只进内存不写文件；诊断模式才同时落盘
	logFile, err := kernelLogWriter()
	if err != nil {
		return fmt.Errorf("内核日志文件创建失败：%v", err)
	}
	if logFile != nil {
		cmd.Stdout = io.MultiWriter(kernelLogMem, logFile)
		cmd.Stderr = io.MultiWriter(kernelLogMem, logFile)
	} else {
		cmd.Stdout = kernelLogMem
		cmd.Stderr = kernelLogMem
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			logFile.Close()
		}
		return fmt.Errorf("内核启动失败：%v", err)
	}
	if logFile != nil {
		logFile.Close()
	}
	go func() {
		err := cmd.Wait()
		guardian.mu.Lock()
		if guardian.cmd == cmd {
			if err != nil {
				guardian.kernelExit = err.Error()
			} else {
				guardian.kernelExit = "正常退出"
			}
		}
		guardian.mu.Unlock()
	}()

	guardian.mu.Lock()
	guardian.running = true
	guardian.kernelTunOn = tunFd != nil
	guardian.lastMasque, guardian.lastAlt, guardian.lastHome = masque, alt, home
	guardian.kernelExit = ""
	guardian.cmd = cmd
	guardian.ctrlSecret = secret
	guardian.startedAt = time.Now()
	guardian.configCC = cc
	guardian.country = cc
	guardian.masqueNames = nil
	guardian.altNames = nil
	guardian.frontNames = nil
	for _, f := range masque {
		guardian.masqueNames = append(guardian.masqueNames, f.Name)
		guardian.frontNames = append(guardian.frontNames, f.Name)
	}
	for _, f := range alt {
		guardian.altNames = append(guardian.altNames, f.Name)
		guardian.frontNames = append(guardian.frontNames, f.Name)
	}
	guardian.frontCount = len(guardian.frontNames)
	guardian.homeNames = nil
	guardian.homeIPs = map[string]string{}
	for _, h := range home {
		guardian.homeNames = append(guardian.homeNames, h.Name)
		guardian.homeIPs[h.Name] = h.IP
	}
	if len(home) > 0 && !guardian.homeOn {
		guardian.currentHome = home[0].Name
		guardian.currentIP = home[0].IP
	}
	guardian.stopCh = make(chan struct{})
	stopCh := guardian.stopCh
	warpFront := guardian.warpFront
	guardian.mu.Unlock()

	setStartProgress(which, 38, "内核启动中，等它就绪…")
	// v43 就绪判断修复：真机 v42 内核日志已 Mixed proxy listening，
	// 界面却卡 38% 三分钟。根因：旧版只认控制 API GET /version==200，
	// 单次 ctrl 超时 8 秒 × 循环 40 次，最长可等约 340 秒；API 不回
	// （或回非 200）时混合端口明明已监听也不算就绪。
	// 新标准：混合端口或控制端口任一 TCP 可连即就绪，整体硬超时
	// kernelReadyTimeout(10秒)，超时人话报错带诊断，不卡 38%。
	ready, readyVia := waitKernelReady(currentOpContext(), kernelReadyTimeout,
		func() (bool, string) {
			if kernelPortConnectable(mixedPort()) {
				return true, fmt.Sprintf("混合端口127.0.0.1:%d可连", mixedPort())
			}
			if kernelPortConnectable(ctrlPort()) {
				return true, fmt.Sprintf("控制端口127.0.0.1:%d可连", ctrlPort())
			}
			return false, ""
		},
		func() string {
			guardian.mu.Lock()
			defer guardian.mu.Unlock()
			return guardian.kernelExit
		})
	if err := opErr(); err != nil && !ready {
		stopKernelLocked()
		return err
	}
	guardian.mu.Lock()
	guardian.probeDiag = append(guardian.probeDiag,
		fmt.Sprintf("v43内核就绪 ready=%v via=%s mixed=%d ctrl=%d", ready, readyVia, mixedPort(), ctrlPort()))
	guardian.mu.Unlock()
	if !ready {
		guardian.mu.Lock()
		exited := guardian.kernelExit
		guardian.mu.Unlock()
		stopKernelLocked()
		tail := kernelLogTail()
		if strings.Contains(tail, "Only one usage") || strings.Contains(tail, "bind:") {
			return fmt.Errorf("旧版程序还占着端口，自动清理和换端口都没成功：先点右上角退出程序，或在任务管理器结束 mihomo 进程后再开。内核日志：%s", tail)
		}
		return fmt.Errorf("内核启动超时（%s内混合端口%d/控制端口%d都连不上，退出状态：%s）。点BUG抓取发报告。内核日志：%s",
			kernelReadyTimeout, mixedPort(), ctrlPort(), exited, tail)
	}
	// 重启后恢复①已选端点
	if warpFront != "" {
		guardian.switchWarp(warpFront)
		guardian.switchFront(warpFront)
	}
	go guardianLoop(stopCh)
	return nil
}

// stopKernelLocked 杀内核（不恢复系统代理，调用方决定）。opMu 已持有或强制退出路径。
func stopKernelLocked() {
	guardian.mu.Lock()
	guardian.running = false
	if guardian.stopCh != nil {
		close(guardian.stopCh)
		guardian.stopCh = nil
	}
	cmd := guardian.cmd
	guardian.cmd = nil
	guardian.sysProxyOn = false
	guardian.tunOn = false
	guardian.kernelTunOn = false
	guardian.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
	}
}

func setWarpPhase(p string) { setWarpProgress(-1, p) }

func setHomePhase(p string) { setHomeProgress(-1, p) }

// setWarpProgress 更新连接①进度条（pct<0 只改文字，0–100 改百分比）
func setWarpProgress(pct int, phase string) {
	guardian.mu.Lock()
	// v36：已取消的旧连接流程不许再写进度——真机 v35 点断开后竞速
	// 回调继续 setWarpProgress(66,测速中…)，面板看着像没断开。
	if guardian.opCtx != nil && guardian.opCtx.Err() != nil && phase != "" {
		guardian.mu.Unlock()
		return
	}
	if pct >= 0 {
		if pct > 100 {
			pct = 100
		}
		guardian.warpPct = pct
	}
	if phase != "" {
		guardian.warpPhase = phase
	}
	guardian.mu.Unlock()
}

func setHomeProgress(pct int, phase string) {
	guardian.mu.Lock()
	if guardian.opCtx != nil && guardian.opCtx.Err() != nil && phase != "" {
		guardian.mu.Unlock()
		return
	}
	if pct >= 0 {
		if pct > 100 {
			pct = 100
		}
		guardian.homePct = pct
	}
	if phase != "" {
		guardian.homePhase = phase
		guardian.phase = phase
	}
	guardian.mu.Unlock()
}

// setStartProgress 内核准备阶段的进度，按正在开启的连接分发
func setStartProgress(which string, pct int, phase string) {
	if which == "home" {
		setHomeProgress(pct, phase)
	} else {
		setWarpProgress(pct, phase)
	}
}

// tryUseWarp 切到候选端点并真流量验证，通了才算连上（opMu 已持有）
func tryUseWarp(a delayRes, homeOn bool, all []delayRes, timeoutMs int) bool {
	if opErr() != nil {
		return false
	}
	if err := guardian.switchWarp(a.name); err != nil {
		return false
	}
	guardian.switchFront(a.name)
	if !homeOn {
		guardian.switchExit(guardianWarpGroup)
	}
	// v35 简化连接（真机 v30–v34 反复卡 88% 后换思路）：真流量探活
	// 通过即判定 WARP 通，直接接管。测出口 IP 改后台异步（测到再
	// 显示、失败不影响已连接），DNS 热重载+再探活+降级重载串行链
	// 全部移出连接路径——旧链在 88% 后串了测出口 8s、重载 4 个控制
	// 请求、再探活、降级再重载、接管等待，任一步慢都像卡死，
	// 进度文案还冻结在 88%。bootstrap DNS（国内+国外普通 UDP）
	// 本身可用；dnsTunnelReady 只置标志，下次内核启动（安卓 TUN
	// 重启/重连）时配置自然带 ready DNS，不再热重载打断刚通的链路。
	// v42 安卓跳过探活直达接管：真机 v41 日志探活 TCP 已匹配出口
	// 选择[IPv6·H3]拨 1.1.1.1/1.0.0.1/[2606:4700:4700::1001]:443
	// 但无完成下文、永远卡 88%——探活这关在安卓过不去。竞速延迟
	// 通即判定可用，直接请求 VPN 权限进 TUN，以 TUN 真流量/自检
	// 后台验证为准（applyTakeover 内 verifyTunTraffic），失败拆 VPN
	// 回退换下一条。桌面 Windows 已验证探活可用，保持阻塞探活。
	if warpProbeBlocking(isAndroid()) {
		setWarpProgress(88, "端点通了，正在真流量验证…")
		if pr := probeOnceDetailedFor(a.name); !pr.OK {
			// v38：失败原因写进状态，快速换下一条端点（最多 3 条），
			// 不在验证阶段无限卡；全失败时 warpError 带最后探活原因。
			setWarpProgress(88, fmt.Sprintf("端点 %s 真流量不通（%s），换下一条…", a.name, pr.Err))
			return false
		}
	} else {
		setWarpProgress(88, "端点通了，正在请求 VPN 权限接管…")
		guardian.mu.Lock()
		guardian.probeDiag = append(guardian.probeDiag, fmt.Sprintf(
			"v42安卓跳过探活直达接管 端点=%s 协议=%s 来源=%s 延迟=%dms",
			a.name, endpointProto(a.name), endpointSourceLabel(a.name), a.delay))
		guardian.mu.Unlock()
	}
	if opErr() != nil {
		return false // 验证期间点了断开，不许再把状态置成已连接
	}
	setWarpProgress(90, "正在接管流量…（出口 IP 后台测）")
	rank := rankEndpoints(all, timeoutMs, a.name)
	var lines []string
	for _, it := range rank {
		tag := ""
		if it.Recommended {
			tag = " ⭐推荐"
		}
		if it.Current {
			tag += "（当前）"
		}
		lines = append(lines, it.Name+"："+it.Note+tag)
	}
	guardian.mu.Lock()
	guardian.warpOn = true
	guardian.warpFront = a.name
	guardian.warpProto = endpointProto(a.name)
	guardian.syncWarpDelayLocked(a.delay)
	guardian.warpExitIP = "" // v35：后台测到再填，不阻塞连接
	guardian.warpError = ""
	guardian.endpointRank = rank
	guardian.warpResults = append([]string{fmt.Sprintf("已连通：%s（延迟 %dms，最快推荐）", a.name, a.delay)}, lines...)
	guardian.frontResults = guardian.warpResults
	guardian.lastRetest = time.Now()
	guardian.mu.Unlock()
	saveLastGood(a.name, a.delay)
	setDNSTunnelReady(true) // 只置标志，不热重载（v35，见上）
	if !homeOn {
		setWarpProgress(92, "正在接管流量…")
		applyTakeover()
		// v42 安卓直达接管的最终判定：TUN 验证没过（且不是用户拒
		// VPN 权限/仅端口模式）说明这条端点数据面死，拆 VPN 已由
		// applyTakeover 回退完成，这里回滚状态换下一条候选，并把
		// 协议与 TUN 后流量记进诊断，判断 H3/IPv6 数据面是否死。
		if isAndroid() && currentTakeoverMode() != takeoverPort {
			guardian.mu.Lock()
			verified, phase := guardian.vpnVerified, guardian.vpnPhase
			guardian.mu.Unlock()
			up, down := trafficTotals()
			guardian.mu.Lock()
			guardian.probeDiag = append(guardian.probeDiag, fmt.Sprintf(
				"v42接管结果 端点=%s 协议=%s 来源=%s vpnVerified=%v TUN后流量 up=%d down=%d phase=%s",
				a.name, endpointProto(a.name), endpointSourceLabel(a.name), verified, up, down, phase))
			guardian.mu.Unlock()
			if !verified && !strings.Contains(phase, "权限") && !strings.Contains(phase, "拒绝") {
				guardian.mu.Lock()
				guardian.warpOn = false
				guardian.warpError = "全机接管验证没通过（" + phase + "），已拆 VPN 恢复网络，换下一条端点…"
				guardian.mu.Unlock()
				setWarpProgress(88, "这条端点接管没通，换下一条…")
				return false
			}
		}
	}
	if opErr() != nil {
		return false
	}
	setWarpProgress(100, "WARP 已连通")
	scheduleDNSReadyReload()          // v53 后台切 DoH 防污染，不阻塞连接
	go measureWarpExitIPAsync(a.name) // 出口后台测，失败不影响已连接
	runSelfCheck()
	return true
}

// pickWarpLocked v37 快速连接：H3/H2 从第一波就并行，不再等 H3
// 48 条全部超时才开 H2；首波只测 16 条多样化候选（优选/IPv6/投稿、
// IPv4/IPv6、H3/H2 交错），单条 4 秒、首个活端点只等 250ms 就真流量
// 验证。真机安卓 H3 全失败落 H2 的根因组合：池子过大（v4+v6 各 24
// 再复制 H3/H2）、IPv6 在安卓网络无全球路由时仍被优先、UDP/QUIC
// 被运营商/WiFi 丢弃时 H3 只能等超时、旧竞速并发 16 却排 48 条。
func pickWarpLocked() bool {
	guardian.mu.Lock()
	names := append([]string{}, guardian.masqueNames...)
	homeOn := guardian.homeOn
	manual := guardian.manualEndpoint
	guardian.mu.Unlock()
	if len(names) == 0 {
		guardian.mu.Lock()
		guardian.warpError = "没有 MASQUE 端点（注册可能失败，看上方账户状态）"
		guardian.mu.Unlock()
		return false
	}
	pref := loadEndpointSetting().ipPref()
	lg := loadLastGood()
	lastGood := resolveLastGoodName(names, lg.Name)
	ipv6OK := hasGlobalIPv6()
	planned := planWarpRaceCandidates(names, pref, manual, lastGood, ipv6OK)
	if len(planned) == 0 {
		guardian.mu.Lock()
		guardian.warpError = "当前 IPv4/IPv6 选择下没有端点，换「自动（推荐）」再试"
		guardian.mu.Unlock()
		return false
	}
	// 上次成功/手动端点直接真流量秒连，不先测速、不看保存延迟：
	// 它是这台设备真实通过的路。IPv6 端点在当前网络无全球 IPv6 时跳过。
	quick := manual
	if quick == "" {
		quick = lastGood
	}
	if quick != "" && containsString(planned, quick) {
		setWarpProgress(55, "正在用上次成功端点秒连…")
		delay := lg.Delay
		if manual != "" {
			delay = 0
		}
		if tryUseWarp(delayRes{name: quick, delay: delay}, homeOn, []delayRes{{name: quick, delay: delay}}, 4000) {
			return true
		}
		if opErr() != nil {
			return false
		}
		planned = removeString(planned, quick)
	}
	const waveSize = 16
	var all []delayRes
	var aliveAll []delayRes // v39 探活全失败时 TUN 兜底候选
	// v39：最多 3 波。旧版池子近百条可跑 6 波，每波竞速+3 次验证
	// 叠加几分钟，90 秒预算形同虚设；3 波后进 TUN 兜底/报错。
	// v61.8.24：正常端点最多 3 波 48 条，官方段保底保留
	// （capWarpPlanned）——旧版整段截断会把尾部官方段切掉。
	planned = capWarpPlanned(planned, waveSize*3)
	for waveStart := 0; waveStart < len(planned); waveStart += waveSize {
		if opErr() != nil {
			return false
		}
		end := waveStart + waveSize
		if end > len(planned) {
			end = len(planned)
		}
		wave := planned[waveStart:end]
		timeoutMs := 4000
		if waveStart > 0 {
			timeoutMs = 5000
		}
		waveNo := waveStart/waveSize + 1
		setWarpProgress(42, fmt.Sprintf("正在并行连接端点（第 %d 波 H3/H2 一起测，共 %d 条）…", waveNo, len(wave)))
		alive, waveAll := raceDelay(wave, timeoutMs, 250*time.Millisecond,
			func(n string) (int, error) { return guardian.delayTestTimeout(n, timeoutMs) },
			func(done, total, best int) {
				msg := fmt.Sprintf("正在并行连接端点 第 %d 波 %d/%d 条", waveNo, done, total)
				if best > 0 {
					msg += fmt.Sprintf("，目前最快 %dms", best)
				}
				setWarpProgress(42+36*done/total, msg+"…")
			})
		all = append(all, waveAll...)
		aliveAll = append(aliveAll, alive...)
		if opErr() != nil {
			return false
		}
		guardian.mu.Lock()
		guardian.endpointRank = rankEndpoints(all, timeoutMs, "")
		guardian.mu.Unlock()
		// v39 H2/H3 分开验证：交错排序保证两种协议都试到数据面，
		// 不再 3 条全是同协议、另一种协议根本没机会。
		// v42 安卓改 H2/投稿优先、IPv6·H3 最后（真机数据面挂起）。
		tries := interleaveProto(alive)
		if isAndroid() {
			tries = androidTryOrder(alive)
		}
		if len(tries) > maxWarpVerifyTries {
			tries = tries[:maxWarpVerifyTries]
		}
		for _, a := range tries {
			if opErr() != nil {
				return false
			}
			if tryUseWarp(a, homeOn, all, timeoutMs) {
				return true
			}
		}
		// 首波有活端点但真流量没通时继续下一波；全死也继续，
		// 但每波最多约 4–5 秒，不再一口气等 60 条。
		if waveStart+waveSize >= len(planned) {
			break
		}
	}
	if opErr() != nil {
		return false
	}
	// v39 探活不过不卡死：安卓上延迟通但探活数据面不通时，仍进
	// 接管用 TUN 真流量做最终验证（H3、H2 各一条），通即成功。
	if isAndroid() && !homeOn && len(aliveAll) > 0 && opRemaining() > 20*time.Second {
		for _, a := range interleaveProto(aliveAll)[:min(2, len(aliveAll))] {
			if tryWarpTunFallback(a, all) {
				return true
			}
			if opErr() != nil {
				return false
			}
		}
	}
	setWarpProgress(92, "端点没测通，正在逐条真拨号诊断…")
	results := guardian.diagnoseFronts(planned)
	rank := rankEndpoints(all, 4000, "")
	var lines []string
	for _, it := range rank {
		lines = append(lines, it.Name+"："+it.Note)
	}
	guardian.mu.Lock()
	guardian.endpointRank = rank
	guardian.warpResults = append(lines, results...)
	guardian.frontResults = guardian.warpResults
	guardian.warpError = "WARP 端点全部连不上（系统代理未接管，网络不受影响）。先点首页「一键修复」或 WARP 页「刷新端点并测速」换推荐端点；还不行就导入备份密钥/usque-app 里能连的账户验证，或先开本地 VPN/机场加速。逐条诊断看下方。"
	if guardian.lastProbeError != "" {
		guardian.warpError += "最后探活失败：" + guardian.lastProbeError + "。点 BUG 抓取把报告发给维护者。"
	}
	guardian.mu.Unlock()
	return false
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func removeString(list []string, drop string) []string {
	out := list[:0]
	for _, s := range list {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

// retestWarpCandidates 连上后定期复测候选端点，明显更快的不断链切换
// （新端点真流量验证通过才切，失败切回）。只在没开②时做，避免打断家宽。
func retestWarpCandidates() {
	guardian.mu.Lock()
	names := append([]string{}, guardian.masqueNames...)
	current, curDelay, homeOn := guardian.warpFront, guardian.warpDelay, guardian.homeOn
	guardian.lastRetest = time.Now()
	guardian.mu.Unlock()
	if homeOn || current == "" {
		return
	}
	h3, _ := planWarpCandidates(names, loadEndpointSetting().ipPref(), "", loadLastGood().Name)
	var cands []string
	for _, n := range h3 {
		if n != current {
			cands = append(cands, n)
		}
		if len(cands) >= 16 {
			break
		}
	}
	if len(cands) == 0 {
		return
	}
	if curDelay > 1500 {
		setWarpPhase(fmt.Sprintf("当前延迟 %dms 偏高，正在找更快端点…", curDelay))
	}
	alive, all := raceDelay(cands, 6000, 1500*time.Millisecond, func(n string) (int, error) {
		return guardian.delayTestTimeout(n, 6000)
	}, nil)
	if len(alive) == 0 {
		setWarpPhase("")
		return
	}
	best := alive[0]
	// 合并当前端点进推荐列表
	all = append(all, delayRes{name: current, delay: curDelay})
	if !shouldSwitchFaster(curDelay, best.delay) {
		guardian.mu.Lock()
		guardian.endpointRank = rankEndpoints(all, 6000, current)
		guardian.mu.Unlock()
		setWarpPhase("")
		return
	}
	if err := guardian.switchWarp(best.name); err != nil {
		setWarpPhase("")
		return
	}
	guardian.switchFront(best.name)
	if !probeOnce() {
		guardian.switchWarp(current)
		guardian.switchFront(current)
		setWarpPhase("")
		return
	}
	exitIP := fetchExitIP()
	guardian.mu.Lock()
	guardian.warpFront = best.name
	guardian.syncWarpDelayLocked(best.delay)
	if exitIP != "" {
		guardian.warpExitIP = "" // v35：后台测到再填，不阻塞连接
	}
	guardian.endpointRank = rankEndpoints(all, 6000, best.name)
	guardian.warpResults = append([]string{fmt.Sprintf("已自动切换到更快端点：%s（%dms → %dms）", best.name, curDelay, best.delay)}, guardian.warpResults...)
	guardian.frontResults = guardian.warpResults
	guardian.mu.Unlock()
	saveLastGood(best.name, best.delay)
	setWarpPhase("")
}

// warpStart 开启连接①（纯 WARP，可单独使用）
func warpStart() error {
	opCtx := ensureConnectOp()
	opGen := currentOpGen()
	defer endConnectOpFor(opCtx)
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	if err := opErr(); err != nil {
		return err // 还没开始就被断开/退出取消，不连
	}
	guardian.mu.Lock()
	if guardian.warpOn {
		guardian.mu.Unlock()
		return nil
	}
	guardian.warpStarting = true
	guardian.warpError = ""
	cc := guardian.country
	guardian.mu.Unlock()
	defer func() {
		// v36：只清自己这一轮；断开后立刻重连时旧流程收尾不许
		// 把新一轮的 starting/phase 清掉。
		if currentOpGen() != opGen {
			return
		}
		guardian.mu.Lock()
		guardian.warpStarting = false
		guardian.warpPhase = ""
		guardian.mu.Unlock()
	}()
	if cc == "" {
		cc = "JP"
	}
	// v44 安卓连接层换 usque 引擎进进程，TUN fd 直交，不再起 Mihomo
	// 外部进程/混合端口探活。电脑版保持 Mihomo 路线不动。
	// v61.8.2.2（#8）：强制 Psiphon 失败（尤其缺官方核心）不许盖住
	// 真实失败原因、更不许挡住正常连接——记下 Psiphon 提示后
	// 回退正常 MASQUE；MASQUE 也失败时真实握手错误排第一，
	// Psiphon 提示只作附注。开关状态面板必须回显（见 panel）。
	var psiphonForceErr error
	if loadPsiphonSetting().Force {
		if err := startPsiphonFallback(); err == nil {
			return nil
		} else {
			psiphonForceErr = err
		}
	}
	if isAndroid() {
		setWarpProgress(5, "正在准备 usque 引擎与端点池…")
		if err := androidWarpStart(); err != nil {
			perr := psiphonForceErr
			if perr == nil && psiphonShouldTrigger(false, false, true) {
				if e := startPsiphonFallback(); e == nil {
					return nil
				} else {
					perr = e
				}
			}
			msg := warpErrorWithPsiphonNote(err, perr)
			guardian.mu.Lock()
			guardian.warpError = msg
			guardian.mu.Unlock()
			return fmt.Errorf("%s", msg)
		}
		return nil
	}
	setWarpProgress(5, "正在准备内核与端点池…")
	if err := startKernelLocked(cc, false, "warp"); err != nil {
		guardian.mu.Lock()
		guardian.warpError = err.Error()
		guardian.mu.Unlock()
		return err
	}
	if !pickWarpLocked() {
		guardian.mu.Lock()
		homeOn := guardian.homeOn
		guardian.mu.Unlock()
		if !homeOn {
			stopKernelLocked()
			releaseTakeover()
		}
		if err := opErr(); err != nil {
			guardian.mu.Lock()
			if err == errOpTimeout {
				guardian.warpError = err.Error()
			}
			guardian.mu.Unlock()
			return err
		}
		perr := psiphonForceErr
		if perr == nil && psiphonShouldTrigger(false, false, true) {
			if e := startPsiphonFallback(); e == nil {
				return nil
			} else {
				perr = e
			}
		}
		msg := warpErrorWithPsiphonNote(fmt.Errorf("WARP 端点全部连不上（端点失败明细看下方列表/BUG报告）"), perr)
		guardian.mu.Lock()
		guardian.warpError = msg
		guardian.mu.Unlock()
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// warpStop 关闭连接①；②自动停，系统代理恢复，内核退出。
// v33：不等 opMu，连接中点断开立刻生效（forceStopAll）。
func warpStop() {
	forceStopAll()
}

// homeStart 开启连接②（住宅守护）：①已通，或有本地代理/机场前置时可开
// homeStart 开连接②。v26 逻辑：连接中/已连接不许切换国家或节点，
// 必须先断开再点选（面板锁定 + 后端兜底报错），去掉弹窗断开重连。
func homeStart(cc string, pinned bool, pref ...string) error {
	prefIP := ""
	if len(pref) > 0 {
		prefIP = pref[0]
	}
	opCtx := ensureConnectOp()
	opGen := currentOpGen()
	defer endConnectOpFor(opCtx)
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	if err := opErr(); err != nil {
		return err
	}
	// v47 安卓住宅链式已接通：经 WARP 隧道拨家宽 OpenVPN。
	// 电脑版住宅守护（Mihomo）不受影响。
	if isAndroid() {
		return androidHomeStart(cc, pinned, prefIP)
	}
	guardian.mu.Lock()
	if guardian.homeOn {
		same := guardian.country == cc
		guardian.mu.Unlock()
		if same {
			return nil
		}
		return fmt.Errorf("住宅守护正在连接中，请先断开住宅守护再切换国家/节点")
	}
	warpOn := guardian.warpOn
	guardian.homeStarting = true
	guardian.lastError = ""
	guardian.homeFallbackNote = ""
	guardian.pinned = pinned
	guardian.preferredHomeIP = prefIP
	guardian.mu.Unlock()
	defer func() {
		if currentOpGen() != opGen {
			return
		}
		guardian.mu.Lock()
		guardian.homeStarting = false
		guardian.homePhase = ""
		guardian.phase = ""
		guardian.mu.Unlock()
	}()
	if !warpOn && !hasAltFrontConfig() {
		err := fmt.Errorf("先开启连接① WARP（或在链式加速里填机场订阅/开本地 VPN 当前置），住宅守护才能链式出口")
		guardian.mu.Lock()
		guardian.lastError = err.Error()
		guardian.mu.Unlock()
		return err
	}
	// 尝试顺序：所选国家 → 兜底国家（有节点最多的优先 JP/US/KR…），
	// 所选国家全拨不通时自动换国家并明说，不让用户干等失败。
	attempts := []string{cc}
	if fb := homeCountrySuggest(cc); fb != "" {
		attempts = append(attempts, fb)
	}
	var lastErr error
	for i, tryCC := range attempts {
		if err := opErr(); err != nil {
			return err
		}
		if i > 0 {
			note := fmt.Sprintf("%s节点全拨不通，已自动换到%s继续拨…", countryLabel(cc), countryLabel(tryCC))
			guardian.mu.Lock()
			guardian.homeFallbackNote = note
			guardian.mu.Unlock()
			setHomeProgress(40, note)
			prefIP = "" // 换国家后点选节点不适用
		}
		if err := homeStartAttempt(tryCC, prefIP, warpOn); err != nil {
			lastErr = err
			continue
		}
		if i > 0 {
			guardian.mu.Lock()
			guardian.homeFallbackNote = fmt.Sprintf("%s没拨通，已自动切到%s家宽出口", countryLabel(cc), countryLabel(tryCC))
			guardian.mu.Unlock()
		}
		return nil
	}
	guardian.mu.Lock()
	warpOn = guardian.warpOn
	guardian.mu.Unlock()
	if warpOn {
		guardian.switchExit(guardianWarpGroup)
	} else {
		stopKernelLocked()
		sysProxyRestore()
	}
	if lastErr != nil {
		guardian.mu.Lock()
		if guardian.lastError == "" {
			guardian.lastError = lastErr.Error()
		}
		guardian.mu.Unlock()
		return lastErr
	}
	return fmt.Errorf("家宽节点拨号失败")
}

func homeStartAttempt(cc, prefIP string, warpOn bool) error {
	setHomeProgress(5, "正在准备内核与家宽节点…")
	if err := startKernelLocked(cc, true, "home", prefIP); err != nil {
		guardian.mu.Lock()
		guardian.lastError = err.Error()
		guardian.mu.Unlock()
		return err
	}
	if !warpOn {
		guardian.mu.Lock()
		alts := append([]string{}, guardian.altNames...)
		guardian.mu.Unlock()
		setHomeProgress(55, "正在筛选本地/机场前置…")
		aliveRes, frontLines := guardian.parallelDelayURLs(alts, 4000, frontDelayURLs)
		if len(aliveRes) == 0 {
			for _, ln := range frontLines {
				engineLogf("前置测速失败 %s", ln)
			}
			err := fmt.Errorf("本地代理/机场前置没测通：确认 VPN/机场已开启，或先开连接① WARP。失败明细：%s", summarizeFrontFailures(frontLines, 300))
			guardian.mu.Lock()
			guardian.lastError = err.Error()
			guardian.mu.Unlock()
			stopKernelLocked()
			sysProxyRestore()
			return err
		}
		guardian.switchFront(aliveRes[0].name)
	} else {
		guardian.mu.Lock()
		wf := guardian.warpFront
		guardian.mu.Unlock()
		if wf != "" {
			guardian.switchFront(wf)
		}
	}
	if !pickHomeLocked() {
		return fmt.Errorf("家宽节点拨号失败")
	}
	return nil
}

// pickHomeLocked v26 竞速真拨：多节点并行拨号（并发上限 8、单地址
// 4 秒多地址兜底），哪条先真通就先用哪条并真流量验证，不再等全部测完
// 卡在 65%；失败逐条记录原因，进度按已完成条数真实推进。
func pickHomeLocked() bool {
	guardian.mu.Lock()
	names := append([]string{}, guardian.homeNames...)
	prefIP := guardian.preferredHomeIP
	homeIPs := guardian.homeIPs
	guardian.mu.Unlock()
	if prefIP != "" {
		sort.SliceStable(names, func(i, j int) bool {
			return homeIPs[names[i]] == prefIP && homeIPs[names[j]] != prefIP
		})
	}
	if len(names) == 0 {
		return false
	}
	setHomeProgress(60, fmt.Sprintf("正在并行拨家宽节点 0/%d 条（来源 vpngate.net）…", len(names)))
	type res = delayRes
	ch := make(chan res, len(names))
	sem := make(chan struct{}, 8)
	for _, n := range names {
		go func(n string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			// v61.8.19：多地址兜底，防 1.1.1.1 直连规则误杀家宽
			d, err := homeDelayTest(n, guardian.delayTestURL)
			ch <- res{name: n, delay: d, elapsed: time.Since(start), err: err}
		}(n)
	}
	var lines []string
	var alive []string
	done := 0
	verifyTries := 0
	deadline := time.After(50 * time.Second)
	for done < len(names) {
		select {
		case <-currentOpContext().Done():
			return false
		case r := <-ch:
			done++
			pct := 60 + done*25/len(names)
			if r.err == nil {
				alive = append(alive, r.name)
				lines = append(lines, fmt.Sprintf("%s：通了，延迟 %dms（耗时 %.1fs）", r.name, r.delay, r.elapsed.Seconds()))
			} else {
				lines = append(lines, fmt.Sprintf("%s：%s（耗时 %.1fs，%v）", r.name, classifyHomeFailure(r), r.elapsed.Seconds(), r.err))
			}
			guardian.mu.Lock()
			guardian.homeRank = append([]string{}, lines...)
			guardian.mu.Unlock()
			setHomeProgress(pct, fmt.Sprintf("正在并行拨家宽节点 %d/%d 条，已通 %d 条…", done, len(names), len(alive)))
			if r.err != nil {
				continue
			}
			// 先通的先真流量验证，通了立刻用，不等其余节点
			if err := guardian.switchHome(r.name); err != nil {
				lines = append(lines, r.name+"：切换失败 "+err.Error())
				continue
			}
			if err := guardian.switchExit(guardianHomeGroup); err != nil {
				continue
			}
			setHomeProgress(88, "家宽拨通了，正在真流量验证…")
			verifyTries++
			if why := verifyHomeTrafficConnect(); why != "" {
				lines = append(lines, r.name+"：拨号通但真流量不通（"+why+"），换下一条")
				guardian.mu.Lock()
				guardian.homeRank = append([]string{}, lines...)
				guardian.mu.Unlock()
				if verifyTries >= maxHomeVerifyTries {
					lines = append(lines, "已真验证 3 条家宽均不通，停止重试")
					done = len(names)
				}
				continue
			}
			guardian.mu.Lock()
			guardian.homeOn = true
			guardian.currentHome = r.name
			guardian.currentIP = guardian.homeIPs[r.name]
			guardian.backups = nil
			for _, b := range alive {
				if b != r.name {
					guardian.backups = append(guardian.backups, b)
				}
			}
			guardian.lastProbeOK = true
			guardian.lastError = ""
			guardian.failStreak = 0
			guardian.mu.Unlock()
			if opErr() != nil {
				return false
			}
			setHomeProgress(92, "家宽已通，正在接管流量…（出口 IP 后台测）")
			applyTakeover()
			setHomeProgress(100, "住宅守护已连通")
			go measureHomeExitIPAsync(r.name) // v35：出口后台测，不阻塞连接
			// 预热备用后台补：只留真通的，不阻塞连接
			go guardian.refillBackups(r.name)
			runSelfCheck()
			return true
		case <-deadline:
			lines = append(lines, "拨号总超时（50秒），剩余节点不再等")
			done = len(names)
		}
	}
	// v61.8.19：逐条失败原因写日志 + lastError 带明细，
	// 兜底 BUG 报告（不带面板列表）也能定位。
	for _, ln := range lines {
		engineLogf("家宽拨号失败 %s", ln)
	}
	guardian.mu.Lock()
	guardian.homeRank = lines
	guardian.lastError = "家宽拨号失败：本批节点无一真通，换个国家或点刷新家宽节点再试（连接①不受影响）。失败明细：" + homeFailureSummary(lines)
	guardian.lastProbeOK = false
	guardian.mu.Unlock()
	return false
}

// classifyHomeFailure 家宽拨号失败人话分类。
func classifyHomeFailure(r delayRes) string {
	if r.elapsed >= 6800*time.Millisecond {
		return "超时无响应（节点可能已下线或被墙）"
	}
	return "拨号失败（节点拒绝/握手错误）"
}

// homeStop 关闭连接②；①开着则出口切回 WARP，①没开则停内核恢复代理
func homeStop() {
	// v33：连接中点断开立刻生效，不等 opMu。
	cancelPendingOps()
	if isAndroid() {
		// v47：只拆住宅链回纯 WARP，连接①不断。
		stopAndroidHome()
		guardian.mu.Lock()
		guardian.homeOn = false
		guardian.homeStarting = false
		guardian.homePhase = ""
		guardian.homePct = 0
		guardian.exitIP = ""
		guardian.backups = nil
		guardian.mu.Unlock()
		return
	}
	guardian.mu.Lock()
	guardian.homeOn = false
	guardian.homeStarting = false
	guardian.homePhase = ""
	guardian.homePct = 0
	guardian.exitIP = ""
	guardian.backups = nil
	warpOn := guardian.warpOn
	guardian.mu.Unlock()
	if warpOn {
		// v34：不清已取消 context（清了旧家宽流程会复活），
		// 出口切回 WARP 用不挂连接 context 的后台请求发。
		guardian.switchExitBackground(guardianWarpGroup)
		// v36：测出口后台做，断开接口绝不等它（旧版最长堵 8 秒，
		// 面板停在「正在断开」）。
		go func() {
			if ip := fetchExitIPBackground(); ip != "" {
				guardian.mu.Lock()
				if guardian.warpOn && !guardian.homeOn {
					guardian.warpExitIP = ip
				}
				guardian.mu.Unlock()
			}
		}()
		return
	}
	forceStopAll()
}

// guardianShutdownAll 退出程序：停两条连接、恢复系统代理、杀内核。
// 不等 opMu（开启中途点退出也要立刻退），进程随后由 /api/exit 结束。
func guardianShutdownAll() {
	guardian.mu.Lock()
	guardian.exiting = true
	guardian.mu.Unlock()
	forceStopAll() // v33：取消等待+拆VPN+杀内核，不被连接流程堵
	// v61.6：退出必须同步等接管拆除完成。forceStopAll 只等 300ms
	// 就后台继续拆，/api/exit 随后 300ms 结束进程，注册表恢复
	// (多次 reg/rundll 调用)常没跑完进程就没了，系统代理残留
	// 指向已死的 127.0.0.1 端口，其他 VPN/浏览器全连不上。
	releaseTakeover()
	clearLogsOnExit() // v29 零日志：退出清理日志文件与内存
}

// 旧接口兼容（/hunter 旧面板卡片）：start=开②，stop=全停
func guardianStart(cc string, pinned bool) error { return homeStart(cc, pinned) }
func guardianStop()                              { warpStop() }

func guardianLoop(stopCh chan struct{}) {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	probeCount := 0
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			probeCount++
			guardian.tick(probeCount)
		}
	}
}

type delayRes struct {
	name    string
	delay   int
	elapsed time.Duration
	err     error
}

// parallelDelay 并发测一批节点延迟，返回活着的（按延迟升序）
func (g *guardianState) parallelDelay(names []string, timeoutMs int) []string {
	alive := g.parallelDelayDetailed(names, timeoutMs)
	out := make([]string, len(alive))
	for i, r := range alive {
		out[i] = r.name
	}
	return out
}

func (g *guardianState) parallelDelayDetailed(names []string, timeoutMs int) []delayRes {
	alive, _ := g.parallelDelayReport(names, timeoutMs)
	return alive
}

// parallelDelayReport 并发测一批，返回活着的 + 每条结果行（端点/耗时/失败类型），
// 面板逐条显示，不再只剩一句"全部不可用"。
func (g *guardianState) parallelDelayReport(names []string, timeoutMs int) ([]delayRes, []string) {
	return g.parallelDelayReportWith(names, timeoutMs, timeoutMs+3000, func(n string) (int, error) {
		return g.delayTestTimeout(n, timeoutMs)
	})
}

func (g *guardianState) parallelDelayReportWith(names []string, timeoutMs, collectMs int, testFn func(string) (int, error)) ([]delayRes, []string) {
	ch := make(chan delayRes, len(names))
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			start := time.Now()
			d, err := testFn(n)
			ch <- delayRes{name: n, delay: d, elapsed: time.Since(start), err: err}
		}(n)
	}
	go func() { wg.Wait(); close(ch) }()
	// v33：等结果挂连接 context，取消/超时立刻返回不等慢节点
	collectDeadline := time.NewTimer(time.Duration(collectMs) * time.Millisecond)
	defer collectDeadline.Stop()
	var collected []delayRes
collect:
	for {
		select {
		case r, ok := <-ch:
			if !ok {
				break collect
			}
			collected = append(collected, r)
		case <-currentOpContext().Done():
			break collect
		case <-collectDeadline.C:
			break collect
		}
	}
	ch = make(chan delayRes, len(collected))
	for _, r := range collected {
		ch <- r
	}
	close(ch)
	byName := map[string]delayRes{}
	var alive []delayRes
	var errs []string
	for r := range ch {
		byName[r.name] = r
		if r.err == nil {
			alive = append(alive, r)
		} else {
			errs = append(errs, r.name+": "+r.err.Error())
		}
	}
	sort.Strings(errs)
	g.mu.Lock()
	g.lastDelayErrs = strings.Join(errs, "；")
	g.mu.Unlock()
	sort.Slice(alive, func(i, j int) bool { return alive[i].delay < alive[j].delay })
	var lines []string
	for _, n := range names {
		r := byName[n]
		if r.err == nil {
			lines = append(lines, fmt.Sprintf("%s：通了，延迟 %dms（耗时 %.1fs）", n, r.delay, r.elapsed.Seconds()))
		} else {
			lines = append(lines, fmt.Sprintf("%s：%s（耗时 %.1fs）", n, classifyDelayFailure(r, timeoutMs), r.elapsed.Seconds()))
		}
	}
	return alive, lines
}

// classifyDelayFailure delay API 只回 503 不给原因，用耗时区分：
// 耗满超时=超时被丢弃；很快失败=被重置/握手错误。
func classifyDelayFailure(r delayRes, timeoutMs int) string {
	if r.elapsed >= time.Duration(timeoutMs)*time.Millisecond*85/100 {
		return "超时（端点被墙或 UDP/TCP 被丢弃）"
	}
	return "拨号失败（被重置或握手错误）"
}

func (g *guardianState) setPhase(p string) {
	g.mu.Lock()
	g.phase = p
	g.mu.Unlock()
}

func tailLines(text string, n int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func kernelLogTail() string {
	// v29：优先内存日志（零日志模式不落盘）；诊断模式文件作兜底
	text := kernelLogMem.String()
	if strings.TrimSpace(text) == "" {
		if b, err := os.ReadFile(filepath.Join(guardianDir(), "mihomo.log")); err == nil {
			text = string(b)
		}
	}
	if strings.TrimSpace(text) == "" {
		return "（无日志）"
	}
	return tailLines(text, 8)
}

func frontResultsOrEmpty(r []string) []string {
	if r == nil {
		return []string{}
	}
	return r
}

// classifyDialError 把内核拨号错误原文翻成人话，原文保留在后面供截图诊断。
func classifyDialError(raw string) string {
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "first record does not look like a tls handshake"):
		return "对方回的不是 TLS 握手（连接被干扰/劫持的典型症状）"
	case strings.Contains(low, "malformed http status"):
		return "对方回的不是正常 HTTP（连接被干扰的典型症状）"
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline"):
		return "超时（端点被墙或 UDP/TCP 被丢弃）"
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝（端口不通或被 RST）"
	case strings.Contains(low, "eof") || strings.Contains(low, "reset"):
		return "连接被中途掐断（被干扰的典型症状）"
	case strings.Contains(low, "certificate") || strings.Contains(low, "tls:"):
		return "TLS 握手失败（可能被干扰或账户密钥不对）"
	case raw == "":
		return "无错误原文（可能超时无响应）"
	default:
		return "拨号失败"
	}
}

// diagnoseFronts 前置 delay 全挂时逐条真拨号：delay API 不把失败原因写进
// 内核日志，只有真实连接的 warning 行才有握手错误原文。经"前置测试"组
// 请求 cp.cloudflare.com，抓新增日志里的 error 段。
func (g *guardianState) diagnoseFronts(fronts []string) []string {
	// 只诊断最有代表性的几条，避免十几条逐个等超时拖太久
	targets := fronts
	if len(targets) > 4 {
		targets = targets[:4]
	}
	var out []string
	for _, name := range targets {
		if opErr() != nil {
			break
		}
		if code, _, err := g.ctrl("PUT", "/proxies/"+url.PathEscape(guardianFrontTestGroup), map[string]string{"name": name}); err != nil || code >= 300 {
			out = append(out, name+"：切换测试组失败")
			continue
		}
		before := kernelLogMem.Len()
		proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort()))}
		c := &http.Client{Timeout: probeTimeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		ctx, cancel := opContextTimeout(probeTimeout)
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://cp.cloudflare.com/generate_204", nil)
		resp, err := c.Do(req)
		cancel()
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 204 || resp.StatusCode == 200 {
				out = append(out, name+"：真拨号居然通了（delay 测速误报，守护会自动重试）")
				continue
			}
		}
		time.Sleep(300 * time.Millisecond)
		raw := ""
		for _, ln := range strings.Split(kernelLogMem.Since(before), "\n") {
			if i := strings.Index(ln, "error: "); i >= 0 {
				raw = strings.Trim(strings.TrimSpace(ln[i+7:]), "\"")
				break
			}
		}
		if raw == "" && err != nil {
			raw = err.Error()
		}
		out = append(out, name+"："+classifyDialError(raw)+"｜"+raw)
	}
	return out
}

func (g *guardianState) tick(probeCount int) {
	if !g.opMu.TryLock() {
		return // 用户正在开/关连接，本轮跳过
	}
	defer g.opMu.Unlock()
	g.mu.Lock()
	warpOn, homeOn := g.warpOn, g.homeOn
	g.mu.Unlock()
	if !warpOn && !homeOn {
		return
	}
	ok := probeOnce()
	if homeOn && !isAndroid() {
		// v61.8.14：电脑版住宅中途双探（IP+域名），数据面死能发现
		ok = verifyHomeTraffic() == ""
	}
	if homeOn {
		g.mu.Lock()
		g.lastProbeOK = ok
		if ok {
			g.failStreak = 0
			g.lastError = ""
		}
		pinned := g.pinned
		g.mu.Unlock()
		if ok {
			if probeCount%5 == 0 {
				g.mu.Lock()
				backups := append([]string{}, g.backups...)
				g.mu.Unlock()
				for _, b := range backups {
					g.delayTest(b)
				}
				if ip := fetchExitIP(); ip != "" {
					g.mu.Lock()
					g.exitIP = ip
					g.mu.Unlock()
				}
			}
			return
		}
		g.mu.Lock()
		g.failStreak++
		streak := g.failStreak
		g.mu.Unlock()
		if pinned {
			g.mu.Lock()
			g.lastError = "钉死模式：当前链路已断，不自动换 IP"
			g.mu.Unlock()
			return
		}
		if streak >= 2 {
			g.failover()
		}
		return
	}
	// 只开①：盯 WARP 链路，断了自动换端点；换不回来就恢复系统代理防断网
	if ok {
		g.mu.Lock()
		g.failStreak = 0
		g.warpError = ""
		front, lastRetest := g.warpFront, g.lastRetest
		g.mu.Unlock()
		if probeCount%5 == 0 {
			if ip := fetchExitIP(); ip != "" {
				g.mu.Lock()
				g.warpExitIP = ip
				g.mu.Unlock()
			}
			// 刷新当前端点真实延迟，面板不再是连接那一刻的旧数
			if front != "" {
				if d, err := g.delayTestTimeout(front, 6000); err == nil {
					g.mu.Lock()
					if g.warpFront == front {
						g.syncWarpDelayLocked(d)
					}
					g.mu.Unlock()
				}
			}
		}
		// 每约 5 分钟复测候选找更快端点；延迟偏高时提前找
		g.mu.Lock()
		curDelay := g.warpDelay
		g.mu.Unlock()
		if time.Since(lastRetest) > 5*time.Minute || (curDelay > 1500 && time.Since(lastRetest) > time.Minute) {
			retestWarpCandidates()
		}
		return
	}
	g.mu.Lock()
	g.failStreak++
	streak := g.failStreak
	g.mu.Unlock()
	if streak < 2 {
		return
	}
	setWarpPhase("WARP 链路断了，正在换端点…")
	if pickWarpLocked() {
		g.mu.Lock()
		g.failStreak = 0
		g.mu.Unlock()
		return
	}
	setWarpPhase("")
	sysProxyRestore()
	g.mu.Lock()
	g.sysProxyOn = false
	g.warpOn = false
	g.warpError = "WARP 链路断了且换端点没成功，系统代理已恢复。点连接①重新开启。"
	g.mu.Unlock()
}

func (g *guardianState) failover() {
	g.mu.Lock()
	backups := append([]string{}, g.backups...)
	names := append([]string{}, g.homeNames...)
	current := g.currentHome
	g.mu.Unlock()
	candidates := append(backups, names...)
	seen := map[string]bool{current: true}
	for _, c := range candidates {
		if seen[c] {
			continue
		}
		seen[c] = true
		if _, err := homeDelayTest(c, g.delayTestURL); err != nil {
			continue
		}
		if err := g.switchHome(c); err != nil {
			continue
		}
		g.switchExit(guardianHomeGroup)
		if verifyHomeTrafficConnect() != "" {
			continue
		}
		g.mu.Lock()
		g.currentHome = c
		g.currentIP = g.homeIPs[c]
		g.exitIP = ""
		g.failovers++
		g.failStreak = 0
		g.lastProbeOK = true
		g.lastError = ""
		g.backups = nil
		g.mu.Unlock()
		if ip := fetchExitIP(); ip != "" {
			g.mu.Lock()
			g.exitIP = ip
			g.mu.Unlock()
		}
		g.refillBackups(c)
		return
	}
	// 家宽全拨不通：可能是前置（WARP 端点）死了，换端点后再拨一轮
	g.mu.Lock()
	warpOn := g.warpOn
	g.mu.Unlock()
	if warpOn && pickWarpLocked() {
		// pickWarpLocked 在 homeOn 时不切出口组，这里切回家宽再拨
		if pickHomeLocked() {
			g.mu.Lock()
			g.failovers++
			g.failStreak = 0
			g.mu.Unlock()
			return
		}
		g.switchExit(guardianHomeGroup)
	}
	// v61.8.14：全不过降级回纯 WARP，不长期假报住宅连通
	g.degradeHomeToWarp()
}

func (g *guardianState) refillBackups(exclude string) {
	g.mu.Lock()
	names := append([]string{}, g.homeNames...)
	g.mu.Unlock()
	var alive []string
	for _, n := range names {
		if n == exclude {
			continue
		}
		if _, err := homeDelayTest(n, g.delayTestURL); err == nil {
			alive = append(alive, n)
			if len(alive) >= 2 {
				break
			}
		}
	}
	g.mu.Lock()
	g.backups = alive
	g.mu.Unlock()
}

// trafficTotals 内核 API 流量统计（/connections 的累计上/下行字节）
func trafficTotals() (up, down int64) {
	guardian.mu.Lock()
	running, secret := guardian.running, guardian.ctrlSecret
	guardian.mu.Unlock()
	if !running {
		return 0, 0
	}
	req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/connections", ctrlPort()), nil)
	if err != nil {
		return 0, 0
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	var j struct {
		DownloadTotal int64 `json:"downloadTotal"`
		UploadTotal   int64 `json:"uploadTotal"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&j) != nil {
		return 0, 0
	}
	return j.UploadTotal, j.DownloadTotal
}

func guardianStatus() map[string]interface{} {
	trafficUp, trafficDown := trafficTotals()
	guide := firstGuideStatus() // 内部要拿 guardian.mu，必须在下面加锁前算
	// v44 安卓 usque：TUN 地址须用账户分配 IP，Java 壳建 TUN 前从
	// 状态接口取 warpV4/warpV6（分配地址非密钥，可显示）。
	warpV4, warpV6 := "", ""
	if acct := currentMasqueAccount(); acct != nil {
		warpV4, warpV6 = stripAddrPrefix(acct.V4), stripAddrPrefix(acct.V6)
	}
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	backups := guardian.backups
	if backups == nil {
		backups = []string{}
	}
	setting := loadEndpointSetting()
	return map[string]interface{}{
		// 双连接状态（v17）
		"warpOn": guardian.warpOn, "warpStarting": guardian.warpStarting,
		"warpPhase": guardian.warpPhase, "warpPct": guardian.warpPct, "portNote": guardian.portNote, "warpFront": guardian.warpFront,
		"warpDelay": guardian.warpDelay, "warpExitIP": guardian.warpExitIP, "warpSNI": func() string {
			if v := getCurrentSNI(); v != "" {
				return v
			}
			return sniFromFrontName(guardian.warpFront)
		}(),
		"warpError": guardian.warpError, "warpResults": frontResultsOrEmpty(guardian.warpResults),
		"ipPref": loadEndpointSetting().ipPref(), "endpointRank": func() []endpointRankItem {
			if guardian.endpointRank == nil {
				return []endpointRankItem{}
			}
			return guardian.endpointRank
		}(), "manualEndpoint": guardian.manualEndpoint,
		"homeSuggestCC": guardian.homeSuggestCC, "homeSuggestLabel": countryLabel(guardian.homeSuggestCC),
		"homeRank": frontResultsOrEmpty(guardian.homeRank), "homeFallbackNote": guardian.homeFallbackNote, "preferredHomeIP": guardian.preferredHomeIP,
		"homeOn": guardian.homeOn, "homeStarting": guardian.homeStarting,
		"homePhase": guardian.homePhase, "homePct": guardian.homePct,
		"canHome":      guardian.warpOn || hasAltFrontConfig(),
		"psiphonForce": loadPsiphonSetting().Force,
		"psiphonOn":    func() bool { on, _ := psiphonStatus(); return on }(),
		"psiphonNote":  func() string { _, n := psiphonStatus(); return n }(),
		"endpointInfo": getEndpointInfo(),
		// 内置订阅链接不下发面板（用户要求内置不显示），只给账号类型与自定义项
		"endpointSetting": map[string]interface{}{
			"accountType": setting.AccountType,
			"customSubs":  strings.Join(setting.Subs, "\n"), "manual": setting.Manual,
			"useV6": setting.useV6(),
		},
		// 兼容旧面板字段
		"running":     guardian.warpOn || guardian.homeOn,
		"starting":    guardian.warpStarting || guardian.homeStarting || guardian.startPending,
		"pinned":      guardian.pinned,
		"frontSource": "masque", "frontSourceLabel": "WARP MASQUE（优选端点优先）",
		"frontCount":  guardian.frontCount,
		"currentHome": guardian.currentHome, "currentIP": guardian.currentIP,
		"exitIP": guardian.exitIP, "nodeIP": guardian.currentIP,
		"firstRun": isFirstRun(), "masqueReg": getMasqueRegStatus(), "warpAccounts": warpAccountsStatus(), "frontResults": frontResultsOrEmpty(guardian.frontResults),
		"sysProxyOn": guardian.sysProxyOn, "kernelLog": kernelLogTail(),
		"takeoverMode": currentTakeoverModeLocked(), "tunOn": guardian.tunOn, "modeNote": guardian.modeNote,
		"platform": runtime.GOOS, "vpnWant": guardian.vpnWant, "vpnOn": guardian.vpnOn,
		"warpV4": warpV4, "warpV6": warpV6, "usqueEngine": isAndroid(),
		"vpnPhase": guardian.vpnPhase, "vpnVerified": guardian.vpnVerified, "exiting": guardian.exiting,
		"routeMode": currentRouteMode(), "homePreload": homePreloadStatus(), "selfCheck": guardian.selfCheck,
		"version": guardianVersionLabel,
		"zeroLog": zeroLogEnabled(), "privacyNote": privacyNoteText, "firstGuide": guide,
		"epRefreshing": guardian.epRefreshing, "epRefreshPhase": guardian.epRefreshPhase,
		"epRefreshPct": guardian.epRefreshPct, "epRefreshNote": guardian.epRefreshNote,
		"homeRefreshing": guardian.homeRefreshing, "homeRefreshPhase": guardian.homeRefreshPhase,
		"homeRefreshNote": guardian.homeRefreshNote,
		"modeStatus":      modeStatusForPlatform(currentTakeoverModeLocked(), guardian.warpOn, guardian.homeOn, guardian.tunOn, guardian.sysProxyOn, guardian.vpnOn),
		"isAdmin":         isAdmin(), "proxyAddr": fmt.Sprintf("127.0.0.1:%d", mixedPort()),
		"country": guardian.country, "backups": backups, "backupCount": len(backups),
		"failovers": guardian.failovers, "lastProbeOK": guardian.lastProbeOK,
		"lastProbeError": guardian.lastProbeError, "lastProbeTarget": guardian.lastProbeTarget,
		"probeDiag": guardian.probeDiag, "warpProto": guardian.warpProto,
		"lastError": guardian.lastError, "hasSubscription": loadGuardianSub() != "", "localPort": loadGuardianLocalPort(), "chainEnabled": chainEnabled(),
		"mixedPort": mixedPort(), "ctrlPort": ctrlPort(), "dnsPort": guardianDNSPort(), "phase": guardian.phase,
		"trafficUp": trafficUp, "trafficDown": trafficDown,
		"startedAt": func() string {
			if guardian.startedAt.IsZero() {
				return ""
			}
			return guardian.startedAt.Format("15:04:05")
		}(),
	}
}

// ---------- HTTP 路由 ----------
func guardianRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/guardian/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, guardianStatus())
	})
	registerDisclaimerRoute(mux) // v61.8.2 免责声明同意闸门
	startAsync := func(kind string, fn func() error, setErr func(string)) {
		// v37：旧连接流程没完全退出前不换全局 context。断开后立刻
		// 重连先排队，旧竞速保持已取消并退出，随后自动启动新一轮；
		// 旧版直接 prepare 新 context 会让旧 H2 竞速复活占锁。
		submitConnectOp(kind, fn, setErr)
	}
	mux.HandleFunc("/api/guardian/psiphon/force", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		on := r.URL.Query().Get("on") == "1"
		savePsiphonSetting(psiphonSetting{Force: on})
		if !on {
			stopPsiphonFallback()
		}
		writeJSON(w, map[string]interface{}{"ok": true, "psiphonForce": on})
	})
	mux.HandleFunc("/api/guardian/warp/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !requireDisclaimer(w) {
			return
		}
		startAsync("warp", warpStart, func(e string) {
			guardian.mu.Lock()
			if guardian.warpError == "" {
				guardian.warpError = e
			}
			guardian.mu.Unlock()
		})
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/warp/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		warpStop() // v33 同步强制断开：立刻拆VPN/杀内核/状态回未连接
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/home/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !requireDisclaimer(w) {
			return
		}
		cc := strings.ToUpper(r.URL.Query().Get("cc"))
		if cc == "" {
			cc = "JP"
		}
		pinned := r.URL.Query().Get("pinned") == "1"
		nodeIP := r.URL.Query().Get("node")
		startAsync("home", func() error { return homeStart(cc, pinned, nodeIP) }, func(e string) {
			guardian.mu.Lock()
			if guardian.lastError == "" {
				guardian.lastError = e
			}
			guardian.mu.Unlock()
		})
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/home/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		homeStop() // v33 同步断开，连接中也立刻生效
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	// 手动刷新（v24）：端点/家宽都有刷新按钮，进程经 status 汇报
	mux.HandleFunc("/api/guardian/warp/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !refreshEndpointsAsync() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "端点正在刷新测速中，稍等它跑完"})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": "正在刷新端点并测速，进度看进度条"})
	})
	mux.HandleFunc("/api/guardian/home/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !refreshHomeNodesAsync() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "家宽节点正在刷新中，稍等它跑完"})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": "正在刷新家宽节点列表…"})
	})
	// IPv4/IPv6/自动选择（v22）：保存后重新开启连接①生效
	mux.HandleFunc("/api/guardian/ippref", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Pref string `json:"pref"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		setting := loadEndpointSetting()
		setting.IPPref = normalizeIPPref(j.Pref)
		saveEndpointSetting(setting)
		// v57：切换立刻清旧列表并按新模式重拉重排（旧版只存设置，
		// 列表永远旧的）。已连接不中断，只更新列表与当前标记。
		clearEndpointRankForPref(setting.IPPref)
		refreshEndpointsAsync()
		note := map[string]string{"auto": "自动模式：IPv4+IPv6 一起测速选最快", "v4": "只用 IPv4 端点", "v6": "优先 IPv6 端点（无 IPv6 连通时 IPv4 兜底）"}[setting.IPPref]
		writeJSON(w, map[string]interface{}{"ok": true, "pref": setting.IPPref, "note": note + "，正在按新模式刷新端点列表"})
	})
	// 手动点选端点（v22）：已连接立刻切换验证；未连接设为下次优先
	mux.HandleFunc("/api/guardian/warp/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Name string `json:"name"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if j.Name == "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "没选端点"})
			return
		}
		guardian.mu.Lock()
		warpOn, homeOn, current := guardian.warpOn, guardian.homeOn, guardian.warpFront
		if !(isAndroid() && warpOn) {
			guardian.manualEndpoint = j.Name
		}
		guardian.mu.Unlock()
		if isAndroid() && warpOn {
			// v45 安卓连接中锁定端点切换，断开后选了下次优先
			writeJSON(w, map[string]interface{}{"ok": false, "error": "连接中锁定端点，请先断开连接①再选端点"})
			return
		}
		if !warpOn {
			writeJSON(w, map[string]interface{}{"ok": true, "note": "已选端点，开启连接①时优先用它"})
			return
		}
		go func() {
			guardian.opMu.Lock()
			defer guardian.opMu.Unlock()
			d, err := guardian.delayTestTimeout(j.Name, 8000)
			if err != nil {
				guardian.mu.Lock()
				guardian.warpError = "你选的端点测不通（" + classifyDelayFailure(delayRes{elapsed: 8 * time.Second}, 8000) + "），保持当前端点"
				guardian.mu.Unlock()
				return
			}
			a := delayRes{name: j.Name, delay: d}
			guardian.mu.Lock()
			rankAll := []delayRes{a}
			for _, it := range guardian.endpointRank {
				if it.OK && it.Name != j.Name {
					rankAll = append(rankAll, delayRes{name: it.Name, delay: it.Delay})
				}
			}
			guardian.mu.Unlock()
			if !tryUseWarp(a, homeOn, rankAll, 8000) {
				guardian.switchWarp(current)
				guardian.switchFront(current)
				guardian.mu.Lock()
				guardian.warpError = "你选的端点拨通但流量不通，已切回原端点"
				guardian.mu.Unlock()
			}
		}()
		writeJSON(w, map[string]interface{}{"ok": true, "note": "正在切换到你选的端点…"})
	})
	// 接管模式（v21）：系统代理 / 虚拟网卡 TUN / 仅代理端口
	mux.HandleFunc("/api/guardian/mode", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Mode string `json:"mode"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		note, err := switchTakeoverMode(j.Mode)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "mode": currentTakeoverMode(), "note": note})
	})
	// 分流模式（v23）：智能分流（默认）/ 全局代理 / 全局直连
	mux.HandleFunc("/api/guardian/route", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Mode string `json:"mode"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		note := switchRouteMode(j.Mode)
		writeJSON(w, map[string]interface{}{"ok": true, "mode": currentRouteMode(), "note": note})
	})
	mux.HandleFunc("/api/guardian/selfcheck", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		runSelfCheck()
		writeJSON(w, map[string]interface{}{"ok": true, "note": "正在自检国内站 + 国外站连通性…"})
	})
	mux.HandleFunc("/api/guardian/fix-sysproxy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": fixSysProxySmart()})
	})
	mux.HandleFunc("/api/guardian/recover", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": recoverNetwork()})
	})
	mux.HandleFunc("/api/guardian/elevate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if isAdmin() {
			writeJSON(w, map[string]interface{}{"ok": true, "note": "已经是管理员身份，虚拟网卡可直接开启"})
			return
		}
		// 先停连接恢复网络，再以管理员重启，避免提权期间流量挂死隧道
		guardianShutdownAll()
		if err := elevateRestart(); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": "正在以管理员身份重启…"})
		go func() { time.Sleep(500 * time.Millisecond); exitProcess() }()
	})
	mux.HandleFunc("/api/guardian/exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		// v33 退出最高优先级：先回响应，拆除放后台，进程 800ms 内必退，
		// 不被连接流程/拆除步骤堵住。安卓另有 Java 桥不等 Go 直接强退。
		writeJSON(w, map[string]interface{}{"ok": true})
		go guardianShutdownAll()
		go func() { time.Sleep(800 * time.Millisecond); exitProcess() }()
	})
	// 旧接口兼容
	mux.HandleFunc("/api/guardian/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !requireDisclaimer(w) {
			return
		}
		cc := strings.ToUpper(r.URL.Query().Get("cc"))
		if cc == "" {
			cc = "JP"
		}
		pinned := r.URL.Query().Get("pinned") == "1"
		submitConnectOp("home", func() error { return homeStart(cc, pinned) }, func(string) {})
		writeJSON(w, map[string]interface{}{"ok": true, "starting": true})
	})
	mux.HandleFunc("/api/guardian/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		cancelPendingOps()
		go warpStop()
		writeJSON(w, map[string]interface{}{"ok": true})
	})

	// WARP 多账户管理（v19/v27）：首次打开弹欢迎提示注册/导入，支持多账户/导入/导出
	accountBusy := func() bool {
		guardian.mu.Lock()
		defer guardian.mu.Unlock()
		return guardian.warpOn || guardian.homeOn || guardian.warpStarting || guardian.homeStarting
	}
	// v27：不再有悄悄自动注册的 ensure；只报告是否首次打开，注册走欢迎提示
	mux.HandleFunc("/api/guardian/accounts/ensure", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"ok": true, "firstRun": isFirstRun()})
	})
	// 危险区（v27）：重置为首次打开 / 卸载。面板弹窗说清后果、确认后才调这里，
	// 后端再要求 confirm=1 兜底防误触。
	mux.HandleFunc("/api/guardian/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Confirm bool `json:"confirm"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if !j.Confirm {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "重置需要先确认后果", "consequence": resetConsequenceText})
			return
		}
		if err := resetToFirstRun(); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "firstRun": true, "note": "已重置为首次打开：账户和设置已清除，端点缓存与上次最快端点已保留，重新打开会提示注册 WARP"})
	})
	mux.HandleFunc("/api/guardian/uninstall", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Confirm bool `json:"confirm"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if !j.Confirm {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "卸载需要先确认后果", "consequence": uninstallConsequenceText})
			return
		}
		if err := uninstallGuardian(); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "note": "数据已清除，程序即将退出；exe 文件请手动删除"})
		go func() { time.Sleep(500 * time.Millisecond); exitProcess() }()
	})
	mux.HandleFunc("/api/guardian/accounts/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if !requireDisclaimer(w) {
			return
		}
		var j struct {
			Name string `json:"name"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		e, err := registerNewWarpAccount(j.Name)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		// v28：注册成功立即用推荐端点真拨验证，不等用户拨开关才发现连不上。
		// 已有连接在跑时不打断，只保存账户。
		guardian.mu.Lock()
		busy := guardian.warpOn || guardian.homeOn || guardian.warpStarting || guardian.homeStarting
		guardian.mu.Unlock()
		note := "已注册并保存，下次打开直接用"
		if !busy {
			note = "已注册并保存，正在用推荐端点真拨验证连接…"
			go warpStart()
		}
		writeJSON(w, map[string]interface{}{"ok": true, "name": e.Name, "note": note, "verifying": !busy})
	})
	mux.HandleFunc("/api/guardian/accounts/switch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if accountBusy() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "先停止两个连接再切换账户"})
			return
		}
		var j struct {
			ID string `json:"id"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if err := switchWarpAccount(j.ID); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/accounts/rename", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if err := renameWarpAccount(j.ID, j.Name); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/accounts/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if accountBusy() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "先停止两个连接再删除账户"})
			return
		}
		var j struct {
			ID string `json:"id"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		if err := deleteWarpAccount(j.ID); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/guardian/accounts/export", func(w http.ResponseWriter, r *http.Request) {
		b, fname, err := exportWarpAccounts(r.URL.Query().Get("id"), r.URL.Query().Get("all") == "1")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
		w.Write(b)
	})
	mux.HandleFunc("/api/guardian/accounts/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			Text        string `json:"text"`
			Name        string `json:"name"`
			MakeCurrent bool   `json:"makeCurrent"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&j)
		if accountBusy() && j.MakeCurrent {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "连接开着时不能切换到导入账户，先停止连接或取消勾选「导入后设为当前」"})
			return
		}
		n, err := importWarpAccounts(j.Text, j.Name, j.MakeCurrent)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "count": n})
	})
	// v29 本机零日志开关：默认开；关掉 = 临时诊断日志写文件
	mux.HandleFunc("/api/guardian/privacy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			ZeroLog bool `json:"zeroLog"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		setZeroLog(j.ZeroLog)
		note := "本机零日志已开启：不写日志文件，退出自动清理"
		if !j.ZeroLog {
			note = "已临时开启诊断日志：内核日志会写到本机文件，排查完记得切回零日志"
		}
		writeJSON(w, map[string]interface{}{"ok": true, "zeroLog": zeroLogEnabled(), "note": note})
	})
	// v29 导出保存窗口：弹系统保存对话框选位置，不再浏览器默认下载
	mux.HandleFunc("/api/guardian/accounts/export-save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			ID  string `json:"id"`
			All bool   `json:"all"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&j)
		b, fname, err := exportWarpAccounts(j.ID, j.All)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		path, cancelled, err := saveFileDialog(fname, "JSON 文件", "json", "导出 WARP 密钥（等于账号密码，保存好）")
		if cancelled {
			writeJSON(w, map[string]interface{}{"ok": true, "cancelled": true, "note": "已取消导出"})
			return
		}
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "unsupported": true, "error": err.Error(), "filename": fname})
			return
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "保存失败：" + err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "path": path, "note": "密钥已保存到 " + path})
	})
	// v29 BUG 抓取：脱敏诊断包，可复制或保存到用户选的位置
	mux.HandleFunc("/api/guardian/bug-report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(buildBugReportWithTimeout(bugReportTimeout)))
	})
	mux.HandleFunc("/api/guardian/bug-report/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		fname := bugReportFileName(time.Now())
		path, cancelled, err := saveFileDialog(fname, "文本文件", "txt", "保存 BUG 报告（已脱敏，不含密钥）")
		if cancelled {
			writeJSON(w, map[string]interface{}{"ok": true, "cancelled": true, "note": "已取消保存"})
			return
		}
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "unsupported": true, "error": err.Error(), "filename": fname})
			return
		}
		if err := os.WriteFile(path, []byte(buildBugReportWithTimeout(bugReportTimeout)), 0o600); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "保存失败：" + err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "path": path, "note": "BUG 报告已保存到 " + path})
	})
	mux.HandleFunc("/api/guardian/subscription", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var j struct {
			URL          string            `json:"url"`
			LocalPort    string            `json:"localPort"`
			EndpointMode string            `json:"endpointMode"`
			EndpointText string            `json:"endpointText"`
			EndpointSubs string            `json:"endpointSubs"`
			AccountType  string            `json:"accountType"`
			Links        map[string]string `json:"links"`
			UseV6        *bool             `json:"useV6"`
			ChainEnabled *bool             `json:"chainEnabled"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&j)
		if j.ChainEnabled != nil {
			saveChainEnabled(*j.ChainEnabled)
		}
		// v61.8.16 开关关时保留已保存订阅：面板回填的是打码占位，
		// 空值不删订阅，重新打开开关直接恢复使用。
		// v61.8.21 安卓面板已隐藏订阅输入框，保存时 URL 恒为空，
		// 空值保留旧订阅防误删（电脑版清空订阅行为不变）。
		if strings.TrimSpace(j.URL) != "" || (chainEnabled() && !isAndroid()) {
			saveGuardianSub(strings.TrimSpace(j.URL))
		}
		saveGuardianLocalPort(strings.TrimSpace(j.LocalPort))
		setting := loadEndpointSetting()
		if j.AccountType != "" {
			setting.AccountType = j.AccountType
		}
		if j.EndpointMode != "" {
			setting.Mode = j.EndpointMode
		}
		setting.Manual = j.EndpointText
		setting.Subs = nil
		for _, ln := range strings.Split(j.EndpointSubs, "\n") {
			if t := strings.TrimSpace(ln); t != "" {
				setting.Subs = append(setting.Subs, t)
			}
		}
		if len(j.Links) > 0 {
			setting.Links = j.Links
		}
		if j.UseV6 != nil {
			setting.UseV6 = j.UseV6
		}
		saveEndpointSetting(setting)
		acc, offRej, inv := validateManualEndpoints(setting.Manual)
		note := ""
		if acc > 0 {
			note += "手填端点已保存并优先试，重新开启连接①生效。"
		}
		if offRej > 0 {
			note += "有端点在官方段 162.159.192.0/20 已被拒绝（该段在大陆被重置，填了也连不上），请换优选/投稿端点。"
		}
		if inv > 0 {
			note += "有端点格式不对，每行填 IP:端口。"
		}
		chainNodes, chainNote := 0, ""
		if chainEnabled() && !isAndroid() {
			chainNodes, chainNote = countChainNodes(loadGuardianSub())
		} else if chainEnabled() {
			// 安卓无订阅输入，不报解析节点数，避免误导。
		} else {
			chainNote = "链式加速已关：不走机场/本地代理前置，住宅只经连接① WARP（订阅已保留，打开开关恢复）"
		}
		if chainNote != "" {
			if note != "" {
				note += " "
			}
			note += chainNote
		}
		writeJSON(w, map[string]interface{}{"ok": true, "hasSubscription": loadGuardianSub() != "",
			"manualAccepted": acc, "manualOfficialRejected": offRej, "manualInvalid": inv, "note": note,
			"chainNodes": chainNodes, "chainEnabled": chainEnabled()})
	})
}

// 保证 sort 被使用（备用排序预留）
var _ = sort.Strings

// extractKernelGz 释放 gzip 内核（安卓 arm64 官方包）到 kp，原子改名。
func extractKernelGz(data []byte, kp string) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer zr.Close()
	tmp := fmt.Sprintf("%s.tmp-%d", kp, os.Getpid())
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, zr); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Chmod(tmp, 0o755)
	if err := os.Rename(tmp, kp); err != nil {
		os.Remove(kp)
		if err := os.Rename(tmp, kp); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}
