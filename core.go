package main

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type sourceDef struct{ ID, URL string }

// 镜像端点已用 browser.open 复核 vpngate-list-mirror README（2026-12-06）：
// 五个 jsdelivr 端点（cdn/fastly/gcore/testingcf/quantil），版本发现走
// raw.githubusercontent.com/.../main/latest.json 的 data_commit（全 40 位 SHA），
// Raw 兜底为同 commit 的 raw.githubusercontent.com/.../<COMMIT>/data/vpngate.csv。
var jsdelivrHosts = []string{
	"cdn.jsdelivr.net",
	"fastly.jsdelivr.net",
	"gcore.jsdelivr.net",
	"testingcf.jsdelivr.net",
	"quantil.jsdelivr.net",
}

const mirrorRepo = "GeorgeXie2333/vpngate-list-mirror"
const latestJSONURL = "https://raw.githubusercontent.com/" + mirrorRepo + "/main/latest.json"

func mirrorCSVURL(host, ref string) string {
	return "https://" + host + "/gh/" + mirrorRepo + "@" + ref + "/data/vpngate.csv"
}

// buildMirrorSources 按 ref（全 SHA 或 latest）拼五端点 + Raw 兜底。
// ref 是全 SHA 时 Raw 用同 commit；ref=latest 时 Raw 用 main 分支。
func buildMirrorSources(ref string) []sourceDef {
	var out []sourceDef
	for _, h := range jsdelivrHosts {
		out = append(out, sourceDef{"jsdelivr-" + strings.Split(h, ".")[0], mirrorCSVURL(h, ref)})
	}
	rawRef := ref
	if ref == "latest" {
		rawRef = "main"
	}
	out = append(out, sourceDef{"github-raw", "https://raw.githubusercontent.com/" + mirrorRepo + "/" + rawRef + "/data/vpngate.csv"})
	return out
}

var reFullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// parseLatestCommit 从 latest.json 解析 data_commit，并校验 schema_version=1。
func parseLatestCommit(text string) (string, error) {
	var idx struct {
		SchemaVersion int    `json:"schema_version"`
		DataCommit    string `json:"data_commit"`
	}
	if err := json.Unmarshal([]byte(text), &idx); err != nil {
		return "", err
	}
	if idx.SchemaVersion != 1 {
		return "", fmt.Errorf("latest.json schema_version=%d 不支持", idx.SchemaVersion)
	}
	if !reFullSHA.MatchString(idx.DataCommit) {
		return "", fmt.Errorf("latest.json data_commit 不是全 40 位 SHA")
	}
	return idx.DataCommit, nil
}

func fetchLatestCommit() (string, error) {
	text, err := fetchTextTimeout(latestJSONURL, 8*time.Second)
	if err != nil {
		return "", err
	}
	return parseLatestCommit(text)
}

// buildSources 本轮源列表：官方 https → 官方 http → jsdelivr 五端点
// （优先 latest.json 的 data_commit 固定链接，失败回退 @latest）→ GitHub Raw。
func buildSources() []sourceDef {
	out := []sourceDef{
		{"https-official", "https://www.vpngate.net/api/iphone/"},
		{"http-official", "http://www.vpngate.net/api/iphone/"},
	}
	ref := "latest"
	if commit, err := fetchLatestCommit(); err == nil {
		ref = commit
	}
	return append(out, buildMirrorSources(ref)...)
}

// classify 与 FreeResiPanel worker.js classify 一致：
// public-vpn 开头=机房/官方集群；^vpn\d{5,} 或 ^vpnv\d+=疑似住宅；其余未知。
var reResi = regexp.MustCompile(`(?i)^vpn\d{5,}|^vpnv\d+`)

func classify(host string) string {
	h := strings.ToLower(host)
	if strings.HasPrefix(h, "public-vpn") {
		return "datacenter"
	}
	if reResi.MatchString(h) {
		return "residential"
	}
	return "unknown"
}

type Node struct {
	ID          int     `json:"id"`
	Host        string  `json:"host"`
	IP          string  `json:"ip"`
	Score       int64   `json:"score"`
	Ping        int     `json:"ping"`
	SpeedMbps   float64 `json:"speedMbps"`
	Country     string  `json:"country"`
	CountryName string  `json:"countryName"`
	Sessions    int     `json:"sessions"`
	UptimeDays  float64 `json:"uptimeDays"`
	Operator    string  `json:"operator"`
	Class       string  `json:"class"` // residential / datacenter / unknown
	Proto       string  `json:"proto"`
	Port        int     `json:"port"`
	HasConfig   bool    `json:"hasConfig"`
	Reach       string  `json:"reach"` // handshake-ok / tcp-ok / no-response / tcp-fail / udp-untested / no-config / untested
	cfgOrig     string
}

func parseOpenVPN(cfg string) (proto string, port int, ok bool) {
	m := regexp.MustCompile(`(?m)^\s*remote\s+(\S+)\s+(\d+)`).FindStringSubmatch(cfg)
	if m == nil {
		return "", 0, false
	}
	port, _ = strconv.Atoi(m[2])
	proto = "udp"
	if pm := regexp.MustCompile(`(?m)^\s*proto\s+(\S+)`).FindStringSubmatch(cfg); pm != nil && strings.HasPrefix(strings.ToLower(pm[1]), "tcp") {
		proto = "tcp"
	}
	ok = strings.Contains(cfg, "<ca>") && strings.Contains(cfg, "<cert>") && strings.Contains(cfg, "<key>")
	return proto, port, ok
}

// fixConfig 修复版：扩 data-ciphers 兼容新版 OpenVPN，修 resolv=retry 无效选项。
func fixConfig(cfg string) string {
	out := strings.ReplaceAll(cfg, "resolv=retry", "resolv-retry")
	re := regexp.MustCompile(`(?m)^\s*data-ciphers\s+.*$`)
	if re.MatchString(out) {
		out = re.ReplaceAllString(out, "data-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM")
	} else if strings.Contains(out, "cipher ") {
		out = regexp.MustCompile(`(?m)^(\s*cipher\s+\S+.*)$`).ReplaceAllString(out, "$1\ndata-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM")
	}
	return out
}

func parseVPNGateCSV(r io.Reader) ([]Node, error) {
	cr := csv.NewReader(r)
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	var nodes []Node
	headerSeen := false
	for _, row := range rows {
		if len(row) < 7 {
			continue
		}
		first := strings.TrimSpace(strings.TrimPrefix(row[0], "#"))
		if strings.EqualFold(first, "hostname") {
			headerSeen = true
			continue
		}
		if !headerSeen || first == "*" || first == "*vpn_servers" || first == "" {
			continue
		}
		get := func(i int) string {
			if i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		atoi := func(s string) int { v, _ := strconv.Atoi(s); return v }
		atoi64 := func(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }
		n := Node{
			Host: get(0), IP: get(1), Score: atoi64(get(2)), Ping: atoi(get(3)),
			SpeedMbps:   float64(atoi64(get(4))) / 1e6,
			CountryName: get(5), Country: strings.ToUpper(get(6)),
			Sessions: atoi(get(7)), UptimeDays: float64(atoi64(get(8))) / 86400000.0,
			Operator: get(12), Reach: "untested",
		}
		n.Class = classify(n.Host)
		// base64 取最后一列（Message 含逗号时靠 CSV 引号字段，最后一列仍是配置）
		b64 := strings.Join(strings.Fields(get(len(row)-1)), "")
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil && len(raw) > 100 {
			cfg := string(raw)
			if proto, port, ok := parseOpenVPN(cfg); ok {
				n.Proto, n.Port, n.HasConfig, n.cfgOrig = proto, port, true, cfg
				if proto == "udp" {
					n.Reach = "udp-untested"
				}
			}
		}
		if !n.HasConfig {
			n.Reach = "no-config"
		}
		nodes = append(nodes, n)
	}
	sortNodes(nodes)
	for i := range nodes {
		nodes[i].ID = i + 1
	}
	return nodes, nil
}

func countryRank(cc string) int {
	switch cc {
	case "JP":
		return 0
	case "US":
		return 1
	case "KR":
		return 2
	case "TW", "SG":
		return 3
	}
	return 4
}

func classRank(c string) int {
	switch c {
	case "residential":
		return 0
	case "unknown":
		return 1
	}
	return 2
}

// reachRank 连通优先（用户要求「不管协议，能连通的优先」）：
// 已握手(handshake-ok) 最前，端口通未握手/未测出/未测 次之，
// 测不通(tcp-fail) 靠后，无配置最后。未测出可能是 tls-auth 静默，
// 不代表死节点，所以排在 tcp-fail 前。
func reachRank(r string) int {
	switch r {
	case "handshake-ok":
		return 0
	case "tcp-ok", "no-response", "udp-untested", "untested":
		return 1
	case "tcp-fail":
		return 2
	default: // no-config 等
		return 3
	}
}

func sortNodes(nodes []Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		if reachRank(nodes[i].Reach) != reachRank(nodes[j].Reach) {
			return reachRank(nodes[i].Reach) < reachRank(nodes[j].Reach)
		}
		if classRank(nodes[i].Class) != classRank(nodes[j].Class) {
			return classRank(nodes[i].Class) < classRank(nodes[j].Class)
		}
		if countryRank(nodes[i].Country) != countryRank(nodes[j].Country) {
			return countryRank(nodes[i].Country) < countryRank(nodes[j].Country)
		}
		return nodes[i].Score > nodes[j].Score
	})
}

// tcpTestAll 旧名保留：0.1.3 起实际走真握手探活（probeAll，见 probe.go）。
func tcpTestAll(nodes []Node) {
	probeAll(nodes)
}

// proxyFunc 决定拉源走哪个代理：默认跟随系统环境（HTTP_PROXY 等），
// 设了 FVG_PROXY=http://127.0.0.1:端口 时优先用它（拉不到源时指向本机代理端口后重启）。
func proxyFunc() func(*http.Request) (*url.URL, error) {
	if v := strings.TrimSpace(os.Getenv("FVG_PROXY")); v != "" {
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return http.ProxyURL(u)
		}
	}
	return http.ProxyFromEnvironment
}

func fetchTextTimeout(url string, timeout time.Duration) (string, error) {
	tr := &http.Transport{Proxy: proxyFunc()}
	c := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; HomeIPHunter/0.1.19)")
	req.Header.Set("Accept", "text/csv,text/plain,*/*")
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

func fetchText(url string) (string, error) {
	return fetchTextTimeout(url, 8*time.Second)
}

// sourceOK 一路源算成功：有节点且至少 1 个带 OpenVPN 配置，
// 避免拿到一堆无配置节点还算成功、打包时 picks=0。
func sourceOK(nodes []Node) bool {
	if len(nodes) == 0 {
		return false
	}
	for _, n := range nodes {
		if n.HasConfig {
			return true
		}
	}
	return false
}

// loadResult 一次拉源的结果（fetchedAt 为数据时间，缓存数据用缓存时间）。
type loadResult struct {
	nodes     []Node
	source    string
	fetchedAt time.Time
	fromCache bool
}

func loadNodes() (loadResult, error) {
	if p := os.Getenv("FVG_OFFLINE_CSV"); p != "" {
		f, err := os.Open(p)
		if err != nil {
			return loadResult{source: "offline"}, err
		}
		defer f.Close()
		nodes, err := parseVPNGateCSV(f)
		if err == nil && !sourceOK(nodes) {
			err = fmt.Errorf("offline CSV 无带配置节点（共 %d 条）", len(nodes))
		}
		return loadResult{nodes: nodes, source: "offline:" + p, fetchedAt: time.Now()}, err
	}
	var lastErr error
	for _, s := range buildSources() {
		text, err := fetchText(s.URL)
		if err != nil {
			lastErr = err
			continue
		}
		nodes, err := parseVPNGateCSV(strings.NewReader(text))
		if err == nil && sourceOK(nodes) {
			now := time.Now()
			saveCache(text, s.ID, now)
			return loadResult{nodes: nodes, source: s.ID, fetchedAt: now}, nil
		}
		if err == nil {
			err = fmt.Errorf("%s 无带配置节点（共 %d 条）", s.ID, len(nodes))
		}
		lastErr = err
	}
	return loadResult{}, fmt.Errorf("多路源均失败: %v", lastErr)
}

func (n Node) fileName(orig bool) string {
	suffix := ""
	if orig {
		suffix = ".orig"
	}
	return fmt.Sprintf("%s-%s-%s-%s%d%s.ovpn", n.Country, n.Host, n.IP, n.Proto, n.Port, suffix)
}
