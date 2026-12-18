package main

// 内置 WARP MASQUE 前置（最优先）：首次开启自动注册，账户存本机。
// MASQUE 走 HTTP/3 QUIC 或 HTTP/2 TCP 443，不用 WireGuard（大陆已封杀，用户规则 2026-12-12）。

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type masqueAccount struct {
	PrivateKey string `json:"privateKey"` // base64 SEC1
	PublicKey  string `json:"publicKey"`  // base64 SPKI DER (peer)
	V4         string `json:"v4"`
	V6         string `json:"v6"`
}

func masqueAccountFile() string { return filepath.Join(guardianDir(), "masque.json") }

// MASQUE 注册状态（面板显式显示）：以前注册失败被静默吞掉，
// 面板只剩"前置全部不可用"，分不清是没注册还是网络不通。
var masqueRegMu sync.Mutex
var masqueRegStatus = "未注册：首次打开请先注册或导入 WARP 账户"

func setMasqueRegStatus(s string) {
	masqueRegMu.Lock()
	masqueRegStatus = s
	masqueRegMu.Unlock()
}

func getMasqueRegStatus() string {
	masqueRegMu.Lock()
	defer masqueRegMu.Unlock()
	if a := currentMasqueAccount(); a != nil && strings.HasPrefix(masqueRegStatus, "未注册") {
		return "已保存账户，下次打开直接用，不用重新注册"
	}
	return masqueRegStatus
}

// loadMasqueAccount 兼容旧调用：返回当前账户（多账户存储，见 guardian_accounts.go）
func loadMasqueAccount() *masqueAccount { return currentMasqueAccount() }

func masqueReq(base, method, path, token string, body any) (map[string]any, error) {
	return masqueReqTimeout(base, method, path, token, body, 25*time.Second)
}

func masqueReqTimeout(base, method, path, token string, body any, timeout time.Duration) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, base+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("User-Agent", "WARP for Android")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := &http.Client{Timeout: timeout}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("MASQUE 注册 HTTP %d", resp.StatusCode)
	}
	var j map[string]any
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	return j, nil
}

// registerMasqueRaw 只注册不落盘，落盘由多账户管理负责
func registerMasqueRaw() (*masqueAccount, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sec1, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	placeholder := make([]byte, 32)
	rand.Read(placeholder)
	serial := make([]byte, 8)
	rand.Read(serial)

	bases := []string{"https://api.cloudflareclient.com", "https://api.devices.cloudflare.com", "https://edge-client-api.vercel.app"}
	var lastErr error
	deadline := time.Now().Add(registerTotalBudget) // v59 注册总预算封顶
	for _, base := range bases {
		if time.Until(deadline) <= 0 {
			break
		}
		step1, err := masqueReqTimeout(base, "POST", "/v0a4471/reg", "", map[string]any{
			"key":           base64.StdEncoding.EncodeToString(placeholder),
			"install_id":    "",
			"fcm_token":     "",
			"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			"model":         "PC",
			"serial_number": base64.StdEncoding.EncodeToString(serial),
			"os_version":    "10",
			"key_type":      "curve25519",
			"tunnel_type":   "wireguard",
			"locale":        "en_US",
		}, registerStep1Timeout)
		if err != nil {
			lastErr = err
			continue
		}
		id, _ := step1["id"].(string)
		token, _ := step1["token"].(string)
		var step2 map[string]any
		for attempt := 0; attempt < registerStep2Attempts && time.Until(deadline) > 0; attempt++ {
			step2, err = masqueReqTimeout(base, "PATCH", "/v0a4471/reg/"+id, token, map[string]any{
				"key":         base64.StdEncoding.EncodeToString(spki),
				"key_type":    "secp256r1",
				"tunnel_type": "masque",
				"name":        "HomeIPHunter",
			}, registerStep2Timeout)
			if err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			lastErr = err
			continue
		}
		cfg, _ := step2["config"].(map[string]any)
		if cfg == nil {
			lastErr = fmt.Errorf("MASQUE 注册响应缺少 config")
			continue
		}
		acct := &masqueAccount{PrivateKey: base64.StdEncoding.EncodeToString(sec1)}
		if iface, ok := cfg["interface"].(map[string]any); ok {
			if addrs, ok := iface["addresses"].(map[string]any); ok {
				acct.V4, _ = addrs["v4"].(string)
				acct.V6, _ = addrs["v6"].(string)
			}
		}
		if peers, ok := cfg["peers"].([]any); ok && len(peers) > 0 {
			if peer, ok := peers[0].(map[string]any); ok {
				pk, _ := peer["public_key"].(string)
				if blk, _ := pem.Decode([]byte(pk)); blk != nil {
					acct.PublicKey = base64.StdEncoding.EncodeToString(blk.Bytes)
				} else {
					acct.PublicKey = strings.TrimSpace(pk)
				}
			}
		}
		if acct.PublicKey == "" || acct.V4 == "" {
			lastErr = fmt.Errorf("MASQUE 注册响应不完整")
			continue
		}
		return acct, nil
	}
	return nil, lastErr
}

// ---------- 端点池（v17）：优选/投稿端点，官方端点禁用（v41） ----------
// usque-app 在用户机能连靠的是优选端点 + H3(QUIC/UDP)；v16 主力打官方
// 162.159.198.2 的 H2(TCP) 被 RST。端点订阅链接预填在面板，用户可改可加。
// ZeroTrust 端点与个人 WARP 账户类型不匹配，单独做账号类型选项，默认不用。

const (
	epWarp1URL = "https://cdn.jsdelivr.net/gh/KJGX66F/usque-custom-pro@main/endpoints-warp-ipv4.txt"
	epWarp2URL = "https://masque.pages.dev/endpoint/3rd/warp-ipv4.txt"
	epWarp3URL = "https://masque.pages.dev/endpoint/3rd/warp-ipv6.txt"
	epZT1URL   = "https://masque.pages.dev/endpoint/3rd/zt-ipv4.txt"
	epZT2URL   = "https://masque.pages.dev/endpoint/3rd/zt-ipv6.txt"
)

type endpointSetting struct {
	AccountType string            `json:"accountType"` // warp（默认）/ zt
	Mode        string            `json:"mode"`        // 旧版兼容字段
	Manual      string            `json:"manual"`
	Subs        []string          `json:"subs"` // 自定义端点订阅
	Links       map[string]string `json:"links"`
	UseV6       *bool             `json:"useV6,omitempty"`
	IPPref      string            `json:"ipPref,omitempty"` // auto（默认）/ v4 / v6（v22）
}

func (s endpointSetting) ipPref() string {
	if s.IPPref != "" {
		return normalizeIPPref(s.IPPref)
	}
	if !s.useV6() {
		return "v4"
	}
	return "auto"
}

func (s endpointSetting) useV6() bool { return s.UseV6 == nil || *s.UseV6 }

func defaultEndpointLinks() map[string]string {
	return map[string]string{
		"warp1": epWarp1URL, "warp2": epWarp2URL, "warp3": epWarp3URL,
		"zt1": epZT1URL, "zt2": epZT2URL,
	}
}

func loadEndpointSetting() endpointSetting {
	s := endpointSetting{AccountType: "warp", Mode: "v4", Links: defaultEndpointLinks()}
	b, err := os.ReadFile(filepath.Join(guardianDir(), "endpoint.json"))
	if err != nil {
		return s
	}
	var saved endpointSetting
	if json.Unmarshal(b, &saved) != nil {
		return s
	}
	if saved.AccountType == "zt" {
		s.AccountType = "zt"
	}
	s.Mode, s.Manual, s.Subs, s.UseV6, s.IPPref = saved.Mode, saved.Manual, saved.Subs, saved.UseV6, saved.IPPref
	for k, v := range saved.Links {
		if strings.TrimSpace(v) != "" {
			s.Links[k] = strings.TrimSpace(v)
		}
	}
	return s
}

func saveEndpointSetting(s endpointSetting) {
	if s.AccountType != "zt" {
		s.AccountType = "warp"
	}
	links := defaultEndpointLinks()
	for k, v := range s.Links {
		if strings.TrimSpace(v) != "" {
			links[k] = strings.TrimSpace(v)
		}
	}
	s.Links = links
	b, _ := json.Marshal(s)
	os.WriteFile(filepath.Join(guardianDir(), "endpoint.json"), b, 0o600)
}

type masqueEndpoint struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Label string `json:"label"` // 来源：优选/投稿中继/IPv6/ZT/手动/自定义
}

func (e masqueEndpoint) addr() string {
	if strings.Contains(e.Host, ":") {
		return fmt.Sprintf("[%s]:%d", e.Host, e.Port)
	}
	return fmt.Sprintf("%s:%d", e.Host, e.Port)
}

// v41 禁用官方端点：真机 v40 日志实锤选中官方 162.159.198.2:500
// 被 RST（Windows v16 已证官方端点在用户网络不通，优选才通）。
// 根因：优选订阅与内置快照本身混有官方 anycast 段（标着「优选」），
// masqueFronts 还另加「官方兜底」多端口，竞速延迟偶尔假通就入选，
// 数据面 connect-ip 时才被重置。官方段 162.159.192.0/20 永不入选：
// 池子/缓存/快照/手动/上次成功记忆全部过滤，只用优选+投稿中继+IPv6。
var officialWarpNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("162.159.192.0/20")
	return n
}()

func isOfficialWarpHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.To4() != nil && officialWarpNet.Contains(ip)
}

func filterOfficialEndpoints(eps []masqueEndpoint) []masqueEndpoint {
	out := eps[:0]
	for _, ep := range eps {
		if !isOfficialWarpHost(ep.Host) {
			out = append(out, ep)
		}
	}
	return out
}

// endpointNameIsOfficial 端点名（来源·协议 地址）是否官方段。
func endpointNameIsOfficial(name string) bool {
	if strings.Contains(name, "官方") {
		return true
	}
	addr := endpointAddr(name)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return isOfficialWarpHost(host)
}

func parseEndpointLine(ln string) (masqueEndpoint, bool) {
	ln = strings.TrimSpace(ln)
	if ln == "" {
		return masqueEndpoint{}, false
	}
	if i := strings.Index(ln, "@"); i > 0 {
		ln = ln[:i]
	}
	if i := strings.Index(ln, "|"); i > 0 {
		ln = strings.TrimSpace(ln[:i])
	}
	if strings.HasPrefix(ln, "[") {
		end := strings.Index(ln, "]")
		if end < 0 {
			return masqueEndpoint{}, false
		}
		host := ln[1:end]
		rest := ln[end+1:]
		port := 443
		if strings.HasPrefix(rest, ":") {
			port, _ = strconv.Atoi(rest[1:])
		}
		return masqueEndpoint{Host: host, Port: port}, host != "" && port > 0
	}
	parts := strings.Split(ln, ":")
	if len(parts) != 2 {
		return masqueEndpoint{}, false
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil || port <= 0 || parts[0] == "" {
		return masqueEndpoint{}, false
	}
	return masqueEndpoint{Host: parts[0], Port: port}, true
}

type endpointSource struct {
	Name, URL, Label string
	V6               bool
}

func endpointSources(s endpointSetting) []endpointSource {
	var out []endpointSource
	pref := s.ipPref()
	if s.AccountType == "zt" {
		if pref != "v6" {
			out = append(out, endpointSource{"ZeroTrust端点订阅1（ZT团队账号才用）", s.Links["zt1"], "ZT", false})
		}
		if pref != "v4" {
			out = append(out, endpointSource{"ZeroTrust端点订阅2 IPv6", s.Links["zt2"], "ZT-IPv6", true})
		}
	} else {
		if pref != "v6" {
			out = append(out, endpointSource{"WARP端点订阅1（优选）", s.Links["warp1"], "优选", false})
			out = append(out, endpointSource{"WARP端点订阅2（投稿中继·第三方备用）", s.Links["warp2"], "投稿中继", false})
		}
		if pref != "v4" {
			out = append(out, endpointSource{"WARP端点订阅3 IPv6", s.Links["warp3"], "IPv6", true})
		}
	}
	for _, u := range s.Subs {
		if strings.TrimSpace(u) != "" {
			out = append(out, endpointSource{"自定义端点订阅", strings.TrimSpace(u), "自定义", false})
		}
	}
	return out
}

// 内置快照（2026-12-13 拉取）：订阅拉取失败且无缓存时兜底，面板显示数据年龄。
func builtinEndpoints(accountType string) []masqueEndpoint {
	if accountType == "zt" {
		return []masqueEndpoint{
			{"103.192.212.176", 443, "ZT"}, {"45.192.200.51", 2096, "ZT"},
			{"35.200.8.94", 9443, "ZT"}, {"16.106.38.24", 9443, "ZT"},
			{"34.143.150.233", 9443, "ZT"},
			{"2602:fc59:b0:64::a29f:c502", 443, "ZT-IPv6"},
			{"2a14:7583:f764:64::a29f:c502", 443, "ZT-IPv6"},
		}
	}
	// v41：快照不再含官方段（162.159.192.0/20 真机被 RST）。
	return []masqueEndpoint{
		{"47.236.6.10", 8883, "投稿中继"},
		{"2602:fc59:b0:64::a29f:c602", 443, "IPv6"},
		{"2602:fc59:b0:64::a29f:c702", 443, "IPv6"},
		{"2a14:7583:f764:64::a29f:c602", 443, "IPv6"},
		{"2001:67c:2b0:db32::a29f:c602", 443, "IPv6"},
	}
}

type endpointCache struct {
	At        time.Time        `json:"at"`
	Account   string           `json:"account"`
	Endpoints []masqueEndpoint `json:"endpoints"`
}

func endpointCacheFile() string { return filepath.Join(guardianDir(), "endpoints-cache.json") }

var endpointInfoMu sync.Mutex
var endpointInfo = "端点池：开启连接①时拉取"

func setEndpointInfo(s string) {
	endpointInfoMu.Lock()
	endpointInfo = s
	endpointInfoMu.Unlock()
}

func getEndpointInfo() string {
	endpointInfoMu.Lock()
	defer endpointInfoMu.Unlock()
	return endpointInfo
}

func epFetchText(u string, timeout time.Duration) (string, error) {
	c := &http.Client{Timeout: timeout}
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
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return string(b), err
}

var endpointRefreshRunning atomic.Bool

func loadFreshEndpointCache(setting endpointSetting, maxAge time.Duration) []masqueEndpoint {
	b, err := os.ReadFile(endpointCacheFile())
	if err != nil {
		return nil
	}
	var cache endpointCache
	if json.Unmarshal(b, &cache) != nil || cache.Account != setting.AccountType || len(cache.Endpoints) == 0 {
		return nil
	}
	cache.Endpoints = filterOfficialEndpoints(cache.Endpoints) // v41 旧缓存里的官方段剔除
	if len(cache.Endpoints) == 0 {
		return nil
	}
	if time.Since(cache.At) > maxAge {
		return nil
	}
	setEndpointInfo(fmt.Sprintf("端点池：用缓存 %d条（%s 拉取，后台刷新中）", len(cache.Endpoints), cache.At.Format("01-02 15:04")))
	return cache.Endpoints
}

// fetchMasqueEndpoints v37 缓存优先：12 小时内缓存直接用、后台刷新，
// 首次连接不再等 3 个订阅源最慢一条（旧版最长 8 秒）才起内核。
func fetchMasqueEndpoints() []masqueEndpoint {
	setting := loadEndpointSetting()
	// v59：手填/自定义订阅保存后必须立刻生效，旧缓存不能盖住新设置
	// （观众反馈自定义端点保存无效仍是默认端点）。
	if setting.Manual == "" && len(setting.Subs) == 0 {
		if cached := loadFreshEndpointCache(setting, 12*time.Hour); len(cached) > 0 {
			// v57：缓存也要按当前模式过滤+补齐，切换后不混旧池
			eps, _ := supplementEndpointsForPref(cached, setting)
			if len(eps) == 0 {
				return fetchMasqueEndpointsForce()
			}
			if endpointRefreshRunning.CompareAndSwap(false, true) {
				go func() {
					defer endpointRefreshRunning.Store(false)
					fetchMasqueEndpointsForce()
				}()
			}
			return eps
		}
	}
	return fetchMasqueEndpointsForce()
}

func fetchMasqueEndpointsForce() []masqueEndpoint {
	setting := loadEndpointSetting()
	var eps []masqueEndpoint
	seen := map[string]bool{}
	add := func(ep masqueEndpoint) {
		if isOfficialWarpHost(ep.Host) {
			return // v41 官方段永不入选（订阅/手动混入也剔除）
		}
		key := ep.addr()
		if seen[key] {
			return
		}
		seen[key] = true
		eps = append(eps, ep)
	}
	for _, ln := range strings.Split(setting.Manual, "\n") {
		if ep, ok := parseEndpointLine(ln); ok {
			ep.Label = "手动"
			add(ep)
		}
	}
	sources := endpointSources(setting)
	type result struct {
		idx int
		eps []masqueEndpoint
		err string
	}
	ch := make(chan result, len(sources))
	for i, src := range sources {
		go func(i int, src endpointSource) {
			var got []masqueEndpoint
			// v61.8.9 拉取失败自动重试一轮，不再一次失败就退回旧缓存
			txt, ferr := epFetchTextRetry(src.URL, 4*time.Second)
			if ferr == nil {
				for _, ln := range strings.Split(txt, "\n") {
					if ep, ok := parseEndpointLine(ln); ok {
						ep.Label = src.Label
						got = append(got, ep)
					}
				}
			}
			errStr := ""
			if ferr != nil {
				errStr = ferr.Error()
			}
			ch <- result{i, got, errStr}
		}(i, src)
	}
	byIdx := make([][]masqueEndpoint, len(sources))
	firstFetchErr := ""
	for range sources {
		r := <-ch
		byIdx[r.idx] = r.eps
		if r.err != "" && firstFetchErr == "" {
			firstFetchErr = r.err
		}
	}
	fetched := 0
	counts := map[string]int{}
	for _, got := range byIdx {
		for _, ep := range got {
			before := len(eps)
			add(ep)
			if len(eps) > before {
				fetched++
				counts[ep.Label]++
			}
		}
	}
	if fetched > 0 {
		var parts []string
		manualN := 0
		for _, ep := range eps {
			if ep.Label == "手动" {
				manualN++
			}
		}
		if manualN > 0 {
			parts = append(parts, fmt.Sprintf("手动 %d条", manualN))
		}
		for _, src := range sources {
			if counts[src.Label] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d条", src.Label, counts[src.Label]))
			}
		}
		setEndpointInfo(fmt.Sprintf("端点池：%s（%s 拉取）", strings.Join(parts, " + "), time.Now().Format("15:04")))
		b, _ := json.Marshal(endpointCache{At: time.Now(), Account: setting.AccountType, Endpoints: eps})
		os.WriteFile(endpointCacheFile(), b, 0o600)
	} else if len(eps) == 0 {
		// 全拉取失败：先用上次缓存，没有就内置快照，都标注年龄
		if b, err := os.ReadFile(endpointCacheFile()); err == nil {
			var cache endpointCache
			if json.Unmarshal(b, &cache) == nil && cache.Account == setting.AccountType && len(cache.Endpoints) > 0 {
				eps = filterOfficialEndpoints(cache.Endpoints)
				setEndpointInfo(fmt.Sprintf("端点订阅拉取失败（%s），用上次缓存（%s，%d条）", shortFetchErr(firstFetchErr), cache.At.Format("01-02 15:04"), len(eps)))
			}
		}
		if len(eps) == 0 {
			eps = builtinEndpoints(setting.AccountType)
			setEndpointInfo(fmt.Sprintf("端点订阅拉取失败（%s），用内置快照（2026-12-13，%d条）", shortFetchErr(firstFetchErr), len(eps)))
		}
	}
	// v57：按模式过滤 + IPv4 补齐（优选订阅全是官方段被过滤后
	// 只剩投稿中继 1 条，用缓存/内置快照补并在面板说明来源）
	var supplementNote string
	eps, supplementNote = supplementEndpointsForPref(eps, setting)
	if supplementNote != "" {
		setEndpointInfo(getEndpointInfo() + "；IPv4 " + supplementNote)
	}
	// v59：截断前按段/前缀轮转，24 条上限内跨段分布不被单段占满
	eps = diversifyEndpointOrder(eps)
	// 上限：IPv4 24 / IPv6 24（v22 全量进池竞速找最快），保序截断
	var out []masqueEndpoint
	v4, v6 := 0, 0
	for _, ep := range eps {
		if strings.Contains(ep.Host, ":") {
			if v6 >= 24 {
				continue
			}
			v6++
		} else {
			if v4 >= 24 {
				continue
			}
			v4++
		}
		out = append(out, ep)
	}
	return out
}

// masqueFronts 生成 MASQUE 前置条目：全部 H3(QUIC/UDP) 在前、H2(TCP) 兜底。
// Mihomo network 字段：省略=quic(H3/UDP)，"h2"=TCP；没有 "h3" 这个值，
// 写 network: h3 会被当成 quic 以外的未知值——v16 省略是对的，H3 真走 UDP。
// v41：不再加官方兜底——官方段真机被 RST，兜底只会假通后重置。
func masqueFronts() []frontProxy {
	// v27：首次打开不再悄悄自动注册。没有账户就没有 MASQUE 前置，
	// 面板会弹欢迎提示让用户注册/导入；这里只报状态不注册。
	acct := currentMasqueAccount()
	if acct == nil {
		setMasqueRegStatus("未注册：首次打开请先注册或导入 WARP 账户")
		return nil
	}
	eps := expandEndpointAltPorts(filterOfficialEndpoints(fetchMasqueEndpoints())) // v54 扩4443/8443/8095少QoS端口
	if len(eps) == 0 {
		setMasqueRegStatus("端点池里没有可用端点（官方端点已禁用），检查网络后刷新端点再试")
		return nil
	}
	build := func(ep masqueEndpoint, h2 bool, sni string) frontProxy {
		proto := "H3"
		if h2 {
			proto = "H2"
		}
		name := fmt.Sprintf("%s·%s %s", ep.Label, proto, ep.addr())
		if ep.Label == "投稿中继" {
			name += "（第三方）"
		}
		if sni != defaultWarpSNI {
			name += " SNI=" + sni // v61.3 轮换条目，面板可显示当前 SNI
		}
		block := fmt.Sprintf("  - name: %q\n    type: masque\n    server: %q\n    port: %d\n", name, ep.Host, ep.Port)
		if h2 {
			block += "    network: h2\n"
		}
		block += fmt.Sprintf("    sni: %s\n    private-key: %q\n    public-key: %q\n    ip: %s/32\n",
			sni, acct.PrivateKey, acct.PublicKey, acct.V4)
		// v61.8.3：同安卓——H2/换 SNI 条目服务端出示的不是钉的 MASQUE
		// 公钥，不解除钉扎必然 x509 失败；skip-cert-verify 在 Mihomo
		// masque 出站即解除公钥钉扎。主力默认名 H3 不写、保持钉扎。
		if h2 || sni != defaultWarpSNI {
			block += "    skip-cert-verify: true\n"
		}
		if acct.V6 != "" {
			block += fmt.Sprintf("    ipv6: %s/128\n", acct.V6)
		}
		block += "    handshake-timeout: 5\n    udp: true\n    mtu: 1280\n    congestion-controller: bbr\n    cwnd: 64\n    bbr-profile: standard" // v58 定版：外层BBR标准档，内层默认cubic不写ip-stack
		return frontProxy{Name: name, Block: block, Kind: "masque"}
	}
	var out []frontProxy
	for _, h2 := range []bool{false, true} {
		for _, ep := range eps {
			out = append(out, build(ep, h2, defaultWarpSNI))
		}
	}
	// v61.3 SNI 轮换兜底：默认名全灭才轮到（竞速优先级靠后），
	// 前 6 条端点 × 前 2 个未冷却名字 × H2/H3。
	alts := availableSNIs()
	if len(alts) > 2 {
		alts = alts[:2]
	}
	top := eps
	if len(top) > 6 {
		top = top[:6]
	}
	for _, sni := range alts {
		for _, h2 := range []bool{true, false} {
			for _, ep := range top {
				out = append(out, build(ep, h2, sni))
			}
		}
	}
	// v61.8.12 随机化 IPv4 前置：188.114 固定端点被整段重置时
	// 靠随机最后一位/端口/SNI 躲检测（安卓同款生成器）。Mihomo
	// masque 条目 sni 字段可写，随机 SNI 一并带上；竞速优先级
	// 见 candidatePriority，随机条目排进前三波而不是垫底。
	if poolHasWarpIPv4(eps) {
		for _, sp := range randomizedIPv4Attempts(8, nil) {
			out = append(out, build(sp.EP, sp.H2, sp.SNI))
		}
	}
	// v61.8.23 官方段尾部兜底：自动/手动 IPv4 都生成（手动
	// IPv6 不加），竞速优先级最低（candidatePriority 95），
	// planWarpRaceCandidates 钉计划尾部、不挤正常端点。订阅里
	// 的官方端点仍被上面的 filterOfficialEndpoints 过滤。
	// 上次成功是官方段时把原条目一并生成，秒连路径优先试它。
	if officialSegAllowed(loadEndpointSetting().ipPref()) {
		seenName := map[string]bool{}
		for _, f := range out {
			seenName[f.Name] = true
		}
		addOfficial := func(sp warpAttemptSpec) {
			f := build(sp.EP, sp.H2, sp.SNI)
			if !seenName[f.Name] {
				seenName[f.Name] = true
				out = append(out, f)
			}
		}
		if sp, ok := parseOfficialSegName(loadLastGood().Name); ok {
			addOfficial(sp)
		}
		for _, sp := range officialSegAttempts(6, nil) {
			addOfficial(sp)
		}
	}
	return out
}
