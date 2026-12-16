package main

// v61.3 SNI 轮换（借鉴 Bridge-Android 思路，自己实现，不抄 GPL/AGPL 代码）：
// 默认 SNI 被网络认出掐断时，自动换 Cloudflare 托管名字再试；
// 被掐名字冷却 6 小时。默认名先连、失败才轮换，不挡一键连接。
// 名字池远程可更新（自有仓库 jsDelivr），拉不到降级内置池/默认名。

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultWarpSNI = "consumer-masque.cloudflareclient.com"

var builtinSNIPool = []string{
	"www.cloudflare.com",
	"one.one.one.one",
	"cloudflare-dns.com",
	"dash.cloudflare.com",
}

const sniPoolURL = "https://cdn.jsdelivr.net/gh/KJGX66F/usque-custom-pro@main/sni-pool.txt"

func sniPoolCacheFile() string { return filepath.Join(guardianDir(), "sni-pool.txt") }
func sniCooldownFile() string  { return filepath.Join(guardianDir(), "sni-cooldown.json") }
func validSNIName(s string) bool {
	if len(s) < 4 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func parseSNIPool(text string) []string {
	var out []string
	seen := map[string]bool{defaultWarpSNI: true}
	for _, ln := range strings.Split(text, "\n") {
		s := strings.ToLower(strings.TrimSpace(ln))
		if validSNIName(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

var sniRefreshOnce sync.Once

// sniPool 当前可用名字池（不含默认名）：缓存优先，内置兜底；
// 后台异步刷新远程池，绝不阻塞连接。
func sniPool() []string {
	sniRefreshOnce.Do(func() { go refreshSNIPool() })
	if b, err := os.ReadFile(sniPoolCacheFile()); err == nil {
		if pool := parseSNIPool(string(b)); len(pool) > 0 {
			return pool
		}
	}
	return append([]string(nil), builtinSNIPool...)
}

func refreshSNIPool() {
	if fi, err := os.Stat(sniPoolCacheFile()); err == nil && time.Since(fi.ModTime()) < 24*time.Hour {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(sniPoolURL)
	if err != nil {
		return // 降级内置池
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || len(parseSNIPool(string(b))) == 0 {
		return
	}
	os.MkdirAll(guardianDir(), 0o700)
	os.WriteFile(sniPoolCacheFile(), b, 0o600)
}

// --- 被掐冷却记忆（6 小时） ---

func loadSNICooldown() map[string]int64 {
	m := map[string]int64{}
	if b, err := os.ReadFile(sniCooldownFile()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func markSNICut(sni string) {
	if sni == "" {
		return
	}
	m := loadSNICooldown()
	m[sni] = time.Now().Add(6 * time.Hour).Unix()
	if b, err := json.Marshal(m); err == nil {
		os.MkdirAll(guardianDir(), 0o700)
		os.WriteFile(sniCooldownFile(), b, 0o600)
	}
}

// availableSNIs 轮换候选：池中未冷却的名字；全冷却则整池降级回默认名（空）。
func availableSNIs() []string {
	m := loadSNICooldown()
	now := time.Now().Unix()
	var out []string
	for _, s := range sniPool() {
		if m[s] <= now {
			out = append(out, s)
		}
	}
	return out
}

// sniFromFrontName 从端点名解析当前 SNI（轮换条目名带 SNI= 后缀）。
func sniFromFrontName(name string) string {
	if i := strings.Index(name, " SNI="); i >= 0 {
		return strings.TrimSpace(name[i+5:])
	}
	if name == "" {
		return ""
	}
	return defaultWarpSNI
}

var (
	currentSNIMu sync.Mutex
	currentSNI   string
)

func setCurrentSNI(s string) {
	currentSNIMu.Lock()
	currentSNI = s
	currentSNIMu.Unlock()
}

func getCurrentSNI() string {
	currentSNIMu.Lock()
	defer currentSNIMu.Unlock()
	if currentSNI != "" {
		return currentSNI
	}
	return "" // 状态接口在 guardian.mu 内用 sniFromFrontName(warpFront) 兜底
}
