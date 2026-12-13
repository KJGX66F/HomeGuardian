package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 列表缓存：拉成功后把原始 CSV + 元数据落盘，启动先展示缓存再后台刷新，
// 全部源失败时保留缓存数据（面板会显示数据年龄）。写不了就静默跳过，
// 安卓端同理（UserCacheDir 在安卓 Go 二进制里可能为空/不可写，不报错）。

type cacheMeta struct {
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetchedAt"`
}

func cacheDir() string {
	if v := strings.TrimSpace(os.Getenv("FVG_CACHE_DIR")); v != "" {
		return v
	}
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "HomeIPHunter")
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return filepath.Join(filepath.Dir(exe), "cache")
	}
	return filepath.Join(os.TempDir(), "HomeIPHunter-cache")
}

func cachePaths() (csvPath, metaPath string) {
	d := cacheDir()
	return filepath.Join(d, "vpngate.csv"), filepath.Join(d, "meta.json")
}

// saveCache 静默失败：缓存只是兜底，写不了不能影响主流程。
func saveCache(text, source string, fetchedAt time.Time) {
	csvPath, metaPath := cachePaths()
	if err := os.MkdirAll(filepath.Dir(csvPath), 0o755); err != nil {
		return
	}
	if err := os.WriteFile(csvPath, []byte(text), 0o644); err != nil {
		return
	}
	meta, err := json.Marshal(cacheMeta{Source: source, FetchedAt: fetchedAt})
	if err != nil {
		return
	}
	_ = os.WriteFile(metaPath, meta, 0o644)
}

func loadCache() ([]Node, string, time.Time, error) {
	csvPath, metaPath := cachePaths()
	b, err := os.ReadFile(csvPath)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	var meta cacheMeta
	if mb, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(mb, &meta)
	}
	nodes, err := parseVPNGateCSV(strings.NewReader(string(b)))
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if !sourceOK(nodes) {
		return nil, "", time.Time{}, errNoConfigCache
	}
	src := meta.Source
	if src == "" {
		src = "unknown"
	}
	fetchedAt := meta.FetchedAt
	if fetchedAt.IsZero() {
		if fi, err := os.Stat(csvPath); err == nil {
			fetchedAt = fi.ModTime()
		}
	}
	return nodes, "cache:" + src, fetchedAt, nil
}

var errNoConfigCache = &cacheError{"缓存里没有带配置的节点"}

type cacheError struct{ s string }

func (e *cacheError) Error() string { return e.s }

// cacheAgeSec 数据年龄（秒）；updatedAt 为零时返回 0。
func cacheAgeSec(updatedAt time.Time, now time.Time) int64 {
	if updatedAt.IsZero() {
		return 0
	}
	sec := int64(now.Sub(updatedAt).Seconds())
	if sec < 0 {
		return 0
	}
	return sec
}

// isStaleCache 超 30 分钟算旧数据（面板标黄提示刷新）。
func isStaleCache(updatedAt time.Time, now time.Time) bool {
	return cacheAgeSec(updatedAt, now) > 30*60
}
