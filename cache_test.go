package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestCacheSaveLoad(t *testing.T) {
	t.Setenv("FVG_CACHE_DIR", t.TempDir())
	b, err := os.ReadFile("testdata/offline.csv")
	if err != nil {
		t.Fatal(err)
	}
	fetchedAt := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	saveCache(string(b), "jsdelivr-cdn", fetchedAt)
	nodes, src, gotAt, err := loadCache()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 4 {
		t.Fatalf("cache nodes=%d want 4", len(nodes))
	}
	if src != "cache:jsdelivr-cdn" {
		t.Errorf("source=%s want cache:jsdelivr-cdn", src)
	}
	if !gotAt.Equal(fetchedAt) {
		t.Errorf("fetchedAt=%v want %v", gotAt, fetchedAt)
	}
	// 10 分钟前的数据不算旧；40 分钟前算旧
	if isStaleCache(fetchedAt, fetchedAt.Add(10*time.Minute)) {
		t.Error("10min old cache should not be stale")
	}
	if !isStaleCache(fetchedAt, fetchedAt.Add(40*time.Minute)) {
		t.Error("40min old cache should be stale")
	}
	if cacheAgeSec(fetchedAt, fetchedAt.Add(90*time.Second)) != 90 {
		t.Error("cacheAgeSec wrong")
	}
}

func TestCacheMissing(t *testing.T) {
	t.Setenv("FVG_CACHE_DIR", t.TempDir())
	if _, _, _, err := loadCache(); err == nil {
		t.Error("missing cache should error")
	}
}

func TestBuildMirrorSourcesSHA(t *testing.T) {
	sha := strings.Repeat("a", 40)
	srcs := buildMirrorSources(sha)
	if len(srcs) != 6 {
		t.Fatalf("want 6 sources (5 jsdelivr + raw) got %d", len(srcs))
	}
	for _, s := range srcs[:5] {
		if !strings.Contains(s.URL, "@"+sha+"/data/vpngate.csv") {
			t.Errorf("jsdelivr url missing SHA: %s", s.URL)
		}
	}
	raw := srcs[5].URL
	if raw != "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/"+sha+"/data/vpngate.csv" {
		t.Errorf("raw url wrong: %s", raw)
	}
	// @latest 回退：jsdelivr 用 @latest，Raw 用 main 分支
	latest := buildMirrorSources("latest")
	if !strings.Contains(latest[0].URL, "@latest/data/vpngate.csv") {
		t.Errorf("latest url wrong: %s", latest[0].URL)
	}
	if !strings.Contains(latest[5].URL, "/main/data/vpngate.csv") {
		t.Errorf("latest raw should use main: %s", latest[5].URL)
	}
}

func TestParseLatestCommit(t *testing.T) {
	sha := strings.Repeat("0123456789abcdef", 2) + "01234567" // 40 位
	got, err := parseLatestCommit(`{"schema_version":1,"data_commit":"` + sha + `"}`)
	if err != nil || got != sha {
		t.Errorf("parse ok case: got=%s err=%v", got, err)
	}
	if _, err := parseLatestCommit(`{"schema_version":2,"data_commit":"` + sha + `"}`); err == nil {
		t.Error("schema_version 2 should be rejected")
	}
	if _, err := parseLatestCommit(`{"schema_version":1,"data_commit":"abc123"}`); err == nil {
		t.Error("short SHA should be rejected")
	}
	if _, err := parseLatestCommit(`not json`); err == nil {
		t.Error("invalid json should error")
	}
}
