package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestV6189FetchRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(500)
			return
		}
		w.Write([]byte("1.2.3.4:443\n"))
	}))
	defer srv.Close()
	txt, err := epFetchTextRetry(srv.URL, 2*time.Second)
	if err != nil || !strings.Contains(txt, "1.2.3.4") || calls.Load() != 2 {
		t.Fatalf("重试应成功: txt=%q err=%v calls=%d", txt, err, calls.Load())
	}
}

func TestV6189SpamDedup(t *testing.T) {
	m := &memLogBuffer{}
	m.Write([]byte("start\n"))
	for i := 0; i < 5; i++ {
		m.Write([]byte("dial tcp [2001:db8::1]:443: connect: network is unreachable\n"))
	}
	m.Write([]byte("connected ok\n"))
	got := m.String()
	if strings.Count(got, "network is unreachable") != 1 {
		t.Fatalf("不可达警告应只留一条: %q", got)
	}
	if !strings.Contains(got, "已合并 4 条") || !strings.Contains(got, "connected ok") {
		t.Fatalf("合并计数/正常行缺失: %q", got)
	}
}

func TestV6189ReadFileTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	os.WriteFile(p, []byte(strings.Repeat("a", 100000)+"TAIL"), 0o600)
	got, err := readFileTail(p, 1024)
	if err != nil || !strings.HasSuffix(got, "TAIL") || len(got) > 1024 {
		t.Fatalf("只读尾部失败: len=%d err=%v", len(got), err)
	}
}

func TestV6189Version(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatal("版本不是 v61.8.10")
	}
}
