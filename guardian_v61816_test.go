package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// v61.8.25 链式加速总开关：默认开、设置读写往返、关时 alt 池为空、
// 开时正常解析订阅节点。
func TestV61816ChainSwitch(t *testing.T) {
	t.Setenv("FVG_DATA_DIR", t.TempDir())
	if !chainEnabled() {
		t.Fatal("无设置文件时链式加速应默认开")
	}
	saveChainEnabled(false)
	if chainEnabled() {
		t.Fatal("保存关后应读到关")
	}
	saveChainEnabled(true)
	if !chainEnabled() {
		t.Fatal("保存开后应读到开")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("proxies:\n  - name: 香港-01\n    type: vless\n    server: 203.0.113.1\n    port: 443\n  - name: 日本-01\n    type: ss\n    server: 203.0.113.2\n    port: 8388\n"))
	}))
	defer srv.Close()
	saveGuardianSub(srv.URL)

	saveChainEnabled(false)
	if _, alt := buildFrontPool(); len(alt) != 0 {
		t.Fatalf("开关关时 alt 池应为空，得 %d 条", len(alt))
	}
	if hasAltFrontConfig() {
		t.Fatal("开关关时 hasAltFrontConfig 应为 false")
	}
	if loadGuardianSub() == "" {
		t.Fatal("开关关时已保存订阅应保留")
	}

	saveChainEnabled(true)
	_, alt := buildFrontPool()
	found := 0
	for _, f := range alt {
		if f.Kind == "alt" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("开关开时应解析出 2 条订阅节点，得 %d", found)
	}
}
