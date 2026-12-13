package main

import (
	"os"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"public-vpn-197": "datacenter",
		"vpn100383739":   "residential",
		"vpnv123":        "residential",
		"opengw":         "unknown",
	}
	for host, want := range cases {
		if got := classify(host); got != want {
			t.Errorf("classify(%s)=%s want %s", host, got, want)
		}
	}
}

func TestSourceOKRequiresConfig(t *testing.T) {
	// 无配置的节点再多也不算一路源成功（loadNodes 会继续试下一路）
	noCfg := []Node{{Host: "vpn111111111"}, {Host: "vpn222222222"}}
	if sourceOK(noCfg) {
		t.Error("sourceOK should be false when no node has config")
	}
	if sourceOK(nil) {
		t.Error("sourceOK should be false for empty list")
	}
	withCfg := []Node{{Host: "vpn111111111"}, {Host: "vpn222222222", HasConfig: true}}
	if !sourceOK(withCfg) {
		t.Error("sourceOK should be true when at least one node has config")
	}
	// 离线 CSV 解析结果：含 1 个真配置节点，应算成功
	f, err := os.Open("testdata/offline.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	nodes, err := parseVPNGateCSV(f)
	if err != nil {
		t.Fatal(err)
	}
	if !sourceOK(nodes) {
		t.Error("offline fixture should pass sourceOK")
	}
}

func TestSortReachFirst(t *testing.T) {
	// 不管协议、能连通优先：低分 handshake-ok 应排在高分 tcp-fail 前；
	// udp-untested（未测不代表不通）应在 tcp-fail 前；no-config 最后。
	nodes := []Node{
		{ID: 1, Host: "vpn111111111", IP: "1.1.1.1", Country: "JP", Score: 9999999, Class: "residential", Proto: "tcp", HasConfig: true, Reach: "tcp-fail"},
		{ID: 2, Host: "vpn222222222", IP: "2.2.2.2", Country: "JP", Score: 500, Class: "residential", Proto: "udp", HasConfig: true, Reach: "udp-untested"},
		{ID: 3, Host: "vpn333333333", IP: "3.3.3.3", Country: "KR", Score: 10, Class: "residential", Proto: "tcp", HasConfig: true, Reach: "handshake-ok"},
		{ID: 4, Host: "vpn444444444", IP: "4.4.4.4", Country: "JP", Score: 8888888, Class: "residential", Proto: "tcp", HasConfig: false, Reach: "no-config"},
		{ID: 5, Host: "vpn555555555", IP: "5.5.5.5", Country: "US", Score: 700, Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested"},
	}
	sortNodes(nodes)
	wantHosts := []string{"vpn333333333", "vpn222222222", "vpn555555555", "vpn111111111", "vpn444444444"}
	// 注：udp-untested(JP,500) 与 untested(US,700) 同为 reachRank 1，
	// 再按国家 JP<US 排序，故 JP 在前。
	for i, want := range wantHosts {
		if nodes[i].Host != want {
			t.Errorf("pos %d: got %s want %s (full order %v)", i, nodes[i].Host, want, nodes)
		}
	}
	if reachRank("handshake-ok") != 0 || reachRank("tcp-ok") != 1 || reachRank("no-response") != 1 || reachRank("udp-untested") != 1 || reachRank("untested") != 1 || reachRank("tcp-fail") != 2 || reachRank("no-config") != 3 {
		t.Error("reachRank mapping wrong")
	}
}

func TestFilteredSortsByReachAndKeepsID(t *testing.T) {
	// filtered() 按 Reach 动态排序，但 ID 不变，findNode(id) 仍对应同一节点。
	old := st.nodes
	defer func() { st.nodes = old }()
	st.nodes = []Node{
		{ID: 11, Host: "vpn111111111", IP: "1.1.1.1", Country: "JP", Score: 9999999, Class: "residential", Proto: "tcp", HasConfig: true, Reach: "tcp-fail"},
		{ID: 33, Host: "vpn333333333", IP: "3.3.3.3", Country: "KR", Score: 10, Class: "residential", Proto: "tcp", HasConfig: true, Reach: "handshake-ok"},
		{ID: 22, Host: "vpn222222222", IP: "2.2.2.2", Country: "JP", Score: 500, Class: "residential", Proto: "udp", HasConfig: true, Reach: "udp-untested"},
	}
	out := filtered("", "", false, 0)
	if len(out) != 3 || out[0].Host != "vpn333333333" || out[1].Host != "vpn222222222" || out[2].Host != "vpn111111111" {
		t.Fatalf("filtered order wrong: %+v", out)
	}
	if out[0].ID != 33 {
		t.Errorf("handshake-ok node ID changed: got %d want 33", out[0].ID)
	}
	if n := findNode(33); n == nil || n.Host != "vpn333333333" {
		t.Errorf("findNode(33) should still be vpn333333333, got %+v", n)
	}
	// limit 在排序后截断：limit=1 应拿到 handshake-ok 而不是原始顺序第一个
	one := filtered("", "", false, 1)
	if len(one) != 1 || one[0].Host != "vpn333333333" {
		t.Errorf("limit=1 should pick handshake-ok first, got %+v", one)
	}
	// Reach 回写模拟：把 11 号改成 handshake-ok 后顺序应变，但 ID 仍对应原节点
	st.mu.Lock()
	for i := range st.nodes {
		if st.nodes[i].ID == 11 {
			st.nodes[i].Reach = "handshake-ok"
		}
	}
	st.mu.Unlock()
	out2 := filtered("", "", false, 0)
	if out2[0].Host != "vpn111111111" || out2[0].ID != 11 {
		t.Errorf("after reach update, high-score handshake-ok JP should be first with ID 11, got %+v", out2[0])
	}
	if n := findNode(11); n == nil || n.Host != "vpn111111111" || n.Reach != "handshake-ok" {
		t.Errorf("findNode(11) mismatch after update: %+v", n)
	}
}

func TestParseOffline(t *testing.T) {
	f, err := os.Open("testdata/offline.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	nodes, err := parseVPNGateCSV(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 4 {
		t.Fatalf("want 4 nodes got %d", len(nodes))
	}
	// 0.1.2 起排序先看连通（reachRank）：无配置(reachRank 3)排最后，
	// 机房节点若带配置(reachRank 1)会排在无配置节点前；
	// 机房排除由 filtered() 保证，不再靠排序位置。
	if nodes[len(nodes)-1].Reach != "no-config" {
		t.Errorf("last node should be no-config, got %s reach=%s class=%s", nodes[len(nodes)-1].Host, nodes[len(nodes)-1].Reach, nodes[len(nodes)-1].Class)
	}
	oldNodes := st.nodes
	st.nodes = nodes
	shown := filtered("", "", false, 0)
	st.nodes = oldNodes
	for _, n := range shown {
		if n.Class == "datacenter" {
			t.Errorf("filtered should exclude datacenter, got %s", n.Host)
		}
	}
	var us *Node
	for i := range nodes {
		if nodes[i].IP == "128.211.249.131" {
			us = &nodes[i]
		}
	}
	if us == nil || !us.HasConfig || us.Proto != "udp" || us.Port != 1195 {
		t.Fatalf("US node parse wrong: %+v", us)
	}
	fixed := fixConfig(us.cfgOrig)
	if !strings.Contains(fixed, "data-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM") {
		t.Error("fixConfig missing expanded data-ciphers")
	}
	if strings.Contains(fixed, "resolv=retry") {
		t.Error("fixConfig still has resolv=retry")
	}
	// Message 含逗号的行（JP vpn556067728，假 base64）应被解析为无配置而非错位
	for i := range nodes {
		if nodes[i].Host == "vpn556067728" && nodes[i].HasConfig {
			t.Error("fake-base64 node should have no config")
		}
	}
}
