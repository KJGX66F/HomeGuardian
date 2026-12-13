package main

import (
	"archive/zip"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed panel.html
var panelHTML string

// 住宅守护新面板（v16 起首页）：独立软件形态，旧家宽猎手列表移到 /hunter。
//
//go:embed guardian_panel.html
var guardianPanelHTML string

//go:embed favicon.ico
var faviconICO []byte

// v26 住宅守护图标（用户提供：深蓝圆角+房子双轨道），面板左上角标志
//
//go:embed guardian_icon.png
var guardianIconPNG []byte

type store struct {
	mu        sync.RWMutex
	nodes     []Node
	source    string
	updatedAt time.Time
	fromCache bool
	err       string
	gen       uint64 // 代次：每次成功写列表或清除都 +1，旧 refresh 据此丢弃回写
}

var st store

func currentGen() uint64 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.gen
}

// applyRefreshResult 把一轮拉源结果写进 store；若拉源期间代次变了
// （比如用户点了「清除列表」），丢弃本轮结果不回写，返回 ok=false。
// 成功时返回本轮的 updatedAt（探活 goroutine 用它校验是否已被更新一轮取代）。
func applyRefreshResult(genAtStart uint64, res loadResult) (time.Time, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.gen != genAtStart {
		return time.Time{}, false
	}
	st.nodes, st.source, st.updatedAt, st.fromCache, st.err = res.nodes, res.source, res.fetchedAt, res.fromCache, ""
	st.gen++
	return st.updatedAt, true
}

// clearStore 清除列表：清空内存节点并删磁盘缓存，代次 +1 让在跑的旧 refresh 不回写。
func clearStore() {
	st.mu.Lock()
	st.nodes, st.source, st.updatedAt, st.fromCache, st.err = nil, "", time.Time{}, false, ""
	st.gen++
	st.mu.Unlock()
	csvPath, metaPath := cachePaths()
	_ = os.Remove(csvPath)
	_ = os.Remove(metaPath)
}

// --- 关闭页面自动退出（心跳） ---
// 面板开关打开时每 2 秒发一次心跳；服务端记录最后心跳，
// 超过 hbTimeout 没心跳就退出。刷新页面时新页面几秒内恢复心跳，不会误退。
// hbTimeout 取 90 秒：浏览器把切到后台的页面定时器节流到约 1 分钟才跳一次，
// 5 秒超时会被误判为页面已关（0.1.16 实测：切后台后点筛选报「筛选失败」）；
// 90 秒能容下后台节流的最长心跳间隔，关页面后最多 90 秒退出。
var (
	hbMu        sync.Mutex
	hbEnabled   bool
	hbSeen      bool
	hbLast      time.Time
	hbTimeout   = 90 * time.Second
	hbNow       = time.Now
	exitProcess = func() { os.Exit(0) }
)

func recordHeartbeat(enabled bool, now time.Time) {
	hbMu.Lock()
	defer hbMu.Unlock()
	hbEnabled = enabled
	if enabled {
		hbSeen = true
		hbLast = now
	}
}

func shouldAutoExit(now time.Time) bool {
	hbMu.Lock()
	defer hbMu.Unlock()
	return hbEnabled && hbSeen && now.Sub(hbLast) > hbTimeout
}

func resetHeartbeat() {
	hbMu.Lock()
	defer hbMu.Unlock()
	hbEnabled, hbSeen, hbLast = false, false, time.Time{}
}

func heartbeatWatcher() {
	for {
		time.Sleep(time.Second)
		if shouldAutoExit(hbNow()) {
			exitProcess()
			return
		}
	}
}

// loadCacheIntoStore 启动时先读缓存立即展示（source 标 cache:原源名，
// updatedAt 用缓存时间），随后 refresh() 后台拉新数据覆盖。
func loadCacheIntoStore() bool {
	nodes, src, fetchedAt, err := loadCache()
	if err != nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.nodes) > 0 {
		return false
	}
	st.nodes, st.source, st.updatedAt, st.fromCache = nodes, src, fetchedAt, true
	return true
}

func refresh() error {
	// store 为空时先用缓存垫底，全部源失败时保留缓存数据并报 error + 数据年龄
	loadCacheIntoStore()
	genAtStart := currentGen()
	res, err := loadNodes()
	if err != nil {
		st.mu.Lock()
		if st.gen == genAtStart { // 拉源期间被清除过就别把错误写回去
			st.err = err.Error()
		}
		st.mu.Unlock()
		return err
	}
	nodes := res.nodes
	// 先立即写 store，用户刷新完成即可打包；握手探活在后台跑完再回写 Reach，
	// 避免刷新未完成时点打包拿到空列表（真机反馈 picks=0）。
	// 拉源期间用户清除了列表（代次变了）就整轮丢弃，不回写。
	gen, ok := applyRefreshResult(genAtStart, res)
	if !ok {
		return nil
	}
	go func() {
		// 在副本上测，避免和 filtered/findNode 的读竞态
		cp := make([]Node, len(nodes))
		copy(cp, nodes)
		// 已排除的机房节点不参与探活，省流量（probeAll 内已跳过）
		probeAll(cp)
		reach := make(map[int]string, len(cp))
		for _, n := range cp {
			reach[n.ID] = n.Reach
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		if !st.updatedAt.Equal(gen) {
			return // 已有更新的一轮刷新，丢弃旧结果
		}
		for i := range st.nodes {
			if r, ok := reach[st.nodes[i].ID]; ok {
				st.nodes[i].Reach = r
			}
		}
		// Reach 回写后不重新编号：ID 在解析时定死、终身对应同一节点，
		// 显示/打包顺序由 filtered() 每次按当前 Reach 动态排序，
		// 避免重编号后旧面板的 /api/ovpn?id= 下载错位。
	}()
	return nil
}

func countHasConfig(nodes []Node) int {
	c := 0
	for _, n := range nodes {
		if n.HasConfig {
			c++
		}
	}
	return c
}

func countTcpOK(nodes []Node) int {
	c := 0
	for _, n := range nodes {
		if n.Reach == "tcp-ok" {
			c++
		}
	}
	return c
}

func countHandshakeOK(nodes []Node) int {
	c := 0
	for _, n := range nodes {
		if n.Reach == "handshake-ok" {
			c++
		}
	}
	return c
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func filtered(cc, proto string, residential bool, limit int) []Node {
	st.mu.RLock()
	defer st.mu.RUnlock()
	var out []Node
	for _, n := range st.nodes {
		if n.Class == "datacenter" {
			continue // 官方大学集群一律不展示
		}
		if residential && n.Class != "residential" {
			continue
		}
		if cc != "" && n.Country != cc {
			continue
		}
		if proto != "" && n.Proto != proto {
			continue
		}
		out = append(out, n)
	}
	// 每次按当前 Reach 动态排序（能连通优先），ID 不动、只改显示/打包顺序，
	// 保证 /api/ovpn?id= 永远对应同一节点。排序后再截 limit，
	// 避免先截断把排在后面的 tcp-ok 节点漏掉。
	sortNodes(out)
	if limit > 0 && len(out) > limit {
		if cc == "" {
			// 全部国家时每国保底：先给每个国家留它排序最靠前的 1 个，
			// 再按原排序补满，避免 JP 节点占满前排、AU/CA 等稀有国家看不到。
			// 选中后仍按原排序展示，连通优先顺序不变。
			out = diversifyByCountry(out, limit)
		} else {
			out = out[:limit]
		}
	}
	if out == nil {
		out = []Node{}
	}
	return out
}

// diversifyByCountry 从已排序列表里选 limit 个：每国最优 1 个先入选，
// 其余名额按原排序补满，最后按原排序返回。
func diversifyByCountry(sorted []Node, limit int) []Node {
	if limit <= 0 || len(sorted) <= limit {
		return sorted
	}
	picked := make(map[int]bool, limit)
	seenCountry := make(map[string]bool)
	for _, n := range sorted {
		if len(picked) >= limit {
			break
		}
		if !seenCountry[n.Country] {
			seenCountry[n.Country] = true
			picked[n.ID] = true
		}
	}
	for _, n := range sorted {
		if len(picked) >= limit {
			break
		}
		picked[n.ID] = true
	}
	out := make([]Node, 0, limit)
	for _, n := range sorted {
		if picked[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

type countryStat struct {
	CC          string `json:"cc"`
	Name        string `json:"name"`
	Total       int    `json:"total"`
	Residential int    `json:"residential"`
}

// countryStats 汇总当前池子里每个国家的节点数（不含官方大学集群），
// 面板国家下拉框据此动态生成，不再写死 JP/US/KR/TW/SG。
func countryStats(nodes []Node) []countryStat {
	byCC := make(map[string]*countryStat)
	for _, n := range nodes {
		if n.Class == "datacenter" || n.Country == "" {
			continue
		}
		s, ok := byCC[n.Country]
		if !ok {
			s = &countryStat{CC: n.Country, Name: n.CountryName}
			byCC[n.Country] = s
		}
		s.Total++
		if n.Class == "residential" {
			s.Residential++
		}
	}
	out := make([]countryStat, 0, len(byCC))
	for _, s := range byCC {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if countryRank(out[i].CC) != countryRank(out[j].CC) {
			return countryRank(out[i].CC) < countryRank(out[j].CC)
		}
		if out[i].Residential != out[j].Residential {
			return out[i].Residential > out[j].Residential
		}
		return out[i].CC < out[j].CC
	})
	return out
}

func findNode(id int) *Node {
	st.mu.RLock()
	defer st.mu.RUnlock()
	for i := range st.nodes {
		if st.nodes[i].ID == id {
			n := st.nodes[i]
			return &n
		}
	}
	return nil
}

func serve(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Write(faviconICO)
	})
	mux.HandleFunc("/guardian-icon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(guardianIconPNG)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, renderGuardianPanel(guardianPanelHTML))
	})
	mux.HandleFunc("/hunter", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, panelHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		st.mu.RLock()
		defer st.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"app": "HomeIPHunter", "version": "0.1.19-prototype", "total": len(st.nodes), "hasConfig": countHasConfig(st.nodes), "tcpOk": countTcpOK(st.nodes), "handshakeOk": countHandshakeOK(st.nodes), "source": st.source, "updatedAt": st.updatedAt.Format("2006-01-02 15:04:05"), "cacheAgeSec": cacheAgeSec(st.updatedAt, time.Now()), "fromCache": st.fromCache, "dns": dnsStatusLine(), "autoExit": func() bool { hbMu.Lock(); defer hbMu.Unlock(); return hbEnabled }(), "error": st.err})
	})
	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 30
		}
		nodes := filtered(strings.ToUpper(q.Get("cc")), strings.ToLower(q.Get("proto")), q.Get("residential") == "1", limit)
		st.mu.RLock()
		total, src, upd, errStr, hasCfg, tcpOk, hsOk, age, fromCache := len(st.nodes), st.source, st.updatedAt.Format("2006-01-02 15:04:05"), st.err, countHasConfig(st.nodes), countTcpOK(st.nodes), countHandshakeOK(st.nodes), cacheAgeSec(st.updatedAt, time.Now()), st.fromCache
		countries := countryStats(st.nodes)
		st.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"total": total, "hasConfig": hasCfg, "tcpOk": tcpOk, "handshakeOk": hsOk, "source": src, "updatedAt": upd, "cacheAgeSec": age, "fromCache": fromCache, "error": errStr, "nodes": nodes, "countries": countries})
	})
	guardianRoutes(mux)
	mux.HandleFunc("/api/freesub", freeSubHandler)
	mux.HandleFunc("/api/solproxy", solProxyHandler)
	mux.HandleFunc("/api/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		err := refresh()
		st.mu.RLock()
		total := len(st.nodes)
		st.mu.RUnlock()
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "total": total})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "total": total})
	})
	mux.HandleFunc("/api/ovpn", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		n := findNode(id)
		if n == nil || !n.HasConfig {
			http.Error(w, "node not found or no config", 404)
			return
		}
		orig := r.URL.Query().Get("orig") == "1"
		body := n.cfgOrig
		if !orig {
			body = fixConfig(body)
		}
		w.Header().Set("Content-Type", "application/x-openvpn-profile")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+n.fileName(orig)+"\"")
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("/api/zip", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var picks []Node
		if ids := q.Get("ids"); ids != "" {
			for _, s := range strings.Split(ids, ",") {
				id, _ := strconv.Atoi(strings.TrimSpace(s))
				if n := findNode(id); n != nil && n.HasConfig {
					picks = append(picks, *n)
				}
			}
		} else {
			topN, _ := strconv.Atoi(q.Get("topN"))
			if topN <= 0 {
				topN = 6
			}
			for _, n := range filtered(strings.ToUpper(q.Get("cc")), strings.ToLower(q.Get("proto")), q.Get("residential") == "1", 0) {
				if n.HasConfig {
					picks = append(picks, n)
					if len(picks) >= topN {
						break
					}
				}
			}
		}
		if len(picks) == 0 {
			http.Error(w, "no nodes with config", 404)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=\"HomeIPHunter-ovpn.zip\"")
		zw := zip.NewWriter(w)
		defer zw.Close()
		for _, n := range picks {
			fw, _ := zw.Create(n.fileName(false))
			fmt.Fprint(fw, fixConfig(n.cfgOrig))
			fw2, _ := zw.Create(n.fileName(true))
			fmt.Fprint(fw2, n.cfgOrig)
		}
	})
	mux.HandleFunc("/api/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		clearStore()
		writeJSON(w, map[string]interface{}{"ok": true, "total": 0})
	})
	// 心跳：面板「关闭页面自动退出后台」开关打开时每 2 秒发一次（autoExit=1）；
	// 关开关时发一次 autoExit=0 停掉服务端自动退出。
	mux.HandleFunc("/api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		recordHeartbeat(r.URL.Query().Get("autoExit") == "1", hbNow())
		writeJSON(w, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		guardianShutdownAll() // 停双连接、恢复系统代理、杀内核，再退出
		writeJSON(w, map[string]interface{}{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); exitProcess() }()
	})
	go heartbeatWatcher()
	fmt.Println("HomeIPHunter listening on http://" + addr)
	return http.ListenAndServe(addr, mux)
}
