package main

// v22 加速：端点并行竞速选延迟最低（不再分批等超时、第一个通就用——
// 真机曾选到 3050ms 端点发消息都发不了）。自动模式 IPv4+IPv6 一起测，
// IPv6 全量进池；记住上次最快端点下次优先秒连；连上后定期复测，
// 发现明显更快的不断链切换。MTU 保持 1280（MASQUE 安全值，调大易分片
// 反而更慢）；DNS 加 prefer-h3，解析走 H3 少一次握手。

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// endpointFamily 从端点名判断 IPv4/IPv6
func endpointFamily(name string) string {
	if strings.Contains(name, "[") || strings.Contains(name, "IPv6") {
		return "v6"
	}
	return "v4"
}

func normalizeIPPref(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "v4", "ipv4":
		return "v4"
	case "v6", "ipv6":
		return "v6"
	default:
		return "auto"
	}
}

// candidatePriority 自动模式排序权重：手动/上次最快最前，其次 IPv6
// （真机 IPv4 优选全超时、IPv6 能通），投稿中继与官方兜底靠后。
func candidatePriority(name, manual, lastGood string) int {
	switch {
	case manual != "" && name == manual:
		return 0
	case lastGood != "" && name == lastGood:
		return 1
	case strings.HasPrefix(name, "手动·"):
		return 2 // v59 用户手填端点优先试，不被默认池淹没
	case strings.HasPrefix(name, "自定义·"):
		return 3
	case isOfficialSegName(name):
		return 95 // v61.8.23 官方段尾部兜底：最低档，前面全灭才轮到
	case strings.Contains(name, "官方兜底"):
		return 90
	case strings.HasPrefix(name, randomIPv4Label+"·"):
		return 15 // v61.8.12 随机化 IPv4：排在固定优选前，首波就试
	case strings.Contains(name, " SNI="):
		return 70 // v61.3 SNI 轮换兜底，默认名先连
	case strings.Contains(name, "投稿中继"):
		return 80
	case endpointFamily(name) == "v6":
		return 10
	case strings.Contains(name, "优选"):
		return 20
	default:
		return 40
	}
}

// planWarpCandidates 按 IPv4/IPv6 偏好筛端点，H3 全量竞速、H2 兜底前 12。
func planWarpCandidates(names []string, pref, manual, lastGood string) (h3, h2 []string) {
	pref = normalizeIPPref(pref)
	for _, n := range names {
		if endpointNameIsOfficial(n) && !isOfficialSegName(n) {
			continue // v41 订阅官方段永不入选（生成的官方段条目除外）
		}
		if pref != "auto" && endpointFamily(n) != pref {
			continue
		}
		if strings.Contains(n, "·H2 ") {
			h2 = append(h2, n)
		} else {
			h3 = append(h3, n)
		}
	}
	sort.SliceStable(h3, func(i, j int) bool {
		return candidatePriority(h3[i], manual, lastGood) < candidatePriority(h3[j], manual, lastGood)
	})
	sort.SliceStable(h2, func(i, j int) bool {
		return candidatePriority(h2[i], manual, lastGood) < candidatePriority(h2[j], manual, lastGood)
	})
	h3 = capWithSNIReserve(h3, 48)
	h2 = capWithSNIReserve(h2, 12)
	return h3, h2
}

// hasGlobalIPv6 当前网络是否有全球 IPv6 地址。安卓 WiFi/移动网络
// 常只有 IPv4，旧版 auto 仍把 24 条 IPv6 端点排最前，H3 竞速先
// 烧掉一轮超时才轮到 IPv4/H2。无全球 IPv6 时 auto 直接跳过 v6；
// 用户手动选 IPv6 模式仍尊重选择。
func hasGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true // 探测失败不误杀，交给竞速
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

func endpointProto(name string) string {
	if strings.Contains(name, "·H2 ") {
		return "h2"
	}
	return "h3"
}

func endpointSourceLabel(name string) string {
	if i := strings.Index(name, "·"); i > 0 {
		return name[:i]
	}
	return ""
}

// planWarpRaceCandidates v37 首波多样化排序：手动/上次成功最前，
// 其余按 IPv4-H3、IPv4-H2、IPv6-H3、IPv6-H2、投稿、官方交错。
// H3 与 H2 第一波同时测，UDP 被丢时 TCP 不用等 H3 全超时。
func planWarpRaceCandidates(names []string, pref, manual, lastGood string, ipv6Available bool) []string {
	pref = normalizeIPPref(pref)
	var filtered []string
	var v4Fallback []string  // v61.5 IPv6 模式的 IPv4 兜底（见函数尾）
	var officialSeg []string // v61.8.23 官方段尾部兜底，钉计划尾部
	for _, n := range names {
		if isOfficialSegName(n) {
			// 自动/手动 IPv4 入计划尾部；手动 IPv6 不入（生成侧
			// 已同条件，这里再挡一层：切到 IPv6 后旧条目不试）
			if officialSegAllowed(pref) {
				officialSeg = append(officialSeg, n)
			}
			continue
		}
		if endpointNameIsOfficial(n) {
			continue // v41 官方段永不入选
		}
		if pref == "v6" && endpointFamily(n) == "v4" {
			v4Fallback = append(v4Fallback, n)
			continue
		}
		if pref != "auto" && endpointFamily(n) != pref {
			continue
		}
		if pref == "auto" && !ipv6Available && endpointFamily(n) == "v6" {
			continue
		}
		filtered = append(filtered, n)
	}
	if len(filtered) == 0 && pref == "auto" && !ipv6Available {
		// 池子里只有 IPv6 时仍试，不因探测误判直接没端点（官方段除外）
		for _, n := range names {
			if !endpointNameIsOfficial(n) {
				filtered = append(filtered, n)
			}
		}
	}
	bucketKey := func(n string) string {
		src := endpointSourceLabel(n)
		tier := "main"
		if strings.Contains(src, "投稿") {
			tier = "relay"
		} else if strings.Contains(src, "官方") {
			tier = "official"
		}
		return tier + "-" + endpointFamily(n) + "-" + endpointProto(n)
	}
	buckets := map[string][]string{}
	for _, n := range filtered {
		k := bucketKey(n)
		buckets[k] = append(buckets[k], n)
	}
	for k := range buckets {
		list := buckets[k]
		sort.SliceStable(list, func(i, j int) bool {
			return candidatePriority(list[i], manual, lastGood) < candidatePriority(list[j], manual, lastGood)
		})
		// v59：桶内按段/前缀轮转，首波跨段，单段全灭不占满首波
		var eps []masqueEndpoint
		for _, n := range list {
			host, _, err := net.SplitHostPort(endpointAddr(n))
			if err != nil {
				host = n
			}
			eps = append(eps, masqueEndpoint{Host: host, Label: n})
		}
		list = list[:0]
		for _, ep := range diversifyEndpointOrder(eps) {
			list = append(list, ep.Label)
		}
		buckets[k] = list
	}
	order := []string{
		"main-v4-h3", "main-v4-h2", "main-v6-h3", "main-v6-h2",
		"relay-v4-h3", "relay-v4-h2", "relay-v6-h3", "relay-v6-h2",
		"official-v4-h3", "official-v4-h2", "official-v6-h3", "official-v6-h2",
	}
	var out []string
	seen := map[string]bool{}
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	// 手动/上次成功及其同地址另一协议紧跟其后
	for _, first := range []string{manual, lastGood} {
		if first == "" {
			continue
		}
		for _, n := range filtered {
			if n == first {
				add(n)
			}
		}
		if addr := endpointAddr(first); addr != "" {
			for _, n := range filtered {
				if endpointAddr(n) == addr {
					add(n)
				}
			}
		}
	}
	for {
		progress := false
		for _, k := range order {
			list := buckets[k]
			for len(list) > 0 && seen[list[0]] {
				list = list[1:]
			}
			buckets[k] = list
			if len(list) > 0 {
				add(list[0])
				buckets[k] = list[1:]
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	if len(v4Fallback) > 0 {
		// v61.5：IPv6 模式优先试 IPv6，但 IPv4 兜底必须进连接计划
		// （观众无 IPv6 连通时 IPv6 全 unreachable、池中又无 IPv4
		// 就全灭）。兜底插在前两波（32 条）之后、第三波内，
		// pickWarpLocked 最多测 48 条，插太后会被截断轮不到；
		// IPv6 不足 32 条时直接接在后面。手动选的 IPv4 由
		// pickWarpLocked 的秒连路径先试，不受这里顺序影响。
		sort.SliceStable(v4Fallback, func(i, j int) bool {
			return candidatePriority(v4Fallback[i], manual, lastGood) <
				candidatePriority(v4Fallback[j], manual, lastGood)
		})
		if len(v4Fallback) > 16 {
			v4Fallback = v4Fallback[:16]
		}
		pos := 32
		if len(out) < pos {
			pos = len(out)
		}
		merged := append([]string{}, out[:pos]...)
		merged = append(merged, v4Fallback...)
		out = append(merged, out[pos:]...)
	}
	if len(officialSeg) > 0 {
		if pref == "auto" {
			// v61.8.25：自动模式官方段进第一波并行试。v61.8.24
			// 提前到第二波仍不够：冷启动首波 16 条全是死路
			// （188 快照整段被拦/IPv6 不可达）把竞速预算耗掉，
			// 第二波官方段轮到已超时，用户第一次连不上、第二
			// 次池热才通。现把前 3 条官方段散插进首波 16 条
			// （并发上限 16，第一波就并行试到），其余紧跟首波
			// 之后。官方段只是并行多几条，正常端点成功路径
			// 不变慢；截断保底仍由 capWarpPlanned 保证。
			merged := make([]string, 0, len(out)+len(officialSeg))
			inserted := 0
			for i, n := range out {
				merged = append(merged, n)
				if (i == 3 || i == 7 || i == 11) && inserted < len(officialSeg) && inserted < 3 {
					merged = append(merged, officialSeg[inserted])
					inserted++
				}
				if i == 15 && inserted < len(officialSeg) {
					merged = append(merged, officialSeg[inserted:]...)
					inserted = len(officialSeg)
				}
			}
			if inserted < len(officialSeg) {
				merged = append(merged, officialSeg[inserted:]...)
			}
			out = merged
		} else {
			// 手动 IPv4 行为不变：官方段钉尾部（截断时由
			// capWarpPlanned 保底保留，不再被切掉）。
			out = append(out, officialSeg...)
		}
	}
	return out
}

// capWarpPlanned v61.8.24：竞速计划截断保底——正常端点最多
// maxNormal 条，官方段条目无论排在哪都保留。旧版按
// 48+官方段条数整段截断，快照变体超过 48 条时尾部官方段
// 恰好落在截断线外被切掉，自动模式永远轮不到。
func capWarpPlanned(planned []string, maxNormal int) []string {
	var out []string
	normal := 0
	for _, n := range planned {
		if isOfficialSegName(n) {
			out = append(out, n)
			continue
		}
		if normal >= maxNormal {
			continue
		}
		normal++
		out = append(out, n)
	}
	return out
}

type delayTestFunc func(name string) (int, error)

// raceDelay 多端点并行竞速：全部同时拨（并发上限 16），第一个成功后
// 只再等一个短窗口收集更快的，窗口到就选延迟最低的——死端点的超时
// 不再拖住连接。没一个成功才等全部结束。返回活着的（延迟升序）与
// 已收到的全部结果。onProgress(done,total,bestDelay) 实时报进程。
func raceDelay(names []string, timeoutMs int, grace time.Duration, test delayTestFunc, onProgress func(done, total, best int)) ([]delayRes, []delayRes) {
	if len(names) == 0 {
		return nil, nil
	}
	ch := make(chan delayRes, len(names))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			d, err := test(n)
			ch <- delayRes{name: n, delay: d, elapsed: time.Since(start), err: err}
		}(n)
	}
	go func() { wg.Wait(); close(ch) }()

	var all, alive []delayRes
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	deadline := time.NewTimer(time.Duration(timeoutMs)*time.Millisecond + 1500*time.Millisecond)
	defer deadline.Stop()
loop:
	for len(all) < len(names) {
		// v36：取消优先于结果——select 多个 case 同时就绪时随机选，
		// 旧版断开后竞速还能靠结果 case 一路跑下去并刷进度。
		select {
		case <-currentOpContext().Done():
			break loop
		default:
		}
		select {
		case r, ok := <-ch:
			if !ok {
				break loop
			}
			all = append(all, r)
			if r.err == nil {
				alive = append(alive, r)
				if grace <= 0 {
					break loop // v37 早停：首个活端点立刻真流量验证
				}
				if graceTimer == nil {
					g := grace
					if r.delay <= 300 {
						g = grace / 3 // 已经很快，不用久等
					}
					graceTimer = time.NewTimer(g)
					graceCh = graceTimer.C
				}
			}
			if onProgress != nil {
				best := 0
				for _, a := range alive {
					if best == 0 || a.delay < best {
						best = a.delay
					}
				}
				onProgress(len(all), len(names), best)
			}
		case <-graceCh:
			break loop
		case <-currentOpContext().Done(): // v33 断开/退出/90秒预算立刻停竞速
			break loop
		case <-deadline.C:
			break loop
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	sort.Slice(alive, func(i, j int) bool { return alive[i].delay < alive[j].delay })
	return alive, all
}

// rankEndpoints 把竞速结果整理成面板推荐列表：活着的按延迟升序在前，
// 最快标推荐；失败的在后标原因。
func rankEndpoints(all []delayRes, timeoutMs int, current string) []endpointRankItem {
	var alive, dead []delayRes
	for _, r := range all {
		if r.err == nil {
			alive = append(alive, r)
		} else {
			dead = append(dead, r)
		}
	}
	sort.Slice(alive, func(i, j int) bool { return alive[i].delay < alive[j].delay })
	sort.Slice(dead, func(i, j int) bool { return dead[i].name < dead[j].name })
	var out []endpointRankItem
	for i, r := range alive {
		out = append(out, endpointRankItem{
			Name: r.name, Delay: r.delay, OK: true,
			Recommended: i == 0, Current: r.name == current,
			Note: fmt.Sprintf("延迟 %dms", r.delay),
		})
	}
	for _, r := range dead {
		out = append(out, endpointRankItem{
			Name: r.name, OK: false, Current: r.name == current,
			Note: classifyDelayFailure(r, timeoutMs),
		})
	}
	return out
}

// syncWarpDelayLocked 统一更新当前端点延迟：顶部显示（warpDelay）与
// 推荐列表当前行必须同源同值。旧版周期复测只改 warpDelay 不改列表，
// 出现顶部 4002ms、列表 2239ms 对不上。调用方须已持 guardian.mu。
func (g *guardianState) syncWarpDelayLocked(delay int) {
	g.warpDelay = delay
	if delay <= 0 || g.warpFront == "" {
		return
	}
	for i := range g.endpointRank {
		if g.endpointRank[i].Name == g.warpFront {
			g.endpointRank[i].Delay = delay
			g.endpointRank[i].OK = true
			g.endpointRank[i].Current = true
			g.endpointRank[i].Note = fmt.Sprintf("延迟 %dms", delay)
		}
	}
}

type endpointRankItem struct {
	Name        string `json:"name"`
	Delay       int    `json:"delay"`
	OK          bool   `json:"ok"`
	Note        string `json:"note"`
	Recommended bool   `json:"recommended"`
	Current     bool   `json:"current"`
}

// 上次最快端点持久化：下次打开优先测它，够快就秒连不用全池竞速。
type lastGoodEndpoint struct {
	Name  string    `json:"name"`
	Delay int       `json:"delay"`
	At    time.Time `json:"at"`
}

func lastGoodFile() string { return filepath.Join(guardianDir(), "warp-last-good.json") }

func loadLastGood() lastGoodEndpoint {
	var lg lastGoodEndpoint
	if b, err := os.ReadFile(lastGoodFile()); err == nil {
		json.Unmarshal(b, &lg)
	}
	if endpointNameIsOfficial(lg.Name) && !isOfficialSegName(lg.Name) {
		// v41：上次成功记忆若是订阅官方段（假通后重置的那种）清除；
		// v61.8.23 生成的官方段条目实测能通，允许记为上次成功
		os.Remove(lastGoodFile())
		return lastGoodEndpoint{}
	}
	return lg
}

func saveLastGood(name string, delay int) {
	if endpointNameIsOfficial(name) && !isOfficialSegName(name) {
		return // v41 订阅官方段不记为上次成功；生成条目可记（v61.8.23）
	}
	b, _ := json.Marshal(lastGoodEndpoint{Name: name, Delay: delay, At: time.Now()})
	os.WriteFile(lastGoodFile(), b, 0o600)
}

// shouldSwitchFaster 明显更快才切，避免频繁抖动：至少快 40% 且差 300ms。
func shouldSwitchFaster(current, best int) bool {
	return best > 0 && current > 0 && best*5 <= current*3 && current-best >= 300
}

// homeCountrySuggest 所选国家没家宽节点时，找第一个有节点的国家推荐。
func homeCountrySuggest(exclude string) string {
	for _, cc := range []string{"JP", "US", "KR", "GB", "DE"} {
		if cc == exclude {
			continue
		}
		if len(buildHomeEntries(cc, 1)) > 0 {
			return cc
		}
	}
	return ""
}

func countryLabel(cc string) string {
	switch cc {
	case "JP":
		return "日本"
	case "US":
		return "美国"
	case "KR":
		return "韩国"
	case "GB":
		return "英国"
	case "DE":
		return "德国"
	default:
		return cc
	}
}

// resolveLastGoodName 上次最快端点名对不上当前池子时（订阅刷新后
// 来源标签变了），按端点地址（IP:端口）匹配回当前名字，避免
// 明明记住了好端点却每次全池重测。
func resolveLastGoodName(names []string, lastGood string) string {
	if lastGood == "" {
		return ""
	}
	for _, n := range names {
		if n == lastGood {
			return n
		}
	}
	addr := endpointAddr(lastGood)
	if addr == "" {
		return lastGood
	}
	for _, n := range names {
		if endpointAddr(n) == addr {
			return n
		}
	}
	return lastGood
}

// endpointAddr 从端点名提取地址部分（最后一个空格后的 IP:端口）。
func endpointAddr(name string) string {
	parts := strings.Fields(name)
	if len(parts) == 0 {
		return ""
	}
	last := parts[len(parts)-1]
	if strings.Contains(last, ":") {
		return last
	}
	return ""
}

// capWithSNIReserve 截断时保底保留最多 4 条 SNI 轮换兜底。
func capWithSNIReserve(names []string, cap int) []string {
	if len(names) <= cap {
		return names
	}
	var main, alt []string
	for _, n := range names {
		if strings.Contains(n, " SNI=") {
			alt = append(alt, n)
		} else {
			main = append(main, n)
		}
	}
	if len(alt) > 4 {
		alt = alt[:4]
	}
	if len(main) > cap-len(alt) {
		main = main[:cap-len(alt)]
	}
	return append(main, alt...)
}
