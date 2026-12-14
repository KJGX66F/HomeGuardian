package main

// v49 手机提速全做（电脑版不动，实测过再同步）：
//  1. QUIC 拥塞控制 BBR：third_party/quic-go 本地 fork（MIT）把
//     Reno 换成 BBRv1 风格 sender，高延迟丢包不乱刹车。
//  2. 端点真下载选优：全测后最快 3 条真下载测吞吐 Mbps，按吞吐
//     选最快（延迟低≠快，QoS 限速端口 RTT 一样低）；扩 4443/
//     8443/8095 端口（比 443 少被 QoS）。
//  3. 住宅 OpenVPN 优先 UDP 节点（TCP 套 TCP 双层重传放大延迟），
//     TCP 兜底；连接后小下载测速，太慢自动换下一条。
//  4. DNS 本地缓存 TTL + 预取：1.1.1.1 经隧道每查加一个 RTT，
//     缓存命中本地直接回，网页首开变快。
//  5. 住宅 MSS 钳值 1000 回调 1160、netstack 队列加大、泵批量。
// 诚实边界：住宅天花板是 VPN Gate 志愿者家宽上行，10-20Mbps
// 常态；纯 WARP 目标 30Mbps+。

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- 端点扩端口 ----------

// endpointAltPorts WARP MASQUE 可用端口里比 443 少被运营商 QoS 的。
var endpointAltPorts = []int{4443, 8443, 8095}

func isAltEndpointPort(port int) bool {
	for _, p := range endpointAltPorts {
		if port == p {
			return true
		}
	}
	return false
}

// expandEndpointAltPorts 给 443 端点补 4443/8443/8095 变体（同主机），
// 最多补 24 台主机的变体（v57 对齐手机全测池），避免全测条数爆炸。已有同主机同端口不重复。
func expandEndpointAltPorts(eps []masqueEndpoint) []masqueEndpoint {
	seen := map[string]bool{}
	for _, ep := range eps {
		seen[ep.addr()] = true
	}
	out := append([]masqueEndpoint{}, eps...)
	hosts := 0
	for _, ep := range eps {
		if ep.Port != 443 || hosts >= 24 {
			continue
		}
		added := false
		for _, p := range endpointAltPorts {
			v := masqueEndpoint{Host: ep.Host, Port: p, Label: ep.Label}
			if !seen[v.addr()] {
				seen[v.addr()] = true
				out = append(out, v)
				added = true
			}
		}
		if added {
			hosts++
		}
	}
	return out
}

// ---------- 真下载吞吐选优 ----------

type endpointThroughput struct {
	Name string
	Mbps float64
}

// topHandshakeEndpoints 全测结果里 H3 握手最快的 n 条端点名。
func topHandshakeEndpoints(results map[string]delayRes, n int) []string {
	type kv struct {
		name  string
		delay int
	}
	var ok []kv
	for name, r := range results {
		if r.err == nil && strings.Contains(name, "·H3 ") {
			ok = append(ok, kv{name, r.delay})
		}
	}
	sort.Slice(ok, func(i, j int) bool { return ok[i].delay < ok[j].delay })
	if len(ok) > n {
		ok = ok[:n]
	}
	out := make([]string, len(ok))
	for i, v := range ok {
		out[i] = v.name
	}
	return out
}

// pickByThroughput 按真下载 Mbps 选最快；全为 0（测速失败）返回空，
// 调用方回退延迟选优。
func pickByThroughput(tps []endpointThroughput) (string, float64) {
	best, bestMbps := "", 0.0
	for _, tp := range tps {
		if tp.Mbps > bestMbps {
			best, bestMbps = tp.Name, tp.Mbps
		}
	}
	return best, bestMbps
}

// throughputSummary 吞吐选优日志/面板文案。
func throughputSummary(tps []endpointThroughput, picked string, mbps float64) string {
	if picked == "" {
		return "端点真下载测速未测到吞吐，按握手延迟选最快"
	}
	var parts []string
	for _, tp := range tps {
		parts = append(parts, fmt.Sprintf("%s %.1fMbps", tp.Name, tp.Mbps))
	}
	return fmt.Sprintf("端点真下载测速：%s；按吞吐选最快 %s（%.1fMbps）",
		strings.Join(parts, "，"), picked, mbps)
}

// ---------- 住宅 UDP 优先 + 慢自动换 ----------

// orderHomeCandidates 住宅候选排序：手动指定最前，其次 UDP 节点
// （避免 TCP 套 TCP），再 TCP 兜底；同组保持原排序（延迟/评分）。
func orderHomeCandidates(nodes []Node, prefIP string) []Node {
	out := append([]Node{}, nodes...)
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := prefIP != "" && out[i].IP == prefIP, prefIP != "" && out[j].IP == prefIP
		if pi != pj {
			return pi
		}
		ui, uj := out[i].Proto == "udp", out[j].Proto == "udp"
		if ui != uj {
			return ui
		}
		return false
	})
	return out
}

// homeSlowThresholdMbps 住宅小下载测速低于此值视为太慢自动换节点。
// 天花板 10-20Mbps，1Mbps 以下网页基本打不开。
const homeSlowThresholdMbps = 1.0

func shouldSwitchSlowHome(mbps float64, hasMore bool) bool {
	return hasMore && mbps > 0 && mbps < homeSlowThresholdMbps
}

// ---------- DNS 本地缓存 ----------

// dnsCacheEntry 一条缓存的 DNS 响应（完整 DNS 报文，ID 已按查询改）。
type dnsCacheEntry struct {
	resp    []byte
	expires time.Time
	qname   string
}

// dnsCache TUN DNS 查询本地缓存：命中直接回包不进隧道，省一个
// 经隧道 RTT。只存内存（零日志），容量封顶。
type dnsCache struct {
	mu     sync.Mutex
	m      map[string]dnsCacheEntry
	hits   int64
	misses int64
}

const dnsCacheMax = 512

func newDNSCache() *dnsCache { return &dnsCache{m: map[string]dnsCacheEntry{}} }

// parseDNSQuestion 解析 DNS 报文首个问题：返回 key（qname|qtype）与 qname。
func parseDNSQuestion(msg []byte) (key, qname string, ok bool) {
	if len(msg) < 17 {
		return "", "", false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	if qd < 1 {
		return "", "", false
	}
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return "", "", false
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(msg) {
			return "", "", false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	if off+4 > len(msg) {
		return "", "", false
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qname = strings.ToLower(strings.Join(labels, "."))
	return fmt.Sprintf("%s|%d", qname, qtype), qname, true
}

// dnsMinTTL 响应里所有 RR 的最小 TTL（秒），无 RR 返回 0 不缓存。
func dnsMinTTL(msg []byte) int {
	if len(msg) < 12 {
		return 0
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if an == 0 {
		return 0
	}
	off := 12
	skipName := func() bool {
		for {
			if off >= len(msg) {
				return false
			}
			l := int(msg[off])
			if l&0xc0 == 0xc0 {
				off += 2
				return off <= len(msg)
			}
			off += 1 + l
			if l == 0 {
				return true
			}
		}
	}
	for i := 0; i < qd; i++ {
		if !skipName() || off+4 > len(msg) {
			return 0
		}
		off += 4
	}
	minTTL := -1
	for i := 0; i < an; i++ {
		if !skipName() || off+10 > len(msg) {
			break
		}
		ttl := int(binary.BigEndian.Uint32(msg[off+4 : off+8]))
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10 + rdlen
		if minTTL < 0 || ttl < minTTL {
			minTTL = ttl
		}
	}
	if minTTL < 0 {
		return 0
	}
	return minTTL
}

// get 查缓存：命中返回改好事务 ID 的响应报文。
func (c *dnsCache) get(query []byte, now time.Time) ([]byte, bool) {
	key, _, ok := parseDNSQuestion(query)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, hit := c.m[key]
	if !hit || now.After(e.expires) {
		if hit {
			delete(c.m, key)
		}
		c.misses++
		return nil, false
	}
	c.hits++
	resp := append([]byte{}, e.resp...)
	copy(resp[0:2], query[0:2]) // 事务 ID 对齐本次查询
	return resp, true
}

// put 存响应：TTL 封顶 10 分钟、下限 30 秒（太短没意义、太长易过期 IP）。
func (c *dnsCache) put(resp []byte, now time.Time) {
	if len(resp) < 12 || resp[2]&0x80 == 0 {
		return // 不是响应
	}
	key, qname, ok := parseDNSQuestion(resp)
	if !ok {
		return
	}
	ttl := dnsMinTTL(resp)
	if ttl <= 0 {
		return
	}
	if ttl < 30 {
		ttl = 30
	}
	if ttl > 600 {
		ttl = 600
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= dnsCacheMax {
		// 淘汰最早过期的一条
		var oldKey string
		var oldExp time.Time
		for k, e := range c.m {
			if oldKey == "" || e.expires.Before(oldExp) {
				oldKey, oldExp = k, e.expires
			}
		}
		delete(c.m, oldKey)
	}
	c.m[key] = dnsCacheEntry{resp: append([]byte{}, resp...), expires: now.Add(time.Duration(ttl) * time.Second), qname: qname}
}

// expiringSoon 即将过期（<60s）的 qname，供预取刷新。
func (c *dnsCache) expiringSoon(now time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, e := range c.m {
		if e.expires.Sub(now) < 60*time.Second && e.expires.After(now) && !seen[e.qname] {
			seen[e.qname] = true
			out = append(out, e.qname)
		}
	}
	return out
}

func (c *dnsCache) stats() (hits, misses int64, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, len(c.m)
}

// buildDNSQuery 构造 A 记录查询报文（预取/测速解析用）。
func buildDNSQuery(id uint16, qname string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(strings.Trim(qname, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1) // A / IN
	return msg
}

// parseDNSAnswersA 解析响应里的 A 记录 IP 列表。
func parseDNSAnswersA(msg []byte) []net.IP {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	skipName := func() bool {
		for {
			if off >= len(msg) {
				return false
			}
			l := int(msg[off])
			if l&0xc0 == 0xc0 {
				off += 2
				return off <= len(msg)
			}
			off += 1 + l
			if l == 0 {
				return true
			}
		}
	}
	for i := 0; i < qd; i++ {
		if !skipName() || off+4 > len(msg) {
			return nil
		}
		off += 4
	}
	var out []net.IP
	for i := 0; i < an; i++ {
		if !skipName() || off+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			out = append(out, net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3]))
		}
		off += rdlen
	}
	return out
}

// udpDNSPayload IPv4 UDP 包的 DNS 载荷与端口（目的 53 查询/源 53 响应）。
func udpDNSPayload(pkt []byte) (payload []byte, srcPort, dstPort int, ok bool) {
	proto, dst, hdrLen, pok := packetProtoPorts(pkt)
	if !pok || proto != 17 || pkt[0]>>4 != 4 {
		return nil, 0, 0, false
	}
	if len(pkt) < hdrLen+8 {
		return nil, 0, 0, false
	}
	srcPort = int(pkt[hdrLen])<<8 | int(pkt[hdrLen+1])
	dstPort = dst
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := len(pkt)
	if totalLen >= hdrLen+8 && totalLen < end {
		end = totalLen
	}
	return pkt[hdrLen+8 : end], srcPort, dstPort, true
}

// buildDNSReplyPacket 用缓存响应构造回 TUN 的 IP 包：交换源/目的
// 地址与端口，换载荷，重算长度与校验和。
func buildDNSReplyPacket(queryPkt, respPayload []byte) []byte {
	_, _, hdrLen, ok := packetProtoPorts(queryPkt)
	if !ok || len(queryPkt) < hdrLen+8 {
		return nil
	}
	out := make([]byte, hdrLen+8+len(respPayload))
	copy(out, queryPkt[:hdrLen+8])
	copy(out[hdrLen+8:], respPayload)
	// 交换 IP 源/目的
	copy(out[12:16], queryPkt[16:20])
	copy(out[16:20], queryPkt[12:16])
	// 交换 UDP 源/目的端口
	copy(out[hdrLen:hdrLen+2], queryPkt[hdrLen+2:hdrLen+4])
	copy(out[hdrLen+2:hdrLen+4], queryPkt[hdrLen:hdrLen+2])
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[hdrLen+4:hdrLen+6], uint16(8+len(respPayload)))
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:12], inetChecksum(out[:hdrLen]))
	out[hdrLen+6], out[hdrLen+7] = 0, 0
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], out[12:16])
	copy(pseudo[4:8], out[16:20])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(8+len(respPayload)))
	sum := inetChecksum(append(pseudo, out[hdrLen:]...))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(out[hdrLen+6:hdrLen+8], sum)
	return out
}
