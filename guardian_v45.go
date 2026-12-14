package main

// v45 安卓三问题修复（真机 v44 已连通后反馈）：
//  1. 看不到可选端点：usque 引擎连接时把端点池整表写进 endpointRank
//     （来源/协议/延迟/推荐/当前），面板列表立刻可见；手动选端点
//     连接中锁定，断开后选了下次优先（usqueCandidates 已认 manual）。
//  2. 日志一片空白：安卓没有 Mihomo 内核日志，引擎事件（连接/握手/
//     接管/流量/断开）写进同一块内存日志环，日志页与 BUG 报告都有
//     内容；零日志模式仍只存内存、退出清理，不落盘。
//  3. 住宅切换失败：安卓链式需要「TUN 终止 + OpenVPN 客户端经 WARP
//     拨家宽」两件新核心，当前依赖里没有 Go OpenVPN 客户端，硬写
//     数据面无法本地验证。v45 先把失败状态清干净并人话说明卡点，
//     不假装能开、不卡在「正在重新连接」。
//  4. 出口 IP 实测：经隧道内 netstack 请求 trace（见安卓引擎文件），
//     不再永远「未测」。

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// engineLogf 引擎事件日志：写内存环（零日志模式不落盘，退出清理），
// 日志页 kernelLog 字段直接显示。安卓无内核进程，靠这个不再空白。
func engineLogf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	kernelLogMem.Write([]byte(line))
}

// androidHomeChainNote 安卓住宅链式卡点人话说明（面板/日志/BUG 共用）。
const androidHomeChainNote = "安卓住宅链式还没接上：家宽节点是 OpenVPN，安卓 usque 引擎里还没有 OpenVPN 客户端核心，硬接无法保证真通。当前安卓先纯 WARP 全机接管（连接①），住宅出口请用电脑版；链式核心接好后再开连接②"

// endpointRankFromPool 把端点池整理成面板可选列表：每条端点 H3/H2
// 各一行（来源标签在名字里），测过的带延迟/失败原因，没测的标
// 「未测，可点选下次优先」；最快已测标推荐，没测过时候选第一条
// 标推荐；当前端点标当前。排序：当前 > 已测通（延迟升序）> 未测
// （候选顺序）> 测失败。
func endpointRankFromPool(eps []masqueEndpoint, results map[string]delayRes, current string) []endpointRankItem {
	type row struct {
		item  endpointRankItem
		order int
	}
	var rows []row
	order := 0
	for _, ep := range eps {
		protos := []string{"H3", "H2"}
		if isAltEndpointPort(ep.Port) {
			protos = []string{"H3"} // v49 扩端口只测 H3，不留未测行
		}
		for _, proto := range protos {
			name := ep.Label + "·" + proto + " " + ep.addr()
			it := endpointRankItem{Name: name, Current: name == current}
			if r, ok := results[name]; ok {
				if r.err == nil {
					it.OK = true
					it.Delay = r.delay
					it.Note = fmt.Sprintf("延迟 %dms", r.delay)
				} else {
					it.Note = "握手失败：" + shortErr(r.err)
				}
			} else {
				it.Note = "未测"
			}
			rows = append(rows, row{it, order})
			order++
		}
	}
	// 推荐：已测通里最快的；一个没测通时当前端点或第一条候选
	best := -1
	for i, r := range rows {
		if r.item.OK && (best < 0 || r.item.Delay < rows[best].item.Delay) {
			best = i
		}
	}
	if best < 0 {
		for i, r := range rows {
			if r.item.Current {
				best = i
				break
			}
		}
	}
	if best < 0 && len(rows) > 0 {
		best = 0
	}
	if best >= 0 {
		rows[best].item.Recommended = true
	}
	rank := func(it endpointRankItem) int {
		switch {
		case it.Current:
			return 0
		case it.OK:
			return 1
		case it.Note == "未测":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := rank(rows[i].item), rank(rows[j].item)
		if ri != rj {
			return ri < rj
		}
		if ri == 1 {
			return rows[i].item.Delay < rows[j].item.Delay
		}
		return rows[i].order < rows[j].order
	})
	out := make([]endpointRankItem, len(rows))
	for i, r := range rows {
		out[i] = r.item
	}
	return out
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return strings.ReplaceAll(s, "\n", " ")
}

// publishEndpointRank 把端点列表 + 结果行写进状态，面板立刻可见。
func publishEndpointRank(eps []masqueEndpoint, results map[string]delayRes, current string) {
	// v46：合并旧列表已测结果 + 当前端点实测延迟，刷新不再冲成未测
	guardian.mu.Lock()
	results = mergeEndpointResults(guardian.endpointRank, results)
	if current == "" {
		current = guardian.warpFront
	}
	if current != "" && guardian.warpDelay > 0 {
		if _, ok := results[current]; !ok {
			results[current] = delayRes{name: current, delay: guardian.warpDelay}
		}
	}
	guardian.mu.Unlock()
	rank := endpointRankFromPool(eps, results, current)
	var lines []string
	for _, it := range rank {
		if it.OK || it.Current {
			lines = append(lines, fmt.Sprintf("%s：%s", it.Name, it.Note))
		}
	}
	guardian.mu.Lock()
	guardian.endpointRank = rank
	if len(lines) > 0 {
		guardian.warpResults = lines
		guardian.frontResults = lines
	}
	guardian.mu.Unlock()
}

// ---------- v45 真流量修复（Chrome ping0.cc 卡 CF 验证） ----------
// 症状：VPN 图标在、页面能出验证框，但验证转不完、网站打不开。
// 典型部分通：小包通、大包/QUIC 黑洞。CONNECT-IP 隧道里再套 Chrome
// 的 QUIC(UDP443)，内层大 datagram 加隧道开销超路径 MTU 被丢且无
// PMTU 回报，验证资源永远加载不完。修法三件套：
//  1. TUN 不再加 IPv6 地址/默认路由（v6 出口黑洞让 Happy Eyeballs
//     卡住），全局只走 IPv4，DNS 1.1.1.1/1.0.0.1 经隧道；
//  2. 泵里丢弃 UDP 443（QUIC），逼 Chrome 回退 TCP/TLS；DNS 的
//     UDP 53 不受影响；
//  3. TCP SYN 的 MSS 钳到 1160，大包分片在源头避免，防 MTU 黑洞。

const tcpMSSClamp = 1160

// stripAddrPrefix 账户分配地址可能带 /32、/128 前缀，TUN addAddress
// 只认纯地址，带前缀会建 TUN 失败或地址不对。
func stripAddrPrefix(s string) string {
	if i := strings.Index(s, "/"); i > 0 {
		return s[:i]
	}
	return strings.TrimSpace(s)
}

// packetProtoPorts 解析 IP 包的协议与目的端口（v4/v6，无扩展头时）。
func packetProtoPorts(pkt []byte) (proto int, dstPort int, hdrLen int, ok bool) {
	if len(pkt) < 20 {
		return 0, 0, 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		hdrLen = int(pkt[0]&0x0f) * 4
		if hdrLen < 20 || len(pkt) < hdrLen+4 {
			return 0, 0, 0, false
		}
		proto = int(pkt[9])
		dstPort = int(pkt[hdrLen+2])<<8 | int(pkt[hdrLen+3])
		return proto, dstPort, hdrLen, true
	case 6:
		if len(pkt) < 44 {
			return 0, 0, 0, false
		}
		proto = int(pkt[6])
		hdrLen = 40
		dstPort = int(pkt[42])<<8 | int(pkt[43])
		return proto, dstPort, hdrLen, true
	}
	return 0, 0, 0, false
}

// shouldDropQUIC UDP 443 = QUIC，隧道内套娃大包黑洞，丢弃逼回退 TCP。
func shouldDropQUIC(pkt []byte) bool {
	proto, dstPort, _, ok := packetProtoPorts(pkt)
	return ok && proto == 17 && dstPort == 443
}

// clampTCPMSS 把 TCP SYN 的 MSS 选项钳到 tcpMSSClamp 并重算 TCP 校验和。
// 返回是否改动。只处理 IPv4（v45 TUN 只走 v4）。
func clampTCPMSS(pkt []byte) bool { return clampTCPMSSValue(pkt, tcpMSSClamp) }

// clampTCPMSSValue v48：可调上限。SYN 与 SYN-ACK 都带 MSS 选项，
// 双向都钳回程大包才不超隧道 MTU（住宅链用 homeMSSClamp）。
func clampTCPMSSValue(pkt []byte, limit int) bool {
	proto, _, hdrLen, ok := packetProtoPorts(pkt)
	if !ok || proto != 6 || pkt[0]>>4 != 4 {
		return false
	}
	tcp := pkt[hdrLen:]
	if len(tcp) < 20 {
		return false
	}
	tcpHdrLen := int(tcp[12]>>4) * 4
	if tcpHdrLen < 20 || len(tcp) < tcpHdrLen {
		return false
	}
	if tcp[13]&0x02 == 0 { // 非 SYN 不钳
		return false
	}
	changed := false
	for i := 20; i+1 < tcpHdrLen; {
		kind := tcp[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= tcpHdrLen {
			break
		}
		olen := int(tcp[i+1])
		if olen < 2 || i+olen > tcpHdrLen {
			break
		}
		if kind == 2 && olen == 4 {
			mss := int(tcp[i+2])<<8 | int(tcp[i+3])
			if mss > limit {
				tcp[i+2] = byte(limit >> 8)
				tcp[i+3] = byte(limit & 0xff)
				changed = true
			}
		}
		i += olen
	}
	if changed {
		tcp[16], tcp[17] = 0, 0
		sum := tcpChecksum(pkt[:hdrLen], tcp)
		tcp[16] = byte(sum >> 8)
		tcp[17] = byte(sum)
	}
	return changed
}

func tcpChecksum(ipHdr, tcp []byte) uint16 {
	var sum uint32
	// 伪首部：源/目的 IP + 协议 + TCP 长度
	for i := 12; i < 20; i += 2 {
		sum += uint32(ipHdr[i])<<8 | uint32(ipHdr[i+1])
	}
	sum += 6
	sum += uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(tcp[i])<<8 | uint32(tcp[i+1])
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
