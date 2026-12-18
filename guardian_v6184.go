package main

// v61.8.4（2026-12-17 真机 BUG 报告 v61.8.3 下一步错误）：
// 解除公钥钉扎后，H2 全部死在「server responded with 400」，
// 换 SNI 的 H3 死在「server didn't enable datagrams」。
// 根因两条：
//  1. 安卓 H2 走 usque 库的标准库 http.Client 发 CONNECT，
//     标准库会带 :scheme/:path，WARP 的 H2 CONNECT-IP 只认
//     plain CONNECT（只有 :method + :authority +
//     cf-connect-proto 头），带了就回 400。电脑版 Mihomo 内核
//     本来就发 plain CONNECT，所以电脑没这问题；安卓改自写
//     HTTP/2 帧发 plain CONNECT（guardian_h2_android.go）。
//  2. 旧尝试计划只试前 6 台主机、每条 8 秒串行，H2/换名把
//     90 秒预算烧完，分片握手和池里其余端点/备用端口根本
//     轮不到。计划改成：先多台主机 H3，再 H2 plain，再换名/
//     分片，单条超时压到 H3 4 秒 / H2 5 秒，90 秒内跑得完。

import (
	"regexp"
	"strings"
	"time"
)

// warpAttemptSpec 一次握手尝试（安卓 usqueAttempts 的纯逻辑计划）。
type warpAttemptSpec struct {
	EP       masqueEndpoint
	H2       bool
	SNI      string
	Fragment bool
	Timeout  time.Duration
}

const (
	warpH3AttemptTimeout       = 4 * time.Second
	warpH2AttemptTimeout       = 4 * time.Second
	warpFragmentAttemptTimeout = 6 * time.Second
)

// warpH2PlainHeaders WARP H2 CONNECT-IP 的请求头：plain CONNECT，
// 绝不能带 :scheme/:path/:protocol（带了服务端回 400）。
// v61.8.5：补空 user-agent，与 usque 库发出的头保持一致，
// 排除「缺头被拒」这一变量（真机 plain 仍 400，见下）。
func warpH2PlainHeaders() [][2]string {
	return [][2]string{
		{":method", "CONNECT"},
		{":authority", "cloudflareaccess.com:443"},
		{"cf-connect-proto", "cf-connect-ip"},
		{"pq-enabled", "false"},
		{"user-agent", ""},
	}
}

// planWarpAttempts 尝试计划（v61.8.5 重排）：
// v61.8.4 真机报告：H3 多台 handshake_failure/超时，H2 plain
// 仍 400——标准库与手写帧同为 400，请求形态已排除，剩下
// 「试的端点不对/不够」。旧计划 H2 只试前 3 台（IPv6 c702、
// 投稿中继、188.114.97.1），池里 IPv6 c602（NAT64 到
// 162.159.198.2 官方后端）和其余主机/备用端口根本没轮到，
// 投稿中继 H2 还白烧两次超时（中继多半只通 UDP）。
// 新计划：
//  1. 默认名 H3：最多 6 台不同主机；
//  2. 默认名 H2 plain：最多 6 台，IPv6 优先（NAT64 直达
//     官方后端、TCP 不被 RST），188.114 次之，投稿中继垫底；
//  3. H2 备用端口（4443/8443/8095）：最多 3 条；
//  4. 换 SNI：H2 最多 2 台 + H3 最多 1 台（换名 H3 实测
//     多为 datagrams 未开启，不多烧预算）；
//  5. H2 分片握手：最多 2 台（IPv6 + IPv4 各一）。
//
// 首条仍是候选表第一条（手动/上次成功优先），正常首连不变。
// v61.8.12：固定备用端口/换名尝试大半换成随机化 IPv4 尝试
// （随机最后一位/端口/SNI，见 guardian_v61812.go）；无 IPv6
// 主机时（无 IPv6 路由已剔除）固定 H3/H2 各让两条给随机化，
// H2+随机化占计划多数且靠前。有 IPv6 时前两段原样不动，
// 不挤 IPv6 成功路径。
// v61.8.13 官方段尾部：无 IPv6 主机时计划最尾部追加 4 条官方段
// 随机化尝试。v61.8.23 正式放行：自动模式有 IPv6 时尾部也追加
// 2 条官方段（188 随机化让 2 条腾预算，前面成功路径不动），
// 手动 IPv6 不加；上次成功是官方段时解析回原条目排最前优先。
// 总预算：有 v6 时 18*4+2*6=84 秒，无 v6 时 19*4+6=82 秒，
// 上次成功官方段优先再加 4 秒，仍在 90 秒内。
func planWarpAttempts(eps []masqueEndpoint, altSNIs []string, pref, lastGood string) []warpAttemptSpec {
	var out []warpAttemptSpec
	seenHost := map[string]bool{}
	var distinct []masqueEndpoint
	hasV6 := false
	for _, ep := range eps {
		if isIPv6Host(ep.Host) {
			hasV6 = true
		}
		if !seenHost[ep.Host] {
			seenHost[ep.Host] = true
			distinct = append(distinct, ep)
		}
	}
	h3Cap, h2Cap, randN := 6, 6, 4
	officialN := 0
	if officialSegAllowed(pref) {
		if hasV6 {
			officialN = 2 // v61.8.23 自动模式官方段尾部兜底
			randN = 2     // 188 随机化让 2 条腾预算，总时长不变
		} else {
			officialN = 4
		}
	}
	if !hasV6 {
		h3Cap, h2Cap, randN = 4, 5, 4 // v61.8.13 随机化让 2 条给尾部官方段
	}
	// 1) H3：不同主机优先，不足上限用备用端口补
	h3 := append([]masqueEndpoint{}, distinct...)
	if len(h3) > h3Cap {
		h3 = h3[:h3Cap]
	}
	if len(h3) < h3Cap {
		inH3 := map[string]bool{}
		for _, ep := range h3 {
			inH3[ep.addr()] = true
		}
		for _, ep := range eps {
			if len(h3) >= h3Cap {
				break
			}
			if !inH3[ep.addr()] {
				inH3[ep.addr()] = true
				h3 = append(h3, ep)
			}
		}
	}
	// v61.8.25：自动模式官方段进计划前段。v61.8.24 放在
	// H3/H2 主段（12 条串行约 48 秒）之后，冷启动预算被
	// 死路耗掉、官方段轮到已超时（用户第一次连不上）。
	// 现第一条正常尝试后插 1 条官方段，H3 段后插其余，
	// 前段就试到；首条仍是正常成功路径。手动 IPv4 不变
	// （第 7 步尾部），手动 IPv6 officialN=0 不加。
	autoOfficial := officialN > 0 && normalizeIPPref(pref) == "auto"
	var autoOfficialSpecs []warpAttemptSpec
	if autoOfficial {
		autoOfficialSpecs = officialSegAttempts(officialN, nil)
	}
	for i, ep := range h3 {
		out = append(out, warpAttemptSpec{EP: ep, SNI: defaultWarpSNI, Timeout: warpH3AttemptTimeout})
		if i == 0 && len(autoOfficialSpecs) > 0 {
			out = append(out, autoOfficialSpecs[0])
			autoOfficialSpecs = autoOfficialSpecs[1:]
		}
	}
	if len(autoOfficialSpecs) > 0 {
		out = append(out, autoOfficialSpecs...)
		autoOfficialSpecs = nil
	}
	// 2) H2 主机排序：IPv6 > 普通 IPv4 > 投稿中继，同类保序
	var v6Hosts, v4Hosts, relayHosts []masqueEndpoint
	for _, ep := range distinct {
		switch {
		case ep.Label == "投稿中继":
			relayHosts = append(relayHosts, ep)
		case isIPv6Host(ep.Host):
			v6Hosts = append(v6Hosts, ep)
		default:
			v4Hosts = append(v4Hosts, ep)
		}
	}
	h2Hosts := append(append(append([]masqueEndpoint{}, v6Hosts...), v4Hosts...), relayHosts...)
	if len(h2Hosts) > h2Cap {
		h2Hosts = h2Hosts[:h2Cap]
	}
	for _, ep := range h2Hosts {
		out = append(out, warpAttemptSpec{EP: ep, H2: true, SNI: defaultWarpSNI, Timeout: warpH2AttemptTimeout})
	}
	// 3) H2 备用端口一条（其余预算给随机化，固定组合已被认死）
	h2HostSet := map[string]bool{}
	for _, ep := range h2Hosts {
		h2HostSet[ep.Host] = true
	}
	for _, ep := range eps {
		if ep.Port != 443 && h2HostSet[ep.Host] {
			out = append(out, warpAttemptSpec{EP: ep, H2: true, SNI: defaultWarpSNI, Timeout: warpH2AttemptTimeout})
			break
		}
	}
	// 4) v61.8.12 随机化 IPv4：随机最后一位/端口/SNI，H2/H3 交错
	if poolHasWarpIPv4(eps) {
		out = append(out, randomizedIPv4Attempts(randN, nil)...)
	}
	// 5) 换 SNI 一条 H2（第一个备用名；换名 H3 多为 datagrams
	// 未开启，不再烧预算）
	if len(altSNIs) > 0 && len(h2Hosts) > 0 {
		out = append(out, warpAttemptSpec{EP: h2Hosts[0], H2: true, SNI: altSNIs[0], Timeout: warpH2AttemptTimeout})
	}
	// 6) H2 分片握手：IPv6 与 IPv4 各一台（没有就顺位补）
	var fragHosts []masqueEndpoint
	for _, ep := range h2Hosts {
		if isIPv6Host(ep.Host) {
			fragHosts = append(fragHosts, ep)
			break
		}
	}
	for _, ep := range h2Hosts {
		if !isIPv6Host(ep.Host) && ep.Label != "投稿中继" {
			fragHosts = append(fragHosts, ep)
			break
		}
	}
	if len(fragHosts) == 0 && len(h2Hosts) > 0 {
		fragHosts = h2Hosts[:1]
	}
	for _, ep := range fragHosts {
		out = append(out, warpAttemptSpec{EP: ep, H2: true, SNI: defaultWarpSNI, Fragment: true, Timeout: warpFragmentAttemptTimeout})
	}
	// 7) 官方段尾部兜底（手动 IPv4；自动模式已在 2.5 步提前）：
	// 订阅官方端点仍被 filterOfficialEndpoints 过滤，这里只
	// 追加生成尝试。手动 IPv6 时 officialN=0。
	if officialN > 0 && !autoOfficial {
		out = append(out, officialSegAttempts(officialN, nil)...)
	}
	// 8) 上次成功是官方段：原条目排最前优先（这台设备真实
	// 通过的路），手动 IPv6 时不插。
	if officialSegAllowed(pref) {
		if sp, ok := parseOfficialSegName(lastGood); ok {
			out = append([]warpAttemptSpec{sp}, out...)
		}
	}
	return out
}

func isIPv6Host(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] == ':' {
			return true
		}
	}
	return false
}

// --- H2 capsule DATAGRAM 帧（type 0，载荷为裸 IP 包） ---

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func parseQUICVarint(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, true
}

// appendH2DatagramCapsule 把一个 IP 包封成 capsule DATAGRAM。
func appendH2DatagramCapsule(dst, pkt []byte) []byte {
	dst = appendQUICVarint(dst, 0) // capsule type DATAGRAM
	dst = appendQUICVarint(dst, uint64(len(pkt)))
	return append(dst, pkt...)
}

// parseH2Capsule 从缓冲解析一个 capsule；数据不足返回 ok=false。
// 返回载荷（引用 buf）与消费字节数。
func parseH2Capsule(buf []byte) (capsuleType uint64, payload []byte, consumed int, ok bool) {
	ct, n1, ok1 := parseQUICVarint(buf)
	if !ok1 {
		return 0, nil, 0, false
	}
	ln, n2, ok2 := parseQUICVarint(buf[n1:])
	if !ok2 || ln > 1<<20 {
		return 0, nil, 0, false
	}
	total := n1 + n2 + int(ln)
	if len(buf) < total {
		return 0, nil, 0, false
	}
	return ct, buf[n1+n2 : total], total, true
}

// --- v61.8.5 H2 非 2xx 响应诊断 ---
// 真机连续三版 H2 只剩「server responded with 400」，分不清是
// 通用边缘回的 400（端点不是 MASQUE H2 入口）还是 MASQUE
// 后端拒绝（账户/证书问题）。把响应头（白名单）与正文片段
// 脱敏截断后带进错误，BUG 报告里直接能判。

var h2DiagTokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)

// sanitizeH2Diag 清洗响应片段：去不可打印字符、长串打码、截断。
func sanitizeH2Diag(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	out := h2DiagTokenRe.ReplaceAllString(b.String(), "***")
	out = strings.Join(strings.Fields(out), " ")
	if len(out) > max {
		out = out[:max] + "…"
	}
	return out
}

// formatH2RejectError 组装带诊断的拒绝错误。headers 为
// 「name=value」列表（调用方已过滤敏感头），body 为正文片段。
func formatH2RejectError(status int, headers []string, body string) string {
	msg := "connect-ip: server responded with " + itoa(status)
	var parts []string
	for _, h := range headers {
		if s := sanitizeH2Diag(h, 100); s != "" {
			parts = append(parts, s)
		}
		if len(parts) >= 6 {
			break
		}
	}
	if len(parts) > 0 {
		msg += " [" + strings.Join(parts, "; ") + "]"
	}
	if s := sanitizeH2Diag(body, 200); s != "" {
		msg += " body=\"" + s + "\""
	}
	return msg
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// dropIPv6Endpoints v61.8.11（#12 真机报告）：手机无 IPv6 路由时
// 19 次候选 18 次浪费在 IPv6「network is unreachable」，只试到
// 1 条 IPv4。无 IPv6 路由就整类剔除，候选全给 IPv4 多段/H2/
// 备用端口/换名/分片。池里只有 IPv6 时原样返回（不制造空池）。
func dropIPv6Endpoints(eps []masqueEndpoint) []masqueEndpoint {
	var v4 []masqueEndpoint
	for _, ep := range eps {
		if !isIPv6Host(ep.Host) {
			v4 = append(v4, ep)
		}
	}
	if len(v4) == 0 {
		return eps
	}
	return v4
}
