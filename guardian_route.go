package main

// 智能分流（v23）：v22 全流量 MATCH 进 WARP 隧道，国内站点和聊天长连接
// 也被塞进隧道，330ms 延迟下照样发不出消息。v23 默认智能分流：
// 国内域名/局域网直连，国外走隧道。规则全部内置（域名后缀表），
// 不用 GEOIP/在线规则集——内核没有 geodata 时拉取失败会拖慢甚至挂掉启动，
// 离线可用优先。系统代理与 TUN 两种接管共用同一套规则（都在内核里）。

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	routeSmart  = "smart"  // 智能分流（默认）：国内直连，国外走隧道
	routeGlobal = "global" // 全局代理：全部走隧道
	routeDirect = "direct" // 全局直连：全部不走隧道（连接保持但不接管流量）
)

func normalizeRouteMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case routeGlobal:
		return routeGlobal
	case routeDirect:
		return routeDirect
	default:
		return routeSmart
	}
}

func routeModeFile() string { return filepath.Join(guardianDir(), "route.txt") }

var routeModeVar atomic.Value // string，首次从文件读

func currentRouteMode() string {
	if v := routeModeVar.Load(); v != nil {
		return v.(string)
	}
	m := routeSmart
	if b, err := os.ReadFile(routeModeFile()); err == nil {
		m = normalizeRouteMode(string(b))
	}
	routeModeVar.Store(m)
	return m
}

func setRouteMode(m string) string {
	m = normalizeRouteMode(m)
	os.WriteFile(routeModeFile(), []byte(m), 0o600)
	routeModeVar.Store(m)
	return m
}

func routeModeLabel(m string) string {
	switch normalizeRouteMode(m) {
	case routeGlobal:
		return "全局代理"
	case routeDirect:
		return "全局直连"
	default:
		return "智能分流"
	}
}

// cnDirectSuffixes 常用国内域名后缀（内置直连表）：聊天、支付、视频、
// 电商、云服务等。只写后缀不写完整域名，子域名自动覆盖。
// 注意：这里只是规则表，软件不会主动请求这些域名。
var cnDirectSuffixes = []string{
	// 聊天/社交/办公
	"qq.com", "wechat.com", "weixin.qq.com", "wx.qq.com", "tencent.com",
	"weibo.com", "weibo.cn", "sina.com.cn", "sinaimg.cn", "zhihu.com",
	"xiaohongshu.com", "douban.com", "dingtalk.com", "feishu.cn", "larksuite.com",
	// 电商/支付
	"taobao.com", "tmall.com", "alipay.com", "alicdn.com", "aliyun.com",
	"jd.com", "360buyimg.com", "pinduoduo.com", "yangkeduo.com", "meituan.com",
	"ele.me", "dianping.com", "1688.com", "suning.com", "vip.com",
	// 视频/音乐/直播
	"bilibili.com", "bilivideo.com", "hdslb.com", "douyin.com", "iesdouyin.com",
	"kuaishou.com", "iqiyi.com", "youku.com", "music.163.com", "163.com",
	"126.com", "qqmusic.qq.com", "huya.com", "douyu.com",
	// 搜索/门户/地图
	"baidu.com", "bdstatic.com", "amap.com", "autonavi.com", "sohu.com",
	"ifeng.com", "toutiao.com", "byteimg.com", "bytedance.com",
	// 云/开发/工具
	"huaweicloud.com", "huawei.com", "xiaomi.com", "mi.com", "oppo.com",
	"vivo.com", "gitee.com", "csdn.net", "cnblogs.com", "aliyuncs.com",
	"qcloud.com", "myqcloud.com", "tencent-cloud.com", "volcengine.com",
	// 银行/政务常用
	"icbc.com.cn", "ccb.com", "abchina.com", "bankofchina.com", "gov.cn",
	// 运营商/基础服务
	"10086.cn", "10010.com", "189.cn", "114dns.com", "alidns.com",
}

// buildRouteRules 生成内核 rules 块（不含 "rules:" 头）。
// cp.cloudflare.com 固定走前置测试组（逐条真拨号诊断），任何模式都保留。
func buildRouteRules(mode string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  - DOMAIN,cp.cloudflare.com,%s\n", guardianFrontTestGroup)
	fmt.Fprintf(&b, "  - DOMAIN,speed.cloudflare.com,%s\n", guardianFrontTestGroup) // v54 真下载测速逐端点
	// v40 探活 IP 固定走出口组：探活/测速/出口测量全走
	// 1.1.1.1/1.0.0.1 trace IP 直连（不查 DNS，绕开国外 DNS
	// 污染），全局直连模式也不误伤探活。no-resolve 防内核反查。
	for _, ip := range probeIPs {
		fmt.Fprintf(&b, "  - IP-CIDR,%s/32,%s,no-resolve\n", ip, guardianExitGroup)
	}
	for _, ip := range probeIP6s {
		fmt.Fprintf(&b, "  - IP-CIDR6,%s/128,%s,no-resolve\n", ip, guardianExitGroup)
	}
	// 局域网/本机永远直连
	for _, cidr := range []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "100.64.0.0/10",
	} {
		fmt.Fprintf(&b, "  - IP-CIDR,%s,DIRECT,no-resolve\n", cidr)
	}
	for _, cidr := range []string{"::1/128", "fc00::/7", "fe80::/10"} {
		fmt.Fprintf(&b, "  - IP-CIDR6,%s,DIRECT,no-resolve\n", cidr)
	}
	switch normalizeRouteMode(mode) {
	case routeDirect:
		b.WriteString("  - MATCH,DIRECT\n")
	case routeGlobal:
		fmt.Fprintf(&b, "  - MATCH,%s\n", guardianExitGroup)
	default: // smart
		b.WriteString("  - DOMAIN-SUFFIX,cn,DIRECT\n")
		for _, s := range cnDirectSuffixes {
			fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,%s,DIRECT\n", s)
		}
		fmt.Fprintf(&b, "  - MATCH,%s\n", guardianExitGroup)
	}
	return b.String()
}

// DNS 隧道状态（v28）：重置后新账户连接时，旧配置 respect-rules=true
// 且 nameserver 以国外 DoH 打头，DoH 查询本身被 MATCH 塞进还没通的隧道，
// context deadline exceeded 死循环，再也连不上。现在分三态：
//   - 未通（bootstrap）：respect-rules=false，国内 UDP 打头 + 国外普通 UDP，
//     完全不依赖隧道、不碰 DoH，端点测速/注册/探活先能解析；
//   - 已通（ready）：respect-rules=true，国外普通 UDP 打头、DoH 只作后备，
//     fallback 回国内 UDP，DoH 失败自动降级不阻塞；
//   - 降级（degraded）：自检修复序列触发，回到普通 UDP 且不走规则。
var dnsTunnelReady atomic.Bool
var dnsDegraded atomic.Bool

func setDNSTunnelReady(ready bool) {
	dnsTunnelReady.Store(ready)
	if ready {
		dnsDegraded.Store(false)
	}
}

func setDNSDegraded(degraded bool) { dnsDegraded.Store(degraded) }

// buildDNSBlock DNS 分流。v25：dns ipv6 关——站点 AAAA 地址经隧道常
// 走不通导致浏览器 ERR_CONNECTION_CLOSED；端点 IPv6 字面量不受影响。
func buildDNSBlock(mode string) string {
	return buildDNSBlockState(mode, dnsTunnelReady.Load(), dnsDegraded.Load())
}

func buildDNSBlockState(mode string, tunnelReady, degraded bool) string {
	var b strings.Builder
	respectRules := tunnelReady && !degraded && normalizeRouteMode(mode) != routeDirect
	fmt.Fprintf(&b, "dns:\n  enable: true\n  listen: 127.0.0.1:%d\n  ipv6: false\n  enhanced-mode: redir-host\n  respect-rules: %v\n  prefer-h3: true\n", guardianDNSPort(), respectRules)
	// default/proxy-server/direct 全部 IP 字面量国内 UDP 直连：
	// 解析 DoH 主机名、代理服务器域名永远不依赖隧道。
	b.WriteString("  default-nameserver: [223.5.5.5, 119.29.29.29]\n")
	b.WriteString("  proxy-server-nameserver: [223.5.5.5, 119.29.29.29]\n")
	b.WriteString("  direct-nameserver: [223.5.5.5, 119.29.29.29]\n")
	if normalizeRouteMode(mode) == routeDirect {
		b.WriteString("  nameserver: [223.5.5.5, 119.29.29.29]\n")
		return b.String()
	}
	if tunnelReady && !degraded {
		// v40：隧道真通后 DoH 经出口组走隧道内解析（respect-rules
		// =true，1.1.1.1 有 IP-CIDR 出口规则、8.8.8.8 走 MATCH
		// 出口）。绝不直连国外 UDP/DoH——真机 v39 日志证明直连
		// 国外 DNS 被污染（google AAAA --> [2001::1]）。不设
		// fallback：fallback 查询不走规则直连，又会吃到污染结果；
		// 国内域名由下面的 nameserver-policy 国内 DNS 负责。
		b.WriteString("  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]\n")
	} else {
		// bootstrap/降级：只用国内 UDP，零 DoH、零国外 DNS 直连。
		// 探活/测速/出口全走 IP 直连不需要解析；端点订阅域名
		// 国内 DNS 可解。隧道通后切 ready 态 DoH 经隧道解析。
		b.WriteString("  nameserver: [223.5.5.5, 119.29.29.29]\n")
		b.WriteString("  fallback-nameserver: [223.5.5.5, 119.29.29.29]\n")
	}
	b.WriteString("  nameserver-policy:\n")
	b.WriteString("    \"+.cn\": [223.5.5.5, 119.29.29.29]\n")
	for _, s := range cnDirectSuffixes {
		fmt.Fprintf(&b, "    \"+.%s\": [223.5.5.5, 119.29.29.29]\n", s)
	}
	return b.String()
}

// reloadGuardianConfigLocked 重写配置并经 API 热重载，恢复出口/端点/
// 家宽选择与 TUN 状态。opMu 必须已持有。内核没跑时返回 false 不算失败。
func reloadGuardianConfigLocked() (bool, error) {
	guardian.mu.Lock()
	running, secret := guardian.running, guardian.ctrlSecret
	masque, alt, home := guardian.lastMasque, guardian.lastAlt, guardian.lastHome
	warpFront, currentHome, homeOn, tunOn := guardian.warpFront, guardian.currentHome, guardian.homeOn, guardian.tunOn
	guardian.mu.Unlock()
	if !running || (len(masque) == 0 && len(alt) == 0) {
		return false, nil
	}
	cfg := buildGuardianYAML(masque, alt, home, secret)
	cfgPath := filepath.Join(guardianDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return false, err
	}
	code, _, err := guardian.ctrl("PUT", "/configs", map[string]interface{}{"path": cfgPath, "force": true})
	if err != nil || (code != 200 && code != 204) {
		return false, fmt.Errorf("热重载失败 HTTP %d", code)
	}
	// 热重载会重置选择组与 TUN，逐项恢复
	if warpFront != "" {
		guardian.switchWarp(warpFront)
		guardian.switchFront(warpFront)
	}
	if homeOn && currentHome != "" {
		guardian.switchHome(currentHome)
		guardian.switchExit(guardianHomeGroup)
	} else {
		guardian.switchExit(guardianWarpGroup)
	}
	if tunOn {
		if err := setTunEnabled(true); err != nil {
			return true, fmt.Errorf("虚拟网卡恢复失败（%v），已回退系统代理，不断网", err)
		}
	}
	return true, nil
}

// switchRouteMode 切换分流模式；内核在跑时热重载立即生效。
func switchRouteMode(m string) string {
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	m = setRouteMode(m)
	label := routeModeLabel(m)
	reloaded, err := reloadGuardianConfigLocked()
	if err != nil {
		if reloaded {
			return fmt.Sprintf("分流已切到「%s」，但%s", label, err)
		}
		return fmt.Sprintf("分流模式已设为「%s」，热重载没成功，重新开启连接后生效", label)
	}
	if !reloaded {
		return fmt.Sprintf("分流模式已设为「%s」，开启连接后生效", label)
	}
	return fmt.Sprintf("分流模式已切到「%s」，已立即生效", label)
}

// degradeDNSLocked 自检修复用：DNS 降级普通 UDP 并热重载。opMu 已持有。
func degradeDNSLocked() string {
	setDNSDegraded(true)
	reloaded, err := reloadGuardianConfigLocked()
	if err != nil && !reloaded {
		return "DNS 已降级为普通 UDP（国内直连兜底），重新开启连接后生效"
	}
	return "DNS 已降级为普通 UDP（国内直连兜底，不再依赖国外 DoH）"
}

// ---------- 住宅页预加载（v23）：未开启也显示各国节点数与推荐 ----------

type homeNodePreload struct {
	IP          string `json:"ip"`
	Operator    string `json:"operator"`
	Ping        int    `json:"ping"`
	Recommended bool   `json:"recommended"`
}

type homeCountryPreload struct {
	CC          string            `json:"cc"`
	Label       string            `json:"label"`
	Count       int               `json:"count"`
	Recommended string            `json:"recommended"` // 推荐节点人话描述，空=该国暂无
	Nodes       []homeNodePreload `json:"nodes"`       // v26 该国节点明细，面板按国家分类只显示选中国
}

var homePreloadLastTrigger atomic.Int64

// ensureHomePreload 节点池为空时后台触发一轮拉取（最多每 60 秒一次），
// 打开住宅页/轮询状态时调用，不阻塞接口。
func ensureHomePreload() {
	st.mu.RLock()
	empty := len(st.nodes) == 0
	st.mu.RUnlock()
	if !empty {
		return
	}
	now := time.Now().Unix()
	last := homePreloadLastTrigger.Load()
	if now-last < 60 || !homePreloadLastTrigger.CompareAndSwap(last, now) {
		return
	}
	go func() { _ = refresh() }()
}

// homePreloadStatus 各国家可用家宽 TCP 节点数 + 推荐节点（排序最靠前一条）。
// 数据来自启动后台 refresh 的节点池，住宅页打开即有，不用先开连接。
func homePreloadStatus() map[string]interface{} {
	ensureHomePreload()
	ccs := []string{"JP", "US", "KR", "GB", "DE"}
	seen := map[string]bool{}
	for _, cc := range ccs {
		seen[cc] = true
	}
	// 池子里有其他国家也一并显示（按节点数排序附在后面）
	extra := map[string]int{}
	st.mu.RLock()
	total := len(st.nodes)
	updatedAt := st.updatedAt
	for _, n := range st.nodes {
		if n.Class == "residential" && n.Proto == "tcp" && n.HasConfig && !seen[n.Country] && n.Country != "" {
			extra[n.Country]++
		}
	}
	st.mu.RUnlock()
	extraCCs := make([]string, 0, len(extra))
	for cc := range extra {
		extraCCs = append(extraCCs, cc)
	}
	sort.Slice(extraCCs, func(i, j int) bool {
		if extra[extraCCs[i]] != extra[extraCCs[j]] {
			return extra[extraCCs[i]] > extra[extraCCs[j]]
		}
		return extraCCs[i] < extraCCs[j]
	})
	ccs = append(ccs, extraCCs...)

	countries := make([]homeCountryPreload, 0, len(ccs))
	for _, cc := range ccs {
		nodes := filtered(cc, "tcp", true, 0)
		item := homeCountryPreload{CC: cc, Label: countryLabel(cc), Nodes: []homeNodePreload{}}
		for _, n := range nodes {
			if !n.HasConfig || n.IP == "" {
				continue
			}
			item.Count++
			item.Nodes = append(item.Nodes, homeNodePreload{IP: n.IP, Operator: n.Operator, Ping: n.Ping, Recommended: item.Count == 1})
			if item.Recommended == "" {
				item.Recommended = fmt.Sprintf("%s %s", cc, n.IP)
				if n.Operator != "" {
					item.Recommended += "（" + n.Operator + "）"
				}
				if n.Ping > 0 {
					item.Recommended += fmt.Sprintf(" 延迟约 %dms", n.Ping)
				}
			}
		}
		countries = append(countries, item)
	}
	updated := ""
	if !updatedAt.IsZero() {
		updated = updatedAt.Format("15:04:05")
	}
	return map[string]interface{}{
		"loading":   total == 0 || guardian.homeRefreshing,
		"updatedAt": updated,
		"countries": countries,
	}
}
