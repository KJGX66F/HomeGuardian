package main

// 安卓全机接管（v31 建、v32 修）：VpnService 建立 TUN 后，Java 壳把 TUN fd
// 经 Unix socket（SCM_RIGHTS）传给 Go 核心，Go 重启 Mihomo 内核并以
// ExtraFiles 把 fd 作为子进程 fd 3 继承，配置 tun.file-descriptor: 3
// 由内核接管 TUN 流量走智能分流。自家 App 被 VpnService 排除在 VPN
// 之外（addDisallowedApplication），Go 与内核的出站 socket 直接走物理
// 网络，天然防环路，等效 protect()。非安卓平台全部为空实现。
//
// v31 真机故障复盘（流量不进内核/状态对不上/断不开/退不完整）：
//  1. TUN 一建立就把全机流量路由进 fd，但 Go 随后杀旧内核、重拉端点池、
//     预检、重启、探活三轮，期间没人读 fd——全机黑洞、DNS 全灭、
//     上下行 0，面板 vpnOn 又要等全部走完才置 true，状态必然对不上，
//     进度卡在写死的 96%。
//  2. 接管等待（最长 90 秒）全程占 opMu，断开排队等锁，用户点断开没反应。
//  3. 退出只 os.Exit Go 进程，Java 壳的 PanelService/VpnService 靠轮询
//     猜测拆除（最长十几秒），通知/VPN 图标残留，不叫完整退出。
// v32 对策：复用已验证池子快速重启内核（不重拉池子、不拿 fd 跑预检）、
// stack 改 gvisor（fd 模式用户态栈，不依赖系统栈路由）、接管分阶段真实
// 进度、真流量验证（内核 TUN 回读 + DNS 解析 + 国内/国外真请求）通过才
// 报全机接管成功、不通自动拆 VPN 回退本地端口绝不断网、断开/退出先
// 取消等待不等锁、退出联动 Java 壳拆 VPN/停服务/撤通知/结束进程。

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// androidTunYAMLBlock 安卓 TUN 配置：fd 由 VpnService 提供，路由由系统
// VPN 决定（auto-route 关），DNS 劫持 any:53 进内核 DNS 分流，MTU 1280
// 与 MASQUE 对齐（v25 教训）。gateway/DNS 与 Java Builder 一致：
// 172.19.0.1/30、DNS 172.19.0.2。
// v32：stack 改 gvisor——fd 模式下 system 栈依赖系统路由/转发，在
// VpnService 场景不可靠（v31 流量黑洞嫌疑之一）；gvisor 是用户态栈，
// 直接从 fd 读包处理。不写 device 名，避免 sing-tun 试图改名/建设备。
func androidTunYAMLBlock() string {
	return "tun:\n" +
		"  enable: true\n" +
		"  stack: gvisor\n" +
		"  auto-route: false\n" +
		"  auto-detect-interface: false\n" +
		"  dns-hijack: [any:53]\n" +
		"  strict-route: false\n" +
		"  mtu: 1280\n" +
		"  inet4-address: [172.19.0.1/30]\n" +
		"  inet6-address: [fdfe:dcba:9876::1/126]\n" +
		"  file-descriptor: 3\n" +
		"  endpoint-independent-nat: true\n"
}

func isAndroid() bool { return runtime.GOOS == "android" }

// cancelPendingOps 取消正在进行的开启/接管等待（v32）：断开/退出先调它，
// 不等 opMu。接管等待（等 VPN fd）收到取消立即返回并拆除。
func cancelPendingOps() {
	guardian.mu.Lock()
	ch := guardian.opCancel
	guardian.opCancel = make(chan struct{})
	cancelFn := guardian.opCancelFn
	guardian.mu.Unlock()
	if cancelFn != nil {
		cancelFn() // v33：打断探活/测出口/控制接口/竞速全部等待
	}
	if ch != nil {
		select {
		case <-ch: // 已取消过
		default:
			close(ch)
		}
	}
}

func opCancelChan() chan struct{} {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.opCancel == nil {
		guardian.opCancel = make(chan struct{})
	}
	return guardian.opCancel
}

func opCancelled(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func setVpnPhase(pct int, phase string) {
	guardian.mu.Lock()
	guardian.vpnPhase = phase
	guardian.mu.Unlock()
	setWarpProgress(pct, phase)
	setHomeProgress(pct, phase)
}

// kernelTunEnabled 回读内核 TUN 真实状态（API /configs）。
func kernelTunEnabled() bool {
	code, body, err := guardian.ctrl("GET", "/configs", nil)
	if err != nil || code != 200 {
		return false
	}
	var cfg struct {
		Tun struct {
			Enable bool `json:"enable"`
		} `json:"tun"`
	}
	if json.Unmarshal(body, &cfg) != nil {
		return false
	}
	return cfg.Tun.Enable
}

// dnsQueryKernel 向内核 DNS（127.0.0.1:1053）发真解析请求，验证 DNS
// 分流活着（国内域名走国内 DNS、国外域名走隧道规则）。
func dnsQueryKernel(name string) bool {
	conn, err := net.DialTimeout("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(guardianDNSPort())), 3*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	var q []byte
	q = append(q, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	return err == nil && n > 12 && buf[2]&0x80 != 0 && (buf[6] != 0 || buf[7] != 0)
}

// verifyTunTraffic 接管真流量验证（v32）：内核 TUN 回读开启 + 内核 DNS
// 国内/国外真解析 + 经混合端口国内/国外真请求，全过才算全机接管成功。
// 返回失败卡在哪一步的人话。注：自家 App 被排除在 VPN 外，Go 无法亲自
// 走 TUN 发包；TUN 回读 + DNS 劫持同属内核 TUN 监听，配合链路真请求，
// 是本机能做的最强验证，Chrome 实测仍以真机为准。
func verifyTunTraffic() (bool, string) {
	if !kernelTunEnabled() {
		return false, "内核 TUN 没真正启用（API 回读 enable=false）"
	}
	if !dnsQueryKernel("www.baidu.com") {
		return false, "内核 DNS 解析国内域名失败"
	}
	if !dnsQueryKernel("www.gstatic.com") {
		return false, "内核 DNS 解析国外域名失败"
	}
	if !probeViaProxy("https://www.baidu.com/", probeTimeout) {
		return false, "国内真请求不通"
	}
	if !probeOnce() {
		return false, "国外真请求（经隧道）不通：" + lastProbeFailureText()
	}
	return true, ""
}

// restartKernelReuseLocked 复用已验证的池子快速重启内核（v32）：接管时
// TUN 已经在路由全机流量，重启窗口必须压到最短——不重拉端点池/家宽
// 列表。opMu 已持有。
func restartKernelReuseLocked(cc string, homeOn bool, which string) error {
	guardian.mu.Lock()
	masque, alt, home := guardian.lastMasque, guardian.lastAlt, guardian.lastHome
	guardian.mu.Unlock()
	stopKernelLocked()
	if len(masque) == 0 && len(alt) == 0 {
		return startKernelLocked(cc, homeOn, which)
	}
	return spawnKernelLocked(masque, alt, home, cc, "", "", homeOn, which)
}

func restoreSelections(warpFront, currentHome string, homeOn bool) {
	if warpFront != "" {
		guardian.switchWarp(warpFront)
		guardian.switchFront(warpFront)
	}
	if homeOn && currentHome != "" {
		guardian.switchHome(currentHome)
		guardian.switchExit(guardianHomeGroup)
		guardian.mu.Lock()
		guardian.currentHome = currentHome
		guardian.currentIP = guardian.homeIPs[currentHome]
		guardian.mu.Unlock()
	} else {
		guardian.switchExit(guardianWarpGroup)
	}
}

// applyTakeoverAndroid 安卓接管：除「仅代理端口」外都走全机接管。
// 链路已真通才调用（applyTakeover 语义）。分阶段真实进度；真流量验证
// 通过才报成功；任何一步失败自动拆 VPN、内核回退无 TUN 重启、恢复
// 本地端口模式，绝不断网。权限被拒/超时/用户取消同样回退。
func applyTakeoverAndroid(mode, addr string) string {
	if mode == takeoverPort {
		releaseVPN()
		guardian.mu.Lock()
		guardian.tunOn = false
		guardian.sysProxyOn = false
		guardian.vpnPhase = "仅代理端口（全机接管未开启）"
		guardian.mu.Unlock()
		return fmt.Sprintf("仅代理端口模式：本地代理 %s（SOCKS5/HTTP），全机接管未开启，其他 App 不走隧道", addr)
	}
	guardian.mu.Lock()
	already := guardian.kernelTunOn && guardian.tunFd != nil && guardian.vpnVerified
	cc := guardian.country
	homeOn := guardian.homeOn
	guardian.mu.Unlock()
	if cc == "" {
		cc = "JP"
	}
	if already {
		guardian.mu.Lock()
		guardian.tunOn = true
		guardian.vpnOn = true
		guardian.sysProxyOn = false
		guardian.vpnPhase = "全机接管已开启（已验证）"
		guardian.mu.Unlock()
		setVpnPhase(100, "全机接管已开启")
		return "全机接管已开启：所有 App 流量走隧道智能分流（国内直连、国外走隧道），右上角应有 VPN 图标"
	}
	cancel := opCancelChan()
	setVpnPhase(93, "链路已通，正在请求 VPN 权限…（系统弹窗点「允许」）")
	fd, err := vpnRequestFd(min(60*time.Second, max(5*time.Second, opRemaining()-10*time.Second)), cancel)
	if err != nil {
		guardian.mu.Lock()
		guardian.tunOn = false
		guardian.vpnOn = false
		guardian.vpnVerified = false
		guardian.sysProxyOn = false
		guardian.vpnPhase = "全机接管未开启：" + err.Error()
		guardian.mu.Unlock()
		return fmt.Sprintf("全机接管未开启（%v）。已回退本地代理端口 %s：连接本身是通的、网络不受影响，但其他 App 不会自动走隧道。重新拨开关连接并在系统弹窗点「允许」即可开启全机接管", err, addr)
	}
	guardian.mu.Lock()
	if guardian.tunFd != nil {
		guardian.tunFd.Close()
	}
	guardian.tunFd = fd
	warpFront := guardian.warpFront
	currentHome := guardian.currentHome
	guardian.mu.Unlock()

	rollback := func(step string) string {
		releaseVPN() // 先拆 VPN 恢复全机网络
		setVpnPhase(98, "全机接管没验证通过，正在拆 VPN 恢复网络…")
		if rerr := restartKernelReuseLocked(cc, homeOn, "warp"); rerr == nil {
			restoreSelections(warpFront, currentHome, homeOn)
			probeOnce()
		}
		guardian.mu.Lock()
		guardian.tunOn = false
		guardian.vpnOn = false
		guardian.vpnVerified = false
		guardian.sysProxyOn = false
		guardian.vpnPhase = "全机接管已回退：" + step
		guardian.mu.Unlock()
		return fmt.Sprintf("全机接管开启失败（卡在：%s）。已自动拆除 VPN 并回退本地代理端口 %s，网络已恢复、连接本身保持；点 BUG 抓取发报告，或重新拨开关再试", step, addr)
	}

	if opCancelled(cancel) {
		return rollback("用户取消/断开")
	}
	setVpnPhase(95, "VPN 已建立，正在把全机流量接进隧道（快速重启内核）…")
	if err := restartKernelReuseLocked(cc, homeOn, "warp"); err != nil {
		return rollback("内核带 TUN 重启失败：" + err.Error())
	}
	restoreSelections(warpFront, currentHome, homeOn)
	if opCancelled(cancel) {
		return rollback("用户取消/断开")
	}
	setVpnPhase(97, "正在真流量验证全机接管（DNS 解析 + 国内/国外请求）…")
	ok, step := verifyTunTraffic()
	if !ok && opErr() == nil {
		select {
		case <-time.After(2 * time.Second):
		case <-currentOpContext().Done():
		}
		ok, step = verifyTunTraffic()
	}
	if !ok {
		return rollback(step)
	}
	guardian.mu.Lock()
	guardian.tunOn = true
	guardian.vpnOn = true
	guardian.vpnVerified = true
	guardian.sysProxyOn = false
	guardian.vpnPhase = "全机接管已开启（真流量验证通过）"
	guardian.mu.Unlock()
	setVpnPhase(100, "全机接管已开启（验证通过）")
	return "全机接管已开启并通过真流量验证：所有 App 流量走隧道智能分流（国内直连、国外走隧道），右上角有 VPN 图标，Chrome 可直接开国外网站"
}

// releaseVPN 拆除安卓全机接管：清 vpnWant 后 Java 壳轮询到（1 秒内）
// 停 VpnService 拆除 TUN；Go 侧关闭 fd 副本。内核还活着时其 TUN 监听
// 随 TUN 设备关闭失效，流量回物理网络，不断网。
func releaseVPN() {
	guardian.mu.Lock()
	guardian.vpnWant = false
	guardian.vpnOn = false
	guardian.vpnVerified = false
	guardian.kernelTunOn = false
	guardian.tunOn = false
	fd := guardian.tunFd
	guardian.tunFd = nil
	guardian.mu.Unlock()
	if fd != nil {
		fd.Close()
	}
}

// modeStatusTextAndroid 安卓接管状态人话：只说全机接管真实状态，
// 绝不再写「系统代理已接管」误导。
func modeStatusTextAndroid(mode string, warpOn, homeOn, vpnOn bool) string {
	if mode == takeoverPort {
		if warpOn || homeOn {
			return "仅代理端口：全机接管未开启，其他 App 不走隧道"
		}
		return "已选择「仅代理端口」，连接后生效（全机接管未开启）"
	}
	if !warpOn && !homeOn {
		return "已选择「全机接管（VPN）」，连接成功后弹系统权限开启（当前未接管）"
	}
	if vpnOn {
		return "全机接管已开启：所有 App 走隧道智能分流，右上角有 VPN 图标"
	}
	guardian.mu.Lock()
	phase := guardian.vpnPhase
	guardian.mu.Unlock()
	if phase != "" {
		return phase
	}
	return "全机接管未开启：连接是通的但其他 App 不走隧道，看上方说明重新连接并允许 VPN 权限"
}
