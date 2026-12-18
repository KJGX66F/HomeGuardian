//go:build android

package main

// v47 安卓住宅链式 + 端点全测。
//
// 住宅链：连接① WARP（usque）通后，连接②用 govpn 纯 Go OpenVPN
// 客户端（MIT，third_party/govpn 本地 fork）经 WARP 隧道拨 VPN Gate
// 家宽节点（TCP + AES-128-CBC + SHA1 + 明文控制通道，govpn 支持旧
// 数据通道与 PRF 密钥派生）。拨号传输走隧道内 gVisor netstack
// （本地端口 53112+ 分流注册），不直连、不被墙。隧道通后 TUN 流量
// 源地址 NAT 成家宽分配地址进 OpenVPN，回包目的地址 NAT 回账户
// IPv4 写 TUN；出口 IP 经家宽隧道 trace 实测。失败自动换节点
// （最多 6 条，所选国家全败换兜底国家），人话报错。断开②只拆
// 住宅链回纯 WARP；断开全部/退出先拆住宅链再拆引擎，任意状态可停。
//
// 端点全测：刷新时全部端点 H3/H2 并行真握手（并发 8，单次 6 秒），
// 每条增量发布延迟/失败原因，进度 x/N，最快标推荐；当前连接不断
// （握手是独立 CONNECT-IP，测完即关）。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Diniboy1123/usque/api"
	ovpn "github.com/bclswl0827/govpn/protocols/openvpn"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// homeChain 已接通的住宅链：泵按它路由 TUN 流量。
type homeChain struct {
	raw     *ovpn.RawSession
	localIP net.IP // 家宽分配 IPv4
	acctV4  net.IP // WARP 账户 IPv4（TUN 地址）
	node    Node
	cancel  context.CancelFunc

	upPkts    atomic.Int64 // v48 住宅流量计数，日志定位回包
	upBytes   atomic.Int64
	downPkts  atomic.Int64
	downBytes atomic.Int64

	traceMu   sync.Mutex
	traceEP   *channel.Endpoint
	tracePort int
}

var homeDialPortSeq atomic.Int32 // 住宅拨号本地端口 53112 起递增

// warpDial 经 WARP 隧道拨 TCP：netstack 绑定专用本地端口，入站包
// 由泵分流注册表送回。返回的 conn 关闭时注销分流、拆 netstack。
func warpDial(ctx context.Context, eng *usqueEngine, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dst := net.ParseIP(host)
	if dst == nil || dst.To4() == nil {
		return nil, fmt.Errorf("家宽节点地址不是 IPv4：%s", host)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	if eng.acctV4 == nil {
		return nil, fmt.Errorf("WARP 账户 IPv4 不可用，先重连连接①")
	}
	ep := channel.New(tunnelStackQueue, usqueMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	local := tcpip.AddrFromSlice(eng.acctV4.To4())
	if err := st.CreateNIC(1, ep); err != nil {
		st.Close()
		return nil, fmt.Errorf("netstack 建 NIC 失败：%v", err)
	}
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		st.Close()
		return nil, fmt.Errorf("netstack 加地址失败：%v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	localPort := 53112 + int(homeDialPortSeq.Add(1)%2000)
	unregister := registerTunnelInject(localPort, ep)
	outCtx, outCancel := context.WithCancel(context.Background())
	go func() {
		for {
			pb := ep.ReadContext(outCtx)
			if pb == nil {
				return
			}
			buf := pb.ToBuffer()
			pkt := buf.Flatten()
			pb.DecRef()
			if len(pkt) > 0 {
				eng.ipConn.WritePacket(pkt)
			}
		}
	}()
	conn, err := gonet.DialTCPWithBind(ctx, st,
		tcpip.FullAddress{NIC: 1, Addr: local, Port: uint16(localPort)},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dst.To4()), Port: uint16(port)},
		header.IPv4ProtocolNumber)
	if err != nil {
		outCancel()
		unregister()
		ep.Close()
		st.Close()
		return nil, err
	}
	return &warpDialConn{Conn: conn, cleanup: func() {
		outCancel()
		unregister()
		ep.Close()
		st.Close()
	}}, nil
}

type warpDialConn struct {
	net.Conn
	once    sync.Once
	cleanup func()
}

func (c *warpDialConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.cleanup)
	return err
}

// androidHomeStart 安卓连接②：经 WARP 拨家宽，失败换节点/换国家。
func androidHomeStart(cc string, pinned bool, prefIP string) error {
	usqueMu.Lock()
	eng := usqueActive
	usqueMu.Unlock()
	guardian.mu.Lock()
	warpOn, homeOn, curCC := guardian.warpOn, guardian.homeOn, guardian.country
	guardian.mu.Unlock()
	localPort, viaLocal := androidLocalProxyPort(chainEnabled(), warpOn, loadGuardianLocalPort())
	if eng == nil || !warpOn {
		if !viaLocal {
			err := fmt.Errorf("先开启连接① WARP，或在链式加速里填本地代理端口（Clash/FlClash 开启后），住宅守护才能拨家宽")
			guardian.mu.Lock()
			guardian.lastError = err.Error()
			guardian.mu.Unlock()
			return err
		}
		// v61.8.17 住宅专用引擎：先经本地代理拨号过真通门禁，
		// 通过后才建 TUN 接管；全灭不碰网络、无残留。
		acctV4 := net.ParseIP("172.16.0.2")
		if acct := currentMasqueAccount(); acct != nil {
			if ip := net.ParseIP(stripAddrPrefix(acct.V4)); ip != nil {
				acctV4 = ip
			}
		}
		engCtx, engCancel := context.WithCancel(context.Background())
		_ = engCtx
		eng = &usqueEngine{cancel: engCancel, done: make(chan struct{}), acctV4: acctV4, homeOnly: true}
		usqueMu.Lock()
		usqueActive = eng
		usqueMu.Unlock()
		engineLogf("住宅经本地代理端口 %d 拨家宽（连接①未开，链式加速）", localPort)
	} else {
		localPort = 0 // WARP 已开保持原路径，不抢本地代理
	}
	if homeOn {
		if curCC == cc {
			return nil
		}
		return fmt.Errorf("住宅守护正在连接中，请先断开住宅守护再切换国家/节点")
	}
	guardian.mu.Lock()
	guardian.homeStarting = true
	guardian.lastError = ""
	guardian.homeFallbackNote = ""
	guardian.pinned = pinned
	guardian.preferredHomeIP = prefIP
	guardian.mu.Unlock()
	defer func() {
		guardian.mu.Lock()
		guardian.homeStarting = false
		guardian.homePhase = ""
		guardian.mu.Unlock()
	}()

	attempts := []string{cc}
	if fb := homeCountrySuggest(cc); fb != "" {
		attempts = append(attempts, fb)
	}
	var lastErr error
	for i, tryCC := range attempts {
		if err := opErr(); err != nil {
			return err
		}
		if i > 0 {
			note := fmt.Sprintf("%s节点全拨不通，已自动换到%s继续拨…", countryLabel(cc), countryLabel(tryCC))
			guardian.mu.Lock()
			guardian.homeFallbackNote = note
			guardian.mu.Unlock()
			setHomeProgress(40, note)
			prefIP = ""
		}
		if err := androidHomeAttempt(eng, tryCC, prefIP, localPort); err != nil {
			lastErr = err
			continue
		}
		if i > 0 {
			guardian.mu.Lock()
			guardian.homeFallbackNote = fmt.Sprintf("%s没拨通，已自动切到%s家宽出口", countryLabel(cc), countryLabel(tryCC))
			guardian.mu.Unlock()
		}
		return nil
	}
	guardian.mu.Lock()
	if guardian.lastError == "" && lastErr != nil {
		guardian.lastError = lastErr.Error()
	}
	guardian.mu.Unlock()
	if eng.homeOnly {
		stopUsqueEngine() // 住宅专用引擎全灭拆除，不留 TUN/VPN 残留
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("家宽节点拨号失败")
}

func androidHomeAttempt(eng *usqueEngine, cc, prefIP string, localPort int) error {
	setHomeProgress(8, "正在准备家宽节点列表…")
	nodes := filtered(cc, "", true, 0) // v49 UDP+TCP 都收，UDP 优先
	if len(nodes) == 0 {
		_ = refresh()
		nodes = filtered(cc, "", true, 0)
	}
	var cands []Node
	for _, n := range nodes {
		if n.HasConfig && n.IP != "" && n.cfgOrig != "" {
			cands = append(cands, n)
		}
	}
	if localPort > 0 {
		tcpOnly := cands[:0]
		for _, n := range cands {
			if n.Proto == "tcp" {
				tcpOnly = append(tcpOnly, n)
			}
		}
		cands = tcpOnly // 本地代理只拨 TCP，UDP 节点跳过
	}
	cands = orderHomeCandidatesV51(cands, prefIP) // v51 指定>TCP优先>UDP后试
	if len(cands) > 8 {
		cands = cands[:8]
	}
	if len(cands) == 0 {
		return fmt.Errorf("%s暂时没有可拨的住宅节点，点刷新节点或换个国家", countryLabel(cc))
	}
	var lastErr error
	// v59 慢节点兜底：已连通且出口实测通过的慢节点先记最快一条，
	// 其余候选全灭后重拨它接受（慢也比全灭强），测速只排序不判死。
	var bestSlow *Node
	bestSlowMbps := 0.0
	for pass := 0; pass < 2; pass++ {
		list := cands
		if pass == 1 {
			if bestSlow == nil {
				break
			}
			list = []Node{*bestSlow}
			engineLogf("住宅候选全灭/全太慢，回退最快慢节点 %s（%.1fMbps）重拨接受", bestSlow.IP, bestSlowMbps)
			setHomeProgress(85, fmt.Sprintf("其它节点没通，回退已实测通的慢节点 %s（约 %.1fMbps）…", bestSlow.IP, bestSlowMbps))
		}
		for i, n := range list {
			if err := opErr(); err != nil {
				return err
			}
			setHomeProgress(15+70*i/len(cands),
				fmt.Sprintf("正在拨%s家宽 %s（第 %d/%d 条）…", countryLabel(cc), n.IP, i+1, len(cands)))
			engineLogf("住宅拨号 第 %d/%d 条：%s %s:%d %s（%s）", i+1, len(cands), n.Country, n.IP, n.Port, n.Proto, homeDialVia(localPort))
			ch, err := dialHomeNodeVia(eng, n, localPort)
			if err != nil {
				lastErr = err
				engineLogf("住宅拨号失败 %s：%s", n.IP, classifyHomeDialError(err))
				continue
			}
			// v51 放宽门禁：装链起泵后 trace 实测到住宅出口 IP 就算
			// 连通，DNS 只记录不挡（v50 双门禁太严把能用的全挡了）；
			// 出口测不到重试 2 次再换下一条，不再假连接也不误杀。
			eng.chain.Store(ch)
			go homeChainPump(eng, ch)
			setHomeProgress(15+70*i/len(cands), fmt.Sprintf("家宽 %s 已拨上，正在实测住宅出口…", n.IP))
			var exitIP string
			var traceErr error
			for attempt := 0; attempt <= homeTraceRetries; attempt++ {
				exitIP, traceErr = traceViaHome(eng, ch)
				if traceErr == nil && exitIP != "" {
					break
				}
				if attempt < homeTraceRetries {
					engineLogf("住宅节点 %s 出口实测第 %d 次未测到（%v），重试", n.IP, attempt+1, traceErr)
					time.Sleep(800 * time.Millisecond)
				}
			}
			if traceErr == nil {
				if dnsErr := dnsViaHome(ch, "www.google.com"); dnsErr != nil {
					engineLogf("住宅节点 %s 经家宽 DNS 解析未通（%v），DNS 只记录不挡，出口通先连上", n.IP, dnsErr)
				} else {
					engineLogf("住宅节点 %s 经家宽 DNS 解析正常", n.IP)
				}
			}
			guardian.mu.Lock()
			warpExit := guardian.warpExitIP
			guardian.mu.Unlock()
			if verdict := homeGateVerdictV51(exitIP, warpExit, traceErr); verdict != "" {
				engineLogf("住宅节点 %s %s 未过真通门禁：%s，自动换下一条", n.IP, n.Proto, verdict)
				eng.chain.Store(nil)
				ch.cancel()
				ch.raw.Close()
				lastErr = fmt.Errorf("节点 %s %s", n.IP, verdict)
				continue
			}
			engineLogf("住宅节点 %s %s 过真通门禁：出口 %s", n.IP, n.Proto, exitIP)
			// v49 小下载测速太慢先试下一条；v59 慢节点记兜底不判死，
			// 全部太慢/全灭后回退最快慢节点接受，面板提示速度慢。
			slowMbps := 0.0
			if mbps, merr := measureHomeThroughput(eng, ch); merr == nil {
				slowMbps = mbps
				engineLogf("住宅节点 %s 小下载测速 %.1fMbps（天花板 10-20Mbps）", n.IP, mbps)
				if pass == 0 && shouldSwitchSlowHome(mbps, i+1 < len(list) || (bestSlow != nil && bestSlowMbps > mbps)) {
					if bestSlow == nil || mbps > bestSlowMbps {
						cp := n
						bestSlow, bestSlowMbps = &cp, mbps
					}
					engineLogf("住宅节点 %s 太慢（%.1fMbps），记为兜底先试下一条", n.IP, mbps)
					eng.chain.Store(nil)
					ch.cancel()
					ch.raw.Close()
					lastErr = fmt.Errorf("节点 %s 测速太慢 %.1fMbps", n.IP, mbps)
					continue
				}
			} else {
				engineLogf("住宅节点 %s 测速未测到（%v），保留该节点", n.IP, merr)
			}
			if eng.homeOnly && eng.tun == nil {
				// 门禁已过才建 TUN 接管（安卓单 VPN：建 TUN 会顶掉
				// Clash 的 VPN，本地代理须在代理模式下保持运行）
				setHomeProgress(92, "家宽已真通，正在请求 VPN 权限接管…")
				tun, terr := vpnRequestFd(60*time.Second, opCancelChan())
				if terr != nil {
					eng.chain.Store(nil)
					ch.cancel()
					ch.raw.Close()
					return terr
				}
				eng.tun = tun
				engCtx, engCancel := context.WithCancel(context.Background())
				eng.cancel = engCancel
				go usquePump(engCtx, eng)
				guardian.mu.Lock()
				guardian.vpnOn = true
				guardian.vpnVerified = true
				guardian.vpnPhase = "全机接管已开启（住宅专用，经本地代理）"
				guardian.mu.Unlock()
			}
			name := fmt.Sprintf("%s家宽 %s", n.Country, n.IP)
			guardian.mu.Lock()
			guardian.homeOn = true
			guardian.country = cc
			guardian.currentHome = name
			guardian.currentIP = n.IP
			guardian.exitIP = exitIP // v50 门禁实测值直接上屏，不再「开启后显示」
			guardian.mu.Unlock()
			if slowMbps > 0 && slowMbps < homeSlowThresholdMbps {
				guardian.mu.Lock()
				guardian.homeFallbackNote = fmt.Sprintf("已连通慢节点 %s（约 %.1fMbps，速度慢但能用；刷新节点可换更快）", n.IP, slowMbps)
				guardian.mu.Unlock()
				setHomeProgress(100, fmt.Sprintf("住宅守护已连通（慢节点约 %.1fMbps，速度慢但能用）", slowMbps))
			} else {
				setHomeProgress(100, "住宅守护已连通，住宅出口已实测")
			}
			engineLogf("住宅链已接通：%s，家宽分配地址 %s，出口 %s，流量经%s→家宽出口", name, ch.localIP, exitIP, homeDialVia(localPort))
			return nil
		}
	}
	return fmt.Errorf("%s家宽 %d 条节点全拨不通（%s），点刷新节点换一批或换国家重试",
		countryLabel(cc), len(cands), classifyHomeDialError(lastErr))
}

func homeDialVia(localPort int) string {
	if localPort > 0 {
		return fmt.Sprintf("本地代理端口 %d", localPort)
	}
	return "WARP 隧道"
}

// dialHomeNodeVia 解析节点配置拨 OpenVPN：localPort>0 经本地代理
// （SOCKS5/HTTP CONNECT，只 TCP），否则经 WARP 隧道原路径。
func dialHomeNodeVia(eng *usqueEngine, n Node, localPort int) (*homeChain, error) {
	cfg, err := ovpn.ParseConfig([]byte(n.cfgOrig))
	if err != nil {
		return nil, fmt.Errorf("节点配置解析失败：%v", err)
	}
	cfg.Username, cfg.Password = "vpn", "vpn"
	cfg.MTU = usqueMTU
	cfg.Logger = log.New(engineLogWriter{}, "openvpn ", 0)
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if localPort > 0 {
			if strings.HasPrefix(network, "udp") {
				return nil, fmt.Errorf("本地代理路径只支持 TCP 家宽节点")
			}
			return dialViaLocalProxy(ctx, localPort, address)
		}
		if strings.HasPrefix(network, "udp") {
			return warpDialUDP(eng, address) // v49 UDP 优先，避 TCP 套 TCP
		}
		return warpDial(ctx, eng, address)
	}
	ctx, cancel := context.WithTimeout(currentOpContext(), 25*time.Second)
	defer cancel()
	raw, err := ovpn.NewClient(*cfg).StartRaw(ctx)
	if err != nil {
		return nil, err
	}
	var localIP net.IP
	for _, p := range raw.Addresses {
		if p.Addr().Is4() {
			localIP = net.IP(p.Addr().AsSlice())
			break
		}
	}
	if localIP == nil {
		raw.Close()
		return nil, fmt.Errorf("节点没分配 IPv4 地址")
	}
	chainCtx, chainCancel := context.WithCancel(context.Background())
	_ = chainCtx
	return &homeChain{raw: raw, localIP: localIP, acctV4: eng.acctV4, node: n, cancel: chainCancel}, nil
}

type engineLogWriter struct{}

func (engineLogWriter) Write(p []byte) (int, error) {
	engineLogf("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// homeChainPump 家宽回包 -> NAT 回账户地址 -> TUN；trace 端口分流。
func homeChainPump(eng *usqueEngine, ch *homeChain) {
	ctx := context.Background()
	for {
		pkt, err := ch.raw.Receive(ctx)
		if err != nil {
			if eng.chain.Load() == ch {
				eng.chain.Store(nil)
				guardian.mu.Lock()
				if guardian.homeOn {
					guardian.homeOn = false
					guardian.exitIP = ""
					if eng.homeOnly {
						guardian.lastError = "住宅链中断（本地代理可能已停），已断开；确认 Clash/FlClash 还开着再点开关重拨"
					} else {
						guardian.lastError = "住宅链中断，已自动回纯 WARP 出口；点开关重新拨家宽"
					}
				}
				guardian.mu.Unlock()
				engineLogf("住宅链中断：%v", err)
				if eng.homeOnly {
					stopUsqueEngine()
				}
			}
			return
		}
		if len(pkt) == 0 {
			continue
		}
		// 出口实测/DNS 门禁分流（v50 UDP 也分流，DNS 验证回包）
		if proto, dstPort, _, ok := packetProtoPorts(pkt); ok && (proto == 6 || proto == 17) {
			ch.traceMu.Lock()
			ep, tp := ch.traceEP, ch.tracePort
			ch.traceMu.Unlock()
			if ep != nil && dstPort == tp {
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte{}, pkt...))})
				ep.InjectInbound(header.IPv4ProtocolNumber, pb)
				pb.DecRef()
				continue
			}
		}
		out := append([]byte{}, pkt...)
		clampTCPMSSValue(out, homeMSSClamp) // v48 回程 SYN-ACK MSS 钳 1000，网页大包不被丢
		if rewriteIPv4Addr(out, false, ch.acctV4) {
			ch.downPkts.Add(1)
			ch.downBytes.Add(int64(len(out)))
			eng.down.Add(int64(len(out)))
			eng.tun.Write(out)
		}
	}
}

// stopAndroidHome 拆住宅链回纯 WARP（不断连接①），任意状态幂等。
func stopAndroidHome() {
	usqueMu.Lock()
	eng := usqueActive
	usqueMu.Unlock()
	if eng == nil {
		return
	}
	if ch := eng.chain.Swap(nil); ch != nil {
		ch.cancel()
		ch.raw.Close()
		if eng.homeOnly {
			engineLogf("住宅链已断开（住宅专用模式，拆 TUN）")
			stopUsqueEngine()
		} else {
			engineLogf("住宅链已断开，回纯 WARP 出口（连接①不断）")
		}
	} else if eng.homeOnly {
		stopUsqueEngine()
	}
}

// measureHomeExitIP 经家宽隧道 trace 实测住宅出口 IP。
func measureHomeExitIP(eng *usqueEngine, ch *homeChain) {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		ip, err := traceViaHome(eng, ch)
		if err != nil || ip == "" {
			engineLogf("住宅出口 IP 实测第 %d 次未测到：%v", attempt+1, err)
			continue
		}
		guardian.mu.Lock()
		if guardian.homeOn && eng.chain.Load() == ch {
			guardian.exitIP = ip
		}
		guardian.mu.Unlock()
		engineLogf("住宅出口 IP 实测：%s（经家宽隧道 trace）", ip)
		return
	}
}

func traceViaHome(eng *usqueEngine, ch *homeChain) (string, error) {
	ep := channel.New(tunnelStackQueue, usqueMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer st.Close()
	if err := st.CreateNIC(1, ep); err != nil {
		return "", fmt.Errorf("netstack 建 NIC 失败：%v", err)
	}
	addr := tcpip.AddrFromSlice(ch.localIP.To4())
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		return "", fmt.Errorf("netstack 加地址失败：%v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	const tracePort = 53199
	ch.traceMu.Lock()
	ch.traceEP, ch.tracePort = ep, tracePort
	ch.traceMu.Unlock()
	defer func() {
		ch.traceMu.Lock()
		ch.traceEP = nil
		ch.traceMu.Unlock()
		ep.Close()
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			pb := ep.ReadContext(ctx)
			if pb == nil {
				return
			}
			buf := pb.ToBuffer()
			pkt := buf.Flatten()
			pb.DecRef()
			if len(pkt) > 0 {
				ch.raw.Inject(ctx, pkt)
			}
		}
	}()
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	conn, err := gonet.DialTCPWithBind(dialCtx, st,
		tcpip.FullAddress{NIC: 1, Addr: addr, Port: tracePort},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 443},
		header.IPv4ProtocolNumber)
	if err != nil {
		return "", fmt.Errorf("家宽隧道内拨 1.1.1.1:443 失败：%v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "1.1.1.1", MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		return "", fmt.Errorf("trace TLS 握手失败：%v", err)
	}
	fmt.Fprintf(tlsConn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(io.LimitReader(tlsConn, 8192))
	body := string(b)
	if i := strings.Index(body, "\r\n\r\n"); i >= 0 {
		body = body[i+4:]
	}
	ip, _ := parseTrace(body)
	if ip == "" {
		return "", fmt.Errorf("trace 响应无 ip 字段")
	}
	return ip, nil
}

// dnsViaHome v50 门禁：经家宽隧道向 1.1.1.1 查 A 记录，验证
// 住宅模式 DNS 真通（搜索打不开的常见死点）。回包由泵按端口分流。
func dnsViaHome(ch *homeChain, qname string) error {
	st, ep, addr, cleanup, err := tunnelStack(ch.localIP)
	if err != nil {
		return err
	}
	defer cleanup()
	const localPort = 53197
	ch.traceMu.Lock()
	ch.traceEP, ch.tracePort = ep, localPort
	ch.traceMu.Unlock()
	defer func() {
		ch.traceMu.Lock()
		ch.traceEP = nil
		ch.traceMu.Unlock()
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stackOutbound(ctx, ep, func(pkt []byte) { ch.raw.Inject(ctx, pkt) })
	conn, err := gonet.DialUDP(st,
		&tcpip.FullAddress{NIC: 1, Addr: addr, Port: localPort},
		&tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 53},
		header.IPv4ProtocolNumber)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(buildDNSQuery(0x5001, qname)); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if len(parseDNSAnswersA(buf[:n])) == 0 {
		return fmt.Errorf("DNS 响应无 A 记录")
	}
	return nil
}

// androidEndpointFullTest v47 端点全测：全部端点 H3/H2 并行真握手，
// 增量发布每条延迟/失败原因，进度 x/N，最快推荐，当前连接不断。
func androidEndpointFullTest() {
	setEpRefresh(5, "正在拉取端点订阅列表…")
	eps := filterEndpointsByPref(fetchMasqueEndpointsForce(), loadEndpointSetting().ipPref()) // v57 按模式显示
	if len(eps) == 0 {
		note := "端点列表为空（官方端点已禁用），检查网络后刷新再试"
		guardian.mu.Lock()
		guardian.epRefreshNote, guardian.epRefreshPhase = note, note
		guardian.mu.Unlock()
		return
	}
	cands := usqueCandidates(expandEndpointAltPorts(eps)) // v49 扩 4443/8443/8095
	guardian.mu.Lock()
	current := guardian.warpFront
	guardian.mu.Unlock()
	acct := currentMasqueAccount()
	if acct == nil {
		publishEndpointRank(cands, nil, current)
		note := fmt.Sprintf("端点列表已刷新（共 %d 条），未注册账户无法真测；注册后刷新即全测", len(cands))
		guardian.mu.Lock()
		guardian.epRefreshNote, guardian.epRefreshPhase = note, note
		guardian.mu.Unlock()
		return
	}
	tlsConfig, err := usqueTLSConfig(acct)
	if err != nil {
		publishEndpointRank(cands, nil, current)
		note := "端点真测失败：" + err.Error()
		guardian.mu.Lock()
		guardian.epRefreshNote, guardian.epRefreshPhase = note, note
		guardian.mu.Unlock()
		return
	}
	type job struct {
		ep   masqueEndpoint
		h2   bool
		name string
	}
	var jobs []job
	for _, ep := range cands {
		jobs = append(jobs, job{ep, false, ep.Label + "·H3 " + ep.addr()})
		if !isAltEndpointPort(ep.Port) { // v49 扩端口只测 H3
			jobs = append(jobs, job{ep, true, ep.Label + "·H2 " + ep.addr()})
		}
	}
	results := map[string]delayRes{}
	var mu sync.Mutex
	done := 0
	publish := func() {
		mu.Lock()
		snap := make(map[string]delayRes, len(results))
		for k, v := range results {
			snap[k] = v
		}
		d := done
		mu.Unlock()
		publishEndpointRank(cands, snap, currentEndpointForPref(current, loadEndpointSetting().ipPref()))
		setEpRefresh(5+90*d/len(jobs), fmt.Sprintf("正在真测全部端点 第 %d/%d 条（当前连接不断）…", d, len(jobs)))
	}
	publish()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			delay, err := handshakeEndpoint(tlsConfig, j.ep, j.h2)
			mu.Lock()
			if err != nil {
				results[j.name] = delayRes{name: j.name, err: err, elapsed: time.Since(start)}
			} else {
				results[j.name] = delayRes{name: j.name, delay: delay}
			}
			done++
			mu.Unlock()
			publish()
		}(j)
	}
	wg.Wait()
	ok, bestName, bestDelay := 0, "", 0
	for name, r := range results {
		if r.err == nil {
			ok++
			if bestName == "" || r.delay < bestDelay {
				bestName, bestDelay = name, r.delay
			}
		}
	}
	// v49 真下载选优：握手最快 3 条测吞吐 Mbps，按吞吐选最快
	tpNote := ""
	usqueMu.Lock()
	eng := usqueActive
	usqueMu.Unlock()
	if eng != nil && ok > 0 {
		if dstIP, rerr := resolveSpeedIP(eng); rerr == nil {
			epByName := map[string]masqueEndpoint{}
			for _, ep := range cands {
				epByName[ep.Label+"·H3 "+ep.addr()] = ep
			}
			var tps []endpointThroughput
			for _, name := range topHandshakeEndpoints(results, 3) {
				setEpRefresh(96, fmt.Sprintf("正在真下载测吞吐 %s…", name))
				mbps, merr := measureEndpointThroughput(tlsConfig, epByName[name], eng.acctV4, dstIP)
				if merr != nil {
					engineLogf("端点 %s 真下载测速失败：%v", name, merr)
					continue
				}
				tps = append(tps, endpointThroughput{Name: name, Mbps: mbps})
			}
			picked, pickedMbps := pickByThroughput(tps)
			if picked != "" {
				bestName, bestDelay = picked, results[picked].delay
			}
			tpNote = throughputSummary(tps, picked, pickedMbps)
			engineLogf("%s", tpNote)
		} else {
			engineLogf("真下载测速跳过：测速站解析失败 %v，按延迟选优", rerr)
		}
	}
	// v48 测速完自动切换最快，不用手动断开再选
	guardian.mu.Lock()
	warpOn, homeOn, homeCC := guardian.warpOn, guardian.homeOn, guardian.country
	curDelay := guardian.warpDelay
	if r, exists := results[current]; exists && r.err == nil {
		curDelay = r.delay
	}
	if bestName != "" {
		guardian.manualEndpoint = bestName // 自动选最快，下次连接优先
	}
	guardian.mu.Unlock()
	note := endpointAutoSummary(len(jobs), ok, bestName, bestDelay, current, curDelay, warpOn)
	if tpNote != "" {
		note += "；" + tpNote
	}
	engineLogf("%s", note)
	guardian.mu.Lock()
	guardian.epRefreshNote, guardian.epRefreshPhase = note, note
	guardian.lastRetest = time.Now()
	guardian.mu.Unlock()
	if warpOn && shouldAutoSwitchEndpoint(bestName, current, bestDelay, curDelay) {
		go autoSwitchEndpoint(bestName, homeOn, homeCC)
	}
}

// autoSwitchEndpoint v48 已连接时自动重连切换到最快端点，住宅
// 原本开着的切换后自动恢复。断开/退出仍可随时打断（forceStopAll）。
func autoSwitchEndpoint(bestName string, homeOn bool, homeCC string) {
	engineLogf("自动切换端点：重连到最快端点 %s…", bestName)
	if homeOn {
		homeStop()
	}
	warpStop()
	time.Sleep(600 * time.Millisecond)
	if err := warpStart(); err != nil {
		engineLogf("自动切换端点失败：%v，点开关手动重连", err)
		return
	}
	engineLogf("自动切换端点完成：已连最快端点 %s", bestName)
	syncEndpointRankCurrent(bestName) // v57 当前标记同步
	if homeOn && homeCC != "" {
		if err := homeStart(homeCC, false); err != nil {
			engineLogf("自动切换后住宅恢复失败：%v，点住宅开关重拨", err)
		}
	}
}

// handshakeEndpoint 单条端点真握手测延迟，测完即关，不断当前连接。
func handshakeEndpoint(tlsConfig *tls.Config, ep masqueEndpoint, h2 bool) (int, error) {
	ip := net.ParseIP(ep.Host)
	if ip == nil {
		return 0, fmt.Errorf("端点地址不合法")
	}
	var endpoint net.Addr
	if h2 {
		endpoint = &net.TCPAddr{IP: ip, Port: ep.Port}
	} else {
		endpoint = &net.UDPAddr{IP: ip, Port: ep.Port}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	start := time.Now()
	if h2 {
		// v61.8.4：全测 H2 同连接路径，plain CONNECT + 解除钉扎
		// （标准库 CONNECT 形态会被服务端回 400，全测会误报全灭）。
		c := tlsConfig.Clone()
		c.VerifyPeerCertificate = nil
		c.InsecureSkipVerify = true
		cleanup, ipConn, statusCode, err := dialWarpH2Plain(ctx, c, endpoint)
		if err != nil {
			return 0, err
		}
		defer cleanup()
		defer ipConn.Close()
		if statusCode != 200 {
			return 0, fmt.Errorf("隧道握手被拒：%d", statusCode)
		}
		return int(time.Since(start).Milliseconds()), nil
	}
	cleanup, ipConn, rsp, err := api.ConnectTunnel(ctx, tlsConfig,
		usqueQUICConfig(),
		usqueConnectURI, endpoint, false)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	defer ipConn.Close()
	if rsp == nil || rsp.StatusCode != 200 {
		status := "无响应"
		if rsp != nil {
			status = rsp.Status
		}
		return 0, fmt.Errorf("隧道握手被拒：%s", status)
	}
	return int(time.Since(start).Milliseconds()), nil
}
