//go:build android

package main

// v44 安卓连接层重做（方案 A）：Go usque 核心进进程，TUN fd 直交引擎。
//
// 背景：安卓 Mihomo 外部进程路线 v30-v43 始终连不上（SELinux 执行、
// 内核就绪、混合端口探活、fd 继承重启每一环都卡）。usque-app 手机版
// 是引擎进进程、VpnService TUN 直连引擎、无外部内核；usque-android-app
// 同样是 TUN fd 直交 usque Go 核心。本文件照此架构：
//   - MASQUE 连接用 Diniboy1123/usque 的 api 包（MIT 许可，署名见
//     THIRD_PARTY_NOTICES.md），ConnectTunnel 建 CONNECT-IP 隧道；
//   - 先连 MASQUE 成功再请求 VPN 权限建 TUN，避免黑洞窗口；
//   - TUN 地址用账户分配的 IPv4/IPv6（服务端按分配地址收包，假地址
//     会被丢弃），Java 壳从状态接口 warpV4/warpV6 取；DNS 1.1.1.1
//     走隧道解析；
//   - 自家 App 被 VpnService 排除在 VPN 之外，引擎出站走物理网络，
//     天然防环路（等效 protect()）；
//   - 无 Mihomo 外部进程、无混合端口、无探活阻塞：隧道握手成功 +
//     TUN 泵启动即已连接，以 Chrome 真流量为最终验收。
// 一期只做纯 WARP 全局接管；住宅链式（连接②）安卓二期再叠加，
// 面板拨②会明确提示。电脑版不动（Windows Mihomo 已验证）。

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/api"
)

const (
	usqueConnectSNI = defaultWarpSNI
	usqueConnectURI = "https://cloudflareaccess.com"
	usqueMTU        = 1280
)

// usqueEngine 一期安卓引擎状态：隧道 + TUN 泵，断开/退出随时可停。
type usqueEngine struct {
	cancel   context.CancelFunc
	cleanup  func()
	ipConn   warpIPConn // v61.8.4 H3=connectip.Conn，H2=自写 plain CONNECT
	tun      *os.File
	done     chan struct{}
	up       atomic.Int64              // TUN -> 隧道字节
	down     atomic.Int64              // 隧道 -> TUN 字节
	dropped  atomic.Int64              // 丢弃的 QUIC(UDP443) 包数
	tcpPkts  atomic.Int64              // v46 流量分类：TCP 包数
	udpPkts  atomic.Int64              // v46 流量分类：UDP（非 QUIC/DNS）包数
	dnsPkts  atomic.Int64              // v46 流量分类：DNS 包数
	chain    atomic.Pointer[homeChain] // v47 住宅链：非空时 TUN 流量走家宽
	acctV4   net.IP                    // v47 账户 IPv4（NAT 改写基准）
	homeOnly bool                      // v61.8.17 无 WARP 住宅专用引擎：流量只走家宽链，ipConn 为空
}

var (
	usqueMu     sync.Mutex
	usqueActive *usqueEngine
)

func usqueEngineActive() bool {
	usqueMu.Lock()
	defer usqueMu.Unlock()
	return usqueActive != nil
}

// stopUsqueEngine 断开/退出：取消泵、关隧道、关 TUN fd、清 vpnWant
// 让 Java 壳拆 VPN。任意状态可调，幂等，不等连接流程收尾。
func stopUsqueEngine() {
	usqueMu.Lock()
	e := usqueActive
	usqueActive = nil
	usqueMu.Unlock()
	// v61.8.9 引擎还没就绪时断开也要清 vpnWant，否则 Java 轮询
	// 以为还要 VPN，面板未连接但 VPN 图标/TUN 残留。
	guardian.mu.Lock()
	guardian.vpnWant = false
	guardian.vpnOn = false
	guardian.vpnVerified = false
	guardian.vpnPhase = ""
	guardian.mu.Unlock()
	if e == nil {
		return
	}
	engineLogf("断开：停 usque 引擎、拆 VPN（累计上行 %d 字节 / 下行 %d 字节，丢弃 QUIC 包 %d）",
		e.up.Load(), e.down.Load(), e.dropped.Load())
	e.cancel()
	if e.ipConn != nil {
		e.ipConn.Close()
	}
	if e.cleanup != nil {
		e.cleanup()
	}
	if e.tun != nil {
		e.tun.Close()
	}
	guardian.mu.Lock()
	guardian.vpnWant = false
	guardian.vpnOn = false
	guardian.vpnVerified = false
	guardian.vpnPhase = ""
	guardian.mu.Unlock()
}

func usqueDiag(format string, args ...any) {
	engineLogf(format, args...) // v45 日志页同步有内容，不再空白
	guardian.mu.Lock()
	guardian.probeDiag = append(guardian.probeDiag, "v45usque "+fmt.Sprintf(format, args...))
	if len(guardian.probeDiag) > 60 {
		guardian.probeDiag = guardian.probeDiag[len(guardian.probeDiag)-60:]
	}
	guardian.mu.Unlock()
}

// usqueCandidates 端点候选顺序：上次成功/手动优先，其余按模式排
// （orderEndpointsForPref：自动/IPv4 模式 IPv4 在前、IPv6 最后，
// v42 真机 IPv6·H3 数据面挂起；IPv6 模式 IPv6 优先但 IPv4 兜底
// 保证进 12 次尝试内，v61.5）。官方段已过滤。
func usqueCandidates(eps []masqueEndpoint) []masqueEndpoint {
	lg := loadLastGood()
	guardian.mu.Lock()
	manual := guardian.manualEndpoint
	guardian.mu.Unlock()
	var first, rest []masqueEndpoint
	for _, ep := range eps {
		if endpointAddr(manual) == ep.addr() || endpointAddr(lg.Name) == ep.addr() {
			first = append(first, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	return append(first, orderEndpointsForPref(rest, loadEndpointSetting().ipPref())...)
}

type usqueAttempt struct {
	ep       masqueEndpoint
	h2       bool
	name     string
	sni      string // v61.3 SNI 轮换
	fragment bool   // v61.3 H2 分片握手
	timeout  time.Duration
}

// usqueAttempts v61.8.4 尝试计划（planWarpAttempts）：先多台
// 主机 H3，再 H2 plain，再换名/分片；单条超时 H3 4 秒/H2 5 秒，
// 不再 6 台主机烧完 90 秒预算。
func usqueAttempts(eps []masqueEndpoint) []usqueAttempt {
	var out []usqueAttempt
	// 上次成功官方段优先；用户手动选了端点时手动优先，不插队
	guardian.mu.Lock()
	manual := guardian.manualEndpoint
	guardian.mu.Unlock()
	lastGood := ""
	if manual == "" {
		lastGood = loadLastGood().Name
	}
	for _, sp := range planWarpAttempts(eps, availableSNIs(), loadEndpointSetting().ipPref(), lastGood) {
		proto := "H3"
		if sp.H2 {
			proto = "H2"
		}
		name := sp.EP.Label + "·" + proto + " " + sp.EP.addr()
		if sp.SNI != defaultWarpSNI {
			name += " SNI=" + sp.SNI
		}
		if sp.Fragment {
			name += " 分片握手"
		}
		out = append(out, usqueAttempt{ep: sp.EP, h2: sp.H2, name: name, sni: sp.SNI, fragment: sp.Fragment, timeout: sp.Timeout})
	}
	return out
}

func usqueSelfSignedCert(priv *ecdsa.PrivateKey) ([][]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "HomeGuardian"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return [][]byte{der}, nil
}

// usqueTLSConfig 账户密钥 -> MASQUE TLS 配置（连接①与端点全测共用）。
func usqueTLSConfig(acct *masqueAccount) (*tls.Config, error) {
	privRaw, err := base64.StdEncoding.DecodeString(acct.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("账户私钥损坏，请重新注册或导入备份")
	}
	priv, err := x509.ParseECPrivateKey(privRaw)
	if err != nil {
		return nil, fmt.Errorf("账户私钥损坏，请重新注册或导入备份")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(acct.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("账户公钥损坏，请重新注册或导入备份")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("账户公钥损坏，请重新注册或导入备份")
	}
	peerPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("账户公钥不是 ECDSA，请重新注册或导入备份")
	}
	cert, err := usqueSelfSignedCert(priv)
	if err != nil {
		return nil, err
	}
	return api.PrepareTlsConfig(priv, peerPub, cert, usqueConnectSNI, false)
}

func usqueTLSConfigSNI(acct *masqueAccount, sni string) (*tls.Config, error) {
	cfg, err := usqueTLSConfig(acct)
	if err != nil {
		return nil, err
	}
	cfg.ServerName = sni
	return cfg, nil
}

// hasIPv6Route 探本机有没有 IPv6 路由：UDP 拨号只做路由查找
// 不发包，无路由时立刻报 network is unreachable。
func hasIPv6Route() bool {
	c, err := net.DialTimeout("udp6", "[2606:4700:4700::1111]:53", 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// androidWarpStart v44 安卓连接①：usque 引擎直连，不走 Mihomo。
// opMu 已由 warpStart 持有；断开走 forceStopAll 不等 opMu。
func androidWarpStart() error {
	acct := currentMasqueAccount()
	if acct == nil {
		return fmt.Errorf("未注册：请先注册或导入 WARP 账户")
	}
	tlsConfig, err := usqueTLSConfig(acct)
	if err != nil {
		return err
	}
	engineLogf("连接①开始：usque 引擎（MASQUE 进进程，纯 WARP 全机接管）")
	setWarpProgress(15, "正在拉取端点池（usque 引擎）…")
	eps := expandEndpointAltPorts(filterOfficialEndpoints(fetchMasqueEndpoints())) // v49 扩端口
	// v61.8.11（#12）：无 IPv6 路由时剔除全部 IPv6 端点，候选
	// 不再浪费在瞬间 unreachable 的 IPv6 上，全给 IPv4 轮试。
	if !hasIPv6Route() {
		if dropped := dropIPv6Endpoints(eps); len(dropped) < len(eps) {
			usqueDiag("本机无 IPv6 路由，跳过 %d 条 IPv6 端点，候选全试 IPv4", len(eps)-len(dropped))
			eps = dropped
		}
	}
	if len(eps) == 0 {
		return fmt.Errorf("端点池里没有可用端点（官方端点已禁用），检查网络后刷新端点再试")
	}
	cands := usqueCandidates(eps)
	attempts := usqueAttempts(cands)
	usqueDiag("端点池 %d 条，候选握手 %d 次", len(eps), len(attempts))
	// v45 端点列表整表可见可选（来源/协议/延迟/推荐/当前）
	results := map[string]delayRes{}
	publishEndpointRank(cands, results, "")

	opCtx := currentOpContext()
	var lastErr error
	for i, at := range attempts {
		if err := opErr(); err != nil {
			return err
		}
		proto := "H3"
		if at.h2 {
			proto = "H2"
		}
		setWarpProgress(25+50*i/len(attempts), fmt.Sprintf("正在连接端点 %s（%d/%d）…", at.name, i+1, len(attempts)))
		ip := net.ParseIP(at.ep.Host)
		if ip == nil {
			continue
		}
		var endpoint net.Addr
		if at.h2 {
			endpoint = &net.TCPAddr{IP: ip, Port: at.ep.Port}
		} else {
			endpoint = &net.UDPAddr{IP: ip, Port: at.ep.Port}
		}
		attemptTLS := tlsConfig
		if at.sni != "" && at.sni != defaultWarpSNI {
			if c, e := usqueTLSConfigSNI(acct, at.sni); e == nil {
				attemptTLS = c
			}
		}
		// v61.8.3（2026-12-17 真机 BUG 报告）：公钥钉扎只对默认名 H3 成立。
		// 换 SNI 时服务端出示该站点的证书、H2(TCP) 时出示边缘证书，公钥都
		// 不是账户里钉的 MASQUE 公钥，钉扎校验必然失败（报告里 H2/换名/
		// 分片全是 x509 public key mismatch，SNI 轮换等于白做）。兜底尝试
		// （H2/换名/分片）解除钉扎才有机会；主力默认名 H3 保持钉扎不变。
		if at.h2 || (at.sni != "" && at.sni != defaultWarpSNI) {
			c := attemptTLS.Clone()
			c.VerifyPeerCertificate = nil
			c.InsecureSkipVerify = true
			attemptTLS = c
		}
		var fragClose func()
		if at.fragment && at.h2 {
			if proxyAddr, closeFn, e := startFragmentProxy(at.ep); e == nil {
				endpoint = proxyAddr
				fragClose = closeFn
			}
		}
		timeout := at.timeout
		if timeout <= 0 {
			timeout = 8 * time.Second
		}
		ctx, cancel := context.WithTimeout(opCtx, timeout)
		start := time.Now()
		var cleanup func()
		var ipConn warpIPConn
		var statusCode int
		var err error
		if at.h2 {
			// v61.8.4：usque 库 H2 标准库 CONNECT 带 :scheme/:path
			// 被服务端回 400，改自写 plain CONNECT 帧。
			cleanup, ipConn, statusCode, err = dialWarpH2Plain(ctx, attemptTLS, endpoint)
		} else {
			var rsp *http.Response
			var cip *connectip.Conn
			cleanup, cip, rsp, err = api.ConnectTunnel(ctx, attemptTLS,
				usqueQUICConfig(), // v49 BBR + 大窗口
				usqueConnectURI, endpoint, false)
			if cip != nil {
				ipConn = cip
			}
			if rsp != nil {
				statusCode = rsp.StatusCode
			}
		}
		cancel()
		if err != nil {
			if fragClose != nil {
				fragClose()
			}
			lastErr = err
			results[at.name] = delayRes{name: at.name, err: err}
			publishEndpointRank(cands, results, "")
			usqueDiag("握手失败 端点=%s 协议=%s 耗时=%dms 错误=%v", at.name, proto, time.Since(start).Milliseconds(), err)
			continue
		}
		if statusCode != 200 {
			status := "无响应"
			if statusCode != 0 {
				status = fmt.Sprintf("%d", statusCode)
			}
			lastErr = fmt.Errorf("隧道握手被拒：%s", status)
			results[at.name] = delayRes{name: at.name, err: lastErr}
			publishEndpointRank(cands, results, "")
			usqueDiag("握手被拒 端点=%s 协议=%s 状态=%s", at.name, proto, status)
			ipConn.Close()
			cleanup()
			if fragClose != nil {
				fragClose()
			}
			continue
		}
		// v61.3 换名才通 = 默认名被认出，冷却 6 小时
		if at.sni != "" && at.sni != defaultWarpSNI {
			markSNICut(defaultWarpSNI)
		}
		setCurrentSNI(at.sni)
		delay := int(time.Since(start).Milliseconds())
		results[at.name] = delayRes{name: at.name, delay: delay}
		publishEndpointRank(cands, results, at.name)
		usqueDiag("握手成功 端点=%s 协议=%s 耗时=%dms", at.name, proto, delay)

		// 隧道已通，再请求 VPN 权限建 TUN，流量不黑洞。
		setWarpProgress(85, "隧道已通，正在请求 VPN 权限接管…")
		tun, err := vpnRequestFd(60*time.Second, opCancelChan())
		if err != nil {
			ipConn.Close()
			cleanup()
			return err
		}
		if err := opErr(); err != nil {
			// v61.8.9 等 fd 期间点了断开：不许复活连接留 VPN 残留
			tun.Close()
			ipConn.Close()
			cleanup()
			stopUsqueEngine()
			return err
		}
		engCtx, engCancel := context.WithCancel(context.Background())
		engCleanup := cleanup
		if fragClose != nil {
			orig := cleanup
			engCleanup = func() { orig(); fragClose() }
		}
		eng := &usqueEngine{cancel: engCancel, cleanup: engCleanup, ipConn: ipConn, tun: tun, done: make(chan struct{}), acctV4: net.ParseIP(stripAddrPrefix(acct.V4))}
		usqueMu.Lock()
		usqueActive = eng
		usqueMu.Unlock()
		go usquePump(engCtx, eng)

		guardian.mu.Lock()
		guardian.warpOn = true
		guardian.warpFront = at.name
		guardian.syncWarpDelayLocked(delay)
		guardian.warpProto = proto
		guardian.vpnOn = true
		guardian.vpnVerified = true
		guardian.vpnPhase = "全机接管已开启（usque 引擎，纯 WARP）"
		guardian.mu.Unlock()
		saveLastGood(at.name, delay)
		setWarpProgress(100, "WARP 已连通（usque 引擎）")
		usqueDiag("接管完成 端点=%s 协议=%s（TUN 只走 IPv4，DNS 1.1.1.1 经隧道，QUIC 回退 TCP）", at.name, proto)
		go measureExitIPViaTunnel(eng, acct.V4, at.name) // v45 出口实测
		go dnsPrefetchLoop(engCtx, eng)                  // v49 DNS 预取
		return nil
	}
	if err := opErr(); err != nil {
		return err
	}
	return fmt.Errorf("WARP 端点全部连不上（usque 引擎握手失败，网络不受影响）：%v。点 BUG 抓取发报告", lastErr)
}

// usquePump TUN <-> CONNECT-IP 双向泵。任一方向出错即拆引擎并清状态，
// 面板回未连接，用户可重连；断开/退出由 stopUsqueEngine 主动拆除。
func usquePump(ctx context.Context, eng *usqueEngine) {
	defer close(eng.done)
	errCh := make(chan error, 2)
	go func() { // TUN -> 隧道
		buf := make([]byte, usqueMTU+1)
		for {
			n, err := eng.tun.Read(buf[1:])
			if err != nil {
				errCh <- err
				return
			}
			if ctx.Err() != nil {
				return
			}
			pkt := buf[1 : 1+n]
			switch packetClass(pkt) { // v46 分类计数，日志定位信息发不出
			case "tcp":
				eng.tcpPkts.Add(1)
			case "udp":
				eng.udpPkts.Add(1)
			case "dns":
				eng.dnsPkts.Add(1)
			}
			if shouldDropQUIC(pkt) {
				// v45 隧道内套 QUIC 大包黑洞（Chrome 卡 CF 验证），
				// 丢 UDP443 逼浏览器回退 TCP/TLS
				eng.dropped.Add(1)
				continue
			}
			if reply := dnsCacheLookup(pkt); reply != nil {
				// v49 DNS 缓存命中本地回包，不进隧道省一个 RTT
				eng.tun.Write(reply)
				continue
			}
			eng.up.Add(int64(n))
			if ch := eng.chain.Load(); ch != nil {
				// v47 住宅链：源地址 NAT 成家宽分配地址后进 OpenVPN 隧道
				// v48 双层隧道 MSS 钳 1000，大包不超路径 MTU
				out := append([]byte{}, pkt...)
				clampTCPMSSValue(out, homeMSSClamp)
				if rewriteIPv4Addr(out, true, ch.localIP) {
					ch.upPkts.Add(1)
					ch.upBytes.Add(int64(len(out)))
					_ = ch.raw.Inject(ctx, out)
				}
				continue
			}
			if eng.ipConn == nil {
				continue // v61.8.17 住宅专用模式无 WARP 出口，未装链流量丢弃不黑洞外泄
			}
			clampTCPMSS(pkt) // v45 MSS 钳 1160 防大包 MTU 黑洞
			icmp, err := eng.ipConn.WritePacketBuffer(buf, 1, n)
			if err != nil {
				errCh <- err
				return
			}
			if len(icmp) > 0 {
				eng.tun.Write(icmp)
			}
		}
	}()
	if eng.ipConn != nil {
		go func() { // 隧道 -> TUN（探活端口包分流 netstack）
			for {
				pkt, err := eng.ipConn.ReadPacketZeroCopy()
				if err != nil {
					errCh <- err
					return
				}
				if probeInject(pkt) {
					continue
				}
				dnsCacheStore(pkt) // v49 DNS 响应存缓存
				clampTCPMSS(pkt)   // v48 回程 SYN-ACK MSS 也钳，服务器大段不超隧道 MTU
				eng.down.Add(int64(len(pkt)))
				if _, err := eng.tun.Write(pkt); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	go func() { // 流量日志：每 30 秒一行，日志页看得到真流量在走
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				engineLogf("流量：上行 %d 字节 / 下行 %d 字节（TCP %d 包 / UDP %d 包 / DNS %d 包，丢弃 QUIC 包 %d）",
					eng.up.Load(), eng.down.Load(), eng.tcpPkts.Load(), eng.udpPkts.Load(), eng.dnsPkts.Load(), eng.dropped.Load())
				if ch := eng.chain.Load(); ch != nil {
					engineLogf("住宅流量：上行 %d 包 %d 字节 / 回包 %d 包 %d 字节（回包为零=家宽没回流量）",
						ch.upPkts.Load(), ch.upBytes.Load(), ch.downPkts.Load(), ch.downBytes.Load())
				}
			}
		}
	}()
	select {
	case <-ctx.Done():
		return
	case err := <-errCh:
		if ctx.Err() != nil {
			return
		}
		usqueDiag("隧道中断：%v", err)
		guardian.mu.Lock()
		guardian.warpOn = false
		guardian.warpError = "隧道中断已自动断开，点开关重新连接"
		guardian.mu.Unlock()
		stopUsqueEngine()
	}
}

// startFragmentProxy v61.3 H2 分片握手：本地 TCP 中转，把首个
// ClientHello 切成小段分开发出，中间设备拼不出完整握手特征。
// 只借思路自己实现。返回代理地址与关闭函数。
func startFragmentProxy(ep masqueEndpoint) (net.Addr, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// v61.8.5：拨号/首读期限必须小于尝试超时（6 秒），
				// 旧版拨号 8 秒+首读无期限，分片尝试只剩 context
				// deadline exceeded，看不出死在哪一步。
				up, err := net.DialTimeout("tcp", ep.addr(), 4*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { io.Copy(c, up) }()
				// 首包按 TLS 记录长度读全（ClientHello 可能被拆成
				// 多次 Read，只切第一块会把剩余整段直发，等于没分片）
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				head5 := make([]byte, 5)
				if _, err := io.ReadFull(c, head5); err != nil {
					return
				}
				recLen := int(head5[3])<<8 | int(head5[4])
				if recLen <= 0 || recLen > 16384 {
					return
				}
				rest := make([]byte, recLen)
				if _, err := io.ReadFull(c, rest); err != nil {
					return
				}
				c.SetReadDeadline(time.Time{})
				buf := append(head5, rest...)
				n := len(buf)
				// 首包切碎：前 64 字节逐段 8 字节 + 小间隔，其余整发
				head := buf[:n]
				cut := 64
				if len(head) < cut {
					cut = len(head)
				}
				for i := 0; i < cut; i += 8 {
					end := i + 8
					if end > cut {
						end = cut
					}
					if _, err := up.Write(head[i:end]); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
				if len(head) > cut {
					if _, err := up.Write(head[cut:]); err != nil {
						return
					}
				}
				io.Copy(up, c)
			}(c)
		}
	}()
	_ = done
	return ln.Addr(), func() { ln.Close() }, nil
}
