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
	"os"
	"strings"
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
	cancel  context.CancelFunc
	cleanup func()
	ipConn  *connectip.Conn
	tun     *os.File
	done    chan struct{}
	up      atomic.Int64              // TUN -> 隧道字节
	down    atomic.Int64              // 隧道 -> TUN 字节
	dropped atomic.Int64              // 丢弃的 QUIC(UDP443) 包数
	tcpPkts atomic.Int64              // v46 流量分类：TCP 包数
	udpPkts atomic.Int64              // v46 流量分类：UDP（非 QUIC/DNS）包数
	dnsPkts atomic.Int64              // v46 流量分类：DNS 包数
	chain   atomic.Pointer[homeChain] // v47 住宅链：非空时 TUN 流量走家宽
	acctV4  net.IP                    // v47 账户 IPv4（NAT 改写基准）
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

// usqueCandidates 端点候选顺序：上次成功/手动优先，其后投稿中继与
// IPv4 优选，IPv6 最后（v42 真机 IPv6·H3 数据面挂起）。官方段已过滤。
func usqueCandidates(eps []masqueEndpoint) []masqueEndpoint {
	lg := loadLastGood()
	guardian.mu.Lock()
	manual := guardian.manualEndpoint
	guardian.mu.Unlock()
	var first, v4, v6 []masqueEndpoint
	for _, ep := range eps {
		name := ep.Label + "·H3 " + ep.addr()
		if endpointAddr(manual) == ep.addr() || endpointAddr(lg.Name) == ep.addr() {
			_ = name
			first = append(first, ep)
		} else if strings.Contains(ep.Host, ":") {
			v6 = append(v6, ep)
		} else {
			v4 = append(v4, ep)
		}
	}
	return append(append(first, v4...), v6...)
}

type usqueAttempt struct {
	ep       masqueEndpoint
	h2       bool
	name     string
	sni      string // v61.3 SNI 轮换
	fragment bool   // v61.3 H2 分片握手
}

// usqueAttempts 每条端点 H3 紧跟自己的 H2 真交错（v59 修截断丢 H2）：
// UDP 被丢时 H2 第二次尝试就有机会。最多 12 次握手，单次 8 秒。
func usqueAttempts(eps []masqueEndpoint) []usqueAttempt {
	// v59 真交错：每条端点 H3 紧跟自己的 H2，截断保留 H2 兜底
	var out []usqueAttempt
	for _, sp := range interleaveAttemptSpecs(eps) {
		proto := "H3"
		if sp.h2 {
			proto = "H2"
		}
		out = append(out, usqueAttempt{ep: sp.ep, h2: sp.h2, name: sp.ep.Label + "·" + proto + " " + sp.ep.addr(), sni: defaultWarpSNI})
	}
	// v61.3 兜底竞速（默认名全灭才轮到，不挡首连）：
	// 前 3 条端点换 SNI 名字 H2/H3，再加 H2 分片握手。
	top := eps
	if len(top) > 3 {
		top = top[:3]
	}
	alts := availableSNIs()
	if len(alts) > 2 {
		alts = alts[:2]
	}
	for _, sni := range alts {
		for _, ep := range top {
			out = append(out, usqueAttempt{ep: ep, h2: true, name: ep.Label + "·H2 " + ep.addr() + " SNI=" + sni, sni: sni})
			out = append(out, usqueAttempt{ep: ep, h2: false, name: ep.Label + "·H3 " + ep.addr() + " SNI=" + sni, sni: sni})
		}
	}
	for _, ep := range top {
		out = append(out, usqueAttempt{ep: ep, h2: true, name: ep.Label + "·H2 " + ep.addr() + " 分片握手", sni: defaultWarpSNI, fragment: true})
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
		var fragClose func()
		if at.fragment && at.h2 {
			if proxyAddr, closeFn, e := startFragmentProxy(at.ep); e == nil {
				endpoint = proxyAddr
				fragClose = closeFn
			}
		}
		ctx, cancel := context.WithTimeout(opCtx, 8*time.Second)
		start := time.Now()
		cleanup, ipConn, rsp, err := api.ConnectTunnel(ctx, attemptTLS,
			usqueQUICConfig(), // v49 BBR + 大窗口
			usqueConnectURI, endpoint, at.h2)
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
		if rsp == nil || rsp.StatusCode != 200 {
			status := "无响应"
			if rsp != nil {
				status = rsp.Status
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
				up, err := net.DialTimeout("tcp", ep.addr(), 8*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { io.Copy(c, up) }()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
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
