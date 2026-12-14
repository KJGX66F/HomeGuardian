//go:build android

package main

// v49 安卓提速接线：BBR 引擎配置（大窗口）、端点真下载测吞吐、
// 住宅 UDP 拨号 + 小下载测速、DNS 缓存预取。逻辑纯函数在
// guardian_v49.go。电脑版不动。

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/quic-go/quic-go"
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

// usqueQUICConfig v49：BBR sender（third_party/quic-go fork）+ 大流控
// 窗口。高 BDP 路径（700ms RTT）默认窗口会把吞吐钳在窗口/RTT。
func usqueQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:                true,
		KeepAlivePeriod:                25 * time.Second,
		InitialPacketSize:              1280,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
		MaxIdleTimeout:                 60 * time.Second,
	}
}

// ---------- DNS 缓存（泵拦截） ----------

var guardianDNSCache = newDNSCache()

// dnsCacheLookup TUN 出站 DNS 查询查缓存：命中返回可直接写回 TUN 的包。
func dnsCacheLookup(pkt []byte) []byte {
	payload, _, dstPort, ok := udpDNSPayload(pkt)
	if !ok || dstPort != 53 {
		return nil
	}
	resp, hit := guardianDNSCache.get(payload, time.Now())
	if !hit {
		return nil
	}
	return buildDNSReplyPacket(pkt, resp)
}

// dnsCacheStore 隧道回程 DNS 响应存缓存。
func dnsCacheStore(pkt []byte) {
	payload, srcPort, _, ok := udpDNSPayload(pkt)
	if !ok || srcPort != 53 {
		return
	}
	guardianDNSCache.put(payload, time.Now())
}

// dnsPrefetchLoop 预取：缓存里即将过期的域名经隧道提前刷新，
// 用户下次打开不卡 DNS。引擎存活期间每 30 秒一轮。
func dnsPrefetchLoop(ctx context.Context, eng *usqueEngine) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			names := guardianDNSCache.expiringSoon(time.Now())
			hits, misses, size := guardianDNSCache.stats()
			if size > 0 {
				engineLogf("DNS 缓存：命中 %d / 未命中 %d / 条目 %d", hits, misses, size)
			}
			for _, name := range names {
				if ctx.Err() != nil {
					return
				}
				if resp, err := dnsQueryViaTunnel(eng, name); err == nil {
					guardianDNSCache.put(resp, time.Now())
				}
			}
		}
	}
}

// dnsQueryViaTunnel 经 WARP 隧道向 1.1.1.1 查 A 记录，返回响应报文。
func dnsQueryViaTunnel(eng *usqueEngine, qname string) ([]byte, error) {
	st, ep, addr, cleanup, err := tunnelStack(eng.acctV4)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	localPort := 53200 + int(homeDialPortSeq.Add(1)%500)
	unregister := registerTunnelInject(localPort, ep)
	defer unregister()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stackOutbound(ctx, ep, func(pkt []byte) { eng.ipConn.WritePacket(pkt) })
	conn, err := gonet.DialUDP(st,
		&tcpip.FullAddress{NIC: 1, Addr: addr, Port: uint16(localPort)},
		&tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 53},
		header.IPv4ProtocolNumber)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(buildDNSQuery(0x4901, qname)); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// ---------- netstack 通用 ----------

const tunnelStackQueue = 2048 // v49 队列加大（原 512），突发不丢包

func tunnelStack(localIP net.IP) (*stack.Stack, *channel.Endpoint, tcpip.Address, func(), error) {
	if localIP == nil || localIP.To4() == nil {
		return nil, nil, tcpip.Address{}, nil, fmt.Errorf("本地 IPv4 不可用")
	}
	ep := channel.New(tunnelStackQueue, usqueMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	addr := tcpip.AddrFromSlice(localIP.To4())
	if err := st.CreateNIC(1, ep); err != nil {
		st.Close()
		return nil, nil, tcpip.Address{}, nil, fmt.Errorf("netstack 建 NIC 失败：%v", err)
	}
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		st.Close()
		return nil, nil, tcpip.Address{}, nil, fmt.Errorf("netstack 加地址失败：%v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return st, ep, addr, func() { ep.Close(); st.Close() }, nil
}

func stackOutbound(ctx context.Context, ep *channel.Endpoint, write func([]byte)) {
	for {
		pb := ep.ReadContext(ctx)
		if pb == nil {
			return
		}
		buf := pb.ToBuffer()
		pkt := buf.Flatten()
		pb.DecRef()
		if len(pkt) > 0 {
			write(pkt)
		}
	}
}

func stackInject(ep *channel.Endpoint, pkt []byte) {
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte{}, pkt...))})
	ep.InjectInbound(header.IPv4ProtocolNumber, pb)
	pb.DecRef()
}

// ---------- 真下载测吞吐 ----------

var (
	speedIPMu sync.Mutex
	speedIP   net.IP // speed.cloudflare.com 解析缓存
)

// resolveSpeedIP 经隧道解析测速站 IP（缓存复用）。
func resolveSpeedIP(eng *usqueEngine) (net.IP, error) {
	speedIPMu.Lock()
	ip := speedIP
	speedIPMu.Unlock()
	if ip != nil {
		return ip, nil
	}
	resp, err := dnsQueryViaTunnel(eng, "speed.cloudflare.com")
	if err != nil {
		return nil, err
	}
	ips := parseDNSAnswersA(resp)
	if len(ips) == 0 {
		return nil, fmt.Errorf("测速站解析无 A 记录")
	}
	speedIPMu.Lock()
	speedIP = ips[0]
	speedIPMu.Unlock()
	return ips[0], nil
}

// downloadMbps 在已建 netstack 上真下载测吞吐：TLS 到测速站拉
// __down 大文件，计 4 秒内字节数。localPort 须与入站分流一致。
func downloadMbps(st *stack.Stack, addr tcpip.Address, localPort int, dstIP net.IP, maxDur time.Duration) (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), maxDur+8*time.Second)
	defer cancel()
	conn, err := gonet.DialTCPWithBind(ctx, st,
		tcpip.FullAddress{NIC: 1, Addr: addr, Port: uint16(localPort)},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dstIP.To4()), Port: 443},
		header.IPv4ProtocolNumber)
	if err != nil {
		return 0, fmt.Errorf("测速拨号失败：%v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(maxDur + 8*time.Second))
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "speed.cloudflare.com", MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, fmt.Errorf("测速 TLS 失败：%v", err)
	}
	fmt.Fprintf(tlsConn, "GET /__down?bytes=25000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
	start := time.Now()
	buf := make([]byte, 64<<10)
	var total int64
	for time.Since(start) < maxDur {
		n, err := tlsConn.Read(buf)
		total += int64(n)
		if err != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	if total < 64<<10 || elapsed <= 0 {
		return 0, fmt.Errorf("测速下载太少（%d 字节）", total)
	}
	return float64(total) * 8 / elapsed / 1e6, nil
}

// measureEndpointThroughput 候选端点真下载测吞吐：独立建隧道测完即关，
// 不断当前连接。acctV4 为账户分配地址（隧道内源地址）。
func measureEndpointThroughput(tlsConfig *tls.Config, ep masqueEndpoint, acctV4 net.IP, dstIP net.IP) (float64, error) {
	ip := net.ParseIP(ep.Host)
	if ip == nil {
		return 0, fmt.Errorf("端点地址不合法")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cleanup, ipConn, rsp, err := api.ConnectTunnel(ctx, tlsConfig, usqueQUICConfig(),
		usqueConnectURI, &net.UDPAddr{IP: ip, Port: ep.Port}, false)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	defer ipConn.Close()
	if rsp == nil || rsp.StatusCode != 200 {
		return 0, fmt.Errorf("测速隧道握手被拒")
	}
	st, stackEP, addr, stackCleanup, err := tunnelStack(acctV4)
	if err != nil {
		return 0, err
	}
	defer stackCleanup()
	outCtx, outCancel := context.WithCancel(context.Background())
	defer outCancel()
	go stackOutbound(outCtx, stackEP, func(pkt []byte) { ipConn.WritePacket(pkt) })
	go func() {
		for {
			pkt, err := ipConn.ReadPacketZeroCopy()
			if err != nil {
				return
			}
			stackInject(stackEP, pkt)
		}
	}()
	return downloadMbps(st, addr, 53250, dstIP, 4*time.Second)
}

// measureHomeThroughput 住宅链小下载测速（连接后、装链前判定慢换）。
// 入站回包由 homeChainPump 按 tracePort 分流，调用前须已起泵。
func measureHomeThroughput(eng *usqueEngine, ch *homeChain) (float64, error) {
	dstIP, err := resolveSpeedIP(eng)
	if err != nil {
		return 0, err
	}
	st, ep, addr, cleanup, err := tunnelStack(ch.localIP)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	const localPort = 53198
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
	return downloadMbps(st, addr, localPort, dstIP, 3*time.Second)
}

// ---------- 住宅 UDP 拨号 ----------

// warpDialUDP 经 WARP 隧道拨 UDP（住宅 OpenVPN UDP 节点用），
// 入站 UDP 包由泵分流注册表送回 netstack。
func warpDialUDP(eng *usqueEngine, address string) (net.Conn, error) {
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
	st, ep, addr, cleanup, err := tunnelStack(eng.acctV4)
	if err != nil {
		return nil, err
	}
	localPort := 53112 + int(homeDialPortSeq.Add(1)%2000)
	unregister := registerTunnelInject(localPort, ep)
	outCtx, outCancel := context.WithCancel(context.Background())
	go stackOutbound(outCtx, ep, func(pkt []byte) { eng.ipConn.WritePacket(pkt) })
	conn, err := gonet.DialUDP(st,
		&tcpip.FullAddress{NIC: 1, Addr: addr, Port: uint16(localPort)},
		&tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dst.To4()), Port: uint16(port)},
		header.IPv4ProtocolNumber)
	if err != nil {
		outCancel()
		unregister()
		cleanup()
		return nil, err
	}
	return &warpDialConn{Conn: conn, cleanup: func() {
		outCancel()
		unregister()
		cleanup()
	}}, nil
}
