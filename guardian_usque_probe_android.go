//go:build android

package main

// v45 出口 IP 实测（安卓）：App 自身被排除在 VPN 外，直接请求测到
// 的是物理出口不是隧道出口。办法：在隧道泵上分流一个专用本地端口
// 的 TCP 包给 gVisor netstack，由 netstack 经 CONNECT-IP 隧道拨
// 1.1.1.1:443 请求 /cdn-cgi/trace，读 ip= 字段。只占一个端口，
// 不干扰 TUN 正常流量；测不到就留空，不拖连接状态。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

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

const probeLocalPort = 53111

var (
	probeMu  sync.Mutex
	probeEPs = map[int]*channel.Endpoint{} // v47 本地端口 -> netstack 分流表
)

// registerTunnelInject 把本地端口的入站 TCP 包分流给 netstack
// （出口探活 53111、住宅拨号 53112+ 共用）。返回注销函数。
func registerTunnelInject(port int, ep *channel.Endpoint) func() {
	probeMu.Lock()
	probeEPs[port] = ep
	probeMu.Unlock()
	return func() {
		probeMu.Lock()
		delete(probeEPs, port)
		probeMu.Unlock()
	}
}

// probeInject 泵收到目的端口已注册的 TCP 包时注入对应 netstack。
// 返回 true 表示已分流，不再写 TUN。
func probeInject(pkt []byte) bool {
	proto, dstPort, _, ok := packetProtoPorts(pkt)
	if !ok || (proto != 6 && proto != 17) { // v49 UDP 住宅拨号/DNS 预取也分流
		return false
	}
	probeMu.Lock()
	ep := probeEPs[dstPort]
	probeMu.Unlock()
	if ep == nil {
		return false
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte{}, pkt...))})
	ep.InjectInbound(header.IPv4ProtocolNumber, pb)
	pb.DecRef()
	return true
}

// measureExitIPViaTunnel 经隧道测出口 IP，成功写状态+日志。
func measureExitIPViaTunnel(eng *usqueEngine, acctV4, front string) {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		ip, err := traceViaTunnel(eng, acctV4)
		if err != nil || ip == "" {
			engineLogf("出口 IP 实测第 %d 次未测到：%v", attempt+1, err)
			continue
		}
		guardian.mu.Lock()
		if guardian.warpOn && guardian.warpFront == front {
			guardian.warpExitIP = ip
		}
		guardian.mu.Unlock()
		engineLogf("出口 IP 实测：%s（经隧道 trace）", ip)
		return
	}
}

func traceViaTunnel(eng *usqueEngine, acctV4 string) (string, error) {
	local := net.ParseIP(stripAddrPrefix(acctV4))
	if local == nil || local.To4() == nil {
		return "", fmt.Errorf("账户 IPv4 不可用")
	}
	ep := channel.New(tunnelStackQueue, usqueMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer st.Close()
	if err := st.CreateNIC(1, ep); err != nil {
		return "", fmt.Errorf("netstack 建 NIC 失败：%v", err)
	}
	addr := tcpip.AddrFromSlice(local.To4())
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		return "", fmt.Errorf("netstack 加地址失败：%v", err)
	}
	st.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		NIC:         1,
	}})

	unregister := registerTunnelInject(probeLocalPort, ep)
	defer func() {
		unregister()
		ep.Close()
	}()

	// netstack 出站包 -> 隧道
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
				eng.ipConn.WritePacket(pkt)
			}
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 8*time.Second)
	defer dialCancel()
	conn, err := gonet.DialTCPWithBind(dialCtx, st,
		tcpip.FullAddress{NIC: 1, Addr: addr, Port: probeLocalPort},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 443},
		header.IPv4ProtocolNumber)
	if err != nil {
		return "", fmt.Errorf("隧道内拨 1.1.1.1:443 失败：%v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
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
