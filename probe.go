package main

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// 真 OpenVPN 握手探活（轻档）：发 Hard Reset 探针包，收到 Server Reset
// 算「协议层活着」，无需证书/TUN/管理员权限。重档（拉起本机 openvpn 到
// PUSH_REPLY）本轮不做。tls-auth/tls-crypt 服务端会静默丢弃探针，这类标
// no-response（未测出），不要当死节点。

const (
	opHardResetClientV2 = 7 // P_CONTROL_HARD_RESET_CLIENT_V2
	opHardResetServerV1 = 2 // P_CONTROL_HARD_RESET_SERVER_V1
	opHardResetServerV2 = 8 // P_CONTROL_HARD_RESET_SERVER_V2
)

// buildHardResetPacket 构造 14 字节探针包：
// 首字节 opcode 7<<3|0=0x38 + 8 字节 session id + ack 数组长度 0 + packet id 0（大端）。
func buildHardResetPacket(sessionID [8]byte) []byte {
	pkt := make([]byte, 14)
	pkt[0] = opHardResetClientV2 << 3 // 0x38
	copy(pkt[1:9], sessionID[:])
	pkt[9] = 0 // ack array length
	binary.BigEndian.PutUint32(pkt[10:14], 0)
	return pkt
}

func randomSessionID() [8]byte {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		// 随机源失败时用时间戳兜底，探针不需要密码学强度
		binary.BigEndian.PutUint64(id[:], uint64(time.Now().UnixNano()))
	}
	return id
}

// isServerReset 判断响应首字节 opcode 是否为 Server Reset（V1=2 或 V2=8）。
func isServerReset(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	op := b[0] >> 3
	return op == opHardResetServerV2 || op == opHardResetServerV1
}

// probeNodeTimeout 对单个节点做握手探活，返回 Reach 状态：
// handshake-ok / tcp-ok（TCP 端口通但无握手响应）/ no-response（未测出）/
// tcp-fail（TCP 连不上）/ no-config。
// 总耗时不超过 totalTimeout（默认 5s），拨号不超过 dialTimeout（默认 3s）。
func probeNodeTimeout(n Node, dialTimeout, totalTimeout time.Duration) string {
	if !n.HasConfig {
		return "no-config"
	}
	start := time.Now()
	addr := net.JoinHostPort(n.IP, strconv.Itoa(n.Port))
	pkt := buildHardResetPacket(randomSessionID())
	if n.Proto == "tcp" {
		conn, err := net.DialTimeout("tcp", addr, dialTimeout)
		if err != nil {
			return "tcp-fail"
		}
		defer conn.Close()
		_ = conn.SetDeadline(start.Add(totalTimeout))
		// TCP 帧：2 字节大端长度前缀 + 探针包
		frame := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
		copy(frame[2:], pkt)
		if _, err := conn.Write(frame); err != nil {
			return "tcp-ok"
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "tcp-ok" // 端口通但无握手响应
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen <= 0 || respLen > 8192 {
			return "tcp-ok"
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return "tcp-ok"
		}
		if isServerReset(resp) {
			return "handshake-ok"
		}
		return "tcp-ok"
	}
	// UDP（及其余协议按 UDP 探针处理）
	conn, err := dialUDP(addr, dialTimeout)
	if err != nil {
		return "no-response"
	}
	defer conn.Close()
	_ = conn.SetDeadline(start.Add(totalTimeout))
	if _, err := conn.Write(pkt); err != nil {
		return "no-response"
	}
	buf := make([]byte, 2048)
	m, err := conn.Read(buf)
	if err != nil || m == 0 {
		return "no-response"
	}
	if isServerReset(buf[:m]) {
		return "handshake-ok"
	}
	return "no-response"
}

func probeNode(n Node) string {
	return probeNodeTimeout(n, 3*time.Second, 5*time.Second)
}

// dialUDP 可替换（单测用内存假连接；部分沙箱环境会拦截真实 UDP 发送）。
var dialUDP = func(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("udp", addr, timeout)
}

// probeAll 并发探活（≤8），只探带配置节点；机房节点不展示也不探，省流量。
func probeAll(nodes []Node) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range nodes {
		if !nodes[i].HasConfig || nodes[i].Class == "datacenter" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(n *Node) {
			defer wg.Done()
			defer func() { <-sem }()
			n.Reach = probeNode(*n)
		}(&nodes[i])
	}
	wg.Wait()
}
