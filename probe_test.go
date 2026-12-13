package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestBuildHardResetPacket(t *testing.T) {
	var sid [8]byte
	copy(sid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	pkt := buildHardResetPacket(sid)
	if len(pkt) != 14 {
		t.Fatalf("packet len=%d want 14", len(pkt))
	}
	if pkt[0] != 0x38 {
		t.Errorf("first byte=%#x want 0x38 (opcode 7<<3)", pkt[0])
	}
	for i := 0; i < 8; i++ {
		if pkt[1+i] != byte(i+1) {
			t.Errorf("session id byte %d wrong", i)
		}
	}
	if pkt[9] != 0 {
		t.Errorf("ack len=%d want 0", pkt[9])
	}
	if binary.BigEndian.Uint32(pkt[10:14]) != 0 {
		t.Error("packet id should be 0")
	}
}

func TestIsServerReset(t *testing.T) {
	if !isServerReset([]byte{8 << 3}) {
		t.Error("SERVER_V2 (8) should be accepted")
	}
	if !isServerReset([]byte{2 << 3}) {
		t.Error("SERVER_V1 (2) should be accepted")
	}
	if isServerReset([]byte{7 << 3}) {
		t.Error("CLIENT_V2 (7) should not be accepted as server reset")
	}
	if isServerReset(nil) {
		t.Error("empty should be false")
	}
}

// 内存假 UDP 连接：Write 后按 respond 决定 Read 回 Server Reset 还是超时。
// （部分沙箱会拦截真实 UDP 发送，单测不能依赖真实 UDP socket。）
type fakeUDPConn struct {
	respond  bool
	deadline time.Time
	wrote    []byte
}

func (c *fakeUDPConn) Write(b []byte) (int, error) {
	c.wrote = append([]byte(nil), b...)
	return len(b), nil
}
func (c *fakeUDPConn) Read(b []byte) (int, error) {
	if !c.respond {
		d := time.Until(c.deadline)
		if d > 0 {
			time.Sleep(d)
		}
		return 0, timeoutError{}
	}
	resp := make([]byte, 14)
	resp[0] = opHardResetServerV2 << 3
	copy(b, resp)
	return len(resp), nil
}
func (c *fakeUDPConn) Close() error                       { return nil }
func (c *fakeUDPConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *fakeUDPConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *fakeUDPConn) SetDeadline(t time.Time) error      { c.deadline = t; return nil }
func (c *fakeUDPConn) SetReadDeadline(t time.Time) error  { c.deadline = t; return nil }
func (c *fakeUDPConn) SetWriteDeadline(t time.Time) error { return nil }

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func withFakeUDP(t *testing.T, respond bool) *fakeUDPConn {
	t.Helper()
	fake := &fakeUDPConn{respond: respond}
	old := dialUDP
	dialUDP = func(addr string, timeout time.Duration) (net.Conn, error) { return fake, nil }
	t.Cleanup(func() { dialUDP = old })
	return fake
}

func nodeForAddr(t *testing.T, addr, proto string) Node {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		t.Fatal(err)
	}
	return Node{Host: "vpn111111111", IP: host, Port: port, Proto: proto, HasConfig: true, Class: "residential"}
}

func TestProbeUDPHandshakeOK(t *testing.T) {
	fake := withFakeUDP(t, true)
	n := Node{Host: "vpn111111111", IP: "127.0.0.1", Port: 1194, Proto: "udp", HasConfig: true, Class: "residential"}
	if got := probeNodeTimeout(n, time.Second, 2*time.Second); got != "handshake-ok" {
		t.Errorf("got %s want handshake-ok", got)
	}
	if len(fake.wrote) != 14 || fake.wrote[0] != 0x38 {
		t.Errorf("probe packet wrong: %v", fake.wrote)
	}
}

func TestProbeUDPSilentNoResponse(t *testing.T) {
	withFakeUDP(t, false)
	n := Node{Host: "vpn111111111", IP: "127.0.0.1", Port: 1194, Proto: "udp", HasConfig: true, Class: "residential"}
	if got := probeNodeTimeout(n, time.Second, 300*time.Millisecond); got != "no-response" {
		t.Errorf("got %s want no-response", got)
	}
}

func TestProbeTCPHandshakeOK(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		pkt := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, pkt); err != nil {
			return
		}
		resp := make([]byte, 14)
		resp[0] = opHardResetServerV1 << 3
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
		copy(frame[2:], resp)
		_, _ = conn.Write(frame)
	}()
	n := nodeForAddr(t, ln.Addr().String(), "tcp")
	if got := probeNodeTimeout(n, time.Second, 2*time.Second); got != "handshake-ok" {
		t.Errorf("got %s want handshake-ok", got)
	}
}

func TestProbeTCPNoHandshakeIsTcpOK(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// 只接受连接不回包，等客户端超时
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		time.Sleep(2 * time.Second)
	}()
	n := nodeForAddr(t, ln.Addr().String(), "tcp")
	if got := probeNodeTimeout(n, time.Second, 600*time.Millisecond); got != "tcp-ok" {
		t.Errorf("got %s want tcp-ok", got)
	}
}

func TestProbeNoConfig(t *testing.T) {
	if got := probeNode(Node{HasConfig: false}); got != "no-config" {
		t.Errorf("got %s want no-config", got)
	}
}
