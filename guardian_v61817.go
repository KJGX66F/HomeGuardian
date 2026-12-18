package main

// v61.8.17 安卓链式加速「本地代理端口」路径：手机开着 Clash/
// FlClash 时填它的本地端口，连接① WARP 未开也能经本地代理
// （SOCKS5 优先，失败试 HTTP CONNECT）拨家宽 OpenVPN TCP。
// 订阅直填安卓仍不支持（无节点协议客户端）。链式总开关关、
// 或 WARP 已开时不走本地代理，保持原路径。

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// androidLocalProxyPort 判定安卓住宅是否走本地代理前置：
// 链式开关开 + WARP 未开 + 端口合法才走，其余一律原路径。
func androidLocalProxyPort(chainOn, warpOn bool, portStr string) (int, bool) {
	if !chainOn || warpOn {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || n <= 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

// dialViaLocalProxy 经 127.0.0.1:port 本地代理拨 TCP 到 address：
// 先 SOCKS5 握手，失败再试 HTTP CONNECT（Clash 混合端口两种都认，
// 部分免费 VPN 只认一种）。全灭给人话提示。
func dialViaLocalProxy(ctx context.Context, port int, address string) (net.Conn, error) {
	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	conn, err := socks5Dial(ctx, proxyAddr, address)
	if err == nil {
		return conn, nil
	}
	socksErr := err
	conn, err = httpConnectDial(ctx, proxyAddr, address)
	if err == nil {
		return conn, nil
	}
	return nil, fmt.Errorf("本地代理端口 %d 连不上（SOCKS5：%v；HTTP：%v）：确认 Clash/FlClash 已开启且端口正确",
		port, socksErr, err)
}

func proxyDialTCP(ctx context.Context, proxyAddr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	return conn, nil
}

// socks5Dial 无认证 SOCKS5 CONNECT（只支持 IPv4 目标，家宽节点够用）。
func socks5Dial(ctx context.Context, proxyAddr, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("目标不是 IPv4：%s", host)
	}
	port, _ := strconv.Atoi(portStr)
	conn, err := proxyDialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) {
		conn.Close()
		return nil, e
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 握手被拒（%d %d）", buf[0], buf[1]))
	}
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip.To4()...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 连接被拒（状态 %d）", head[1]))
	}
	// 跳过绑定地址：ATYP 决定长度，再加 2 字节端口
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return fail(err)
		}
		skip = int(lb[0])
	case 0x04:
		skip = 16
	default:
		return fail(fmt.Errorf("SOCKS5 回包地址类型异常（%d）", head[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return fail(err)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// httpConnectDial HTTP CONNECT 隧道拨号。
func httpConnectDial(ctx context.Context, proxyAddr, address string) (net.Conn, error) {
	conn, err := proxyDialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) {
		conn.Close()
		return nil, e
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", address, address); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return fail(err)
	}
	if !strings.Contains(status, " 200") {
		return fail(fmt.Errorf("HTTP CONNECT 被拒：%s", strings.TrimSpace(status)))
	}
	// 读完响应头
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return fail(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
