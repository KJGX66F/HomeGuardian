package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// v61.8.25 安卓本地代理路径判定：开关关/WARP 开/端口非法都不走。
func TestV61821LocalProxyDecision(t *testing.T) {
	cases := []struct {
		chain, warp bool
		port        string
		want        int
		ok          bool
	}{
		{true, false, "7890", 7890, true},
		{false, false, "7890", 0, false}, // 链式开关关不走代理
		{true, true, "7890", 0, false},   // WARP 已开不抢原路径
		{true, false, "", 0, false},
		{true, false, "abc", 0, false},
		{true, false, "99999", 0, false},
	}
	for _, c := range cases {
		got, ok := androidLocalProxyPort(c.chain, c.warp, c.port)
		if got != c.want || ok != c.ok {
			t.Errorf("chain=%v warp=%v port=%q: got %d,%v want %d,%v", c.chain, c.warp, c.port, got, ok, c.want, c.ok)
		}
	}
}

func echoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func proxyPort(t *testing.T, ln net.Listener) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo 失败：%q %v", buf, err)
	}
}

// 假 SOCKS5 代理：握手后转发到目标。
func TestV61821Socks5Dial(t *testing.T) {
	target, closeT := echoServer(t)
	defer closeT()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		head := make([]byte, 3)
		io.ReadFull(c, head)
		c.Write([]byte{0x05, 0x00})
		req := make([]byte, 10)
		io.ReadFull(c, req)
		up, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer up.Close()
		c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	}()
	conn, err := dialViaLocalProxy(context.Background(), proxyPort(t, ln), target)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn)
}

// 假 HTTP CONNECT 代理（SOCKS5 握手先被拒，自动回退）。
func TestV61821HTTPConnectFallback(t *testing.T) {
	target, closeT := echoServer(t)
	defer closeT()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, _ := br.ReadString('\n')
				if !strings.HasPrefix(line, "CONNECT ") {
					return // SOCKS5 字节流：直接断开触发回退
				}
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" {
						break
					}
				}
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go io.Copy(up, br)
				io.Copy(c, up)
			}(c)
		}
	}()
	conn, err := dialViaLocalProxy(context.Background(), proxyPort(t, ln), target)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn)
}

// 代理端口没开：人话提示。
func TestV61821ProxyDownMessage(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := proxyPort(t, ln)
	ln.Close()
	_, err := dialViaLocalProxy(context.Background(), port, "1.2.3.4:443")
	if err == nil || !strings.Contains(err.Error(), "确认 Clash/FlClash 已开启且端口正确") {
		t.Fatalf("提示不对：%v", err)
	}
}
