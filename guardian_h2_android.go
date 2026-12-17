//go:build android

package main

// v61.8.4 安卓 H2 plain CONNECT 客户端（自己实现，只借公开资料
// 确认的请求形态，不抄任何 GPL/AGPL 代码）：
//
// usque 库的 H2 走标准库 http.Client 发 CONNECT，标准库会带
// :scheme/:path，WARP 服务端回 400（真机报告实锤，公开实测
// 亦同：plain CONNECT 才通）。这里用 x/net/http2 的公开 Framer
// 手写帧：客户端前言 + SETTINGS + plain CONNECT 头
// （:method/:authority/cf-connect-proto，见 warpH2PlainHeaders），
// 数据面走 capsule DATAGRAM（type 0，载荷裸 IP 包）。
// 流控：入站大窗口 + 消费后 WINDOW_UPDATE 补窗；出站尊重
// 对端 SETTINGS 初始窗与 WINDOW_UPDATE，按对端最大帧长切分。

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// warpIPConn 连接①数据面统一接口：H3 用 connectip.Conn，
// H2 用下面的 warpH2Conn。
type warpIPConn interface {
	WritePacket(b []byte) (icmp []byte, err error)
	WritePacketBuffer(buf []byte, packetOffset, packetLen int) (icmp []byte, err error)
	ReadPacketZeroCopy() ([]byte, error)
	Close() error
}

const (
	warpH2StreamID     = 1
	warpH2InitWindow   = 16 << 20 // 入站流窗（SETTINGS 宣告）
	warpH2ConnWindowIn = 16 << 20 // 入站连接窗增量
)

type warpH2Conn struct {
	conn net.Conn
	fr   *http2.Framer

	writeMu   sync.Mutex // 帧写入串行化（DATA/WINDOW_UPDATE/SETTINGS ACK/PING ACK）
	cond      *sync.Cond // 出站流控窗变化
	winMu     sync.Mutex
	streamWin int64
	connWin   int64
	maxFrame  int
	closed    bool
	closeErr  error

	pktCh chan []byte
	errCh chan error
	done  chan struct{}
	once  sync.Once

	// v61.8.5 非 2xx 响应诊断（响应头白名单 + 正文片段）
	respMu      sync.Mutex
	respStatus  int
	respHeaders []string
	respBody    []byte
}

// dialWarpH2Plain 以 plain CONNECT 建 H2 CONNECT-IP 隧道。
// endpoint 为 TCP 地址（分片时是本地中转地址）；tlsConfig 已含
// 客户端证书与 SNI（兜底尝试已解除公钥钉扎）。返回状态码。
func dialWarpH2Plain(ctx context.Context, tlsConfig *tls.Config, endpoint net.Addr) (func(), warpIPConn, int, error) {
	d := net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return nil, nil, 0, err
	}
	cfg := tlsConfig.Clone()
	cfg.NextProtos = []string{"h2"}
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, nil, 0, err
	}
	if alpn := tlsConn.ConnectionState().NegotiatedProtocol; alpn != "h2" {
		tlsConn.Close()
		return nil, nil, 0, fmt.Errorf("服务端未协商 h2（ALPN=%q），不是 MASQUE H2 入口", alpn)
	}
	c := &warpH2Conn{
		conn:      tlsConn,
		streamWin: 65535,
		connWin:   65535,
		maxFrame:  16384,
		pktCh:     make(chan []byte, 256),
		errCh:     make(chan error, 1),
		done:      make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.winMu)
	c.fr = http2.NewFramer(tlsConn, tlsConn)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.fr.MaxHeaderListSize = 64 << 10

	if _, err := io.WriteString(tlsConn, http2.ClientPreface); err != nil {
		tlsConn.Close()
		return nil, nil, 0, err
	}
	c.writeMu.Lock()
	err = c.fr.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: warpH2InitWindow},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384},
	)
	if err == nil {
		err = c.fr.WriteWindowUpdate(0, warpH2ConnWindowIn)
	}
	c.writeMu.Unlock()
	if err != nil {
		tlsConn.Close()
		return nil, nil, 0, err
	}

	// plain CONNECT 头（无 :scheme/:path/:protocol）
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	for _, kv := range warpH2PlainHeaders() {
		if err := enc.WriteField(hpack.HeaderField{Name: kv[0], Value: kv[1]}); err != nil {
			tlsConn.Close()
			return nil, nil, 0, err
		}
	}
	c.writeMu.Lock()
	err = c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      warpH2StreamID,
		BlockFragment: hbuf.Bytes(),
		EndStream:     false,
		EndHeaders:    true,
	})
	c.writeMu.Unlock()
	if err != nil {
		tlsConn.Close()
		return nil, nil, 0, err
	}

	statusCh := make(chan int, 1)
	go c.readLoop(statusCh)

	select {
	case status := <-statusCh:
		if status < 200 || status > 299 {
			// v61.8.5：等一小会儿收响应正文/流结束，诊断带进错误，
			// 分清通用边缘 400 与 MASQUE 后端拒绝。
			select {
			case <-c.done:
			case <-time.After(700 * time.Millisecond):
			case <-ctx.Done():
			}
			c.respMu.Lock()
			hdrs := append([]string{}, c.respHeaders...)
			body := string(c.respBody)
			c.respMu.Unlock()
			c.Close()
			return nil, nil, status, errors.New(formatH2RejectError(status, hdrs, body))
		}
		return func() { c.Close() }, c, status, nil
	case err := <-c.errCh:
		c.Close()
		return nil, nil, 0, err
	case <-ctx.Done():
		c.Close()
		return nil, nil, 0, ctx.Err()
	}
}

func (c *warpH2Conn) readLoop(statusCh chan<- int) {
	var recvBuf []byte
	statusSent := false
	fail := func(err error) {
		c.winMu.Lock()
		if !c.closed {
			c.closed = true
			c.closeErr = err
		}
		c.cond.Broadcast()
		c.winMu.Unlock()
		select {
		case c.errCh <- err:
		default:
		}
		close(c.done)
	}
	for {
		frame, err := c.fr.ReadFrame()
		if err != nil {
			fail(err)
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			c.winMu.Lock()
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				// 初始窗变化对已开流的增量调整（本连接只有一条流）
				c.streamWin += int64(v) - 65535
			}
			if v, ok := f.Value(http2.SettingMaxFrameSize); ok && v >= 16384 {
				c.maxFrame = int(v)
			}
			c.cond.Broadcast()
			c.winMu.Unlock()
			c.writeMu.Lock()
			_ = c.fr.WriteSettingsAck()
			c.writeMu.Unlock()
		case *http2.WindowUpdateFrame:
			c.winMu.Lock()
			if f.StreamID == 0 {
				c.connWin += int64(f.Increment)
			} else if f.StreamID == warpH2StreamID {
				c.streamWin += int64(f.Increment)
			}
			c.cond.Broadcast()
			c.winMu.Unlock()
		case *http2.MetaHeadersFrame:
			if f.StreamID != warpH2StreamID {
				continue
			}
			for _, hf := range f.Fields {
				if hf.Name == ":status" && !statusSent {
					status, _ := strconv.Atoi(hf.Value)
					statusSent = true
					c.respMu.Lock()
					c.respStatus = status
					c.respMu.Unlock()
					statusCh <- status
				} else if !strings.HasPrefix(hf.Name, ":") &&
					hf.Name != "set-cookie" && hf.Name != "authorization" {
					// v61.8.5 诊断头（过滤敏感头，数量封顶）
					c.respMu.Lock()
					if len(c.respHeaders) < 8 {
						c.respHeaders = append(c.respHeaders, hf.Name+"="+hf.Value)
					}
					c.respMu.Unlock()
				}
			}
			if f.StreamEnded() {
				fail(io.EOF)
				return
			}
		case *http2.DataFrame:
			if f.StreamID != warpH2StreamID {
				continue
			}
			data := f.Data()
			if len(data) > 0 {
				c.respMu.Lock()
				rejected := c.respStatus >= 300
				if rejected && len(c.respBody) < 512 {
					c.respBody = append(c.respBody, data...)
					if len(c.respBody) > 512 {
						c.respBody = c.respBody[:512]
					}
				}
				c.respMu.Unlock()
				if rejected {
					if f.StreamEnded() {
						fail(io.EOF)
						return
					}
					continue
				}
				recvBuf = append(recvBuf, data...)
				// 补窗：消费多少补多少（流+连接）
				c.writeMu.Lock()
				_ = c.fr.WriteWindowUpdate(warpH2StreamID, uint32(len(data)))
				_ = c.fr.WriteWindowUpdate(0, uint32(len(data)))
				c.writeMu.Unlock()
				for {
					ct, payload, consumed, ok := parseH2Capsule(recvBuf)
					if !ok {
						break
					}
					if ct == 0 && len(payload) > 0 {
						pkt := append([]byte{}, payload...)
						select {
						case c.pktCh <- pkt:
						case <-c.done:
							return
						}
					}
					recvBuf = recvBuf[consumed:]
				}
				if len(recvBuf) == 0 {
					recvBuf = nil
				}
			}
			if f.StreamEnded() {
				fail(io.EOF)
				return
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				c.writeMu.Lock()
				_ = c.fr.WritePing(true, f.Data)
				c.writeMu.Unlock()
			}
		case *http2.RSTStreamFrame:
			fail(fmt.Errorf("服务端重置 H2 流（%v）", f.ErrCode))
			return
		case *http2.GoAwayFrame:
			fail(fmt.Errorf("服务端 GOAWAY（%v）", f.ErrCode))
			return
		}
	}
}

func (c *warpH2Conn) WritePacket(b []byte) ([]byte, error) {
	return c.WritePacketBuffer(append([]byte{0}, b...), 1, len(b))
}

func (c *warpH2Conn) WritePacketBuffer(buf []byte, packetOffset, packetLen int) ([]byte, error) {
	pkt := buf[packetOffset : packetOffset+packetLen]
	frame := appendH2DatagramCapsule(nil, pkt)
	for len(frame) > 0 {
		c.winMu.Lock()
		for !c.closed && (c.streamWin <= 0 || c.connWin <= 0) {
			c.cond.Wait()
		}
		if c.closed {
			err := c.closeErr
			c.winMu.Unlock()
			if err == nil {
				err = errors.New("H2 隧道已关闭")
			}
			return nil, err
		}
		n := len(frame)
		if int64(n) > c.streamWin {
			n = int(c.streamWin)
		}
		if int64(n) > c.connWin {
			n = int(c.connWin)
		}
		if n > c.maxFrame {
			n = c.maxFrame
		}
		c.streamWin -= int64(n)
		c.connWin -= int64(n)
		c.winMu.Unlock()

		c.writeMu.Lock()
		err := c.fr.WriteData(warpH2StreamID, false, frame[:n])
		c.writeMu.Unlock()
		if err != nil {
			return nil, err
		}
		frame = frame[n:]
	}
	return nil, nil
}

func (c *warpH2Conn) ReadPacketZeroCopy() ([]byte, error) {
	select {
	case pkt := <-c.pktCh:
		return pkt, nil
	case <-c.done:
		// 排空已到包再报错
		select {
		case pkt := <-c.pktCh:
			return pkt, nil
		default:
		}
		c.winMu.Lock()
		err := c.closeErr
		c.winMu.Unlock()
		if err == nil {
			err = io.EOF
		}
		return nil, err
	}
}

func (c *warpH2Conn) Close() error {
	var err error
	c.once.Do(func() {
		c.winMu.Lock()
		c.closed = true
		if c.closeErr == nil {
			c.closeErr = errors.New("H2 隧道已关闭")
		}
		c.cond.Broadcast()
		c.winMu.Unlock()
		err = c.conn.Close()
	})
	return err
}
