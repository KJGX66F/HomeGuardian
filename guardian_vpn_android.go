//go:build android

package main

// 安卓 TUN fd 接收（v31）：监听 guardianDir()/vpn-fd.sock，Java 壳的
// GuardianVpnService 建立 TUN 后用 LocalSocket.setFileDescriptorsForSend
// 把 fd 发过来（SCM_RIGHTS）；权限被拒时 MainActivity 发 'D' 字节。
// 协议：1 字节 'F' + 附带 fd = 成功；'D' = 用户拒绝 VPN 权限。

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func vpnFdSocketPath() string {
	return filepath.Join(guardianDir(), "vpn-fd.sock")
}

// vpnRequestFd 置 vpnWant 通知 Java 壳弹权限建 TUN，等 fd 回传。
// v32：可被断开/退出取消（cancel 关闭立即返回并清 vpnWant 拆 VPN），
// 不再占着 opMu 干等最长 90 秒导致断不开。
func vpnRequestFd(timeout time.Duration, cancel chan struct{}) (*os.File, error) {
	path := vpnFdSocketPath()
	os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("VPN 通信通道建立失败：%v", err)
	}
	defer ln.Close()
	defer os.Remove(path)
	guardian.mu.Lock()
	guardian.vpnWant = true
	guardian.mu.Unlock()
	deadline := time.Now().Add(timeout)
	for {
		// 分片等待：每 500ms 查一次取消/超时，断开立刻生效
		ln.SetDeadline(time.Now().Add(500 * time.Millisecond))
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-cancel:
				guardian.mu.Lock()
				guardian.vpnWant = false
				guardian.mu.Unlock()
				return nil, fmt.Errorf("已取消（你点了断开/退出）")
			default:
			}
			if time.Now().After(deadline) {
				guardian.mu.Lock()
				guardian.vpnWant = false
				guardian.mu.Unlock()
				return nil, fmt.Errorf("等 VPN 权限超时（没在系统弹窗点允许，或弹窗被系统拦了）")
			}
			continue
		}
		fd, denied, rerr := recvTunFd(conn)
		conn.Close()
		if denied {
			guardian.mu.Lock()
			guardian.vpnWant = false
			guardian.mu.Unlock()
			return nil, fmt.Errorf("你拒绝了 VPN 权限")
		}
		if rerr == nil && fd != nil {
			return fd, nil
		}
		// 杂连接忽略，继续等真正的 fd（直到总超时）
	}
}

func recvTunFd(conn *net.UnixConn) (*os.File, bool, error) {
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, false, err
	}
	if n > 0 && buf[0] == 'D' {
		return nil, true, nil
	}
	if oobn == 0 {
		return nil, false, fmt.Errorf("没收到 TUN fd")
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, false, err
	}
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err == nil && len(fds) > 0 {
			return os.NewFile(uintptr(fds[0]), "android-tun"), false, nil
		}
	}
	return nil, false, fmt.Errorf("没收到 TUN fd")
}
