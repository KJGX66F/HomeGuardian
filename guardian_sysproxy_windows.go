//go:build windows

package main

import (
	"os/exec"
	"strings"
	"sync"
)

const sysProxyKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	sysProxyMu      sync.Mutex
	sysProxySaved   bool
	sysProxyWasOn   bool
	sysProxyOldAddr string
)

func regQuery(name string) string {
	cmd := exec.Command("reg", "query", sysProxyKey, "/v", name)
	applyHidden(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == name {
			return strings.Join(fields[2:], " ")
		}
	}
	return ""
}

func regSet(name, typ, val string) {
	cmd := exec.Command("reg", "add", sysProxyKey, "/v", name, "/t", typ, "/d", val, "/f")
	applyHidden(cmd)
	cmd.Run()
}

func sysProxyRefresh() {
	// 通知 WinINET 刷新代理设置
	cmd := exec.Command("rundll32", "wininet.dll,InternetSetOptionW", "0", "39", "0", "0")
	applyHidden(cmd)
	cmd.Run()
	cmd = exec.Command("rundll32", "wininet.dll,InternetSetOptionW", "0", "37", "0", "0")
	applyHidden(cmd)
	cmd.Run()
}

// 开启守护时自动接管系统代理，保存原设置以便恢复
func sysProxyTakeover(addr string) {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()
	if !sysProxySaved {
		sysProxyWasOn = regQuery("ProxyEnable") == "0x1"
		sysProxyOldAddr = regQuery("ProxyServer")
		sysProxySaved = true
	}
	regSet("ProxyServer", "REG_SZ", addr)
	regSet("ProxyEnable", "REG_DWORD", "1")
	sysProxyRefresh()
}

// 停止守护时恢复原系统代理设置
func sysProxyRestore() {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()
	if !sysProxySaved {
		return
	}
	if sysProxyWasOn && sysProxyOldAddr != "" {
		regSet("ProxyServer", "REG_SZ", sysProxyOldAddr)
		regSet("ProxyEnable", "REG_DWORD", "1")
	} else {
		regSet("ProxyEnable", "REG_DWORD", "0")
		regSet("ProxyServer", "REG_SZ", "") // v61.6 不留死地址
	}
	sysProxySaved = false
	sysProxyRefresh()
}

// sysProxyCleanupStale v61.6 启动清理上次异常退出(崩溃/任务管理器强杀)
// 残留的系统代理：只清指向本软件默认混合端口的，别人 VPN 的不动。
func sysProxyCleanupStale() {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()
	if sysProxySaved {
		return
	}
	if regQuery("ProxyServer") == "127.0.0.1:17890" && regQuery("ProxyEnable") == "0x1" {
		regSet("ProxyEnable", "REG_DWORD", "0")
		regSet("ProxyServer", "REG_SZ", "")
		sysProxyRefresh()
	}
}
