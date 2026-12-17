package main

// v61.7 Psiphon 应急兜底：MASQUE 全端点全灭才自动切 Psiphon，
// 连通后其本地 SOCKS 作为 alt 前置链住宅（复用 detectLocalProxyFronts
// 的 1080 探测 + dialer-proxy 链）。正常连接不触发、不影响。
// 强制开关供测试包验证应急路径。
//
// 诚实边界：Psiphon 官方网络需要 Psiphon Inc. 发放的
// PropagationChannelId/SponsorId/服务器列表凭据，软件不能伪造或借用
// 其他应用的凭据。核心槽：把 psiphon-tunnel-core 二进制与
// psiphon.config 放进数据目录 psiphon/ 子目录即可启用；凭据到位前
// 触发时会明说缺核心，不假装连通。不碰 WireGuard。

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type psiphonSetting struct {
	Force bool `json:"force"` // 测试用：跳过 MASQUE 直接走 Psiphon
}

func loadPsiphonSetting() psiphonSetting {
	var s psiphonSetting
	b, err := os.ReadFile(filepath.Join(guardianDir(), "psiphon.json"))
	if err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func savePsiphonSetting(s psiphonSetting) {
	b, _ := json.Marshal(s)
	os.WriteFile(filepath.Join(guardianDir(), "psiphon.json"), b, 0o600)
}

// psiphonShouldTrigger 触发判定：强制开关开，或 MASQUE 已全灭。
// 正常连通（masqueOK）且未强制时绝不触发。
func psiphonShouldTrigger(force, masqueOK, masqueAllFailed bool) bool {
	if force {
		return true
	}
	return !masqueOK && masqueAllFailed
}

var (
	psiphonMu   sync.Mutex
	psiphonCmd  *exec.Cmd
	psiphonOn   bool
	psiphonNote string
)

func psiphonCorePaths() (bin, cfg string) {
	dir := filepath.Join(guardianDir(), "psiphon")
	name := "psiphon-tunnel-core"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name), filepath.Join(dir, "psiphon.config")
}

func psiphonSocksPort(cfgPath string) int {
	b, err := os.ReadFile(cfgPath)
	if err == nil {
		var c struct {
			LocalSocksProxyPort int `json:"LocalSocksProxyPort"`
		}
		if json.Unmarshal(b, &c) == nil && c.LocalSocksProxyPort > 0 {
			return c.LocalSocksProxyPort
		}
	}
	return 1080
}

// startPsiphonFallback 启动应急核心并等本地 SOCKS 可拨。
// 缺核心/配置时返回明确错误（面板明说），不假装成功。
func startPsiphonFallback() error {
	psiphonMu.Lock()
	defer psiphonMu.Unlock()
	if psiphonOn {
		return nil
	}
	bin, cfg := psiphonCorePaths()
	if _, err := os.Stat(bin); err != nil {
		psiphonNote = "Psiphon 应急核心未内置（缺官方网络凭据），把 psiphon-tunnel-core 与 psiphon.config 放进数据目录 psiphon/ 后可用"
		return fmt.Errorf("%s", psiphonNote)
	}
	if _, err := os.Stat(cfg); err != nil {
		psiphonNote = "Psiphon 应急缺 psiphon.config（官方网络凭据），无法启动"
		return fmt.Errorf("%s", psiphonNote)
	}
	setWarpProgress(85, "MASQUE 全端点连不上，切 Psiphon 应急…")
	cmd := exec.Command(bin, "--config", cfg)
	applyHidden(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("Psiphon 应急核心启动失败：%v", err)
	}
	port := psiphonSocksPort(cfg)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if opErr() != nil {
			cmd.Process.Kill()
			return opErr()
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			conn.Close()
			psiphonCmd = cmd
			psiphonOn = true
			psiphonNote = fmt.Sprintf("Psiphon 应急已连通（本地 SOCKS %d），住宅可链式开启", port)
			setWarpProgress(100, "Psiphon 应急已连通")
			return nil
		}
		time.Sleep(time.Second)
	}
	cmd.Process.Kill()
	return fmt.Errorf("Psiphon 应急 90 秒未连通，已停止")
}

func stopPsiphonFallback() {
	psiphonMu.Lock()
	defer psiphonMu.Unlock()
	if psiphonCmd != nil && psiphonCmd.Process != nil {
		psiphonCmd.Process.Kill()
	}
	psiphonCmd = nil
	psiphonOn = false
}

func psiphonStatus() (bool, string) {
	psiphonMu.Lock()
	defer psiphonMu.Unlock()
	return psiphonOn, psiphonNote
}

// warpErrorWithPsiphonNote v61.8.2.2（#8）：真实 MASQUE 失败原因永远
// 排第一，Psiphon 未启动只作附注，绝不盖住握手失败等真因。
func warpErrorWithPsiphonNote(realErr, psiphonErr error) string {
	if realErr == nil {
		if psiphonErr == nil {
			return ""
		}
		return psiphonErr.Error()
	}
	if psiphonErr == nil {
		return realErr.Error()
	}
	return realErr.Error() + "；附注：Psiphon 应急未启动（" + psiphonErr.Error() + "）"
}
