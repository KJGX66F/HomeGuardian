package main

// 接管模式（v21）：系统代理 / 虚拟网卡 TUN / 仅代理端口。
// 链路真通后才按模式接管；TUN 失败（无管理员/wintun 异常）自动回退系统代理，
// 绝不让用户断网。关连接/退出/一键恢复都会干净拆除接管。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	takeoverSysProxy = "sysproxy" // 系统代理（默认）
	takeoverTUN      = "tun"      // 虚拟网卡
	takeoverPort     = "port"     // 仅本地代理端口
)

func normalizeTakeoverMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case takeoverTUN:
		return takeoverTUN
	case takeoverPort:
		return takeoverPort
	default:
		return takeoverSysProxy
	}
}

func takeoverModeFile() string { return filepath.Join(guardianDir(), "takeover.txt") }

// v25：默认接管改回系统代理。旧版残留的 TUN 选择（无显式选择标记）
// 一次性重置为系统代理，避免默认 TUN 把国外站/聊天坑住；用户在 v25
// 里主动选 TUN 会写标记，之后尊重选择不再重置。
func takeoverExplicitFile() string {
	return filepath.Join(guardianDir(), "takeover-explicit.txt")
}

func loadTakeoverMode() string {
	b, err := os.ReadFile(takeoverModeFile())
	if err != nil {
		return takeoverSysProxy
	}
	m := normalizeTakeoverMode(string(b))
	if m == takeoverTUN {
		if _, err := os.Stat(takeoverExplicitFile()); err != nil {
			os.WriteFile(takeoverExplicitFile(), []byte("v25-default-sysproxy"), 0o600)
			os.WriteFile(takeoverModeFile(), []byte(takeoverSysProxy), 0o600)
			return takeoverSysProxy
		}
	}
	return m
}

func saveTakeoverMode(m string) {
	os.WriteFile(takeoverModeFile(), []byte(normalizeTakeoverMode(m)), 0o600)
	// 用户显式选择（v25 起）：之后尊重选择，含主动开 TUN
	os.WriteFile(takeoverExplicitFile(), []byte("explicit"), 0o600)
}

// currentTakeoverMode 读当前模式（状态里缓存，首次从文件读）
func currentTakeoverMode() string {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.takeoverMode == "" {
		guardian.takeoverMode = loadTakeoverMode()
	}
	return guardian.takeoverMode
}

// currentTakeoverModeLocked 同上，但调用方已持有 guardian.mu（status 接口用）
func currentTakeoverModeLocked() string {
	if guardian.takeoverMode == "" {
		guardian.takeoverMode = loadTakeoverMode()
	}
	return guardian.takeoverMode
}

func setTakeoverMode(m string) string {
	m = normalizeTakeoverMode(m)
	saveTakeoverMode(m)
	guardian.mu.Lock()
	guardian.takeoverMode = m
	guardian.mu.Unlock()
	return m
}

func takeoverModeLabel(m string) string {
	switch normalizeTakeoverMode(m) {
	case takeoverTUN:
		return "虚拟网卡（TUN）"
	case takeoverPort:
		return "仅代理端口"
	default:
		return "系统代理"
	}
}

// tunYAMLBlock 内核配置里的 TUN 块：默认关闭，连通后经 external-controller
// PATCH /configs 打开，避免链路没通时 TUN 先把全机流量劫进死隧道。
func tunYAMLBlock() string {
	// v31 安卓：已有 VpnService TUN fd 时生成带 fd 的启用块，
	// 热重载（DNS ready 态）也不会把 TUN 冲掉。
	guardian.mu.Lock()
	hasFd := guardian.tunFd != nil
	guardian.mu.Unlock()
	if hasFd {
		return androidTunYAMLBlock()
	}
	return "tun:\n" +
		"  enable: false\n" +
		"  stack: mixed\n" +
		"  device: HomeGuardian\n" +
		"  auto-route: true\n" +
		"  auto-detect-interface: true\n" +
		"  dns-hijack: [any:53]\n" +
		"  strict-route: false\n" +
		"  mtu: 1280\n" +
		"  endpoint-independent-nat: true\n"
}

// setTunEnabled 经内核 API 开/关 TUN，并回读确认真的生效。
func setTunEnabled(on bool) error {
	code, body, err := guardian.ctrl("PATCH", "/configs", map[string]interface{}{
		"tun": map[string]interface{}{"enable": on},
	})
	if err != nil {
		return fmt.Errorf("内核 API 不通：%v", err)
	}
	if code != 200 && code != 204 {
		return fmt.Errorf("内核拒绝 TUN 切换（HTTP %d）：%s", code, tailLines(string(body), 2))
	}
	code, body, err = guardian.ctrl("GET", "/configs", nil)
	if err != nil || code != 200 {
		return fmt.Errorf("TUN 状态回读失败")
	}
	var cfg struct {
		Tun struct {
			Enable bool `json:"enable"`
		} `json:"tun"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return fmt.Errorf("TUN 状态解析失败")
	}
	if cfg.Tun.Enable != on {
		return fmt.Errorf("TUN 未真正%s（多半是 wintun 驱动或权限问题）", map[bool]string{true: "启用", false: "关闭"}[on])
	}
	return nil
}

// applyTakeover 链路真通后按模式接管流量。opMu 已持有、guardian.mu 未持有。
// 返回人话说明（同时写入 modeNote 面板显示）。
func applyTakeover() string {
	mode := currentTakeoverMode()
	addr := fmt.Sprintf("127.0.0.1:%d", mixedPort())
	note := ""
	if isAndroid() {
		note = applyTakeoverAndroid(mode, addr)
		guardian.mu.Lock()
		guardian.modeNote = note
		guardian.mu.Unlock()
		return note
	}
	switch mode {
	case takeoverPort:
		// 不接管系统、不开 TUN，只留本地混合端口给其他软件填
		releaseTakeover()
		note = fmt.Sprintf("仅代理端口模式：本地代理 %s（SOCKS5/HTTP），系统流量不受影响", addr)
	case takeoverTUN:
		if !isAdmin() {
			sysProxyTakeover(addr)
			guardian.mu.Lock()
			guardian.sysProxyOn = true
			guardian.tunOn = false
			guardian.mu.Unlock()
			note = "虚拟网卡需要管理员权限：已先用系统代理接管（不断网）。点「以管理员重启」后重开连接即可用 TUN"
			break
		}
		if err := setTunEnabled(true); err != nil {
			sysProxyTakeover(addr)
			guardian.mu.Lock()
			guardian.sysProxyOn = true
			guardian.tunOn = false
			guardian.mu.Unlock()
			note = fmt.Sprintf("虚拟网卡开启失败（%v），已自动回退系统代理接管，不断网", err)
			break
		}
		// TUN 已接管全机流量，系统代理恢复原样避免双重代理
		sysProxyRestore()
		guardian.mu.Lock()
		guardian.sysProxyOn = false
		guardian.tunOn = true
		guardian.mu.Unlock()
		note = "虚拟网卡（TUN）已接管全机流量，不走系统代理的软件也覆盖"
	default:
		if guardian.tunOn {
			setTunEnabled(false)
		}
		sysProxyTakeover(addr)
		guardian.mu.Lock()
		guardian.sysProxyOn = true
		guardian.tunOn = false
		guardian.mu.Unlock()
		note = "系统代理已接管（停止连接自动恢复）"
	}
	guardian.mu.Lock()
	guardian.modeNote = note
	guardian.mu.Unlock()
	return note
}

// releaseTakeover 干净拆除接管：关 TUN、恢复系统代理。内核还活着时先 PATCH
// 关 TUN 再杀内核，路由由内核拆除；内核已死时 wintun 适配器随进程消失。
func releaseTakeover() {
	releaseVPN() // v31 安卓：拆全机接管（非安卓为空操作状态清理）
	guardian.mu.Lock()
	tunOn := guardian.tunOn
	guardian.tunOn = false
	guardian.sysProxyOn = false
	guardian.mu.Unlock()
	if tunOn {
		setTunEnabled(false) // 失败也不阻塞：杀内核后适配器自动消失
	}
	sysProxyRestore()
}

// switchTakeoverMode 切换接管模式；连接开着时立刻按新模式重新接管。
func switchTakeoverMode(m string) (string, error) {
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	m = setTakeoverMode(m)
	guardian.mu.Lock()
	on := guardian.warpOn || guardian.homeOn
	matches := takeoverActualMatches(m, guardian.tunOn, guardian.sysProxyOn)
	guardian.mu.Unlock()
	if on && matches {
		return "已是「" + takeoverModeLabel(m) + "」且已生效，不用重复切换", nil
	}
	if !on {
		note := fmt.Sprintf("接管模式已设为「%s」，开启连接后生效", takeoverModeLabel(m))
		guardian.mu.Lock()
		guardian.modeNote = note
		guardian.mu.Unlock()
		return note, nil
	}
	// 先拆旧接管再按新模式接管，中间不断网窗口极短且有回退
	releaseTakeover()
	return applyTakeover(), nil
}

// recoverNetwork 一键恢复网络：拆除一切接管（TUN+系统代理），连接状态不动，
// 用户觉得网络不对时先点这个，绝不被锁死在死隧道里。
func recoverNetwork() string {
	guardian.opMu.Lock()
	defer guardian.opMu.Unlock()
	releaseTakeover()
	note := "已恢复网络：虚拟网卡与系统代理接管都已拆除，系统流量走原网络"
	guardian.mu.Lock()
	guardian.modeNote = note
	guardian.mu.Unlock()
	return note
}

// modeStatusText 接管模式人话状态（v24）：开关选择与实际接管严格对齐，
// 未连接时明说「已选择，连接后生效」，不再出现 TUN 开关开着、
// 实际却显示未接管/仅端口的矛盾观感。
func modeStatusText(mode string, warpOn, homeOn, tunOn, sysProxyOn, admin bool) string {
	mode = normalizeTakeoverMode(mode)
	label := takeoverModeLabel(mode)
	if !warpOn && !homeOn {
		s := "已选择「" + label + "」，连接后生效（当前未接管）"
		if mode == takeoverTUN && !admin {
			s += "；虚拟网卡需要管理员权限，连接时会提示提权或先回退系统代理"
		}
		return s
	}
	switch mode {
	case takeoverTUN:
		if tunOn {
			return "虚拟网卡（TUN）已接管全机流量"
		}
		if sysProxyOn {
			return "已选择「虚拟网卡（TUN）」，但 TUN 未生效，实际由系统代理接管（看上方说明，多半是权限/驱动）"
		}
		return "已选择「虚拟网卡（TUN）」，正在接管…"
	case takeoverPort:
		return "仅代理端口：不接管系统，只开本地 SOCKS5/HTTP 端口给其他软件填"
	default:
		if sysProxyOn {
			return "系统代理已接管（停止连接自动恢复）"
		}
		return "已选择「系统代理」，正在接管…"
	}
}

// takeoverActualMatches 当前实际接管是否与所选模式一致（同模式重复
// 点击时不用拆了重接，避免无谓断一下）。
func takeoverActualMatches(mode string, tunOn, sysProxyOn bool) bool {
	switch normalizeTakeoverMode(mode) {
	case takeoverTUN:
		return tunOn
	case takeoverPort:
		return !tunOn && !sysProxyOn
	default:
		return sysProxyOn && !tunOn
	}
}

// modeStatusForPlatform 状态文案分平台（v31）：安卓只说全机接管真实
// 状态，桌面保持 v24 文案。
func modeStatusForPlatform(mode string, warpOn, homeOn, tunOn, sysProxyOn, vpnOn bool) string {
	if isAndroid() {
		return modeStatusTextAndroid(mode, warpOn, homeOn, vpnOn)
	}
	return modeStatusText(mode, warpOn, homeOn, tunOn, sysProxyOn, isAdmin())
}
