package main

// 首次打开与重置/卸载（v27）：
// - 首次打开（无 WARP 账户）不再悄悄自动注册，面板弹欢迎提示三选一：
//   注册新账户 / 导入已有密钥 / 稍后再说。
// - 设置页「危险区」：重置为首次打开、卸载。执行前必须弹窗说清后果，
//   确认后才执行；只删自家数据目录，路径校验不过绝不动手。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 后果文案（面板弹窗与测试共用同一份说法，避免两边不一致）
const (
	resetConsequenceText = "重置为首次打开将删除全部 WARP 账户密钥和设置，两个连接会断开、系统代理恢复原样。端点缓存和上次最快端点（非敏感数据）会保留，重置后不用从零测速。\n\n" +
		"⚠️ 密钥没有导出备份就找不回来，下次打开需要重新注册 WARP 账户。\n\n" +
		"建议先去「账户」页导出密钥备份，再回来重置。"
	uninstallConsequenceText = "卸载将删除全部 WARP 账户密钥、设置、缓存和软件数据目录，两个连接会断开、系统代理恢复原样，程序随即退出。\n\n" +
		"⚠️ 密钥没有导出备份就找不回来；exe 文件本身需要你在退出后手动删除。\n\n" +
		"建议先去「账户」页导出密钥备份，再回来卸载。"
)

// isFirstRun 首次打开判定：本机还没有任何 WARP 账户。
func isFirstRun() bool {
	return len(loadWarpAccounts().Accounts) == 0
}

// validateGuardianDataDir 校验要清理的目录确实是自家数据目录
// （…/HomeIPHunter/guardian），防止路径算错误删用户其他文件。
func validateGuardianDataDir(dir string) error {
	clean := filepath.Clean(dir)
	if filepath.Base(clean) != "guardian" || filepath.Base(filepath.Dir(clean)) != "HomeIPHunter" {
		return fmt.Errorf("数据目录路径不对（%s），为安全起见不执行删除", clean)
	}
	// 解析符号链接后再校验一次，防链接指向别处
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		if filepath.Base(resolved) != "guardian" || filepath.Base(filepath.Dir(resolved)) != "HomeIPHunter" {
			return fmt.Errorf("数据目录链接指向异常（%s），为安全起见不执行删除", resolved)
		}
	}
	// 深度太浅（接近根目录）同样拒绝
	if len(strings.Split(clean, string(filepath.Separator))) < 3 {
		return fmt.Errorf("数据目录路径太浅（%s），为安全起见不执行删除", clean)
	}
	return nil
}

// resetKeepFiles 重置保留的非敏感文件（v28）：端点缓存 + 上次最快端点，
// 重置后注册新账户不用从零全池测速，也保证离线有端点可拨。
var resetKeepFiles = map[string]bool{
	"endpoints-cache.json": true,
	"warp-last-good.json":  true,
}

// wipeGuardianDataDir 清空自家数据目录内容。keepReset=true 时保留内核 exe
// 与端点缓存/上次好端点（重置用）；卸载传 false 全删。
// 目录本身保留（重置后程序还要继续用）。只删目录直属条目，不跟随链接删外部。
func wipeGuardianDataDir(dir string, keepReset bool) error {
	if err := validateGuardianDataDir(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var failed []string
	for _, e := range entries {
		name := e.Name()
		if keepReset && resetKeepFiles[name] {
			continue
		}
		if keepReset && strings.HasPrefix(strings.ToLower(name), "mihomo") && strings.HasSuffix(strings.ToLower(name), ".exe") {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			failed = append(failed, name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("有文件没删掉（可能被占用）：%s", strings.Join(failed, "、"))
	}
	return nil
}

// resetGuardianStateInMemory 重置后把内存状态回到首次打开的样子，
// 面板下一次轮询就会看到 firstRun 并弹欢迎提示。
func resetGuardianStateInMemory() {
	guardian.mu.Lock()
	guardian.warpOn, guardian.homeOn = false, false
	guardian.warpStarting, guardian.homeStarting = false, false
	guardian.warpPhase, guardian.homePhase, guardian.phase = "", "", ""
	guardian.warpPct, guardian.homePct = 0, 0
	guardian.warpFront, guardian.warpExitIP, guardian.exitIP = "", "", ""
	guardian.warpDelay = 0
	guardian.warpError, guardian.lastError, guardian.modeNote, guardian.portNote = "", "", "", ""
	guardian.warpResults, guardian.frontResults, guardian.homeRank = nil, nil, nil
	guardian.endpointRank = nil
	guardian.manualEndpoint = ""
	guardian.currentHome, guardian.currentIP = "", ""
	guardian.backups = nil
	guardian.failovers = 0
	guardian.homeFallbackNote = ""
	guardian.preferredHomeIP = ""
	guardian.selfCheck = selfCheckState{}
	guardian.selfCheckAutoRepairDone = false
	guardian.mu.Unlock()
	setDNSTunnelReady(false)
	setDNSDegraded(false)
	setMasqueRegStatus("未注册：首次打开请先注册或导入 WARP 账户")
}

// resetToFirstRun 重置为首次打开：停连接、恢复系统代理、清账户/设置/缓存。
func resetToFirstRun() error {
	guardianShutdownAll()
	if err := wipeGuardianDataDir(guardianDir(), true); err != nil {
		return err
	}
	resetGuardianStateInMemory()
	return nil
}

// uninstallGuardian 卸载：停连接、恢复系统代理、清全部数据目录（含内核与
// WebView2 数据）。exe 本身运行中删不掉，面板提示用户退出后手动删除。
func uninstallGuardian() error {
	guardianShutdownAll()
	dir := guardianDir()
	if err := wipeGuardianDataDir(dir, false); err != nil {
		return err
	}
	// WebView2 数据在同级 webview2 目录，同样校验父目录后才删
	webviewDir := filepath.Join(filepath.Dir(dir), "webview2")
	if filepath.Base(filepath.Dir(webviewDir)) == "HomeIPHunter" {
		os.RemoveAll(webviewDir)
	}
	resetGuardianStateInMemory()
	return nil
}
