package main

import "strings"

// 版本号单点定义（v29）：原生窗口标题、面板标题、状态接口、打包文件名
// 全部从这里取，避免再出现面板 v23、窗口标题还写 v20 的漏改。
// 升版只改 guardianVersion / guardianVersionLabel 两行。
const (
	guardianVersion      = "v61.8.10"
	guardianVersionLabel = "v61.8.10"
	windowTitle          = "住宅守护 " + guardianVersion
	// 单实例锁名不带版本号：新旧版本共用一把锁，升级时新版能接管旧版
	// 后台（让旧版干净退出再开新窗口），不会两个版本同时跑。
	guardianMutexName = `Local\HomeIPHunter-Guardian`
)

// renderGuardianPanel 把面板 HTML 里的版本占位符换成当前版本标签。
func renderGuardianPanel(html string) string {
	return strings.ReplaceAll(html, "__GUARDIAN_VERSION_LABEL__", guardianVersionLabel)
}
