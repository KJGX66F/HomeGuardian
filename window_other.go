//go:build !windows

package main

// 非 Windows（安卓壳等）没有原生窗口，走原有后台+浏览器流程。
func runNativeWindow(addr string) bool { return false }

// launchAction 与 Windows 版保持同一决策语义，供单测覆盖。
func launchAction(mutexExists bool) string {
	if mutexExists {
		return "show-existing"
	}
	return "open-window"
}
