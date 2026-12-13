//go:build windows

package main

// 管理员检测与 UAC 提权重启（TUN 虚拟网卡需要管理员权限）。
// 只用本机系统 API，不向任何外部地址发送数据。

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	adminShell32       = syscall.NewLazyDLL("shell32.dll")
	procAdminCheck     = adminShell32.NewProc("IsUserAnAdmin")
	procAdminShellExec = adminShell32.NewProc("ShellExecuteW")
)

func isAdmin() bool {
	r, _, _ := procAdminCheck.Call()
	return r != 0
}

// elevateRestart 以管理员身份重启本程序（弹 UAC，用户确认后新进程接管）。
// 调用方负责先停连接恢复网络，再退出当前进程。
func elevateRestart() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	// 透传原参数（如 --serve），保证提权后形态不变
	params, _ := syscall.UTF16PtrFromString(joinArgs(os.Args[1:]))
	r, _, _ := procAdminShellExec.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		0,
		1, // SW_SHOWNORMAL
	)
	if r <= 32 {
		return fmt.Errorf("提权被取消或失败（代码 %d），继续用系统代理模式也可以", r)
	}
	return nil
}

func joinArgs(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += `"` + a + `"`
	}
	return out
}
