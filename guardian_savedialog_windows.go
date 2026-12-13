//go:build windows

package main

// 系统保存对话框（v29）：导出密钥/BUG 报告弹 Windows 保存窗口选位置，
// 不再走浏览器默认下载（重名自动加 (1)、找不到文件）。纯 syscall 调
// comdlg32 GetSaveFileNameW，无 CGO。

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

var errSaveDialogUnsupported = errors.New("当前系统不支持保存窗口，已改用浏览器下载")

var (
	comdlg32DLL         = syscall.NewLazyDLL("comdlg32.dll")
	procGetSaveFileName = comdlg32DLL.NewProc("GetSaveFileNameW")
	procCommDlgError    = comdlg32DLL.NewProc("CommDlgExtendedError")
)

const (
	ofnOverwritePrompt = 0x00000002
	ofnPathMustExist   = 0x00000800
	ofnNoChangeDir     = 0x00000008
	ofnExplorer        = 0x00080000
)

// openFilenameW 对应 Win32 OPENFILENAMEW（64 位布局）
type openFilenameW struct {
	StructSize    uint32
	Owner         uintptr
	Instance      uintptr
	Filter        *uint16
	CustomFilter  *uint16
	MaxCustFilter uint32
	FilterIndex   uint32
	File          *uint16
	MaxFile       uint32
	FileTitle     *uint16
	MaxFileTitle  uint32
	InitialDir    *uint16
	Title         *uint16
	Flags         uint32
	FileOffset    uint16
	FileExtension uint16
	DefExt        *uint16
	CustData      uintptr
	FnHook        uintptr
	TemplateName  *uint16
	PvReserved    uintptr
	DwReserved    uint32
	FlagsEx       uint32
}

// saveFileDialog 弹保存窗口。cancelled=true 表示用户取消（不算错误）。
func saveFileDialog(defaultName, filterDesc, filterExt, title string) (path string, cancelled bool, err error) {
	buf := make([]uint16, 1024)
	name16, _ := syscall.UTF16FromString(defaultName)
	copy(buf, name16)
	filter16, _ := syscall.UTF16FromString(filterDesc + "\x00*." + filterExt + "\x00所有文件\x00*.*\x00\x00")
	title16, _ := syscall.UTF16PtrFromString(title)
	defExt16, _ := syscall.UTF16PtrFromString(filterExt)
	ofn := openFilenameW{
		Owner:       nativeHwnd,
		Filter:      &filter16[0],
		FilterIndex: 1,
		File:        &buf[0],
		MaxFile:     uint32(len(buf)),
		Title:       title16,
		Flags:       ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
		DefExt:      defExt16,
	}
	ofn.StructSize = uint32(unsafe.Sizeof(ofn))
	r, _, _ := procGetSaveFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		code, _, _ := procCommDlgError.Call()
		if code == 0 {
			return "", true, nil // 用户取消
		}
		return "", false, fmt.Errorf("保存窗口打开失败（错误码 %d）", code)
	}
	return syscall.UTF16ToString(buf), false, nil
}
