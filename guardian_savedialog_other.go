//go:build !windows

package main

import "errors"

// 非 Windows（本地测试/安卓壳）没有系统保存窗口，面板回退浏览器下载。
var errSaveDialogUnsupported = errors.New("当前系统不支持保存窗口，已改用浏览器下载")

func saveFileDialog(defaultName, filterDesc, filterExt, title string) (string, bool, error) {
	return "", false, errSaveDialogUnsupported
}
