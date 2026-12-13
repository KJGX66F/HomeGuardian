//go:build windows

package main

// 住宅守护原生窗口：双击 exe 打开自己的软件窗口（WebView2 内嵌面板），
// 不再开浏览器标签页。go-webview2 是纯 Go 实现，CGO_ENABLED=0 可交叉编译。
// WebView2 运行时是 Windows 本机组件；缺失时不下载、不联网，回退浏览器打开面板。

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	mutexName     = guardianMutexName
	wmClose       = 0x0010
	wmSetIcon     = 0x0080
	iconSmall     = 0
	iconBig       = 1
	swHide        = 0
	swShow        = 5
	swRestore     = 9
	gwlpWndProc   = -4
	mbYesNo       = 0x00000004
	mbIconQuest   = 0x00000020
	idYes         = 6
	errorAlready  = 183
	webview2CLSID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
)

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW   = kernel32DLL.NewProc("CreateMutexW")
	procFindWindowW    = user32DLL.NewProc("FindWindowW")
	procShowWindow     = user32DLL.NewProc("ShowWindow")
	procSetForeground  = user32DLL.NewProc("SetForegroundWindow")
	procSetWindowLongP = user32DLL.NewProc("SetWindowLongPtrW")
	procCallWindowProc = user32DLL.NewProc("CallWindowProcW")
	procSendMessageW   = user32DLL.NewProc("SendMessageW")
	shell32DLL         = syscall.NewLazyDLL("shell32.dll")
	procExtractIconExW = shell32DLL.NewProc("ExtractIconExW")

	singleMutexHandle uintptr // 持有到进程退出，单实例锁
	origWndProc       uintptr
	nativeHwnd        uintptr
)

// launchAction 单实例决策：已有窗口实例时只唤起；没有则本进程开窗。
func launchAction(mutexExists bool) string {
	if mutexExists {
		return "show-existing"
	}
	return "open-window"
}

// webview2RuntimePresent 查注册表确认 WebView2 运行时在本机（只读本机，不联网）。
func webview2RuntimePresent() bool {
	paths := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + webview2CLSID},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + webview2CLSID},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + webview2CLSID},
	}
	for _, p := range paths {
		k, err := registry.OpenKey(p.root, p.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		pv, _, err := k.GetStringValue("pv")
		k.Close()
		if err == nil && pv != "" && pv != "0.0.0.0" {
			return true
		}
	}
	return false
}

func acquireSingleInstance() bool {
	name, _ := syscall.UTF16PtrFromString(mutexName)
	h, _, errno := procCreateMutexW.Call(0, 1, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return true // 锁创建失败不阻断启动，按单开处理
	}
	singleMutexHandle = h
	return errno != nil && errno.(syscall.Errno) == errorAlready
}

func showExistingWindow() bool {
	title, _ := syscall.UTF16PtrFromString(windowTitle)
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return false
	}
	procShowWindow.Call(hwnd, swRestore)
	procShowWindow.Call(hwnd, swShow)
	procSetForeground.Call(hwnd)
	return true
}

// closeWndProc 拦截关窗口：确认完全退出，或隐藏到后台继续守护
// （再次双击 exe 单实例唤起）。其余消息转交原窗口过程。
func closeWndProc(hwnd, msg, wp, lp uintptr) uintptr {
	if msg == wmClose {
		text, _ := syscall.UTF16PtrFromString("完全退出住宅守护？\n\n选「是」：停两个连接、恢复系统代理、退出程序。\n选「否」：窗口藏到后台继续守护，再次双击软件图标可重新打开。")
		title, _ := syscall.UTF16PtrFromString(windowTitle)
		r, _, _ := procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), mbYesNo|mbIconQuest)
		if r == idYes {
			guardianShutdownAll()
			os.Exit(0)
		}
		procShowWindow.Call(hwnd, swHide)
		return 0
	}
	r, _, _ := procCallWindowProc.Call(origWndProc, hwnd, msg, wp, lp)
	return r
}

func setWindowIcon(hwnd uintptr) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	path, _ := syscall.UTF16PtrFromString(self)
	var big, small uintptr
	procExtractIconExW.Call(uintptr(unsafe.Pointer(path)), 0,
		uintptr(unsafe.Pointer(&big)), uintptr(unsafe.Pointer(&small)), 1)
	if big != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, iconBig, big)
	}
	if small != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, small)
	}
}

// runNativeWindow 双击启动入口：单实例 + 本进程起面板服务 + 原生窗口。
// 返回 false 表示原生窗口不可用（缺 WebView2 运行时），调用方回退浏览器。
func runNativeWindow(addr string) bool {
	if launchAction(acquireSingleInstance()) == "show-existing" && showExistingWindow() {
		return true
	}
	// 锁在但当前版本窗口找不到：多半是旧版本后台还在跑（标题不同），
	// 继续走下面的接管流程——让旧版干净退出，新版开自己的窗口，
	// 不再把用户送回旧版面板。
	if !webview2RuntimePresent() {
		notifyUser(windowTitle, "这台电脑缺少 WebView2 运行时，先用浏览器打开面板（功能一样）。")
		return false
	}
	// 旧版后台还占着面板端口：先让它干净退出（恢复代理、杀内核），新版接管
	if panelAlive(addr) {
		c := &http.Client{Timeout: 3 * time.Second}
		if resp, err := c.Post("http://"+addr+"/api/exit", "application/json", nil); err == nil {
			resp.Body.Close()
		}
		for i := 0; i < 20 && panelAlive(addr); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !panelAlive(addr) {
		loadCacheIntoStore()
		go func() { _ = refresh() }()
		go func() { _ = serve(addr) }()
		for i := 0; i < 40 && !panelAlive(addr); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	dataPath := ""
	if local, err := os.UserCacheDir(); err == nil {
		dataPath = filepath.Join(local, "HomeIPHunter", "webview2")
		_ = os.MkdirAll(dataPath, 0o700)
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  windowTitle,
			Width:  1100,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		notifyUser(windowTitle, "原生窗口打开失败，先用浏览器打开面板（功能一样）。")
		return false
	}
	nativeHwnd = uintptr(w.Window())
	setWindowIcon(nativeHwnd)
	// 子类化窗口过程拦截关窗口（确认退出 / 后台继续守护）
	cb := windows.NewCallback(closeWndProc)
	gwlp := gwlpWndProc // 变量转换避免常量溢出 uintptr
	orig, _, _ := procSetWindowLongP.Call(nativeHwnd, uintptr(gwlp), cb)
	origWndProc = orig
	w.Navigate("http://" + addr + "/")
	w.Run()
	return true
}
