package main

// 家宽猎手（HomeIPHunter 原型，免费家宽节点提取）
// 无参数（双击）= 住宅守护原生窗口（Windows，WebView2 内嵌面板，单实例）；
// 缺 WebView2 运行时回退旧流程：拉起 --serve 后台，自动开浏览器面板。
// --serve / FVG_NO_BROWSER=1（安卓壳）= 直接跑后台服务。

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"time"
)

func listenAddr() string {
	if v := os.Getenv("FVG_LISTEN"); v != "" {
		return v
	}
	return "127.0.0.1:8767"
}

func panelAlive(addr string) bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + addr + "/api/status")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func main() {
	addr := listenAddr()
	serveMode := os.Getenv("FVG_NO_BROWSER") == "1"
	for _, a := range os.Args[1:] {
		if a == "--serve" {
			serveMode = true
		}
	}
	if serveMode {
		sysProxyCleanupStale() // v61.6 清上次异常退出残留代理
		installAndroidDNS()    // 安卓模式下先装好 DNS 解析器再做任何拉取；桌面版自动跳过
		loadCacheIntoStore()   // 先展示缓存，后台刷新覆盖
		go func() { _ = refresh() }()
		if err := serve(addr); err != nil {
			fmt.Fprintln(os.Stderr, "serve:", err)
			os.Exit(1)
		}
		return
	}
	// 原生窗口模式（Windows）：像正常软件一样打开自己的窗口，不开浏览器
	if runNativeWindow(addr) {
		return
	}
	// 启动器模式（回退）
	if !panelAlive(addr) {
		self, err := os.Executable()
		if err != nil {
			notifyUser("家宽猎手", "启动失败："+err.Error())
			return
		}
		cmd := exec.Command(self, "--serve")
		applyHidden(cmd)
		if err := cmd.Start(); err != nil {
			notifyUser("家宽猎手", "启动后台失败："+err.Error())
			return
		}
		for i := 0; i < 40 && !panelAlive(addr); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	openBrowser("http://" + addr + "/")
}
