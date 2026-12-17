package main

// v61.8.2 免责声明闸门：每次打开软件，面板先弹窗显示声明原文，
// 点「同意并使用」才放行；不同意直接退出（面板走退出流程）。
// 同意状态只存内存、不落盘，下次打开重新弹窗。后端同时拦截
// 连接开启/注册接口，未同意时即使绕过面板也开不了连接。

import (
	"net/http"
	"sync/atomic"
)

const disclaimerText = "仅供交流学习与技术研究使用，请遵守所在国家和地区法律法规。下载后请在 24 小时内删除，不得用于任何违法用途。使用者自行承担一切后果，作者不承担任何责任。"

var disclaimerAgreedFlag atomic.Bool

func disclaimerAgreed() bool { return disclaimerAgreedFlag.Load() }

// requireDisclaimer 未同意时回错误并返回 false，调用方直接 return。
func requireDisclaimer(w http.ResponseWriter) bool {
	if disclaimerAgreed() {
		return true
	}
	writeJSON(w, map[string]interface{}{"ok": false, "error": "请先阅读并同意免责声明", "disclaimer": disclaimerText})
	return false
}

func registerDisclaimerRoute(mux *http.ServeMux) {
	mux.HandleFunc("/api/guardian/disclaimer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		disclaimerAgreedFlag.Store(true)
		writeJSON(w, map[string]interface{}{"ok": true})
	})
}
