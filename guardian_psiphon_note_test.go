package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// #8：Psiphon 提示不得盖住真实握手失败原因
func TestPsiphonNoteNeverCoversRealError(t *testing.T) {
	real := errors.New("WARP 端点全部连不上（usque 引擎握手失败）：tls handshake failure")
	psi := errors.New("Psiphon 应急核心未内置（缺官方网络凭据）")
	msg := warpErrorWithPsiphonNote(real, psi)
	if !strings.HasPrefix(msg, real.Error()) || !strings.Contains(msg, "附注：Psiphon") {
		t.Fatalf("真实错误必须排第一、Psiphon 只作附注: %s", msg)
	}
	if warpErrorWithPsiphonNote(real, nil) != real.Error() {
		t.Fatal("无 Psiphon 错误时只显示真实错误")
	}
	b, _ := os.ReadFile("guardian.go")
	s := string(b)
	if strings.Contains(s, "guardian.warpError = err.Error()\n\t\t\tguardian.mu.Unlock()\n\t\t\treturn err\n\t\t}\n\t\treturn nil\n\t}\n\tif isAndroid()") {
		t.Fatal("强制 Psiphon 失败仍直接报错挡住 MASQUE")
	}
	if !strings.Contains(s, "psiphonForceErr") || !strings.Contains(s, "warpErrorWithPsiphonNote(err, perr)") {
		t.Fatal("强制失败回退 MASQUE / 真实错误优先逻辑缺失")
	}
	h, _ := os.ReadFile("guardian_panel.html")
	if !strings.Contains(string(h), "swP.classList.toggle('on',!!d.psiphonForce)") || !strings.Contains(string(h), "d.psiphonNote") {
		t.Fatal("面板必须回显强制开关状态与 Psiphon 提示行")
	}
}
