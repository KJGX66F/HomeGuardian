package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestV618DisclaimerGate(t *testing.T) {
	disclaimerAgreedFlag.Store(false)
	defer disclaimerAgreedFlag.Store(false)

	rec := httptest.NewRecorder()
	if requireDisclaimer(rec) {
		t.Fatal("未同意不应放行")
	}
	if !strings.Contains(rec.Body.String(), "免责声明") {
		t.Fatalf("未同意应回声明提示: %s", rec.Body.String())
	}

	mux := http.NewServeMux()
	registerDisclaimerRoute(mux)
	req := httptest.NewRequest("POST", "/api/guardian/disclaimer", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 || !disclaimerAgreed() {
		t.Fatalf("同意接口应放行: code=%d agreed=%v", rec.Code, disclaimerAgreed())
	}
	if !requireDisclaimer(httptest.NewRecorder()) {
		t.Fatal("同意后应放行")
	}
}

func TestV618DisclaimerTextEverywhere(t *testing.T) {
	for _, f := range []string{"README.md", "guardian_panel.html"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), disclaimerText) {
			t.Fatalf("%s 缺免责声明原文", f)
		}
	}
	b, _ := os.ReadFile("guardian_panel.html")
	for _, want := range []string{"disclaimerMask", "btnDisclaimerAgree", "btnDisclaimerDisagree", "同意并使用", "不同意，退出软件"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("面板缺 %s", want)
		}
	}
}

// v61.8.10：免责声明弹窗保持原绿色 modal 样式（用户决定不用红色）。
func TestV618DisclaimerOriginalStyle(t *testing.T) {
	b, err := os.ReadFile("guardian_panel.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "#disclaimerMask .modal{background:#2b0a0a") {
		t.Fatal("免责声明弹窗不应为红色样式")
	}
	if !strings.Contains(s, ".modal{background:#052e16;border:1px solid #22c55e") {
		t.Fatal("通用 .modal 应保持绿色")
	}
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `android:versionCode="61810"`) ||
		!strings.Contains(string(m), `android:versionName="0.61.8.10-prototype"`) {
		t.Fatal("android 版本未同步 v61.8.10 / 6185")
	}
}
