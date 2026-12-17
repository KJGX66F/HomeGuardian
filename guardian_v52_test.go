package main

import (
	"os"
	"strings"
	"testing"
)

// v52 断开秒响应保留；BBR 已于 v56 回退（实测拖速），不再断言。
func TestV52FastStopKept(t *testing.T) {
	if guardianVersion != "v61.8.10" {
		t.Fatal(guardianVersion)
	}
	o, _ := os.ReadFile("guardian_op.go")
	if !strings.Contains(string(o), "300 * time.Millisecond") {
		t.Fatal("断开仍等拆除")
	}
}
