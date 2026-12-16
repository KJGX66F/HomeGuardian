package main

import (
	"os"
	"strings"
	"testing"
)

func TestV617PsiphonTrigger(t *testing.T) {
	if psiphonShouldTrigger(false, true, false) {
		t.Fatal("正常连通不应触发")
	}
	if psiphonShouldTrigger(false, false, false) {
		t.Fatal("未全灭不应触发")
	}
	if !psiphonShouldTrigger(false, false, true) {
		t.Fatal("全灭应触发")
	}
	if !psiphonShouldTrigger(true, true, false) {
		t.Fatal("强制应触发")
	}
}

func TestV617PsiphonMissingCoreHonest(t *testing.T) {
	err := startPsiphonFallback()
	if err == nil || !strings.Contains(err.Error(), "Psiphon") {
		t.Fatalf("缺核心应明说: %v", err)
	}
}

func TestV617PanelForceSwitch(t *testing.T) {
	b, _ := os.ReadFile("guardian_panel.html")
	if !strings.Contains(string(b), "swPsiphonForce") || !strings.Contains(string(b), "强制 Psiphon") {
		t.Fatal("面板缺强制开关")
	}
}
