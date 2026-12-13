package main

import "testing"

func TestLaunchActionSingleInstance(t *testing.T) {
	if got := launchAction(true); got != "show-existing" {
		t.Fatalf("已有实例应只唤起窗口，got %s", got)
	}
	if got := launchAction(false); got != "open-window" {
		t.Fatalf("无实例应打开新窗口，got %s", got)
	}
}
