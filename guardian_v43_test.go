package main

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// v43 真机 v42：内核日志 Mixed proxy listening，界面卡 38% 三分钟。
// 根因：只认控制 API /version==200，单次 8 秒 × 40 次最长约 340 秒。
func TestV43KernelReadyEitherPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if !kernelPortConnectable(port) {
		t.Fatal("监听端口应可连")
	}
	ready, via := waitKernelReady(context.Background(), 2*time.Second,
		func() (bool, string) {
			if kernelPortConnectable(port) {
				return true, "混合端口可连"
			}
			return false, ""
		}, func() string { return "" })
	if !ready || via == "" {
		t.Fatalf("任一端口可连应就绪 ready=%v via=%s", ready, via)
	}
}

func TestV43KernelReadyHardTimeout(t *testing.T) {
	if kernelReadyTimeout != 10*time.Second {
		t.Fatalf("就绪硬超时应10秒: %v", kernelReadyTimeout)
	}
	start := time.Now()
	ready, via := waitKernelReady(context.Background(), 300*time.Millisecond,
		func() (bool, string) { return false, "" },
		func() string { return "" })
	if ready || via != "超时" {
		t.Fatalf("应超时未就绪 ready=%v via=%s", ready, via)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("超时不应拖长: %v", time.Since(start))
	}
	// 内核退出立刻返回，不等满超时
	ready, _ = waitKernelReady(context.Background(), 10*time.Second,
		func() (bool, string) { return false, "" },
		func() string { return "exit status 1" })
	if ready {
		t.Fatal("内核退出不应就绪")
	}
}

func TestV43VersionAndWiring(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("版本未升 v43: %s %s", guardianVersion, guardianVersionLabel)
	}
	src, err := os.ReadFile("guardian.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"waitKernelReady(currentOpContext(), kernelReadyTimeout",
		"kernelPortConnectable(mixedPort())",
		"kernelPortConnectable(ctrlPort())",
		"v43内核就绪",
		"内核启动超时",
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("guardian.go 缺 v43 逻辑: %s", want)
		}
	}
	if strings.Contains(string(src), `guardian.ctrl("GET", "/version"`) {
		t.Fatal("就绪不应再只认控制 API /version")
	}
}
