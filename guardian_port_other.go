//go:build !windows

package main

// 非 Windows 不做孤儿进程清理，端口被占时走自动换端口路径。
func killOrphanKernelOnPorts(ports []int) bool { return false }
