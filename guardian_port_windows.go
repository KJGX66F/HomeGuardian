//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"strings"
)

// killOrphanKernelOnPorts 结束占着守护端口的自家旧 mihomo 孤儿进程。
// 只杀镜像名含 mihomo 且不含 verge/clash 的进程，避免误杀用户自己的
// Clash Verge 等客户端。返回是否杀掉过至少一个。
func killOrphanKernelOnPorts(ports []int) bool {
	killed := false
	for _, pid := range listeningPIDs(ports) {
		name := processImageName(pid)
		if !isOwnMihomoImage(name) {
			continue
		}
		cmd := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/F")
		applyHidden(cmd)
		if err := cmd.Run(); err == nil {
			killed = true
		}
	}
	return killed
}

func isOwnMihomoImage(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.Contains(n, "mihomo") {
		return false
	}
	// 用户自己的客户端内核不碰
	if strings.Contains(n, "verge") || strings.Contains(n, "clash") {
		return false
	}
	return true
}

// listeningPIDs 用 netstat 找监听指定端口的 PID
func listeningPIDs(ports []int) []int {
	cmd := exec.Command("netstat", "-ano") // v58 含 UDP：DNS 1053 孤儿占用也要查
	applyHidden(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	seen := map[int]bool{}
	var pids []int
	for _, ln := range strings.Split(string(out), "\n") {
		fields := strings.Fields(ln)
		// TCP  127.0.0.1:17890  0.0.0.0:0  LISTENING  1234
		// UDP  127.0.0.1:1053   *:*                    1234
		if len(fields) < 4 {
			continue
		}
		pidField := 0
		if strings.EqualFold(fields[0], "TCP") {
			if len(fields) < 5 || !strings.EqualFold(fields[3], "LISTENING") {
				continue
			}
			pidField = 4
		} else if strings.EqualFold(fields[0], "UDP") {
			pidField = 3
		} else {
			continue
		}
		local := fields[1]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil || !want[port] {
			continue
		}
		pid, err := strconv.Atoi(fields[pidField])
		if err != nil || pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		pids = append(pids, pid)
	}
	return pids
}

func processImageName(pid int) string {
	cmd := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH")
	applyHidden(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	// "mihomo-v1.19.34-compatible.exe","1234",...
	s := strings.TrimSpace(string(out))
	if !strings.HasPrefix(s, "\"") {
		return ""
	}
	parts := strings.SplitN(s, "\",\"", 2)
	return strings.Trim(parts[0], "\"")
}
