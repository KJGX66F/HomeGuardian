//go:build !windows

package main

import (
	"fmt"
	"os/exec"
	"syscall"
)

func applyHidden(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func openBrowser(url string) {
	for _, c := range []string{"xdg-open", "open"} {
		if err := exec.Command(c, url).Start(); err == nil {
			return
		}
	}
}

func notifyUser(title, text string) {
	fmt.Printf("[%s] %s\n", title, text)
}
