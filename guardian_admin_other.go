//go:build !windows

package main

import (
	"fmt"
	"os"
)

func isAdmin() bool { return os.Geteuid() == 0 }

func elevateRestart() error {
	return fmt.Errorf("当前平台不支持自动提权，请用管理员/root 身份重新运行")
}
