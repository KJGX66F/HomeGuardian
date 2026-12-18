package main

import (
	"os"
	"path/filepath"
	"strings"
)

// v61.8.16 链式加速总开关：关时不走机场/本地代理前置，住宅只经
// 连接① WARP；已保存订阅保留，重新打开恢复。默认开，老用户无感。
func chainEnabledFile() string { return filepath.Join(guardianDir(), "chain.txt") }

func chainEnabled() bool {
	b, err := os.ReadFile(chainEnabledFile())
	if err != nil {
		return true // 无设置文件 = 默认开
	}
	return strings.TrimSpace(string(b)) != "0"
}

func saveChainEnabled(on bool) {
	v := "1"
	if !on {
		v = "0"
	}
	os.WriteFile(chainEnabledFile(), []byte(v), 0o600)
}
