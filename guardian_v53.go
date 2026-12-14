package main

import "sync/atomic"

// v53 电脑 DNS 防污染：v35 起连接通后只置 dnsTunnelReady 标志、
// 不热重载，内核配置永远停在 bootstrap 国内 DNS，国外域名被
// 国内 DNS 污染（youtube-->104.244.42.197/2001::1、google-->
// 174.132.167.252/2001::1），隧道通也打不开。v53 连接判定
// 连通后后台热重载一次切 ready 态 DoH 经隧道解析并清 DNS
// 缓存，不阻塞连接路径、不卡进度；失败只记日志，下次重连再试。
var dnsReadyReloading atomic.Bool

func scheduleDNSReadyReload() {
	if isAndroid() {
		return // 安卓 usque 引擎 DNS 经隧道，无 Mihomo 配置可重载
	}
	if !dnsReadyReloading.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer dnsReadyReloading.Store(false)
		guardian.opMu.Lock()
		defer guardian.opMu.Unlock()
		guardian.mu.Lock()
		on := guardian.warpOn
		guardian.mu.Unlock()
		if !on || opErr() != nil {
			return
		}
		setDNSTunnelReady(true)
		reloaded, err := reloadGuardianConfigLocked()
		if err != nil || !reloaded {
			kernelLogMem.Write([]byte("v53 DNS 切 DoH 热重载未成功（国外域名可能被污染），重连再试\n"))
			return
		}
		// 清污染缓存：bootstrap 阶段国内 DNS 解析的假 IP 还在缓存里
		guardian.ctrl("POST", "/cache/dns/flush", nil)
		kernelLogMem.Write([]byte("v53 DNS 已切国外 DoH 经隧道解析（防污染），缓存已清\n"))
	}()
}
