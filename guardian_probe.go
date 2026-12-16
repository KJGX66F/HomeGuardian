package main

// v40 IP 直连探活。真机 v39 BUG 报告：卡「端点通了，正在真流量
// 验证…」，内核日志国外 DNS 被污染——www.google.com AAAA -->
// [2001::1]、A --> [104.244.42.197] from udp://8.8.8.8:53。
// v38 把探活域名 DNS 改走国外 DoH/UDP 直连，但在用户网络上直连
// 国外 UDP/DoH 本身就被污染/干扰，解析结果是假 IP，探活经隧道
// 拨假 IP 永远不通。域名探活这条路在这种网络上走不通。
//
// v40 对策：真流量探活改 IP 字面量目标，经本地 mixed 代理端口
// 进隧道请求 https://1.1.1.1/cdn-cgi/trace（备用 1.0.0.1 与
// IPv6 字面量），完全不依赖域名解析；trace 返回 ip=/warp= 字段
// 才算通（warp=on 说明出口是 WARP，家宽出口 warp=off 但 ip=
// 存在同样算通）。规则把探活 IP 固定走出口组（见
// guardian_route.go）。测速 delay 与出口 IP 测量同样改 trace
// IP 直连。DNS：bootstrap 只用国内 DNS、不直连国外 DNS；隧道
// 通后（ready）DoH 经出口组走隧道内解析。
// 多目标并行、整体硬超时 probeTimeout（4 秒）、失败原因与诊断
// 进状态/BUG 报告、连接 90 秒看门狗——v38/v39 机制保留。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// probeTargets v40 IP 字面量探活目标：Cloudflare trace 接口，
// 经代理进隧道请求，不查 DNS。任一通（200 且 trace 含 ip=）即通。
var probeTargets = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://1.0.0.1/cdn-cgi/trace",
	"https://[2606:4700:4700::1001]/cdn-cgi/trace",
}

// probeIPs 探活 IP：规则固定走出口组（guardian_route.go），
// 全局直连模式也不误伤探活。
var probeIPs = []string{"1.1.1.1", "1.0.0.1"}

// probeIP6s 探活 IPv6 字面量（同上，IP-CIDR6 规则走出口组）。
var probeIP6s = []string{"2606:4700:4700::1001"}

// traceURL 出口 IP 测量/测速共用的 IP 直连目标。
const traceURL = "https://1.1.1.1/cdn-cgi/trace"
const traceURLBackup = "https://1.0.0.1/cdn-cgi/trace"

// parseTrace 解析 Cloudflare trace 响应（key=value 每行一条），
// 返回出口 ip 与 warp 状态（on/off/plus）。无 ip= 视为无效。
func parseTrace(body string) (ip, warp string) {
	for _, ln := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "warp":
			warp = v
		}
	}
	return ip, warp
}

type probeResult struct {
	OK      bool
	Target  string   // 通了的目标，或最后一个失败目标
	Err     string   // 人话失败原因（全部失败时）
	Diag    []string // v39 每目标开始/结束/耗时/错误诊断
	Elapsed time.Duration
}

// classifyProbeError 把探活错误归类成人话，写进状态/BUG 报告。
func classifyProbeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "超时无响应"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS 解析失败"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "超时无响应"
	case strings.Contains(s, "connection refused"):
		return "连接被拒绝（内核/隧道没接）"
	case strings.Contains(s, "connection reset") || strings.Contains(s, "forcibly closed"):
		return "连接被重置（隧道数据面不通）"
	case strings.Contains(s, "no such host"):
		return "DNS 解析失败"
	default:
		return "请求失败"
	}
}

// probeDoFunc 单目标探活：返回 HTTP 状态码。测试可替换。
type probeDoFunc func(ctx context.Context, target string) (int, error)

func probeViaMixedPort(ctx context.Context, target string) (int, error) {
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort()))}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if strings.Contains(target, "/cdn-cgi/trace") {
		// v40：trace 必须带 ip= 才算真流量通；warp=on/off 都算
		// （家宽出口 warp=off）。拿到假响应/劫持页没有 ip= 不算通。
		if ip, _ := parseTrace(string(b)); ip == "" {
			return resp.StatusCode, fmt.Errorf("trace 响应无 ip 字段（可能被劫持）")
		}
	}
	return resp.StatusCode, nil
}

// probeTargetsParallel 多目标并行探活：任一 200/204 即通并立刻返回；
// 全部失败或整体超时返回失败原因。整体硬超时 timeout，不无限等。
func probeTargetsParallel(parent context.Context, targets []string, timeout time.Duration, do probeDoFunc) probeResult {
	if len(targets) == 0 {
		return probeResult{Err: "没有探活目标"}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	started := time.Now()
	type one struct {
		target  string
		code    int
		err     error
		elapsed time.Duration
	}
	ch := make(chan one, len(targets))
	var diag []string
	for _, t := range targets {
		diag = append(diag, fmt.Sprintf("探活开始 %s", probeHost(t)))
		go func(t string) {
			s := time.Now()
			code, err := do(ctx, t)
			ch <- one{t, code, err, time.Since(s)}
		}(t)
	}
	var errs []string
	for i := 0; i < len(targets); i++ {
		select {
		case r := <-ch:
			if r.err == nil && (r.code == 204 || r.code == 200) {
				diag = append(diag, fmt.Sprintf("探活通 %s HTTP %d 耗时 %dms", probeHost(r.target), r.code, r.elapsed.Milliseconds()))
				return probeResult{OK: true, Target: r.target, Diag: diag, Elapsed: time.Since(started)}
			}
			if r.err != nil {
				diag = append(diag, fmt.Sprintf("探活失败 %s %s 耗时 %dms 原始错误 %v", probeHost(r.target), classifyProbeError(r.err), r.elapsed.Milliseconds(), r.err))
				errs = append(errs, fmt.Sprintf("%s：%s", probeHost(r.target), classifyProbeError(r.err)))
			} else {
				diag = append(diag, fmt.Sprintf("探活失败 %s HTTP %d 耗时 %dms", probeHost(r.target), r.code, r.elapsed.Milliseconds()))
				errs = append(errs, fmt.Sprintf("%s：HTTP %d", probeHost(r.target), r.code))
			}
		case <-ctx.Done():
			diag = append(diag, fmt.Sprintf("探活整体结束 耗时 %dms 已收 %d/%d 个目标结果（其余无下文=数据面挂起）", time.Since(started).Milliseconds(), len(errs), len(targets)))
			if parent.Err() != nil {
				return probeResult{Err: "已取消（用户断开/退出）", Diag: diag, Elapsed: time.Since(started)}
			}
			errs = append(errs, fmt.Sprintf("整体超时 %s", timeout))
			return probeResult{Err: strings.Join(errs, "；"), Diag: diag, Elapsed: time.Since(started)}
		}
	}
	return probeResult{Err: strings.Join(errs, "；"), Diag: diag, Elapsed: time.Since(started)}
}

func probeHost(target string) string {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		return u.Host
	}
	return target
}

// probeOnceDetailed 经本地 mixed 代理端口多目标并行真流量探活，
// 结果（成功目标/失败原因）记录到状态，供面板与 BUG 报告定位。
func probeOnceDetailed() probeResult { return probeOnceDetailedFor("") }

// probeOnceDetailedFor v39：带端点名/协议诊断。H3=QUIC/UDP、H2=TCP，
// 哪种数据面在安卓通，报告里一眼可见。
func probeOnceDetailedFor(endpoint string) probeResult {
	r := probeTargetsParallel(currentOpContext(), probeTargets, probeTimeout, probeViaMixedPort)
	proto := endpointProto(endpoint)
	header := fmt.Sprintf("真流量验证 端点=%s 协议=%s 出口组=%s 结果=%v 耗时=%dms", endpoint, proto, guardianExitGroup, r.OK, r.Elapsed.Milliseconds())
	guardian.mu.Lock()
	if r.OK {
		guardian.lastProbeError = ""
		guardian.lastProbeTarget = r.Target
		if proto != "" {
			guardian.warpProto = proto
		}
	} else {
		guardian.lastProbeError = r.Err
	}
	guardian.probeDiag = append(guardian.probeDiag, header)
	guardian.probeDiag = append(guardian.probeDiag, r.Diag...)
	if len(guardian.probeDiag) > 60 {
		guardian.probeDiag = guardian.probeDiag[len(guardian.probeDiag)-60:]
	}
	guardian.mu.Unlock()
	return r
}

// probeOnce 经 mixed-port 发真流量请求，确认当前链路能转发（v38 多目标并行）。
func probeOnce() bool { return probeOnceDetailed().OK }

// lastProbeFailureText 最近一次探活失败人话（状态/错误文案用）。
func lastProbeFailureText() string {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	return guardian.lastProbeError
}

// interleaveProto v39：活端点按 H3/H2 交错，验证时两种协议都试。
func interleaveProto(alive []delayRes) []delayRes {
	var h3, h2 []delayRes
	for _, a := range alive {
		if endpointProto(a.name) == "h2" {
			h2 = append(h2, a)
		} else {
			h3 = append(h3, a)
		}
	}
	var out []delayRes
	for len(h3) > 0 || len(h2) > 0 {
		if len(h3) > 0 {
			out = append(out, h3[0])
			h3 = h3[1:]
		}
		if len(h2) > 0 {
			out = append(out, h2[0])
			h2 = h2[1:]
		}
	}
	return out
}

// warpProbeBlocking v42：桌面探活阻塞判定（Windows 已验证可用），
// 安卓不阻塞——竞速延迟通直达 VPN 接管，TUN 真流量做最终判定。
func warpProbeBlocking(android bool) bool { return !android }

// androidTryOrder v42 安卓候选顺序：真机 v41 IPv6·H3 数据面挂起
// （探活 TCP 匹配出口后无下文），H2（TCP）与投稿中继优先，
// H3 IPv4 次之，H3 IPv6 最后；同档保持竞速延迟序。
func androidTryOrder(alive []delayRes) []delayRes {
	rank := func(a delayRes) int {
		if endpointProto(a.name) == "h2" {
			return 0
		}
		if strings.Contains(a.name, "[") { // IPv6 字面量端点
			return 2
		}
		return 1
	}
	out := append([]delayRes{}, alive...)
	for i := 1; i < len(out); i++ { // 稳定插入排序，同档不乱序
		for j := i; j > 0 && rank(out[j]) < rank(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// tryWarpTunFallback v39 安卓兜底：探活不通但延迟通的端点直接进
// 接管，TUN 真流量验证通即算连接成功；不通回滚状态换下一条/报错。
func tryWarpTunFallback(a delayRes, all []delayRes) bool {
	if opErr() != nil {
		return false
	}
	if err := guardian.switchWarp(a.name); err != nil {
		return false
	}
	guardian.switchFront(a.name)
	guardian.switchExit(guardianWarpGroup)
	setWarpProgress(92, "探活没通，正在用全机接管做最终真流量验证（"+endpointProto(a.name)+"）…")
	guardian.mu.Lock()
	guardian.warpOn = true
	guardian.warpFront = a.name
	guardian.warpProto = endpointProto(a.name)
	guardian.syncWarpDelayLocked(a.delay)
	guardian.probeDiag = append(guardian.probeDiag, "TUN兜底验证 端点="+a.name+" 协议="+endpointProto(a.name))
	guardian.mu.Unlock()
	applyTakeover()
	guardian.mu.Lock()
	ok := guardian.vpnVerified
	if !ok {
		guardian.warpOn = false
		guardian.probeDiag = append(guardian.probeDiag, "TUN兜底失败 端点="+a.name+" 协议="+endpointProto(a.name))
	} else {
		guardian.warpError = ""
		guardian.probeDiag = append(guardian.probeDiag, "TUN兜底成功 数据面协议="+endpointProto(a.name))
	}
	guardian.mu.Unlock()
	if !ok {
		return false
	}
	saveLastGood(a.name, a.delay)
	setWarpProgress(100, "WARP 已连通（全机接管验证通过）")
	go measureWarpExitIPAsync(a.name)
	return true
}
