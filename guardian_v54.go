package main

// v54 电脑提速（真机 v53 fast.com 15Mbps，手机 110Mbps）：
//  1. 多隧道聚合：纯 WARP 出口改 load-balance round-robin（仅 H3
//     成员+健康检查），多条 MASQUE 隧道分流叠加带宽；住宅模式
//     出口切家宽组单出口，不聚合（出口 IP 必须一致）。
//  2. cwnd 64→128（QUIC 窗口放大），BBR 参数保持。
//  3. 端点扩 4443/8443/8095 端口（少 QoS，复用 v49 扩端口）。
//  4. 刷新端点真下载测 Mbps 选优：延迟最快 3 条逐条经前置测试
//     组真下载 speed.cloudflare.com 大文件，按吞吐自动切换。
// 诚实边界：不保证追平手机 110Mbps，目标 fast.com 50+。

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// desktopDownloadMbps 经混合代理真下载测吞吐（调用前已把前置测试组
// 切到目标端点，speed.cloudflare.com 规则固定走测试组）。
func desktopDownloadMbps(maxDur time.Duration) (float64, error) {
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort()))}
	ctx, cancel := context.WithTimeout(context.Background(), maxDur)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down?bytes=25000000", nil)
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// v60 稳态测速：丢弃前 800ms 握手/慢启动，只算稳态吞吐
	buf := make([]byte, 64*1024)
	var n int64
	var steadyStart time.Time
	var steadyBytes int64
	for {
		m, rerr := resp.Body.Read(buf)
		if m > 0 {
			n += int64(m)
			if steadyStart.IsZero() && time.Since(start) > 800*time.Millisecond {
				steadyStart = time.Now()
			} else if !steadyStart.IsZero() {
				steadyBytes += int64(m)
			}
		}
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	if !steadyStart.IsZero() && steadyBytes > 0 {
		n = steadyBytes
		elapsed = time.Since(steadyStart).Seconds()
	}
	if n == 0 || elapsed <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	return float64(n) * 8 / elapsed / 1e6, nil
}

// desktopThroughputPick 刷新测速后真下载选优：alive 延迟最快 3 条
// H3 逐条测吞吐，返回按 Mbps 选出的端点与文案；测不到返回空。
func desktopThroughputPick(alive []delayRes) (string, string) {
	var tops []string
	for _, r := range alive {
		if endpointProto(r.name) == "H3" && len(tops) < 5 {
			tops = append(tops, r.name)
		}
	}
	if len(tops) == 0 {
		return "", ""
	}
	var tps []endpointThroughput
	for _, name := range tops {
		setEpRefresh(94, "正在真下载测吞吐 "+name+"…")
		if err := guardian.switchGroup(guardianFrontTestGroup, name); err != nil {
			continue
		}
		mbps, err := desktopDownloadMbps(6 * time.Second)
		if err != nil && mbps == 0 {
			engineLogf("端点 %s 真下载测速失败：%v", name, err)
			continue
		}
		tps = append(tps, endpointThroughput{Name: name, Mbps: mbps})
	}
	picked, mbps := pickByThroughput(tps)
	if picked == "" {
		return "", throughputSummary(tps, "", 0)
	}
	return picked, throughputSummary(tps, picked, mbps)
}
