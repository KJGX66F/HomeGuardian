package main

// v47 安卓两件事：
//  1. 端点全测：刷新时全部端点 H3/H2 并行真握手，每条显示延迟或
//     失败原因，推荐最快，进度 x/N，不再整表「未测」。
//  2. 住宅链式：连接① WARP 通后，连接② 经 WARP 隧道拨 VPN Gate
//     家宽 OpenVPN（govpn 纯 Go OpenVPN 客户端，MIT 许可，本地
//     fork 在 third_party/govpn，补丁见其 PATCHES.md），TUN 流量
//     NAT 到家宽隧道，出口实测住宅 IP。失败自动换节点，人话报错。
// 电脑版不动（Windows Mihomo 已验证）。

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// androidHomeChainNoteV47 住宅链式已接通说明（面板/日志/BUG 共用）。
const androidHomeChainNoteV47 = "安卓住宅链式已接通：连接① WARP 通后，连接②经 WARP 隧道拨 VPN Gate 家宽 OpenVPN（govpn 纯 Go 客户端，MIT 许可），出口实测住宅 IP；拨不通自动换节点并人话报错"

// rewriteIPv4Addr 把 IPv4 包的源或目的地址改成 newIP，并重算 IP 头
// 校验和与 TCP/UDP 校验和（NAT 改写用）。包不合法返回 false。
func rewriteIPv4Addr(pkt []byte, src bool, newIP net.IP) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return false
	}
	ip4 := newIP.To4()
	if ip4 == nil {
		return false
	}
	off := 16 // 目的地址
	if src {
		off = 12 // 源地址
	}
	copy(pkt[off:off+4], ip4)
	// IP 头校验和
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[:ihl]))
	// TCP/UDP 校验和（含伪头）
	proto := pkt[9]
	if proto != 6 && proto != 17 {
		return true
	}
	// v48：按 IP 总长度截段，TUN 包尾填充不算进校验和
	// （算进去校验和必错，网页连接被对端丢弃/重置）。
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := len(pkt)
	if totalLen >= ihl && totalLen < end {
		end = totalLen
	}
	seg := pkt[ihl:end]
	ckOff := 16 // TCP
	if proto == 17 {
		ckOff = 6 // UDP
	}
	if len(seg) < ckOff+2 {
		return true
	}
	if proto == 17 && seg[6] == 0 && seg[7] == 0 {
		return true // UDP 校验和为 0 表示不校验，保持
	}
	seg[ckOff], seg[ckOff+1] = 0, 0
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
	sum := inetChecksum(append(pseudo, seg...))
	if proto == 17 && sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(seg[ckOff:ckOff+2], sum)
	return true
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// classifyHomeDialError 家宽拨号失败人话分类（安卓链式用）。
func classifyHomeDialError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "deadline") || strings.Contains(s, "timeout") || strings.Contains(s, "i/o timeout"):
		return "超时无响应（节点可能已下线或被墙）"
	case strings.Contains(s, "connection refused"):
		return "节点拒绝连接（端口没开/节点已下线）"
	case strings.Contains(s, "AUTH_FAILED") || strings.Contains(s, "auth"):
		return "节点拒绝登录（账号密码被拒）"
	case strings.Contains(s, "TLS handshake") || strings.Contains(s, "certificate"):
		return "TLS 握手失败（节点协议不兼容）"
	case strings.Contains(s, "cipher"):
		return "加密算法协商失败（节点不支持）"
	case strings.Contains(s, "PUSH") || strings.Contains(s, "push"):
		return "节点没下发隧道参数"
	case strings.Contains(s, "已取消"):
		return "已取消（用户断开/退出）"
	default:
		return "拨号失败：" + shortErr(err)
	}
}

// endpointTestSummary 端点全测完成人话总结。
func endpointTestSummary(total, ok int, bestName string, bestDelay int, current string) string {
	if total == 0 {
		return "端点列表为空，检查网络后刷新再试"
	}
	if ok == 0 {
		return fmt.Sprintf("端点全测完成（%d 条）：全部握手失败，检查网络后重试；当前连接不受影响", total)
	}
	if bestName == current && current != "" {
		return fmt.Sprintf("端点全测完成（%d/%d 通）：当前端点 %s（%dms）仍是最快推荐，不用换", ok, total, current, bestDelay)
	}
	return fmt.Sprintf("端点全测完成（%d/%d 通）：最快 %s（%dms），点列表里「用这个」切换，当前连接不断", ok, total, bestName, bestDelay)
}
