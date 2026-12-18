package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// v61.8.11 回归（观众 tianciwu661-eng）：订阅拉取失败后缓存 25 条全
// IPv6、无 IPv6 连通的网络 H2/H3 全 unreachable。核对结论：自动+
// 普通账户已有 v57/v59 快照兜底，但 ZT 账户旧逻辑在
// supplementEndpointsForPref 直接返回、IPv6 模式只留 IPv6，两条路
// 都可能一池子全 IPv6。修复后任何模式/账户池中都保证有 IPv4
// 兜底且不含官方段，连接计划也保证轮得到。
func TestV614IPv4FallbackAllModes(t *testing.T) {
	if guardianVersion != "v61.8.25" || guardianVersionLabel != "v61.8.25" {
		t.Fatalf("version=%s/%s", guardianVersion, guardianVersionLabel)
	}
	t.Setenv("FVG_DATA_DIR", t.TempDir())

	// 缓存全 IPv6（25 条，混一条官方段验证仍被剔除）
	var cacheEps []masqueEndpoint
	for i := 0; i < 25; i++ {
		cacheEps = append(cacheEps, masqueEndpoint{
			Host: fmt.Sprintf("2602:fc59:b0:64::a29f:c%03d", 600+i), Port: 443, Label: "IPv6",
		})
	}
	cacheEps = append(cacheEps, masqueEndpoint{"162.159.198.2", 443, "优选"})
	writeCache := func(account string) {
		b, _ := json.Marshal(endpointCache{At: time.Now(), Account: account, Endpoints: cacheEps})
		if err := os.WriteFile(endpointCacheFile(), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assertPool := func(name string, eps []masqueEndpoint) {
		t.Helper()
		if n := countIPv4Endpoints(eps); n < 4 {
			t.Fatalf("%s: IPv4 兜底只有 %d 条，池=%v", name, n, eps)
		}
		for _, ep := range eps {
			if isOfficialWarpHost(ep.Host) {
				t.Fatalf("%s: 官方段混入池 %s", name, ep.addr())
			}
		}
	}

	// 订阅失败走缓存：输入就是缓存那 25 条全 IPv6
	writeCache("warp")
	for _, pref := range []string{"auto", "v4", "v6"} {
		eps, _ := supplementEndpointsForPref(cacheEps,
			endpointSetting{AccountType: "warp", IPPref: pref})
		assertPool("warp/"+pref, eps)
	}
	// ZT 账户（旧逻辑直接返回、无兜底的那条路）
	writeCache("zt")
	for _, pref := range []string{"auto", "v4", "v6"} {
		eps, _ := supplementEndpointsForPref(cacheEps,
			endpointSetting{AccountType: "zt", IPPref: pref})
		assertPool("zt/"+pref, eps)
		for _, ep := range eps {
			if strings.HasPrefix(ep.Host, "188.114.") {
				t.Fatalf("zt/%s: 不应混入普通 WARP 快照 %s", pref, ep.addr())
			}
		}
	}
	// 输入为空（订阅失败且无缓存）也要有 IPv4 兜底
	writeCache("warp")
	eps, _ := supplementEndpointsForPref(nil, endpointSetting{AccountType: "warp", IPPref: "v6"})
	assertPool("warp/v6/empty", eps)

	// Windows 竞速计划：IPv6 模式优先试 IPv6，IPv4 兜底进前 48 条
	var names []string
	for i := 0; i < 40; i++ {
		names = append(names, fmt.Sprintf("IPv6·H3 [2602:fc59:b0:64::a29f:c%03d]:443", 600+i))
	}
	names = append(names,
		"优选快照·H3 188.114.97.1:443", "优选快照·H2 188.114.97.1:443",
		"优选快照·H3 188.114.98.1:443", "优选快照·H2 188.114.98.1:443")
	planned := planWarpRaceCandidates(names, "v6", "", "", true)
	if len(planned) != 44 {
		t.Fatalf("planned=%d", len(planned))
	}
	firstV4 := -1
	for i, n := range planned {
		if endpointFamily(n) == "v4" {
			firstV4 = i
			break
		}
	}
	if firstV4 != 32 {
		t.Fatalf("IPv6 模式 IPv4 兜底应在第 33 条（前两波后），实际 index=%d planned=%v", firstV4, planned)
	}
	if endpointFamily(planned[0]) != "v6" {
		t.Fatalf("IPv6 模式应优先试 IPv6: %v", planned[:4])
	}

	// 安卓顺序：IPv6 模式前 6 条端点（12 次尝试）内必须有 IPv4；
	// 自动模式 IPv4 在前（旧行为不倒退）
	var pool []masqueEndpoint
	for i := 0; i < 10; i++ {
		pool = append(pool, masqueEndpoint{fmt.Sprintf("2602:fc59:b0:64::a29f:c%03d", 600+i), 443, "IPv6"})
	}
	pool = append(pool, builtinIPv4Snapshot()...)
	ordered := orderEndpointsForPref(pool, "v6")
	if countIPv4Endpoints(ordered[:6]) == 0 {
		t.Fatalf("安卓 IPv6 模式前 6 条无 IPv4 兜底: %v", ordered[:6])
	}
	if endpointHostFamily(ordered[0].Host) != "v6" {
		t.Fatalf("安卓 IPv6 模式应优先 IPv6: %v", ordered[:4])
	}
	auto := orderEndpointsForPref(pool, "auto")
	if endpointHostFamily(auto[0].Host) != "v4" {
		t.Fatalf("安卓自动模式 IPv4 应在前: %v", auto[:4])
	}

	// 安卓版本号同步 61.6
	m, _ := os.ReadFile("android-app/AndroidManifest.xml")
	if !strings.Contains(string(m), `versionCode="61825"`) || !strings.Contains(string(m), "0.61.8.25") {
		t.Fatal("android version not synced to 61.6")
	}
	// 接线：安卓候选走 orderEndpointsForPref
	u, _ := os.ReadFile("guardian_usque_android.go")
	if !strings.Contains(string(u), "orderEndpointsForPref(rest,") {
		t.Fatal("usqueCandidates must use orderEndpointsForPref")
	}
}
