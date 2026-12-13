package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func fakeAccount(t *testing.T) masqueAccount {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, _ := x509.MarshalECPrivateKey(priv)
	peer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	return masqueAccount{
		PrivateKey: base64.StdEncoding.EncodeToString(sec1),
		PublicKey:  base64.StdEncoding.EncodeToString(spki),
		V4:         "172.16.0.2",
		V6:         "fd01:5ca1:ab1e::1",
	}
}

func TestWarpAccountsImportExportSwitch(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	a1 := fakeAccount(t)
	a2 := fakeAccount(t)

	// 本软件导出格式导入
	e1 := warpAccountEntry{ID: "x", Name: "账户甲", Account: a1}
	b, _ := json.Marshal(exportAccountJSON(e1))
	n, err := importWarpAccounts(string(b), "", true)
	if err != nil || n != 1 {
		t.Fatalf("导入导出格式失败 n=%d err=%v", n, err)
	}
	if cur := currentMasqueAccount(); cur == nil || cur.PrivateKey != a1.PrivateKey {
		t.Fatal("导入后应设为当前账户")
	}
	// 重复导入同私钥不堆账户
	if n, _ = importWarpAccounts(string(b), "", true); n != 0 {
		t.Fatalf("重复导入应跳过，实际新增 %d", n)
	}

	// usque 风格字段 + PEM 私钥/公钥
	sec1, _ := base64.StdEncoding.DecodeString(a2.PrivateKey)
	spki, _ := base64.StdEncoding.DecodeString(a2.PublicKey)
	usque := map[string]string{
		"private_key":      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})),
		"endpoint_pub_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		"ipv4":             "172.16.0.2/32",
		"ipv6":             "fd01:5ca1:ab1e::2/128",
	}
	ub, _ := json.Marshal(usque)
	n, err = importWarpAccounts(string(ub), "usque导入", true)
	if err != nil || n != 1 {
		t.Fatalf("导入 usque 格式失败 n=%d err=%v", n, err)
	}
	store := loadWarpAccounts()
	if len(store.Accounts) != 2 {
		t.Fatalf("应有 2 个账户，实际 %d", len(store.Accounts))
	}
	if cur := store.current(); cur == nil || cur.Name != "usque导入" || cur.Account.V4 != "172.16.0.2" {
		t.Fatalf("当前账户不对: %+v", cur)
	}

	// 状态列表不含完整密钥，只含掩码尾号
	st := warpAccountsStatus()
	sb, _ := json.Marshal(st)
	if strings.Contains(string(sb), a1.PrivateKey) || strings.Contains(string(sb), a2.PrivateKey) {
		t.Fatal("状态接口泄露完整密钥")
	}
	if !strings.Contains(string(sb), "••••") {
		t.Fatal("状态应含掩码尾号")
	}

	// 切换 + 改名 + 导出全部 + 删除当前
	first := store.Accounts[0]
	if err := switchWarpAccount(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := renameWarpAccount(first.ID, "改名后"); err != nil {
		t.Fatal(err)
	}
	all, fname, err := exportWarpAccounts("", true)
	if err != nil || fname == "" || !strings.Contains(string(all), "warp-masque-accounts") {
		t.Fatalf("导出全部失败 fname=%s err=%v", fname, err)
	}
	if err := deleteWarpAccount(first.ID); err != nil {
		t.Fatal(err)
	}
	store = loadWarpAccounts()
	if len(store.Accounts) != 1 || store.current() == nil {
		t.Fatalf("删当前后应自动切到剩余账户: %+v", store)
	}

	// 坏导入应报错
	if _, err := importWarpAccounts(`{"foo":"bar"}`, "", true); err == nil {
		t.Fatal("缺密钥字段的导入应报错")
	}
	if _, err := importWarpAccounts("不是JSON", "", true); err == nil {
		t.Fatal("非 JSON 导入应报错")
	}
}

func TestKeyTailMask(t *testing.T) {
	if got := keyTail("abcdefgh"); got != "••••efgh" {
		t.Fatalf("掩码不对: %s", got)
	}
	if got := keyTail("ab"); got != "••••" {
		t.Fatalf("短密钥应全掩码: %s", got)
	}
}

func TestClassifyDelayFailure(t *testing.T) {
	slow := delayRes{elapsed: 12_000_000_000}
	if got := classifyDelayFailure(slow, 12000); !strings.Contains(got, "超时") {
		t.Fatalf("耗满超时应判超时: %s", got)
	}
	fast := delayRes{elapsed: 300_000_000}
	if got := classifyDelayFailure(fast, 12000); !strings.Contains(got, "重置") {
		t.Fatalf("快速失败应判重置/握手: %s", got)
	}
}
