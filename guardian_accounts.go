package main

// WARP 多账户管理（v19，v27 改首次提示）：首次打开由面板弹欢迎提示，
// 用户点注册/导入后保存本机，以后直接用已保存账户，不重复注册。
// 密钥等于账号密码：只存本机用户目录（0600），不进日志，面板只显示掩码尾号。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type warpAccountEntry struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	CreatedAt time.Time     `json:"createdAt"`
	Account   masqueAccount `json:"account"`
}

type warpAccountsStore struct {
	CurrentID string             `json:"currentId"`
	Accounts  []warpAccountEntry `json:"accounts"`
}

var warpAccountsMu sync.Mutex

func warpAccountsFile() string { return filepath.Join(guardianDir(), "warp-accounts.json") }

func newAccountID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// loadWarpAccounts 读多账户存储；没有时把旧版 masque.json 迁移成默认账户。
func loadWarpAccounts() warpAccountsStore {
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	return loadWarpAccountsLocked()
}

func loadWarpAccountsLocked() warpAccountsStore {
	var store warpAccountsStore
	if b, err := os.ReadFile(warpAccountsFile()); err == nil {
		if json.Unmarshal(b, &store) == nil && len(store.Accounts) > 0 {
			return store
		}
	}
	// 旧版单账户迁移：masque.json -> 默认账户，以后不再重复注册
	if b, err := os.ReadFile(masqueAccountFile()); err == nil {
		var a masqueAccount
		if json.Unmarshal(b, &a) == nil && a.PrivateKey != "" && a.PublicKey != "" {
			created := time.Now()
			if st, err := os.Stat(masqueAccountFile()); err == nil {
				created = st.ModTime()
			}
			e := warpAccountEntry{ID: newAccountID(), Name: "默认账户", CreatedAt: created, Account: a}
			store = warpAccountsStore{CurrentID: e.ID, Accounts: []warpAccountEntry{e}}
			saveWarpAccountsLocked(store)
			return store
		}
	}
	return warpAccountsStore{}
}

func saveWarpAccountsLocked(store warpAccountsStore) error {
	os.MkdirAll(guardianDir(), 0o700)
	b, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	tmp := warpAccountsFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, warpAccountsFile()); err != nil {
		return err
	}
	// 同步旧版 masque.json 为当前账户（兼容旧代码路径）
	if cur := store.current(); cur != nil {
		cb, _ := json.Marshal(cur.Account)
		os.WriteFile(masqueAccountFile(), cb, 0o600)
	}
	return nil
}

func (s *warpAccountsStore) current() *warpAccountEntry {
	for i := range s.Accounts {
		if s.Accounts[i].ID == s.CurrentID {
			return &s.Accounts[i]
		}
	}
	if len(s.Accounts) > 0 {
		return &s.Accounts[0]
	}
	return nil
}

func (s *warpAccountsStore) find(id string) *warpAccountEntry {
	for i := range s.Accounts {
		if s.Accounts[i].ID == id {
			return &s.Accounts[i]
		}
	}
	return nil
}

// currentMasqueAccount 当前账户（没有返回 nil）
func currentMasqueAccount() *masqueAccount {
	store := loadWarpAccounts()
	if cur := store.current(); cur != nil {
		a := cur.Account
		return &a
	}
	return nil
}

// registerNewWarpAccount 注册一个新账户加入列表并设为当前。
func registerNewWarpAccount(name string) (*warpAccountEntry, error) {
	setMasqueRegStatus("注册中…（首次注册约十几秒，注册完自动保存）")
	acct, err := registerMasqueRaw()
	if err != nil {
		setMasqueRegStatus("注册失败：" + err.Error() + "。可先打开本地 VPN/机场加速再试，或导入已有密钥")
		return nil, err
	}
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	store := loadWarpAccountsLocked()
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("账户 %d", len(store.Accounts)+1)
	}
	e := warpAccountEntry{ID: newAccountID(), Name: strings.TrimSpace(name), CreatedAt: time.Now(), Account: *acct}
	store.Accounts = append(store.Accounts, e)
	store.CurrentID = e.ID
	if err := saveWarpAccountsLocked(store); err != nil {
		return nil, err
	}
	setMasqueRegStatus("已注册并保存账户「" + e.Name + "」，下次打开直接用")
	return &e, nil
}

func switchWarpAccount(id string) error {
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	store := loadWarpAccountsLocked()
	e := store.find(id)
	if e == nil {
		return fmt.Errorf("账户不存在")
	}
	store.CurrentID = id
	if err := saveWarpAccountsLocked(store); err != nil {
		return err
	}
	setMasqueRegStatus("已保存账户「" + e.Name + "」（当前使用），下次打开直接用")
	return nil
}

func renameWarpAccount(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("名称不能为空")
	}
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	store := loadWarpAccountsLocked()
	e := store.find(id)
	if e == nil {
		return fmt.Errorf("账户不存在")
	}
	e.Name = name
	return saveWarpAccountsLocked(store)
}

func deleteWarpAccount(id string) error {
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	store := loadWarpAccountsLocked()
	idx := -1
	for i := range store.Accounts {
		if store.Accounts[i].ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return fmt.Errorf("账户不存在")
	}
	wasCurrent := store.Accounts[idx].ID == store.CurrentID
	store.Accounts = append(store.Accounts[:idx], store.Accounts[idx+1:]...)
	if wasCurrent {
		if len(store.Accounts) > 0 {
			store.CurrentID = store.Accounts[0].ID
		} else {
			store.CurrentID = ""
			os.Remove(masqueAccountFile())
			setMasqueRegStatus("未注册：首次打开请先注册或导入 WARP 账户")
		}
	}
	return saveWarpAccountsLocked(store)
}

// keyTail 密钥掩码尾号：只露最后 4 位，面板确认是哪个账户用。
func keyTail(priv string) string {
	s := strings.TrimRight(strings.TrimSpace(priv), "=")
	if len(s) <= 4 {
		return "••••"
	}
	return "••••" + s[len(s)-4:]
}

// warpAccountsStatus 面板用账户列表（绝不含完整密钥）
func warpAccountsStatus() []map[string]interface{} {
	store := loadWarpAccounts()
	out := []map[string]interface{}{}
	for _, e := range store.Accounts {
		out = append(out, map[string]interface{}{
			"id": e.ID, "name": e.Name,
			"createdAt": e.CreatedAt.Format("2006-01-02 15:04"),
			"current":   e.ID == store.CurrentID,
			"keyTail":   keyTail(e.Account.PrivateKey),
			"v4":        e.Account.V4,
		})
	}
	return out
}

// ---------- 导出 ----------
// 导出格式带双写字段名（camelCase + snake_case），尽量兼容 usque/masque 工具。
func exportAccountJSON(e warpAccountEntry) map[string]interface{} {
	return map[string]interface{}{
		"type": "warp-masque-account", "version": 1,
		"name": e.Name, "createdAt": e.CreatedAt.Format(time.RFC3339),
		"privateKey": e.Account.PrivateKey, "private_key": e.Account.PrivateKey,
		"publicKey": e.Account.PublicKey, "public_key": e.Account.PublicKey,
		"peerPublicKey": e.Account.PublicKey, "endpoint_pub_key": e.Account.PublicKey,
		"v4": e.Account.V4, "ipv4": e.Account.V4,
		"v6": e.Account.V6, "ipv6": e.Account.V6,
	}
}

func exportWarpAccounts(id string, all bool) ([]byte, string, error) {
	store := loadWarpAccounts()
	if all {
		if len(store.Accounts) == 0 {
			return nil, "", fmt.Errorf("还没有账户可导出")
		}
		var list []map[string]interface{}
		for _, e := range store.Accounts {
			list = append(list, exportAccountJSON(e))
		}
		b, err := json.MarshalIndent(map[string]interface{}{
			"type": "warp-masque-accounts", "version": 1, "accounts": list,
		}, "", "  ")
		return b, exportFileName("", true, time.Now()), err
	}
	e := store.find(id)
	if e == nil {
		e = store.current()
	}
	if e == nil {
		return nil, "", fmt.Errorf("还没有账户可导出")
	}
	b, err := json.MarshalIndent(exportAccountJSON(*e), "", "  ")
	return b, exportFileName(e.Name, false, time.Now()), err
}

// ---------- 导入 ----------
// 兼容：本软件导出格式、usque/masque 常见 JSON 字段命名
// （private_key/endpoint_pub_key/ipv4 等，PEM 或 base64 均可）。

func normKey(k string) string {
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "_", "")
	k = strings.ReplaceAll(k, "-", "")
	k = strings.ReplaceAll(k, " ", "")
	return k
}

// collectFields 递归收集 JSON 里所有字符串字段（归一化键名）
func collectFields(v interface{}, out map[string]string) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			if s, ok := val.(string); ok {
				nk := normKey(k)
				if _, exists := out[nk]; !exists {
					out[nk] = s
				}
			}
			collectFields(val, out)
		}
	case []interface{}:
		for _, item := range t {
			collectFields(item, out)
		}
	}
}

func firstField(fields map[string]string, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(fields[normKey(n)]); v != "" {
			return v
		}
	}
	return ""
}

// normalizePrivateKey 把 PEM / PKCS8 / SEC1 / 原始 32 字节标量统一成 base64 SEC1
func normalizePrivateKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if blk, _ := pem.Decode([]byte(s)); blk != nil {
		s = base64.StdEncoding.EncodeToString(blk.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// 可能是 hex 标量
		if hb, herr := hex.DecodeString(s); herr == nil {
			der = hb
		} else {
			return "", fmt.Errorf("私钥不是有效的 PEM/base64")
		}
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		out, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("私钥不是 ECDSA P-256（MASQUE 需要 secp256r1）")
		}
		out, err := x509.MarshalECPrivateKey(ec)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	if len(der) == 32 {
		priv := new(ecdsa.PrivateKey)
		priv.Curve = elliptic.P256()
		priv.D = new(big.Int).SetBytes(der)
		priv.PublicKey.Curve = elliptic.P256()
		priv.PublicKey.X, priv.PublicKey.Y = elliptic.P256().ScalarBaseMult(der)
		out, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	return "", fmt.Errorf("私钥格式不认识（需要 ECDSA P-256 的 PEM/base64）")
}

// normalizePublicKey 把 PEM SPKI / base64 SPKI / 原始点统一成 base64 SPKI DER
func normalizePublicKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if blk, _ := pem.Decode([]byte(s)); blk != nil {
		s = base64.StdEncoding.EncodeToString(blk.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("对方公钥不是有效的 PEM/base64")
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		out, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	// 原始 EC 点（65 字节未压缩 / 33 字节压缩）
	if x, y := elliptic.Unmarshal(elliptic.P256(), der); x != nil {
		out, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y})
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	if x, y := elliptic.UnmarshalCompressed(elliptic.P256(), der); x != nil {
		out, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y})
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(out), nil
	}
	return "", fmt.Errorf("对方公钥格式不认识（需要 SPKI PEM/base64）")
}

func cleanIP(s string, v6 bool) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "/"); i > 0 {
		s = s[:i]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if v6 == (ip.To4() == nil) {
		return ip.String()
	}
	return ""
}

// parseImportedAccount 从一份 JSON 文本解析出账户（字段兼容多命名）
func parseImportedAccount(text string) (masqueAccount, string, error) {
	var raw interface{}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return masqueAccount{}, "", fmt.Errorf("不是有效的 JSON：%v", err)
	}
	fields := map[string]string{}
	collectFields(raw, fields)
	privRaw := firstField(fields, "privateKey", "private_key", "privKey", "secretKey", "ecPrivateKey")
	pubRaw := firstField(fields, "peerPublicKey", "endpoint_pub_key", "endpointPublicKey", "publicKey", "public_key", "peer_public_key")
	if privRaw == "" {
		return masqueAccount{}, "", fmt.Errorf("没找到私钥字段（privateKey/private_key）")
	}
	if pubRaw == "" {
		return masqueAccount{}, "", fmt.Errorf("没找到对方公钥字段（publicKey/endpoint_pub_key）")
	}
	priv, err := normalizePrivateKey(privRaw)
	if err != nil {
		return masqueAccount{}, "", err
	}
	pub, err := normalizePublicKey(pubRaw)
	if err != nil {
		return masqueAccount{}, "", err
	}
	v4 := cleanIP(firstField(fields, "v4", "ipv4", "addressV4", "clientIPv4"), false)
	v6 := cleanIP(firstField(fields, "v6", "ipv6", "addressV6", "clientIPv6"), true)
	if v4 == "" {
		v4 = "172.16.0.2" // WARP 常规分配地址，导入文件没带时兜底
	}
	name := firstField(fields, "name", "accountName")
	return masqueAccount{PrivateKey: priv, PublicKey: pub, V4: v4, V6: v6}, name, nil
}

// importWarpAccounts 导入一份文本（单账户或 accounts 数组），返回导入个数
func importWarpAccounts(text, name string, makeCurrent bool) (int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, fmt.Errorf("导入内容为空")
	}
	// 多账户导出格式：{"accounts":[...]}
	var texts []string
	var root map[string]interface{}
	if json.Unmarshal([]byte(text), &root) == nil {
		if arr, ok := root["accounts"].([]interface{}); ok && len(arr) > 0 {
			for _, item := range arr {
				b, _ := json.Marshal(item)
				texts = append(texts, string(b))
			}
		}
	}
	if len(texts) == 0 {
		texts = []string{text}
	}
	warpAccountsMu.Lock()
	defer warpAccountsMu.Unlock()
	store := loadWarpAccountsLocked()
	count := 0
	var lastID string
	for _, t := range texts {
		acct, parsedName, err := parseImportedAccount(t)
		if err != nil {
			if count == 0 {
				return 0, err
			}
			continue
		}
		// 同私钥已存在则跳过，避免重复导入堆账户
		dup := false
		for _, e := range store.Accounts {
			if e.Account.PrivateKey == acct.PrivateKey {
				dup = true
				lastID = e.ID
			}
		}
		if dup {
			continue
		}
		n := strings.TrimSpace(name)
		if n == "" {
			n = parsedName
		}
		if n == "" {
			n = fmt.Sprintf("导入账户 %d", len(store.Accounts)+1)
		}
		e := warpAccountEntry{ID: newAccountID(), Name: n, CreatedAt: time.Now(), Account: acct}
		store.Accounts = append(store.Accounts, e)
		lastID = e.ID
		count++
	}
	if count == 0 && lastID == "" {
		return 0, fmt.Errorf("没有可导入的账户")
	}
	if makeCurrent && lastID != "" {
		store.CurrentID = lastID
	}
	if store.CurrentID == "" && len(store.Accounts) > 0 {
		store.CurrentID = store.Accounts[0].ID
	}
	if err := saveWarpAccountsLocked(store); err != nil {
		return 0, err
	}
	if cur := store.current(); cur != nil {
		setMasqueRegStatus("已保存账户「" + cur.Name + "」（当前使用），下次打开直接用")
	}
	return count, nil
}
