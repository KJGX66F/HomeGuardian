# HomeGuardian 本地补丁（基于 govpn v0.4.3，MIT）

上游：https://github.com/bclswl0827/govpn （MIT License，见 LICENSE）
用途：住宅守护安卓版连接②，经 WARP 隧道拨 VPN Gate 家宽 OpenVPN。

裁剪：
- 删除 examples/ 与 protocols/ 下除 openvpn 外的全部协议
  （sstp/softether/ssh/l2tp/ikev2/masque/wireguard）及全部 *_test.go。
- 删除 internal/packet/tun.go（wireguard-go TUN 接口适配，本项目不用，
  同时去掉 wireguard 依赖；本项目不用 WireGuard 协议）。
- go mod tidy 后依赖只剩 anchore/go-lzo、golang.org/x/crypto、gVisor。

补丁（代码内均标注 HomeGuardian patch）：
1. protocols/openvpn/types.go：Config 新增 DialContext 字段，
   调用方可注入拨号传输（经 WARP 隧道内 netstack 拨号），
   不再只能直连。
2. protocols/openvpn/client.go：拨号走 Config.DialContext（若设置）；
   新增 RawSession 与 Client.StartRaw，返回原始 IP 包边界
   （Inject/Receive/Close/Done + 分配地址），不建 gVisor socket 会话，
   供 TUN 泵 NAT 转发。

其余代码与上游 v0.4.3 一致。本目录随 HomeGuardian 一并开源。
