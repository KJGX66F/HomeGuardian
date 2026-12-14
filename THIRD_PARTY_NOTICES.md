# 第三方组件署名

## usque（安卓连接层 v44 起）

安卓版 WARP MASQUE 连接层使用 [Diniboy1123/usque](https://github.com/Diniboy1123/usque)
的 `api` 包（CONNECT-IP 隧道建立与 TLS 配置），及其依赖
[Diniboy1123/connect-ip-go](https://github.com/Diniboy1123/connect-ip-go)
与 [quic-go](https://github.com/quic-go/quic-go)。

usque 许可证：MIT License，Copyright © 2025, github.com/Diniboy1123。
完整许可证文本见上游仓库 LICENSE.md。connect-ip-go 与 quic-go 均为
MIT 许可，版权归各自作者。

电脑版（Windows）不使用 usque，保持原有内核路线。

## govpn（安卓住宅链式 v47 起）

安卓版连接②住宅链式使用 [bclswl0827/govpn](https://github.com/bclswl0827/govpn)
v0.4.3 的 OpenVPN 客户端（纯 Go，支持 AES-128-CBC + SHA1 旧数据通道与
明文控制通道，可拨 VPN Gate 家宽节点）。本地 fork 在 `third_party/govpn/`，
只保留 OpenVPN 所需部分（其余协议与示例已裁剪），本地补丁见
`third_party/govpn/PATCHES.md`：注入拨号传输（经 WARP 隧道拨号）与
原始 IP 包会话接口。对应部分源码随本仓库一并开源。

govpn 许可证：MIT License，Copyright © 2026 ttyAMA0。完整许可证文本见
`third_party/govpn/LICENSE`。其依赖 anchore/go-lzo（MIT）、
golang.org/x/crypto（BSD-3-Clause）、gVisor（Apache-2.0）版权归各自作者。

说明：v46 审计时以为可用的 n0madic/go-openvpn 为 AGPL；v47 实查其现行
版本为 MPL-2.0 且只支持 AEAD 数据通道，拨不了 VPN Gate 的 CBC 节点，
故改用 MIT 的 govpn。电脑版不使用 govpn，保持原有内核路线。

## quic-go 本地 fork + BBR（安卓提速 v49 起）

安卓版 QUIC 传输使用 [quic-go](https://github.com/quic-go/quic-go) v0.66.0
的本地 fork（`third_party/quic-go/`，裁剪测试/示例，补丁见其
`PATCHES.md`）：上游只有 Reno 拥塞控制，高延迟丢包路径吞吐塌陷；
fork 内新增 BBRv1 风格 sender（`internal/congestion/bbr_sender.go`）
并替换 Reno。审计过的 apernet/quic-go（hysteria fork，MIT）v0.65
无 BBR sender，旧 BBR fork 与 connect-ip-go 所需的 quic-go v0.66
API 不兼容，故本地实现。

quic-go 许可证：MIT License，Copyright (c) 2016 the quic-go authors
& Google, Inc.。完整文本见 `third_party/quic-go/LICENSE`。电脑版
不使用 quic-go，保持原有内核路线。
