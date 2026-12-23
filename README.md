# 住宅守护 HomeGuardian

免费住宅 IP 链式守护软件：WARP MASQUE 打底 + VPN Gate 家宽住宅出口，断线自动接上备用节点。电脑 + 安卓双平台 v61.8.25 已上线，均已真机验证。

## 🔴 免责声明

> [!CAUTION]
> **仅供交流学习与技术研究使用，请遵守所在国家和地区法律法规。下载后请在 24 小时内删除，不得用于任何违法用途。使用者自行承担一切后果，作者不承担任何责任。**

打开软件会先弹窗显示本声明，点「同意并使用」才能使用；不同意将退出软件。

## 使用视频教程

纯小白照着视频做就行：**[▶ 住宅守护使用视频教程（电脑版，YouTube）](https://www.youtube.com/watch?v=66eOYVhqXUo)**（完整教程，从头看）

**[▶ 住宅守护使用视频教程（安卓版，YouTube）](https://www.youtube.com/watch?v=-IQlIj_xhYc)**（操作和电脑版一样，打开点一键连接即可）

三步上手：

1. 到 [Releases 下载 v61.8.25](https://github.com/KJGX66F/HomeGuardian/releases/tag/v0.61.8.25)：电脑下 Windows zip，手机下安卓 APK
2. 电脑解压后双击「住宅守护.exe」；安卓直接安装 APK（覆盖安装保留账户）
3. 先开连接① 纯 WARP，连通后再开连接② 住宅守护，看住宅出口 IP

在 GitHub 提交问题：
1. 打开 https://github.com/KJGX66F/HomeGuardian/issues ，登录 GitHub 账号（没有就免费注册）
2. 点右上角绿色 New issue 按钮
3. 标题自己写清问题，别照抄别人的
4. 正文粘贴面板一键 BUG 报告，并写明电脑/手机、卡在第几步、面板提示什么
5. 点 Submit new issue 提交，我会回复处理

## 功能

- **双连接**：连接① WARP（MASQUE，优选端点自动测速推荐最快，可单独使用）；连接② 住宅守护（家宽链式出口，预热备用、断线自动接上）
- **首次使用引导**：第一次打开弹欢迎提示，注册新 WARP 账户（免费、不用邮箱）或导入已有密钥，注册后自动真拨验证；首页有第 x/5 步引导
- **接管模式**：系统代理（默认）/ 虚拟网卡 TUN（需管理员）/ 仅代理端口（SOCKS5/HTTP）
- **智能分流**：国内直连、国外走隧道，DNS 国内/国外分开解析；连接后自动自检国内+国外，失败一键修复
- **多账户**：WARP 账户多存切换，密钥导入/导出（兼容 usque/masque 常见 JSON），导出弹系统保存窗口
- **按国家分类**：家宽节点按国家筛选显示，连接中锁定切换，竞速真拨选最快
- **BUG 抓取**：连接失败一键生成脱敏诊断报告
- **重置/卸载**：设置页危险区，执行前弹窗说明后果

## 首次使用

1. 双击打开，欢迎窗点「注册新 WARP 账户」（免费、不用邮箱），或导入已有密钥
2. 注册后自动验证并连接，看延迟和出口 IP
3. 等自检国内+国外都通
4. 拨住宅守护开关，看家宽出口 IP
5. 以后打开不用重新注册，拨开关直接连

## 隐私 · 本机零日志

本软件**不收集、不上传任何数据，没有我们的服务器**；WARP 密钥只保存在这台电脑上。默认开启本机零日志：不写日志文件、不留连接历史，日志只在内存显示，退出自动清理。

诚实边界：流量会经过 Cloudflare WARP 和家宽节点，**运营方能看到连接记录**。本软件保证的是自己不记录、不收集，不吹绝对匿名。免费家宽节点不要登录银行、支付和重要账号；投稿中继端点是第三方，只作备用。出口 IP 以实测为准，不保证风控等级。

## 构建

- Windows：`CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H windowsgui" -o 住宅守护.exe .`（需先把官方 Mihomo compatible 内核包放到 `assets/`，CI 会自动拉取）
- 安卓：`cd android-app && ./build.sh`（需 JDK 17、Android SDK、Go 与签名钥匙环境变量，见脚本注释）
- GitHub Actions：推送 `v*` 标签或手动点 **Run workflow** 构建 Windows zip 与安卓 APK

## 说明

- 内核为官方 Mihomo（GPL-3.0）独立二进制，首次开启释放到缓存目录；Windows 用 amd64-compatible 兼容构建（老 CPU 也能跑）
- 本项目免费开源，仅供学习测试，严禁商用（见 LICENSE）
- 住宅节点来源 vpngate.net（志愿者免费节点，约四成握手失败）

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=KJGX66F/HomeGuardian&type=Date)](https://star-history.com/#KJGX66F/HomeGuardian&Date)
