package main

// v55 电脑减负提速（真机 v54 fast.com 24Mbps，手机 110Mbps，不换核心）：
//  1. 内核 log-level debug→warning：debug 每条连接/DNS 都写日志，
//     测速时几千条拖速；warning 只留错误，面板关键记录走
//     engineLog 内存环不受影响，BUG 报告仍可用。
//  2. 显式关 sniffer 嗅探与 find-process-mode 进程匹配：少一层拆包
//     与进程查询（本项目规则不依赖进程名/嗅探域名）。
//  3. 聚合只留最快 4 条 H3：v54 全 H3 进 load-balance，轮到慢端点
//     的连接被拖；按已有延迟排名取最快 4 条（含当前），无排名时
//     保底前 4 条，健康检查 interval 300→120 更快剔死端点。
//  4. MASQUE/TUN MTU 1280→1400：大包少拆分、包数减少；cwnd 128
//     与 BBR 保持。安卓 TUN fd 块保持 1280（手机已 110Mbps 不动）。
// 保持 DNS DoH、断开秒响应、自动切最快、国内直连、住宅单出口。
// 诚实边界：减负预计 24→35Mbps 量级，不保证追平手机。

// v56 注：聚合与 MTU1400 已回退，本文件仅留历史说明。
