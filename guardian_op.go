package main

// v33 连接操作取消与硬超时：真机 v32 卡在 88%「测出口 IP」超过
// 5 分钟、断开/退出点了没反应。根因不是单个请求没超时（探活/测出口
// 原本各 12 秒），而是：①逐个端点真流量验证无总时限、无取消检查，
// 十几条端点轮流各等 12 秒+控制接口 35 秒，叠加成几分钟；
// ②面板连接中开关/大圆直接 return，用户根本点不了断开；
// ③退出要等 Go 接口响应才调 Java 桥，Go 被连接流程占住就退不了。
// v33 对策：连接全程 90 秒总预算 context，断开/退出取消 context
// 立刻打断所有等待（探活/测出口/控制接口/竞速/接管等待全挂 context），
// 面板任何状态可点断开/退出，安卓退出不等 Go 响应直接走 Java 桥。

import (
	"context"
	"errors"
	"time"
)

const (
	connectBudget      = 90 * time.Second // 连接全程硬上限，超时自动结束报错
	probeTimeout       = 4 * time.Second  // v38 单次真流量探活（多目标并行整体上限）
	exitIPTimeout      = 8 * time.Second  // 测出口 IP（要求 ≤15 秒）
	ctrlTimeout        = 8 * time.Second  // 内核控制接口
	kernelReadyTimeout = 10 * time.Second // v43 内核就绪硬超时，不卡38%
	maxWarpVerifyTries = 3                // 最多逐个真验证 3 条端点，不无限轮
)

var errOpCancelled = errors.New("已取消（用户断开/退出）")
var errOpTimeout = errors.New("连接超时（90秒内没连上，已自动停止，网络不受影响；点 BUG 抓取发报告，或换个端点/国家重试）")

// prepareConnectOp 在路由受理连接请求时就建好带 90 秒预算的 context：
// 这样连接 goroutine 还没抢到 opMu 时用户点断开，取消的也是这一轮，
// 不会出现「断开了它又自己连上」。重连时重新 prepare 一轮新的。
func prepareConnectOp() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), connectBudget)
	guardian.mu.Lock()
	if guardian.opCancelFn != nil {
		guardian.opCancelFn()
	}
	guardian.opCtx = ctx
	guardian.opCancelFn = cancel
	guardian.opGen++ // v36：新一轮连接，旧流程收尾不再动状态
	guardian.opCancel = make(chan struct{})
	guardian.mu.Unlock()
	return ctx
}

// ensureConnectOp 连接函数入口：已有 prepare 的 context 就用它
// （哪怕已取消——说明用户已点断开，应立即放弃）；没有才新建。
func ensureConnectOp() context.Context {
	guardian.mu.Lock()
	ctx := guardian.opCtx
	guardian.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return prepareConnectOp()
}

// endConnectOp 连接流程结束清理 context，防后续探活/自检误用已取消的。
func endConnectOp() {
	guardian.mu.Lock()
	if guardian.opCancelFn != nil {
		guardian.opCancelFn()
	}
	guardian.opCtx = nil
	guardian.opCancelFn = nil
	guardian.mu.Unlock()
}

// endConnectOpFor v34：只清自己这一轮的 context。旧流程（已被断开取消）
// 收尾时不能把用户刚点重连新建的 context 清掉/取消掉。
func endConnectOpFor(ctx context.Context) {
	guardian.mu.Lock()
	if guardian.opCtx == ctx {
		if guardian.opCancelFn != nil {
			guardian.opCancelFn()
		}
		guardian.opCtx = nil
		guardian.opCancelFn = nil
	}
	guardian.mu.Unlock()
}

// currentOpGen 当前连接轮次（v36）。
func currentOpGen() int64 {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	return guardian.opGen
}

// currentOpContext 当前连接 context；无连接流程时返回 Background。
func currentOpContext() context.Context {
	guardian.mu.Lock()
	defer guardian.mu.Unlock()
	if guardian.opCtx != nil {
		return guardian.opCtx
	}
	return context.Background()
}

// opErr 当前连接是否已被取消/超时，返回人话错误；正常返回 nil。
func opErr() error {
	ctx := currentOpContext()
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errOpTimeout
		}
		return errOpCancelled
	default:
		return nil
	}
}

// opRemaining 当前连接预算剩余（v39）；无 deadline 返回 connectBudget。
func opRemaining() time.Duration {
	ctx := currentOpContext()
	if dl, ok := ctx.Deadline(); ok {
		if d := time.Until(dl); d > 0 {
			return d
		}
		return 0
	}
	return connectBudget
}

// connectWatchdog v39：90 秒硬上限看门狗。真机 v38 等几分钟卡在
// 「真流量验证」——多波竞速（每波竞速 5.5s + 3 条端点各 switch 控制
// 请求+探活）叠加远超 90s，且个别等待不挂 context（opMu 排队、
// 内核/接管等待）时 context 到期也收不了尾，状态一直 starting。
// 看门狗到期强制 forceStopAll 清状态并写人话超时，连接必有结果。
func connectWatchdog(gen int64, kind string) {
	time.Sleep(connectBudget + 2*time.Second)
	guardian.mu.Lock()
	still := guardian.opGen == gen && (guardian.warpStarting || guardian.homeStarting)
	guardian.mu.Unlock()
	if !still {
		return
	}
	forceStopAll()
	guardian.mu.Lock()
	if kind == "home" {
		guardian.lastError = errOpTimeout.Error()
	} else {
		guardian.warpError = errOpTimeout.Error()
	}
	guardian.mu.Unlock()
}

// opContextTimeout 给单步请求套「连接 context + 单步超时」双保险。
func opContextTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(currentOpContext(), d)
}

type queuedConnectOp struct {
	kind   string
	fn     func() error
	setErr func(string)
}

func markConnectStartingLocked(kind string) {
	if kind == "home" {
		guardian.homeStarting = true
		if guardian.homePhase == "" {
			guardian.homePhase = "正在重新连接…"
		}
	} else {
		guardian.warpStarting = true
		if guardian.warpPhase == "" {
			guardian.warpPhase = "正在重新连接…"
		}
	}
}

// submitConnectOp v37 连接受理队列。根因：旧版路由一收到重连就
// prepareConnectOp 替换全局 opCtx；旧竞速每轮都读 currentOpContext，
// 于是已取消的旧 H2 竞速改看新 context 后复活、继续刷进度并占 opMu，
// 新连接只能排队，面板轮询又把开关拨回，看起来拨了没反应。
// 现在旧流程完全 return 前绝不换 context：重连只排队并立刻显示
// starting，旧流程退出后自动 prepare 新一轮再启动。
func submitConnectOp(kind string, fn func() error, setErr func(string)) {
	job := queuedConnectOp{kind: kind, fn: fn, setErr: setErr}
	guardian.mu.Lock()
	markConnectStartingLocked(kind)
	if guardian.opActive {
		replaced := false
		for i := range guardian.opPending {
			if guardian.opPending[i].kind == kind {
				guardian.opPending[i] = job
				replaced = true
				break
			}
		}
		if !replaced {
			guardian.opPending = append(guardian.opPending, job)
		}
		guardian.mu.Unlock()
		return
	}
	guardian.opActive = true
	guardian.mu.Unlock()
	// 非连接流程（自检修复/切模式等）占着 opMu 时也先排队，
	// 不提前换 context 让它复活；等它释放后再启动本轮。
	if !guardian.opMu.TryLock() {
		guardian.mu.Lock()
		guardian.opPending = append([]queuedConnectOp{job}, guardian.opPending...)
		guardian.mu.Unlock()
		go func() {
			guardian.opMu.Lock()
			guardian.opMu.Unlock()
			runQueuedConnectOps()
		}()
		return
	}
	guardian.opMu.Unlock()
	go runConnectOp(job)
}

func runQueuedConnectOps() {
	guardian.mu.Lock()
	if len(guardian.opPending) == 0 {
		guardian.opActive = false
		guardian.mu.Unlock()
		return
	}
	job := guardian.opPending[0]
	guardian.opPending = guardian.opPending[1:]
	markConnectStartingLocked(job.kind)
	guardian.mu.Unlock()
	runConnectOp(job)
}

func runConnectOp(job queuedConnectOp) {
	for {
		prepareConnectOp()
		go connectWatchdog(currentOpGen(), job.kind)
		if err := job.fn(); err != nil && err != errOpCancelled && job.setErr != nil {
			job.setErr(err.Error())
		}
		guardian.mu.Lock()
		if len(guardian.opPending) == 0 {
			guardian.opActive = false
			guardian.mu.Unlock()
			return
		}
		job = guardian.opPending[0]
		guardian.opPending = guardian.opPending[1:]
		markConnectStartingLocked(job.kind)
		guardian.mu.Unlock()
	}
}

// forceStopAll v33 断开/退出最高优先级：不等 opMu（连接流程正占着），
// 先取消 context 打断全部等待，再立刻清状态、拆接管（安卓拆 VPN）、
// 杀内核。连接 goroutine 随后醒来看到已取消自行收尾，不会复活连接。
// 断开后状态立刻回未连接，用户可马上重新连接（新一轮 prepare）。
func forceStopAll() {
	// v36 强制断开：状态先清、轮次作废、取消 context、直接杀内核，
	// 接管拆除放后台但最多等 2.5 秒——断开接口 3 秒内必返回，
	// 不等竞速/测速/探活/接管任何流程收尾。
	// v35 真机断不开根因：①面板点断开只改 JS 变量不刷 DOM，
	// 开关要等下一次轮询才灭，守卫期只有 4 秒，后端状态没清完
	// 轮询又把开关拨回去；②竞速 select 取消与结果同时就绪时
	// 随机选结果，断开后测速继续跑、回调继续刷 66% 进度；
	// ③H3 竞速被取消后还新开 H2 竞速；④homeStop 同步测出口
	// 最长堵断开接口 8 秒。
	cancelPendingOps()
	guardian.mu.Lock()
	guardian.opPending = nil // v37：断开同时取消已排队的重连
	guardian.opGen++         // 作废旧轮次：旧流程收尾/进度回调全部失效
	guardian.warpOn = false
	guardian.homeOn = false
	guardian.warpStarting = false
	guardian.homeStarting = false
	guardian.warpPhase = ""
	guardian.homePhase = ""
	guardian.phase = ""
	guardian.warpPct = 0
	guardian.homePct = 0
	guardian.warpExitIP = ""
	guardian.exitIP = ""
	guardian.lastProbeOK = false
	guardian.backups = nil
	guardian.selfCheckAutoRepairDone = false
	guardian.mu.Unlock()
	setDNSTunnelReady(false)
	stopAndroidHome()  // v47 先拆住宅链，再拆引擎
	stopUsqueEngine()  // v44 安卓 usque 引擎：取消泵、关隧道/TUN、清 vpnWant
	stopKernelLocked() // 直接杀内核，竞速/测速的控制请求随之断掉
	done := make(chan struct{})
	go func() {
		releaseTakeover() // 拆 VPN/恢复系统代理
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond): // v52 断开秒响应，拆除后台继续
		// 拆除慢也不堵断开：后台继续拆，状态已回未连接可重连
	}
	// 不清 opCtx（v34）：保留已取消 context，旧流程每个检查点
	// 都看到取消自行收尾；重连时 prepareConnectOp 换新一轮。
}
