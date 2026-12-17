package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// v39：探活诊断记录每目标耗时/错误，挂起目标在整体超时时留痕。
func TestV39ProbeDiag(t *testing.T) {
	do := func(ctx context.Context, target string) (int, error) {
		if strings.Contains(target, "1.1.1.1") {
			<-ctx.Done()
			return 0, ctx.Err()
		}
		return 0, errors.New("connection reset by peer")
	}
	r := probeTargetsParallel(context.Background(), probeTargets, 300*time.Millisecond, do)
	if r.OK || len(r.Diag) == 0 {
		t.Fatalf("应失败且有诊断: %+v", r)
	}
	joined := strings.Join(r.Diag, "\n")
	for _, want := range []string{"探活开始", "探活失败", "耗时", "数据面挂起"} {
		if !strings.Contains(joined, want) {
			t.Errorf("诊断缺 %q: %s", want, joined)
		}
	}
}

// v39：H3/H2 交错验证，两种协议都试到。
func TestV39InterleaveProto(t *testing.T) {
	alive := []delayRes{{name: "优选·H3 1.1.1.1:443"}, {name: "优选·H3 1.1.1.2:443"}, {name: "优选·H2 1.1.1.1:443"}}
	out := interleaveProto(alive)
	if len(out) != 3 || endpointProto(out[0].name) != "h3" || endpointProto(out[1].name) != "h2" {
		t.Fatalf("交错不对: %+v", out)
	}
}

// v39：版本同步 + 90 秒预算剩余可算。
func TestV39VersionAndBudget(t *testing.T) {
	if guardianVersion != "v61.8.10" || guardianVersionLabel != "v61.8.10" {
		t.Fatalf("版本未升 v44: %s %s", guardianVersion, guardianVersionLabel)
	}
	if connectBudget != 90*time.Second {
		t.Fatalf("connectBudget=%v", connectBudget)
	}
	prepareConnectOp()
	defer endConnectOp()
	if r := opRemaining(); r <= 0 || r > connectBudget {
		t.Fatalf("opRemaining=%v", r)
	}
}
