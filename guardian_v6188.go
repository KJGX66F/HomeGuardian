package main

// v61.8.9 小毛病修复（只动安全处，住宅换节点逻辑一字不动）：
// 1. 端点订阅拉取失败自动重试一轮（此前每源只试一次、失败原因被吞）；
// 2. BUG 报告生成防超时：日志文件只读尾部、状态锁忙不死等；
// 3. IPv6「network is unreachable」警告刷屏去重合并，不再挤掉有用日志。

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// epFetchTextRetry 拉取失败隔一小会儿重试一次。订阅源偶发超时/DNS
// 抖动很常见，一次失败就退回旧缓存会让端点池长期不更新。
func epFetchTextRetry(u string, timeout time.Duration) (string, error) {
	txt, err := epFetchText(u, timeout)
	if err == nil {
		return txt, nil
	}
	time.Sleep(600 * time.Millisecond)
	return epFetchText(u, timeout)
}

// readFileTail 只读文件尾部 max 字节。mihomo.log 刷屏时可达数 MB，
// 报告生成整文件读入再脱敏是超时走兜底报告的元凶之一。
func readFileTail(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > max {
		if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
			return "", err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return string(b), err
}

// isUnreachableSpamLine IPv6 直连不可达警告（内核反复试 IPv6 时刷屏）。
func isUnreachableSpamLine(line string) bool {
	return strings.Contains(line, "network is unreachable")
}

// dedupSpamLines 纯函数版去重（测试用）：连续同类不可达警告只留
// 第一条，其余合并计数；非同类行原样保留并冲出合并计数行。
func dedupSpamLines(text string) string {
	var out []string
	suppressed := 0
	seenSpam := false
	flush := func() {
		if suppressed > 0 {
			out = append(out, fmt.Sprintf("（同类 IPv6 不可达警告已合并 %d 条）", suppressed))
			suppressed = 0
		}
	}
	for _, ln := range strings.Split(text, "\n") {
		if isUnreachableSpamLine(ln) {
			if seenSpam {
				suppressed++
				continue
			}
			seenSpam = true
			out = append(out, ln)
			continue
		}
		flush()
		seenSpam = false
		out = append(out, ln)
	}
	flush()
	return strings.Join(out, "\n")
}

// shortFetchErr 把拉取错误压成面板能看懂的短句（不带完整 URL）。
func shortFetchErr(err string) string {
	switch {
	case err == "":
		return "未知原因"
	case strings.Contains(err, "timeout") || strings.Contains(err, "deadline"):
		return "连接超时"
	case strings.Contains(err, "no such host") || strings.Contains(err, "DNS"):
		return "域名解析失败"
	case strings.HasPrefix(err, "HTTP "):
		return "服务器返回 " + err
	default:
		if len(err) > 60 {
			return err[:60] + "…"
		}
		return err
	}
}
