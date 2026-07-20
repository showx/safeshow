package detector

import (
	"bufio"
	"os"
	"strings"
)

// LogSecurity 日志与登录相关。
type LogSecurity struct {
	RsyslogActive  bool     `json:"rsyslog_active"`
	JournalActive  bool     `json:"journal_active"`
	AuthLogPresent bool     `json:"auth_log_present"`
	AuthLogPath    string   `json:"auth_log_path,omitempty"`
	FailedLogins   int      `json:"failed_logins_sampled"`
	FailedSamples  []string `json:"failed_samples,omitempty"`
	LastLogins     []string `json:"last_logins,omitempty"`
	WtmpPresent    bool     `json:"wtmp_present"`
	BtmpPresent    bool     `json:"btmp_present"`
	Issues         []string `json:"issues,omitempty"`
}

func collectLogSecurity() LogSecurity {
	info := LogSecurity{
		RsyslogActive: serviceActive("rsyslog") || serviceActive("syslog-ng"),
		JournalActive: fileExists("/run/log/journal") || fileExists("/var/log/journal") || serviceActive("systemd-journald"),
		WtmpPresent:   fileExists("/var/log/wtmp"),
		BtmpPresent:   fileExists("/var/log/btmp"),
	}

	for _, p := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages"} {
		if fileExists(p) {
			info.AuthLogPresent = true
			info.AuthLogPath = p
			break
		}
	}

	info.FailedLogins, info.FailedSamples = sampleFailedLogins(info.AuthLogPath)
	info.LastLogins = sampleLastLogins()

	if !info.RsyslogActive && !info.JournalActive {
		info.Issues = append(info.Issues, "未检测到 rsyslog/syslog-ng 或 journald 日志服务")
	}
	if !info.AuthLogPresent && !info.JournalActive {
		info.Issues = append(info.Issues, "未发现认证日志文件（auth.log/secure）")
	}
	if !info.WtmpPresent {
		info.Issues = append(info.Issues, "缺少 /var/log/wtmp，登录历史可能未记录")
	}
	if info.FailedLogins >= 20 {
		info.Issues = append(info.Issues, "采样周期内失败登录较多，可能存在暴力破解")
	}
	return info
}

func sampleFailedLogins(path string) (int, []string) {
	samples := make([]string, 0)
	count := 0

	// journalctl 优先
	if lookPath("journalctl") {
		out := runCmdOutput("journalctl", "-u", "ssh", "-u", "sshd", "--since", "7 days ago", "-n", "200", "--no-pager")
		if out == "" {
			out = runCmdOutput("journalctl", "_COMM=sshd", "--since", "7 days ago", "-n", "200", "--no-pager")
		}
		count, samples = countFailedLines(out, samples)
	}

	if path != "" {
		data, err := readFileTail(path, 256*1024)
		if err == nil {
			c, s := countFailedLines(string(data), nil)
			count += c
			samples = append(samples, s...)
		}
	}

	// btmp 只能提示存在
	return count, limitStrings(uniqueStrings(samples), 15)
}

func countFailedLines(content string, samples []string) (int, []string) {
	count := 0
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		low := strings.ToLower(line)
		if strings.Contains(low, "failed password") || strings.Contains(low, "authentication failure") ||
			strings.Contains(low, "invalid user") || strings.Contains(low, "failed none") {
			count++
			if len(samples) < 15 {
				samples = append(samples, truncate(line, 160))
			}
		}
	}
	return count, samples
}

func sampleLastLogins() []string {
	if !lookPath("last") {
		return nil
	}
	out := runCmdOutput("last", "-n", "10", "-a")
	lines := make([]string, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "wtmp begins") {
			continue
		}
		lines = append(lines, truncate(line, 140))
		if len(lines) >= 10 {
			break
		}
	}
	return lines
}

func readFileTail(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	var offset int64
	if size > max {
		offset = size - max
	}
	if _, err := f.Seek(offset, 0); err != nil {
		return nil, err
	}
	buf := make([]byte, size-offset)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}
