package detector

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// EvasionSecurity 隐藏进程、清 history 等逃逸痕迹检测。
type EvasionSecurity struct {
	ProcCount         int      `json:"proc_count"`
	PsCount           int      `json:"ps_count"`
	HiddenPIDSuspects []string `json:"hidden_pid_suspects,omitempty"`
	DeletedExecs      []string `json:"deleted_execs,omitempty"`
	LDPreload         []string `json:"ld_preload,omitempty"`
	SuspiciousModules []string `json:"suspicious_modules,omitempty"`
	HistoryEvasion    []string `json:"history_evasion,omitempty"`
	HistoryEmptyUsers []string `json:"history_empty_users,omitempty"`
	AuditCmdLogging   bool     `json:"audit_cmd_logging"`
	ImmutableHistory  []string `json:"immutable_history,omitempty"`
	Issues            []string `json:"issues,omitempty"`
	PreventionTips    []string `json:"prevention_tips,omitempty"`
}

func collectEvasionSecurity() EvasionSecurity {
	info := EvasionSecurity{
		PreventionTips: defaultPreventionTips(),
	}

	procPIDs := listProcPIDs()
	psPIDs := listPsPIDs()
	info.ProcCount = len(procPIDs)
	info.PsCount = len(psPIDs)

	// /proc 有、ps 无 → 可能被用户态隐藏（如 LD_PRELOAD hide）
	for pid := range procPIDs {
		if !psPIDs[pid] {
			comm := readTrimFile(filepath.Join("/proc", pid, "comm"))
			cmdline := strings.ReplaceAll(readTrimFile(filepath.Join("/proc", pid, "cmdline")), "\x00", " ")
			info.HiddenPIDSuspects = append(info.HiddenPIDSuspects,
				fmt.Sprintf("pid=%s comm=%s cmd=%s", pid, comm, truncate(cmdline, 80)))
		}
	}
	info.HiddenPIDSuspects = limitStrings(info.HiddenPIDSuspects, 30)

	info.DeletedExecs = findDeletedExecutables(procPIDs)
	info.LDPreload = collectLDPreload()
	info.SuspiciousModules = collectSuspiciousModules()
	info.HistoryEvasion, info.HistoryEmptyUsers, info.ImmutableHistory = collectHistoryEvasion()
	info.AuditCmdLogging = hasAuditExecLogging()

	if len(info.HiddenPIDSuspects) > 0 {
		info.Issues = append(info.Issues, fmt.Sprintf("/proc 与 ps 进程数不一致，可疑隐藏 PID %d 个", len(info.HiddenPIDSuspects)))
	}
	if info.ProcCount > 0 && info.PsCount > 0 {
		diff := info.ProcCount - info.PsCount
		if diff > 5 {
			info.Issues = append(info.Issues, fmt.Sprintf("进程计数差异较大: /proc=%d ps=%d", info.ProcCount, info.PsCount))
		}
	}
	if len(info.DeletedExecs) > 0 {
		info.Issues = append(info.Issues, fmt.Sprintf("发现 %d 个已删除仍在运行的可执行文件", len(info.DeletedExecs)))
	}
	if len(info.LDPreload) > 0 {
		info.Issues = append(info.Issues, "检测到 LD_PRELOAD / ld.so.preload 劫持风险")
	}
	if len(info.SuspiciousModules) > 0 {
		info.Issues = append(info.Issues, "检测到可疑内核模块名")
	}
	if len(info.HistoryEvasion) > 0 {
		info.Issues = append(info.Issues, "检测到 history 逃逸配置或清空痕迹")
	}
	if !info.AuditCmdLogging {
		info.Issues = append(info.Issues, "未检测到基于 auditd 的命令执行审计（清 history 后仍可追溯的关键能力缺失）")
	}
	return info
}

func listProcPIDs() map[string]bool {
	out := make(map[string]bool)
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if _, err := strconv.Atoi(name); err != nil {
			continue
		}
		out[name] = true
	}
	return out
}

func listPsPIDs() map[string]bool {
	out := make(map[string]bool)
	raw := runCmdOutput("ps", "-eo", "pid", "--no-headers")
	if raw == "" {
		raw = runCmdOutput("ps", "-e", "-o", "pid=")
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		pid := strings.TrimSpace(sc.Text())
		if pid == "" {
			continue
		}
		out[pid] = true
	}
	return out
}

func findDeletedExecutables(pids map[string]bool) []string {
	found := make([]string, 0)
	for pid := range pids {
		exe := filepath.Join("/proc", pid, "exe")
		target, err := os.Readlink(exe)
		if err != nil {
			continue
		}
		if strings.Contains(target, "(deleted)") {
			comm := readTrimFile(filepath.Join("/proc", pid, "comm"))
			found = append(found, fmt.Sprintf("pid=%s comm=%s exe=%s", pid, comm, target))
		}
	}
	return limitStrings(found, 40)
}

func collectLDPreload() []string {
	out := make([]string, 0)
	if v := strings.TrimSpace(os.Getenv("LD_PRELOAD")); v != "" {
		out = append(out, "env:LD_PRELOAD="+v)
	}
	if data, err := os.ReadFile("/etc/ld.so.preload"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, "ld.so.preload:"+line)
		}
	}
	// 常见进程环境中的 LD_PRELOAD（采样部分 PID）
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return uniqueStrings(out)
	}
	n := 0
	for _, e := range ents {
		if n > 80 {
			break
		}
		if !e.IsDir() {
			continue
		}
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		n++
		envPath := filepath.Join("/proc", pid, "environ")
		data, err := os.ReadFile(envPath)
		if err != nil {
			continue
		}
		for _, part := range strings.Split(string(data), "\x00") {
			if strings.HasPrefix(part, "LD_PRELOAD=") && part != "LD_PRELOAD=" {
				out = append(out, fmt.Sprintf("pid=%s %s", pid, truncate(part, 120)))
			}
		}
	}
	return limitStrings(uniqueStrings(out), 30)
}

func collectSuspiciousModules() []string {
	suspectKeywords := []string{
		"hide", "hook", "rootkit", "suterusu", "diamorphine", "reptile",
		"adore", "knark", "modhide", "processhider", "syshook",
	}
	found := make([]string, 0)
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		for _, kw := range suspectKeywords {
			if strings.Contains(name, kw) {
				found = append(found, fields[0])
				break
			}
		}
	}
	return found
}

func collectHistoryEvasion() (evasion, emptyUsers, immutable []string) {
	// shell 配置中的 history 关闭手法
	profileFiles := []string{
		"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc",
		"/etc/profile.d",
	}
	checkContent := func(path, content string) {
		low := strings.ToLower(content)
		checks := []struct {
			needle string
			msg    string
		}{
			{"histfile=/dev/null", "HISTFILE=/dev/null"},
			{"histfile=/dev/zero", "HISTFILE 指向无效设备"},
			{"unset histfile", "unset HISTFILE"},
			{"set +o history", "set +o history"},
			{"set +o histexpand", ""}, // ignore
			{"export histfilesize=0", "HISTFILESIZE=0"},
			{"export histsize=0", "HISTSIZE=0"},
			{"histcontrol=ignorespace", ""}, // common, not necessarily malicious alone
		}
		for _, c := range checks {
			if c.msg == "" {
				continue
			}
			if strings.Contains(low, c.needle) {
				evasion = append(evasion, path+": "+c.msg)
			}
		}
		// history -c / > ~/.bash_history 写在启动脚本里很可疑
		if strings.Contains(low, "history -c") || (strings.Contains(low, "history -w") && strings.Contains(low, "/dev/null")) {
			evasion = append(evasion, path+": 启动脚本中清理 history")
		}
	}

	for _, p := range profileFiles {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			ents, err := os.ReadDir(p)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if e.IsDir() {
					continue
				}
				fp := filepath.Join(p, e.Name())
				data, err := os.ReadFile(fp)
				if err == nil {
					checkContent(fp, string(data))
				}
			}
			continue
		}
		data, err := os.ReadFile(p)
		if err == nil {
			checkContent(p, string(data))
		}
	}

	// 用户家目录 history：登录过但 history 为空/被截断
	homes := listHomeDirs()
	for _, home := range homes {
		user := filepath.Base(home)
		for _, histName := range []string{".bash_history", ".zsh_history", ".python_history", ".mysql_history"} {
			hp := filepath.Join(home, histName)
			st, err := os.Stat(hp)
			if err != nil {
				// 有家目录但完全没有 bash_history，且用户可登录
				if histName == ".bash_history" && isLoginUser(user) {
					emptyUsers = append(emptyUsers, user+": 缺少 "+histName)
				}
				continue
			}
			if st.Size() == 0 && isLoginUser(user) {
				emptyUsers = append(emptyUsers, user+": "+histName+" 大小为 0")
			}
			// 追加只读/不可变属性（防删除加固是否到位）
			if lookPath("lsattr") {
				attr := runCmdOutput("lsattr", hp)
				if strings.Contains(attr, "a") || strings.Contains(attr, "i") {
					immutable = append(immutable, strings.TrimSpace(attr))
				}
			}
		}
		// 用户级 profile
		for _, f := range []string{".bashrc", ".bash_profile", ".profile", ".zshrc"} {
			fp := filepath.Join(home, f)
			data, err := os.ReadFile(fp)
			if err == nil {
				checkContent(fp, string(data))
			}
		}
	}

	return limitStrings(uniqueStrings(evasion), 40),
		limitStrings(uniqueStrings(emptyUsers), 40),
		limitStrings(uniqueStrings(immutable), 20)
}

func listHomeDirs() []string {
	homes := []string{"/root"}
	if ents, err := os.ReadDir("/home"); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				homes = append(homes, filepath.Join("/home", e.Name()))
			}
		}
	}
	return homes
}

func isLoginUser(user string) bool {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return true
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		if len(parts) < 7 {
			continue
		}
		if parts[0] != user {
			continue
		}
		return isLoginShell(parts[6])
	}
	return false
}

func hasAuditExecLogging() bool {
	if !serviceActive("auditd") && !lookPath("auditctl") {
		return false
	}
	out := runCmdOutput("auditctl", "-l")
	low := strings.ToLower(out)
	// 常见命令审计规则特征
	if strings.Contains(low, "execve") || strings.Contains(low, "key=cmd") ||
		strings.Contains(low, "key=exec") || strings.Contains(low, "key=shell") ||
		strings.Contains(low, "/bin/bash") || strings.Contains(low, "key=rootcmd") {
		return true
	}
	// 规则文件
	for _, dir := range []string{"/etc/audit/rules.d", "/etc/audit"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			l := strings.ToLower(string(data))
			if strings.Contains(l, "execve") || strings.Contains(l, "key=cmd") {
				return true
			}
		}
	}
	return false
}

func defaultPreventionTips() []string {
	return []string{
		"不要依赖 ~/.bash_history：部署 auditd 对 execve 做命令审计，并集中采集到日志平台",
		"为 history 文件加追加属性: chattr +a ~/.bash_history（防清空/删除，需注意运维影响）",
		"禁止用户随意 unset HISTFILE：在 /etc/profile.d 强制 HISTFILE/HISTSIZE，并用 readonly HISTFILE",
		"监控 /etc/ld.so.preload、LD_PRELOAD 与异常内核模块加载（可配合 audit 规则）",
		"对比 /proc 与 ps、检查 (deleted) 可执行文件，定期跑 rkhunter/chkrootkit 或等价检测",
		"关键目录与审计日志本身也要防篡改（权限、远程日志、只追加存储）",
	}
}
