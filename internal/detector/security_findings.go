package detector

import (
	"fmt"
	"strings"
)

func buildFindings(sec Security) []Finding {
	findings := make([]Finding, 0, 16)

	// 防火墙
	if !sec.Firewall.Active {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "firewall",
			Title:    "未检测到生效的主机防火墙",
			Detail:   "建议启用 ufw / firewalld / nftables，并按最小权限开放端口",
		})
	}

	// SSH
	if sec.SSH.Installed {
		root := strings.ToLower(sec.SSH.PermitRootLogin)
		if root == "" || root == "yes" || root == "without-password" || root == "prohibit-password" {
			// without-password / prohibit-password 相对好些，但仍建议禁止 root 登录
			sev := "high"
			detail := "PermitRootLogin=" + valueOrDefault(sec.SSH.PermitRootLogin, "(默认可能允许)")
			if root == "without-password" || root == "prohibit-password" {
				sev = "medium"
				detail += "（仅密钥，仍建议改为 no）"
			}
			if root != "no" {
				findings = append(findings, Finding{
					Severity: sev,
					Category: "ssh",
					Title:    "SSH 允许 root 登录风险",
					Detail:   detail,
				})
			}
		}
		pass := strings.ToLower(sec.SSH.PasswordAuthentication)
		if pass == "" || pass == "yes" {
			findings = append(findings, Finding{
				Severity: "medium",
				Category: "ssh",
				Title:    "SSH 密码登录可能已启用",
				Detail:   "PasswordAuthentication=" + valueOrDefault(sec.SSH.PasswordAuthentication, "(默认 yes)"),
			})
		}
		if strings.EqualFold(sec.SSH.PermitEmptyPasswords, "yes") {
			findings = append(findings, Finding{
				Severity: "critical",
				Category: "ssh",
				Title:    "SSH 允许空密码登录",
				Detail:   "PermitEmptyPasswords=yes",
			})
		}
		if sec.SSH.Port == "22" || sec.SSH.Port == "" {
			findings = append(findings, Finding{
				Severity: "low",
				Category: "ssh",
				Title:    "SSH 使用默认 22 端口",
				Detail:   "可改为非标准端口降低扫描噪声（非根本防护）",
			})
		}
	}

	// 账户
	if len(sec.Accounts.UID0Users) > 1 {
		findings = append(findings, Finding{
			Severity: "critical",
			Category: "account",
			Title:    "存在多个 UID=0 账户",
			Detail:   strings.Join(sec.Accounts.UID0Users, ", "),
		})
	}
	if len(sec.Accounts.EmptyPasswordUsers) > 0 {
		findings = append(findings, Finding{
			Severity: "critical",
			Category: "account",
			Title:    "存在空密码账户",
			Detail:   strings.Join(sec.Accounts.EmptyPasswordUsers, ", "),
		})
	}
	if len(sec.Accounts.SudoNOPASSWD) > 0 {
		findings = append(findings, Finding{
			Severity: "medium",
			Category: "account",
			Title:    "sudo 配置了 NOPASSWD",
			Detail:   fmt.Sprintf("共 %d 条，详见 accounts.sudo_nopasswd", len(sec.Accounts.SudoNOPASSWD)),
		})
	}

	// 关键文件权限
	for _, f := range sec.FilePerms {
		if f.Readable && !f.OK {
			sev := "high"
			if strings.Contains(f.Path, "shadow") || strings.Contains(f.Path, "sudoers") {
				sev = "critical"
			}
			findings = append(findings, Finding{
				Severity: sev,
				Category: "file_permission",
				Title:    "关键文件权限不合规: " + f.Path,
				Detail:   f.Issue + " 当前=" + f.Mode,
			})
		}
	}

	// 内核参数
	for _, k := range sec.KernelParams {
		if k.Value == "" || k.OK {
			continue
		}
		// 路由场景 ip_forward 降级
		sev := "medium"
		if k.Name == "net.ipv4.ip_forward" {
			sev = "low"
		}
		if k.Name == "kernel.randomize_va_space" || k.Name == "net.ipv4.tcp_syncookies" {
			sev = "high"
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "kernel",
			Title:    "内核参数偏离基线: " + k.Name,
			Detail:   fmt.Sprintf("当前=%s 期望=%s", k.Value, k.Expected),
		})
	}

	// 高危监听端口
	risky := map[int]string{
		21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind",
		512: "rexec", 513: "rlogin", 514: "rsh", 1433: "mssql",
		3306: "mysql", 3389: "rdp", 5432: "postgres", 6379: "redis",
		27017: "mongodb",
	}
	for _, p := range sec.ListeningPorts {
		if name, ok := risky[p.Port]; ok {
			sev := "medium"
			if p.Port == 23 || p.Port == 512 || p.Port == 513 || p.Port == 514 {
				sev = "high"
			}
			if (p.Port == 6379 || p.Port == 27017 || p.Port == 3306 || p.Port == 5432) && isPublicBind(p.Address) {
				sev = "high"
			}
			findings = append(findings, Finding{
				Severity: sev,
				Category: "listen",
				Title:    fmt.Sprintf("检测到敏感服务监听: %s (%d/%s)", name, p.Port, p.Proto),
				Detail:   p.Address,
			})
		}
	}

	// 审计/防护组件
	if sec.Services.Auditd != "active" {
		findings = append(findings, Finding{
			Severity: "low",
			Category: "audit",
			Title:    "auditd 未运行",
			Detail:   "当前状态: " + valueOrDefault(sec.Services.Auditd, "not-detected"),
		})
	}
	if sec.Services.Fail2ban != "active" && sec.SSH.Installed {
		findings = append(findings, Finding{
			Severity: "low",
			Category: "ssh",
			Title:    "fail2ban 未运行",
			Detail:   "建议对 SSH 等服务启用暴力破解防护",
		})
	}
	if sec.AutoUpdates == "not-detected" {
		findings = append(findings, Finding{
			Severity: "medium",
			Category: "patch",
			Title:    "未检测到自动安全更新机制",
			Detail:   "建议配置 unattended-upgrades 或 dnf-automatic",
		})
	}
	if sec.SecureBoot == "disabled" || sec.SecureBoot == "legacy-bios" {
		findings = append(findings, Finding{
			Severity: "info",
			Category: "boot",
			Title:    "Secure Boot 未启用或非 EFI",
			Detail:   "当前: " + sec.SecureBoot,
		})
	}

	// 补丁 / CVE hints
	if sec.Patch.SecurityUpdates > 0 {
		sev := "high"
		if sec.Patch.SecurityUpdates >= 20 {
			sev = "critical"
		}
		detail := fmt.Sprintf("待装安全更新约 %d 个", sec.Patch.SecurityUpdates)
		if len(sec.Patch.CVEHints) > 0 {
			detail += "; CVE样例: " + strings.Join(limitStrings(sec.Patch.CVEHints, 5), ", ")
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "patch",
			Title:    "存在待安装安全更新/补丁",
			Detail:   detail,
		})
	} else if sec.Patch.UpgradeableTotal > 50 {
		findings = append(findings, Finding{
			Severity: "medium",
			Category: "patch",
			Title:    "可升级软件包数量较多",
			Detail:   fmt.Sprintf("约 %d 个可升级包，建议及时更新", sec.Patch.UpgradeableTotal),
		})
	}

	// 认证策略
	for _, issue := range sec.Auth.Issues {
		sev := "medium"
		if strings.Contains(issue, "最小长度") || strings.Contains(issue, "PASS_MAX_DAYS") {
			sev = "high"
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "auth",
			Title:    "认证/密码策略不合规",
			Detail:   issue,
		})
	}

	// 持久化 / SUID / cron / 服务
	if len(sec.Persistence.SuspiciousSUID) > 0 {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "persistence",
			Title:    "发现可疑 SUID 程序",
			Detail:   strings.Join(limitStrings(sec.Persistence.SuspiciousSUID, 8), ", "),
		})
	}
	if len(sec.Persistence.SuspiciousCron) > 0 {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "persistence",
			Title:    "发现可疑计划任务",
			Detail:   strings.Join(limitStrings(sec.Persistence.SuspiciousCron, 5), " | "),
		})
	}
	if len(sec.Persistence.RiskyServices) > 0 {
		findings = append(findings, Finding{
			Severity: "medium",
			Category: "persistence",
			Title:    "启用了高危服务",
			Detail:   strings.Join(sec.Persistence.RiskyServices, ", "),
		})
	}
	if sec.Persistence.RCLocal != "" {
		findings = append(findings, Finding{
			Severity: "low",
			Category: "persistence",
			Title:    "存在非空 /etc/rc.local 启动脚本",
			Detail:   sec.Persistence.RCLocal,
		})
	}

	// 日志与登录
	for _, issue := range sec.Logs.Issues {
		sev := "medium"
		if strings.Contains(issue, "暴力破解") {
			sev = "high"
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "log",
			Title:    "日志/登录异常或缺失",
			Detail:   issue,
		})
	}

	// 容器 / 云
	for _, issue := range sec.Cloud.Issues {
		sev := "high"
		if strings.Contains(issue, "Docker TCP") || strings.Contains(issue, "匿名") {
			sev = "critical"
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "cloud",
			Title:    "容器/云安全风险",
			Detail:   issue,
		})
	}

	// 隐藏进程 / history 逃逸
	if len(sec.Evasion.HiddenPIDSuspects) > 0 {
		findings = append(findings, Finding{
			Severity: "critical",
			Category: "evasion",
			Title:    "疑似隐藏进程（/proc 有而 ps 无）",
			Detail:   strings.Join(limitStrings(sec.Evasion.HiddenPIDSuspects, 5), " | "),
		})
	}
	if len(sec.Evasion.DeletedExecs) > 0 {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "evasion",
			Title:    "存在已删除仍运行的程序（常见于木马自毁痕迹）",
			Detail:   strings.Join(limitStrings(sec.Evasion.DeletedExecs, 5), " | "),
		})
	}
	if len(sec.Evasion.LDPreload) > 0 {
		findings = append(findings, Finding{
			Severity: "critical",
			Category: "evasion",
			Title:    "检测到 LD_PRELOAD / ld.so.preload 劫持",
			Detail:   strings.Join(limitStrings(sec.Evasion.LDPreload, 5), " | "),
		})
	}
	if len(sec.Evasion.SuspiciousModules) > 0 {
		findings = append(findings, Finding{
			Severity: "critical",
			Category: "evasion",
			Title:    "可疑内核模块（可能用于隐藏进程）",
			Detail:   strings.Join(sec.Evasion.SuspiciousModules, ", "),
		})
	}
	if len(sec.Evasion.HistoryEvasion) > 0 {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "evasion",
			Title:    "检测到 history 逃逸配置",
			Detail:   strings.Join(limitStrings(sec.Evasion.HistoryEvasion, 6), " | "),
		})
	}
	if len(sec.Evasion.HistoryEmptyUsers) > 0 {
		findings = append(findings, Finding{
			Severity: "medium",
			Category: "evasion",
			Title:    "可登录用户 history 为空或缺失",
			Detail:   strings.Join(limitStrings(sec.Evasion.HistoryEmptyUsers, 8), " | "),
		})
	}
	if !sec.Evasion.AuditCmdLogging {
		findings = append(findings, Finding{
			Severity: "high",
			Category: "evasion",
			Title:    "缺少命令级审计（清 history 后难以追溯）",
			Detail:   "建议配置 auditd execve 规则并集中采集日志",
		})
	}

	// 文件系统
	for _, issue := range sec.Filesystem.Issues {
		sev := "medium"
		catTitle := "文件系统挂载/加密风险"
		if strings.Contains(issue, "加密") {
			sev = "low"
			findings = append(findings, Finding{
				Severity: sev,
				Category: "filesystem",
				Title:    "未启用磁盘加密",
				Detail:   issue,
			})
			continue
		}
		findings = append(findings, Finding{
			Severity: sev,
			Category: "filesystem",
			Title:    catTitle,
			Detail:   issue,
		})
	}

	return sortFindings(findings)
}

func isPublicBind(addr string) bool {
	a := strings.Trim(addr, "[]")
	if a == "0.0.0.0" || a == "::" || a == "*" {
		return true
	}
	// IPv6 any
	if strings.Count(a, "0") > 0 && strings.ReplaceAll(strings.ReplaceAll(a, ":", ""), "0", "") == "" {
		return true
	}
	return false
}

func valueOrDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func sortFindings(in []Finding) []Finding {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	out := append([]Finding(nil), in...)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if rank[out[j].Severity] < rank[out[i].Severity] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// CountFindingsBySeverity 供报告摘要使用。
func CountFindingsBySeverity(findings []Finding) map[string]int {
	m := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range findings {
		m[f.Severity]++
	}
	return m
}
