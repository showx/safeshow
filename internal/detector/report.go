package detector

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// WriteText 以人类可读格式输出检测结果。
func WriteText(w io.Writer, r Result) error {
	fmt.Fprintln(w, "========== Linux 安全巡检 ==========")
	fmt.Fprintf(w, "采集时间: %s\n", r.CollectedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "是否 Linux: %v\n", r.IsLinux)
	fmt.Fprintf(w, "检测成功: %v\n", r.Detected)

	if r.ErrorMessage != "" {
		fmt.Fprintf(w, "错误: %s\n", r.ErrorMessage)
	}
	if r.Hostname != "" {
		fmt.Fprintf(w, "主机名: %s\n", r.Hostname)
	}
	if r.Arch != "" {
		fmt.Fprintf(w, "架构: %s\n", r.Arch)
	}

	fmt.Fprintln(w, "\n--- 发行版 ---")
	printIf(w, "名称", r.Distro.PrettyName)
	printIf(w, "NAME", r.Distro.Name)
	printIf(w, "ID", r.Distro.ID)
	printIf(w, "版本", firstNonEmpty(r.Distro.Version, r.Distro.VersionID))
	printIf(w, "代号", r.Distro.Codename)
	printIf(w, "ID_LIKE", r.Distro.IDLike)
	printIf(w, "来源文件", r.Distro.Source)

	fmt.Fprintln(w, "\n--- 内核 ---")
	printIf(w, "Release", r.Kernel.Release)
	printIf(w, "Version", r.Kernel.Version)
	printIf(w, "Machine", r.Kernel.Machine)

	fmt.Fprintln(w, "\n--- 运行状态 ---")
	if !r.BootTime.IsZero() {
		fmt.Fprintf(w, "开机时间: %s\n", r.BootTime.Format(time.RFC3339))
	}
	printIf(w, "运行时长", r.Uptime)

	fmt.Fprintln(w, "\n--- 运行环境 ---")
	printIf(w, "时区", r.Runtime.Timezone)
	printIf(w, "Locale", r.Runtime.Locale)
	printIf(w, "Init", r.Runtime.InitSystem)
	printIf(w, "虚拟化", r.Runtime.Virt)
	printIf(w, "容器", r.Runtime.Container)
	printIf(w, "SELinux", r.Runtime.SELinux)
	printIf(w, "AppArmor", r.Runtime.AppArmor)
	printIf(w, "厂商", r.Runtime.SysVendor)
	printIf(w, "产品", r.Runtime.ProductName)
	if r.Runtime.CloudInit {
		fmt.Fprintln(w, "Cloud-Init: 是")
	}

	fmt.Fprintln(w, "\n--- 安装推断 ---")
	if !r.Install.EstimatedAt.IsZero() {
		fmt.Fprintf(w, "估计安装时间: %s\n", r.Install.EstimatedAt.Format(time.RFC3339))
		printIf(w, "推断方法", r.Install.Method)
		printIf(w, "证据", r.Install.Evidence)
		printIf(w, "置信度", r.Install.Confidence)
	} else {
		fmt.Fprintln(w, "估计安装时间: 未知")
	}

	fmt.Fprintln(w, "\n--- 包管理器 ---")
	if len(r.PackageMgr) == 0 {
		fmt.Fprintln(w, "(未检测到)")
	} else {
		fmt.Fprintln(w, strings.Join(r.PackageMgr, ", "))
	}

	fmt.Fprintln(w, "\n--- 镜像源 / 软件仓库 ---")
	if len(r.Mirrors) == 0 {
		fmt.Fprintln(w, "(未检测到)")
	} else {
		fmt.Fprintf(w, "共 %d 条\n", len(r.Mirrors))
		limit := len(r.Mirrors)
		if limit > 30 {
			limit = 30
		}
		for i := 0; i < limit; i++ {
			m := r.Mirrors[i]
			enabled := ""
			if m.Enabled != nil {
				if *m.Enabled {
					enabled = " [enabled]"
				} else {
					enabled = " [disabled]"
				}
			}
			name := ""
			if m.Name != "" {
				name = " (" + m.Name + ")"
			}
			vendor := ""
			if m.Vendor != "" {
				vendor = " | " + m.Vendor
			}
			fmt.Fprintf(w, "  - [%s]%s %s%s%s\n", m.Manager, name, m.URI, enabled, vendor)
			fmt.Fprintf(w, "    文件: %s\n", m.File)
		}
		if len(r.Mirrors) > limit {
			fmt.Fprintf(w, "  ... 其余 %d 条请使用 -format json 查看\n", len(r.Mirrors)-limit)
		}
	}

	fmt.Fprintln(w, "\n--- 代理 ---")
	hasProxy := len(r.Proxy.Env) > 0 || len(r.Proxy.Apt) > 0 || len(r.Proxy.YumDnf) > 0
	if !hasProxy {
		fmt.Fprintln(w, "(未检测到)")
	} else {
		for k, v := range r.Proxy.Env {
			fmt.Fprintf(w, "ENV %s=%s\n", k, v)
		}
		for _, v := range r.Proxy.Apt {
			fmt.Fprintf(w, "APT %s\n", v)
		}
		for _, v := range r.Proxy.YumDnf {
			fmt.Fprintf(w, "YUM/DNF %s\n", v)
		}
	}

	fmt.Fprintln(w, "\n--- DNS ---")
	if len(r.DNS.Nameservers) == 0 && r.DNS.Domain == "" && len(r.DNS.Search) == 0 {
		fmt.Fprintln(w, "(未检测到)")
	} else {
		if len(r.DNS.Nameservers) > 0 {
			fmt.Fprintf(w, "Nameserver: %s\n", strings.Join(r.DNS.Nameservers, ", "))
		}
		printIf(w, "Domain", r.DNS.Domain)
		if len(r.DNS.Search) > 0 {
			fmt.Fprintf(w, "Search: %s\n", strings.Join(r.DNS.Search, ", "))
		}
		printIf(w, "来源文件", r.DNS.Source)
	}

	writeSecurityText(w, r.Security)

	if len(r.Warnings) > 0 {
		fmt.Fprintln(w, "\n--- 警告 ---")
		for _, warn := range r.Warnings {
			fmt.Fprintf(w, "- %s\n", warn)
		}
	}

	fmt.Fprintln(w, "====================================")
	return nil
}

func writeSecurityText(w io.Writer, s Security) {
	fmt.Fprintln(w, "\n--- 安全摘要 ---")
	counts := CountFindingsBySeverity(s.Findings)
	fmt.Fprintf(w, "Findings: critical=%d high=%d medium=%d low=%d info=%d\n",
		counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])

	fmt.Fprintln(w, "\n--- 防火墙 ---")
	printIf(w, "UFW", s.Firewall.UFW)
	printIf(w, "Firewalld", s.Firewall.Firewalld)
	printIf(w, "nftables", s.Firewall.Nftables)
	printIf(w, "iptables", s.Firewall.Iptables)
	fmt.Fprintf(w, "防火墙生效: %v\n", s.Firewall.Active)

	fmt.Fprintln(w, "\n--- SSH ---")
	if !s.SSH.Installed {
		fmt.Fprintln(w, "(未检测到 sshd)")
	} else {
		printIf(w, "配置文件", s.SSH.ConfigFile)
		printIf(w, "Port", s.SSH.Port)
		printIf(w, "PermitRootLogin", s.SSH.PermitRootLogin)
		printIf(w, "PasswordAuthentication", s.SSH.PasswordAuthentication)
		printIf(w, "PermitEmptyPasswords", s.SSH.PermitEmptyPasswords)
		printIf(w, "PubkeyAuthentication", s.SSH.PubkeyAuthentication)
		printIf(w, "MaxAuthTries", s.SSH.MaxAuthTries)
		printIf(w, "X11Forwarding", s.SSH.X11Forwarding)
	}

	fmt.Fprintln(w, "\n--- 账户 ---")
	if len(s.Accounts.UID0Users) > 0 {
		fmt.Fprintf(w, "UID0: %s\n", strings.Join(s.Accounts.UID0Users, ", "))
	}
	if len(s.Accounts.EmptyPasswordUsers) > 0 {
		fmt.Fprintf(w, "空密码: %s\n", strings.Join(s.Accounts.EmptyPasswordUsers, ", "))
	} else {
		fmt.Fprintln(w, "空密码: 未发现或无权限读取 /etc/shadow")
	}
	fmt.Fprintf(w, "可登录用户数: %d\n", len(s.Accounts.LoginShellUsers))
	fmt.Fprintf(w, "sudo NOPASSWD: %d 条\n", len(s.Accounts.SudoNOPASSWD))

	fmt.Fprintln(w, "\n--- 关键文件权限 ---")
	for _, f := range s.FilePerms {
		status := "OK"
		if !f.Readable {
			status = "N/A"
		} else if !f.OK {
			status = "FAIL"
		}
		fmt.Fprintf(w, "  [%s] %s mode=%s %s\n", status, f.Path, f.Mode, f.Issue)
	}

	fmt.Fprintln(w, "\n--- 内核加固参数 ---")
	for _, k := range s.KernelParams {
		mark := "OK"
		if k.Value == "" {
			mark = "N/A"
		} else if !k.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(w, "  [%s] %s=%s (期望 %s)\n", mark, k.Name, valueOrDefault(k.Value, "-"), k.Expected)
	}

	fmt.Fprintln(w, "\n--- 监听端口 ---")
	if len(s.ListeningPorts) == 0 {
		fmt.Fprintln(w, "(未检测到或无权限)")
	} else {
		limit := len(s.ListeningPorts)
		if limit > 40 {
			limit = 40
		}
		for i := 0; i < limit; i++ {
			p := s.ListeningPorts[i]
			fmt.Fprintf(w, "  - %s %s:%d\n", p.Proto, p.Address, p.Port)
		}
		if len(s.ListeningPorts) > limit {
			fmt.Fprintf(w, "  ... 其余 %d 条见 JSON\n", len(s.ListeningPorts)-limit)
		}
	}

	fmt.Fprintln(w, "\n--- 安全组件 ---")
	printIf(w, "auditd", s.Services.Auditd)
	printIf(w, "fail2ban", s.Services.Fail2ban)
	printIf(w, "时间同步", s.Services.Chrony)
	printIf(w, "Secure Boot", s.SecureBoot)
	printIf(w, "自动更新", s.AutoUpdates)

	fmt.Fprintln(w, "\n--- 补丁 / 安全更新 ---")
	printIf(w, "包管理器", s.Patch.Manager)
	fmt.Fprintf(w, "安全更新数: %d\n", s.Patch.SecurityUpdates)
	fmt.Fprintf(w, "可升级包数: %d\n", s.Patch.UpgradeableTotal)
	if len(s.Patch.CVEHints) > 0 {
		fmt.Fprintf(w, "CVE 提示: %s\n", strings.Join(limitStrings(s.Patch.CVEHints, 8), ", "))
	}
	if len(s.Patch.SamplePackages) > 0 {
		fmt.Fprintf(w, "样例包: %s\n", strings.Join(limitStrings(s.Patch.SamplePackages, 8), ", "))
	}
	printIf(w, "说明", s.Patch.Note)

	fmt.Fprintln(w, "\n--- 认证 / 密码策略 ---")
	printIf(w, "PASS_MAX_DAYS", s.Auth.PassMaxDays)
	printIf(w, "PASS_MIN_DAYS", s.Auth.PassMinDays)
	printIf(w, "PASS_MIN_LEN", s.Auth.PassMinLen)
	printIf(w, "ENCRYPT_METHOD", s.Auth.EncryptMethod)
	printIf(w, "UMASK", s.Auth.UMASK)
	if len(s.Auth.Pwquality) > 0 {
		fmt.Fprintf(w, "pwquality: %v\n", s.Auth.Pwquality)
	}
	if len(s.Auth.Issues) == 0 {
		fmt.Fprintln(w, "策略问题: 无")
	} else {
		for _, issue := range s.Auth.Issues {
			fmt.Fprintf(w, "  - %s\n", issue)
		}
	}

	fmt.Fprintln(w, "\n--- SUID/SGID / 计划任务 / 启动项 ---")
	fmt.Fprintf(w, "SUID: %d  SGID: %d\n", s.Persistence.SUIDCount, s.Persistence.SGIDCount)
	if len(s.Persistence.SuspiciousSUID) > 0 {
		fmt.Fprintf(w, "可疑SUID: %s\n", strings.Join(limitStrings(s.Persistence.SuspiciousSUID, 10), ", "))
	}
	fmt.Fprintf(w, "Cron条目采样: %d  可疑: %d\n", len(s.Persistence.CronEntries), len(s.Persistence.SuspiciousCron))
	for _, c := range limitStrings(s.Persistence.SuspiciousCron, 5) {
		fmt.Fprintf(w, "  ! %s\n", c)
	}
	if len(s.Persistence.RiskyServices) > 0 {
		fmt.Fprintf(w, "高危已启用服务: %s\n", strings.Join(s.Persistence.RiskyServices, ", "))
	}
	printIf(w, "rc.local", s.Persistence.RCLocal)

	fmt.Fprintln(w, "\n--- 日志与登录 ---")
	fmt.Fprintf(w, "rsyslog/syslog-ng: %v  journald: %v\n", s.Logs.RsyslogActive, s.Logs.JournalActive)
	printIf(w, "认证日志", s.Logs.AuthLogPath)
	fmt.Fprintf(w, "失败登录采样: %d\n", s.Logs.FailedLogins)
	for _, line := range limitStrings(s.Logs.FailedSamples, 5) {
		fmt.Fprintf(w, "  - %s\n", line)
	}
	if len(s.Logs.LastLogins) > 0 {
		fmt.Fprintln(w, "最近登录:")
		for _, line := range limitStrings(s.Logs.LastLogins, 5) {
			fmt.Fprintf(w, "  - %s\n", line)
		}
	}

	fmt.Fprintln(w, "\n--- 容器 / 云 ---")
	fmt.Fprintf(w, "Docker: installed=%v running=%v tcp_exposed=%v socket=%v\n",
		s.Cloud.DockerInstalled, s.Cloud.DockerRunning, s.Cloud.DockerTCPExposed, s.Cloud.DockerSocket)
	fmt.Fprintf(w, "Kubelet: running=%v anonymous=%v readonly10255=%v\n",
		s.Cloud.KubeletRunning, s.Cloud.KubeletAnonymous, s.Cloud.KubeletReadOnly)
	fmt.Fprintf(w, "云元数据可达: %v %s\n", s.Cloud.MetadataReachable, s.Cloud.MetadataProvider)
	for _, issue := range s.Cloud.Issues {
		fmt.Fprintf(w, "  ! %s\n", issue)
	}

	fmt.Fprintln(w, "\n--- 文件系统 ---")
	for _, m := range s.Filesystem.Mounts {
		mark := "OK"
		if !m.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(w, "  [%s] %s opts=%v %s\n", mark, m.MountPoint, m.Options, m.Issue)
	}
	fmt.Fprintf(w, "LUKS/加密: root=%v devices=%v\n", s.Filesystem.EncryptedRoot, s.Filesystem.LUKSDevices)

	fmt.Fprintln(w, "\n--- 逃逸检测（隐藏进程 / History） ---")
	fmt.Fprintf(w, "/proc进程数: %d  ps进程数: %d\n", s.Evasion.ProcCount, s.Evasion.PsCount)
	fmt.Fprintf(w, "可疑隐藏PID: %d  已删除仍运行: %d\n", len(s.Evasion.HiddenPIDSuspects), len(s.Evasion.DeletedExecs))
	for _, x := range limitStrings(s.Evasion.HiddenPIDSuspects, 8) {
		fmt.Fprintf(w, "  ! hidden %s\n", x)
	}
	for _, x := range limitStrings(s.Evasion.DeletedExecs, 5) {
		fmt.Fprintf(w, "  ! deleted %s\n", x)
	}
	if len(s.Evasion.LDPreload) > 0 {
		fmt.Fprintln(w, "LD_PRELOAD:")
		for _, x := range limitStrings(s.Evasion.LDPreload, 8) {
			fmt.Fprintf(w, "  - %s\n", x)
		}
	}
	if len(s.Evasion.SuspiciousModules) > 0 {
		fmt.Fprintf(w, "可疑模块: %s\n", strings.Join(s.Evasion.SuspiciousModules, ", "))
	}
	fmt.Fprintf(w, "命令级audit: %v\n", s.Evasion.AuditCmdLogging)
	if len(s.Evasion.HistoryEvasion) > 0 {
		fmt.Fprintln(w, "History逃逸配置:")
		for _, x := range limitStrings(s.Evasion.HistoryEvasion, 8) {
			fmt.Fprintf(w, "  - %s\n", x)
		}
	}
	if len(s.Evasion.HistoryEmptyUsers) > 0 {
		fmt.Fprintf(w, "空/缺失history用户: %s\n", strings.Join(limitStrings(s.Evasion.HistoryEmptyUsers, 8), "; "))
	}
	if len(s.Evasion.ImmutableHistory) > 0 {
		fmt.Fprintln(w, "已加固(追加/不可变)history:")
		for _, x := range limitStrings(s.Evasion.ImmutableHistory, 5) {
			fmt.Fprintf(w, "  - %s\n", x)
		}
	}
	fmt.Fprintln(w, "防护建议:")
	for _, tip := range s.Evasion.PreventionTips {
		fmt.Fprintf(w, "  * %s\n", tip)
	}

	fmt.Fprintln(w, "\n--- 合规映射 (CIS / 等保2.0) ---")
	if len(s.Compliance) == 0 {
		fmt.Fprintln(w, "(无)")
	} else {
		failN, passN, manualN := 0, 0, 0
		for _, c := range s.Compliance {
			switch c.Status {
			case "fail":
				failN++
			case "pass":
				passN++
			case "manual":
				manualN++
			}
		}
		fmt.Fprintf(w, "pass=%d fail=%d manual/info=%d\n", passN, failN, manualN)
		shown := 0
		for _, c := range s.Compliance {
			if c.Status != "fail" && c.Status != "manual" {
				continue
			}
			fmt.Fprintf(w, "  [%s][%s] %s - %s\n", strings.ToUpper(c.Status), c.Framework, c.Control, c.Title)
			if c.Evidence != "" {
				fmt.Fprintf(w, "      %s\n", c.Evidence)
			}
			shown++
			if shown >= 25 {
				fmt.Fprintln(w, "  ... 更多见 JSON compliance 字段")
				break
			}
		}
	}

	fmt.Fprintln(w, "\n--- 安全 Findings ---")
	if len(s.Findings) == 0 {
		fmt.Fprintln(w, "(无)")
		return
	}
	for _, f := range s.Findings {
		fmt.Fprintf(w, "  [%s][%s] %s\n", strings.ToUpper(f.Severity), f.Category, f.Title)
		if f.Detail != "" {
			fmt.Fprintf(w, "      %s\n", f.Detail)
		}
	}
}

// WriteJSON 以 JSON 格式输出检测结果。
func WriteJSON(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func printIf(w io.Writer, label, value string) {
	if strings.TrimSpace(value) != "" {
		fmt.Fprintf(w, "%s: %s\n", label, value)
	}
}
