package detector

import "strings"

// ComplianceItem 合规条款对照。
type ComplianceItem struct {
	Framework string `json:"framework"` // CIS / 等保2.0
	Control   string `json:"control"`
	Title     string `json:"title"`
	Status    string `json:"status"` // pass / fail / manual / info
	Evidence  string `json:"evidence,omitempty"`
}

// 将 Findings 类别映射到 CIS / 等保条款（简化基线，非完整审计认证）。
var complianceCatalog = []struct {
	category   string
	titleMatch string
	framework  string
	control    string
	title      string
}{
	{"firewall", "", "CIS", "3.5", "配置防火墙"},
	{"firewall", "", "等保2.0", "安全计算环境-访问控制", "应启用主机防火墙/访问控制"},
	{"ssh", "root", "CIS", "5.2.10", "禁止 SSH root 登录"},
	{"ssh", "root", "等保2.0", "身份鉴别", "限制默认账户远程使用"},
	{"ssh", "密码", "CIS", "5.2.11", "限制 SSH 密码认证"},
	{"ssh", "空密码", "CIS", "5.2.9", "禁止空密码"},
	{"ssh", "fail2ban", "等保2.0", "入侵防范", "应能对暴力破解等行为进行检测"},
	{"account", "UID=0", "CIS", "6.2.x", "仅 root 拥有 UID 0"},
	{"account", "空密码", "CIS", "6.2.1", "确保密码字段非空"},
	{"account", "NOPASSWD", "等保2.0", "访问控制", "特权命令应鉴权"},
	{"file_permission", "", "CIS", "6.1", "关键文件权限"},
	{"file_permission", "", "等保2.0", "访问控制", "关键系统资源访问权限应受控"},
	{"kernel", "", "CIS", "3.3", "网络参数加固"},
	{"listen", "", "等保2.0", "安全计算环境-入侵防范", "关闭不必要的网络端口和服务"},
	{"audit", "", "CIS", "4.1", "配置系统审计"},
	{"audit", "", "等保2.0", "安全审计", "应启用安全审计并覆盖用户行为"},
	{"patch", "", "CIS", "1.9", "确保更新已安装"},
	{"patch", "", "等保2.0", "恶意代码防范/补丁", "应及时安装安全补丁"},
	{"boot", "", "CIS", "1.4", "Secure Boot / bootloader 保护"},
	{"auth", "", "CIS", "5.3/5.4", "密码复杂度与过期策略"},
	{"auth", "", "等保2.0", "身份鉴别", "身份鉴别信息应具有复杂度并定期更换"},
	{"persistence", "SUID", "CIS", "6.1.x", "审查 SUID/SGID 文件"},
	{"persistence", "计划任务", "等保2.0", "运维审计", "计划任务应受控并审计"},
	{"persistence", "高危服务", "CIS", "2.x", "禁用不必要服务"},
	{"log", "", "CIS", "4.2", "日志记录"},
	{"log", "", "等保2.0", "安全审计", "审计记录应受到保护"},
	{"cloud", "Docker", "CIS", "Docker", "限制 Docker API 暴露"},
	{"cloud", "kubelet", "CIS", "Kubernetes", "限制 kubelet 匿名访问"},
	{"cloud", "元数据", "等保2.0", "云安全", "限制云元数据与凭据访问"},
	{"filesystem", "挂载", "CIS", "1.1.x", "关键分区挂载选项"},
	{"filesystem", "加密", "CIS", "1.6", "磁盘加密"},
	{"filesystem", "加密", "等保2.0", "数据保密性", "敏感数据存储应加密"},
	{"evasion", "隐藏进程", "等保2.0", "入侵防范", "应能发现隐藏进程/后门"},
	{"evasion", "history", "等保2.0", "安全审计", "审计记录应防篡改且不依赖本地 history"},
	{"evasion", "LD_PRELOAD", "CIS", "1.5.x", "防止动态库劫持"},
	{"evasion", "命令级审计", "等保2.0", "安全审计", "应对重要用户行为进行审计"},
}

func buildCompliance(findings []Finding, sec Security) []ComplianceItem {
	items := make([]ComplianceItem, 0, 32)
	failCats := make(map[string][]Finding)
	for _, f := range findings {
		failCats[f.Category] = append(failCats[f.Category], f)
	}

	seen := make(map[string]bool)
	for _, c := range complianceCatalog {
		key := c.framework + "|" + c.control + "|" + c.title
		related := failCats[c.category]
		matched := related
		if c.titleMatch != "" {
			matched = nil
			for _, f := range related {
				if strings.Contains(f.Title, c.titleMatch) || strings.Contains(f.Detail, c.titleMatch) {
					matched = append(matched, f)
				}
			}
			if len(related) > 0 && len(matched) == 0 {
				continue
			}
		}

		status := "pass"
		evidence := ""
		if len(matched) > 0 {
			status = "fail"
			evidence = matched[0].Title
			if matched[0].Detail != "" {
				evidence += " | " + matched[0].Detail
			}
		} else if len(related) == 0 && c.titleMatch == "" {
			status, evidence = complianceStatusByData(c.category, sec)
		}

		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, ComplianceItem{
			Framework: c.framework,
			Control:   c.control,
			Title:     c.title,
			Status:    status,
			Evidence:  truncate(evidence, 200),
		})
	}

	items = append(items, ComplianceItem{
		Framework: "等保2.0",
		Control:   "管理制度",
		Title:     "安全管理制度与人员职责（需人工核查）",
		Status:    "manual",
		Evidence:  "工具无法自动判定管理类要求",
	})
	return items
}

func complianceStatusByData(category string, sec Security) (string, string) {
	switch category {
	case "firewall":
		if sec.Firewall.Active {
			return "pass", "防火墙已生效"
		}
		return "fail", "防火墙未生效"
	case "audit":
		if sec.Services.Auditd == "active" {
			return "pass", "auditd active"
		}
		return "fail", "auditd 未运行"
	case "patch":
		if sec.Patch.SecurityUpdates == 0 && sec.AutoUpdates != "not-detected" {
			return "pass", "无待装安全更新且已配置自动更新"
		}
		if sec.Patch.SecurityUpdates > 0 {
			return "fail", "存在待装安全更新"
		}
		return "manual", "需结合补丁源确认"
	case "auth":
		if len(sec.Auth.Issues) == 0 {
			return "pass", "密码策略未见明显问题"
		}
		return "fail", sec.Auth.Issues[0]
	case "log":
		if sec.Logs.RsyslogActive || sec.Logs.JournalActive {
			return "pass", "日志服务可用"
		}
		return "fail", "日志服务不可用"
	case "filesystem":
		if sec.Filesystem.EncryptedRoot {
			return "pass", "检测到加密根/LUKS"
		}
		return "info", "未检测到磁盘加密"
	case "cloud":
		if len(sec.Cloud.Issues) == 0 {
			return "pass", "未发现容器/云暴露问题"
		}
		return "fail", sec.Cloud.Issues[0]
	case "persistence":
		if len(sec.Persistence.SuspiciousSUID) == 0 && len(sec.Persistence.SuspiciousCron) == 0 && len(sec.Persistence.RiskyServices) == 0 {
			return "pass", "未见明显持久化风险项"
		}
		return "fail", "存在可疑 SUID/cron/高危服务"
	case "evasion":
		if len(sec.Evasion.Issues) == 0 {
			return "pass", "未见明显隐藏进程/history 逃逸"
		}
		return "fail", sec.Evasion.Issues[0]
	default:
		return "info", ""
	}
}
