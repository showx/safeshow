package detector

import (
	"bufio"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// PatchInfo 补丁/安全更新情况（基于本地包管理器安全公告，非完整 CVE 库）。
type PatchInfo struct {
	Manager          string   `json:"manager,omitempty"`
	SecurityUpdates  int      `json:"security_updates"`
	UpgradeableTotal int      `json:"upgradeable_total"`
	SamplePackages   []string `json:"sample_packages,omitempty"`
	CVEHints         []string `json:"cve_hints,omitempty"`
	LastUpdateCheck  string   `json:"last_update_check,omitempty"`
	Note             string   `json:"note,omitempty"`
}

var reCVE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

func collectPatchInfo() PatchInfo {
	info := PatchInfo{
		Note: "基于本地包管理器安全更新源；完整 CVE 匹配需对接外部漏洞库",
	}

	switch {
	case lookPath("apt-get") || lookPath("apt"):
		info.Manager = "apt"
		collectAptPatches(&info)
	case lookPath("dnf"):
		info.Manager = "dnf"
		collectDnfYumPatches(&info, "dnf")
	case lookPath("yum"):
		info.Manager = "yum"
		collectDnfYumPatches(&info, "yum")
	case lookPath("zypper"):
		info.Manager = "zypper"
		collectZypperPatches(&info)
	case lookPath("apk"):
		info.Manager = "apk"
		collectApkPatches(&info)
	default:
		info.Note = "未识别到可用的包管理器，跳过补丁检测"
	}

	info.LastUpdateCheck = time.Now().Format(time.RFC3339)
	return info
}

func collectAptPatches(info *PatchInfo) {
	// 可升级包（不强制 apt update，避免改动系统/长时间网络）
	out := runCmdOutput("apt", "list", "--upgradable")
	if out == "" {
		out = runCmdOutput("apt-get", "-s", "upgrade")
	}
	pkgs := make([]string, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "upgradable") || strings.Contains(line, "Inst ") {
			info.UpgradeableTotal++
			fields := strings.Fields(line)
			if len(fields) > 0 {
				name := strings.Split(fields[0], "/")[0]
				if name != "" && name != "Listing..." {
					pkgs = append(pkgs, name)
				}
			}
		}
		for _, cve := range reCVE.FindAllString(line, -1) {
			info.CVEHints = appendUnique(info.CVEHints, strings.ToUpper(cve))
		}
	}

	// 安全更新：优先 unattended-upgrade dry-run / apt-get 模拟
	secOut := runCmdOutput("apt-get", "-s", "dist-upgrade")
	secCount := 0
	sc = bufio.NewScanner(strings.NewReader(secOut))
	for sc.Scan() {
		line := strings.ToLower(sc.Text())
		if strings.Contains(line, "security") && (strings.Contains(line, "inst ") || strings.Contains(line, "conf ")) {
			secCount++
		}
		for _, cve := range reCVE.FindAllString(sc.Text(), -1) {
			info.CVEHints = appendUnique(info.CVEHints, strings.ToUpper(cve))
		}
	}
	// Debian/Ubuntu: /usr/lib/update-notifier/apt-check 输出 "升级数;安全数"
	if lookPath("/usr/lib/update-notifier/apt-check") {
		cmd := exec.Command("/usr/lib/update-notifier/apt-check")
		b, _ := cmd.CombinedOutput()
		parts := strings.Split(strings.TrimSpace(string(b)), ";")
		if len(parts) == 2 {
			if n := atoiDefault(parts[0], -1); n >= 0 {
				info.UpgradeableTotal = n
			}
			if n := atoiDefault(parts[1], -1); n >= 0 {
				secCount = n
			}
		}
	}
	info.SecurityUpdates = secCount
	info.SamplePackages = limitStrings(pkgs, 20)
	info.CVEHints = limitStrings(info.CVEHints, 30)
}

func collectDnfYumPatches(info *PatchInfo, bin string) {
	out := runCmdOutput(bin, "updateinfo", "list", "security")
	if out == "" {
		out = runCmdOutput(bin, "updateinfo", "list", "sec")
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	pkgs := make([]string, 0)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(strings.ToLower(line), "updating") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "security") || strings.Contains(line, "RHSA-") || strings.Contains(line, "CESA-") || strings.Contains(line, "ALAS") {
			info.SecurityUpdates++
			fields := strings.Fields(line)
			if len(fields) > 0 {
				pkgs = append(pkgs, fields[len(fields)-1])
			}
		}
		for _, cve := range reCVE.FindAllString(line, -1) {
			info.CVEHints = appendUnique(info.CVEHints, strings.ToUpper(cve))
		}
	}

	up := runCmdOutput(bin, "check-update")
	// dnf/yum check-update 退出码 100 表示有更新
	usc := bufio.NewScanner(strings.NewReader(up))
	for usc.Scan() {
		line := strings.TrimSpace(usc.Text())
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Security:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && !strings.HasPrefix(fields[0], "Obsoleting") {
			info.UpgradeableTotal++
		}
	}
	info.SamplePackages = limitStrings(pkgs, 20)
	info.CVEHints = limitStrings(info.CVEHints, 30)
}

func collectZypperPatches(info *PatchInfo) {
	out := runCmdOutput("zypper", "--non-interactive", "list-patches", "--category", "security")
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "|") && !strings.Contains(line, "---") && !strings.HasPrefix(strings.TrimSpace(line), "Repository") {
			info.SecurityUpdates++
		}
		for _, cve := range reCVE.FindAllString(line, -1) {
			info.CVEHints = appendUnique(info.CVEHints, strings.ToUpper(cve))
		}
	}
	info.CVEHints = limitStrings(info.CVEHints, 30)
}

func collectApkPatches(info *PatchInfo) {
	out := runCmdOutput("apk", "version", "-l", "<")
	sc := bufio.NewScanner(strings.NewReader(out))
	pkgs := make([]string, 0)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		info.UpgradeableTotal++
		fields := strings.Fields(line)
		if len(fields) > 0 {
			pkgs = append(pkgs, fields[0])
		}
	}
	info.SamplePackages = limitStrings(pkgs, 20)
	// Alpine 无独立 security channel 时，可升级数作为近似
	info.SecurityUpdates = info.UpgradeableTotal
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func limitStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func atoiDefault(s string, def int) int {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
	}
	return n
}
