package detector

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Security 安全基线采集结果。
type Security struct {
	Firewall       FirewallInfo       `json:"firewall,omitempty"`
	SSH            SSHInfo            `json:"ssh,omitempty"`
	Accounts       AccountInfo        `json:"accounts,omitempty"`
	FilePerms      []FilePermCheck    `json:"file_permissions,omitempty"`
	KernelParams   []KernelParam      `json:"kernel_params,omitempty"`
	ListeningPorts []ListenPort       `json:"listening_ports,omitempty"`
	Services       ServiceSecurity    `json:"services,omitempty"`
	SecureBoot     string             `json:"secure_boot,omitempty"`
	AutoUpdates    string             `json:"auto_updates,omitempty"`
	Patch          PatchInfo          `json:"patch,omitempty"`
	Auth           AuthPolicy         `json:"auth,omitempty"`
	Persistence    PersistenceInfo    `json:"persistence,omitempty"`
	Logs           LogSecurity        `json:"logs,omitempty"`
	Cloud          CloudSecurity      `json:"cloud,omitempty"`
	Filesystem     FilesystemSecurity `json:"filesystem,omitempty"`
	Evasion        EvasionSecurity    `json:"evasion,omitempty"`
	Compliance     []ComplianceItem   `json:"compliance,omitempty"`
	Findings       []Finding          `json:"findings,omitempty"`
}

// Finding 一条安全发现。
type Finding struct {
	Severity string `json:"severity"` // critical / high / medium / low / info
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

type FirewallInfo struct {
	UFW       string `json:"ufw,omitempty"`
	Firewalld string `json:"firewalld,omitempty"`
	Nftables  string `json:"nftables,omitempty"`
	Iptables  string `json:"iptables,omitempty"`
	Active    bool   `json:"active"`
}

type SSHInfo struct {
	Installed              bool   `json:"installed"`
	ConfigFile             string `json:"config_file,omitempty"`
	Port                   string `json:"port,omitempty"`
	PermitRootLogin        string `json:"permit_root_login,omitempty"`
	PasswordAuthentication string `json:"password_authentication,omitempty"`
	PermitEmptyPasswords   string `json:"permit_empty_passwords,omitempty"`
	PubkeyAuthentication   string `json:"pubkey_authentication,omitempty"`
	MaxAuthTries           string `json:"max_auth_tries,omitempty"`
	X11Forwarding          string `json:"x11_forwarding,omitempty"`
	Protocol               string `json:"protocol,omitempty"`
}

type AccountInfo struct {
	UID0Users          []string `json:"uid0_users,omitempty"`
	EmptyPasswordUsers []string `json:"empty_password_users,omitempty"`
	SudoNOPASSWD       []string `json:"sudo_nopasswd,omitempty"`
	LoginShellUsers    []string `json:"login_shell_users,omitempty"`
}

type FilePermCheck struct {
	Path     string `json:"path"`
	Mode     string `json:"mode,omitempty"`
	Owner    string `json:"owner,omitempty"`
	Expected string `json:"expected,omitempty"`
	OK       bool   `json:"ok"`
	Issue    string `json:"issue,omitempty"`
	Readable bool   `json:"readable"`
}

type KernelParam struct {
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Expected string `json:"expected,omitempty"`
	OK       bool   `json:"ok"`
}

type ListenPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

type ServiceSecurity struct {
	Auditd   string `json:"auditd,omitempty"`
	Fail2ban string `json:"fail2ban,omitempty"`
	Chrony   string `json:"chrony_ntpd,omitempty"`
}

func collectSecurity() Security {
	ports := collectListeningPorts()
	sec := Security{
		Firewall:       collectFirewall(),
		SSH:            collectSSH(),
		Accounts:       collectAccounts(),
		FilePerms:      collectCriticalFilePerms(),
		KernelParams:   collectKernelParams(),
		ListeningPorts: ports,
		Services:       collectSecurityServices(),
		SecureBoot:     detectSecureBoot(),
		AutoUpdates:    detectAutoUpdates(),
		Patch:          collectPatchInfo(),
		Auth:           collectAuthPolicy(),
		Persistence:    collectPersistence(),
		Logs:           collectLogSecurity(),
		Cloud:          collectCloudSecurity(ports),
		Filesystem:     collectFilesystemSecurity(),
		Evasion:        collectEvasionSecurity(),
	}
	sec.Findings = buildFindings(sec)
	sec.Compliance = buildCompliance(sec.Findings, sec)
	return sec
}

func collectFirewall() FirewallInfo {
	info := FirewallInfo{}

	if lookPath("ufw") {
		out := runCmdOutput("ufw", "status")
		low := strings.ToLower(out)
		switch {
		case strings.Contains(low, "status: active"):
			info.UFW = "active"
			info.Active = true
		case strings.Contains(low, "status: inactive"):
			info.UFW = "inactive"
		case out != "":
			info.UFW = "unknown"
		}
	}

	if lookPath("firewall-cmd") {
		if strings.TrimSpace(runCmdOutput("firewall-cmd", "--state")) == "running" {
			info.Firewalld = "running"
			info.Active = true
		} else if serviceActive("firewalld") {
			info.Firewalld = "running"
			info.Active = true
		} else {
			info.Firewalld = "not-running"
		}
	}

	if lookPath("nft") {
		out := runCmdOutput("nft", "list", "ruleset")
		if strings.TrimSpace(out) != "" {
			info.Nftables = "rules-present"
			info.Active = true
		} else if lookPath("nft") {
			info.Nftables = "empty-or-no-permission"
		}
	}

	if lookPath("iptables") {
		out := runCmdOutput("iptables", "-S")
		if strings.Contains(out, "-A ") || strings.Contains(out, "-P INPUT DROP") || strings.Contains(out, "-P INPUT REJECT") {
			info.Iptables = "rules-present"
			info.Active = true
		} else if out != "" {
			info.Iptables = "default-accept-or-empty"
		}
	}

	return info
}

func collectSSH() SSHInfo {
	info := SSHInfo{}
	cfg := ""
	for _, p := range []string{"/etc/ssh/sshd_config", "/etc/sshd_config"} {
		if fileExists(p) {
			cfg = p
			break
		}
	}
	if cfg == "" && !lookPath("sshd") && !lookPath("ssh") {
		return info
	}
	info.Installed = true
	info.ConfigFile = cfg
	if cfg == "" {
		return info
	}

	kv := parseSSHDConfig(cfg)
	info.Port = firstNonEmpty(kv["port"], "22")
	info.PermitRootLogin = kv["permitrootlogin"]
	info.PasswordAuthentication = kv["passwordauthentication"]
	info.PermitEmptyPasswords = kv["permitemptypasswords"]
	info.PubkeyAuthentication = kv["pubkeyauthentication"]
	info.MaxAuthTries = kv["maxauthtries"]
	info.X11Forwarding = kv["x11forwarding"]
	info.Protocol = kv["protocol"]
	return info
}

func parseSSHDConfig(path string) map[string]string {
	out := parseSSHDConfigFile(path)
	// Include 片段（后出现的覆盖先前）
	if entries, err := os.ReadDir("/etc/ssh/sshd_config.d"); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			p := filepath.Join("/etc/ssh/sshd_config.d", e.Name())
			for k, v := range parseSSHDConfigFile(p) {
				out[k] = v
			}
		}
	}
	return out
}

func parseSSHDConfigFile(path string) map[string]string {
	out := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		out[strings.ToLower(fields[0])] = fields[1]
	}
	return out
}

func collectAccounts() AccountInfo {
	info := AccountInfo{}

	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 7 {
				continue
			}
			user, uid, shell := parts[0], parts[2], parts[6]
			if uid == "0" {
				info.UID0Users = append(info.UID0Users, user)
			}
			if isLoginShell(shell) {
				info.LoginShellUsers = append(info.LoginShellUsers, user)
			}
		}
	}

	// 空密码账户需要读 shadow（通常需 root）
	if data, err := os.ReadFile("/etc/shadow"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), ":")
			if len(parts) < 2 {
				continue
			}
			user, hash := parts[0], parts[1]
			if hash == "" {
				info.EmptyPasswordUsers = append(info.EmptyPasswordUsers, user)
			}
		}
	}

	info.SudoNOPASSWD = findSudoNOPASSWD()
	return info
}

func isLoginShell(shell string) bool {
	switch filepath.Base(shell) {
	case "nologin", "false", "true":
		return false
	case "":
		return false
	default:
		return true
	}
}

func findSudoNOPASSWD() []string {
	files := []string{"/etc/sudoers"}
	if entries, err := os.ReadDir("/etc/sudoers.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join("/etc/sudoers.d", e.Name()))
			}
		}
	}
	out := make([]string, 0)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, "NOPASSWD") {
				out = append(out, truncate(file+": "+line, 160))
			}
		}
	}
	return out
}

func collectCriticalFilePerms() []FilePermCheck {
	checks := []struct {
		path     string
		maxMode  os.FileMode
		expected string
	}{
		{"/etc/passwd", 0644, "0644 root:root"},
		{"/etc/shadow", 0640, "0640 root:shadow/root"},
		{"/etc/gshadow", 0640, "0640 root:shadow/root"},
		{"/etc/group", 0644, "0644 root:root"},
		{"/etc/sudoers", 0440, "0440 root:root"},
		{"/etc/ssh/sshd_config", 0644, "<=0644 root:root"},
	}

	out := make([]FilePermCheck, 0, len(checks))
	for _, c := range checks {
		item := FilePermCheck{Path: c.path, Expected: c.expected}
		info, err := os.Stat(c.path)
		if err != nil {
			item.Issue = "文件不存在或不可访问"
			out = append(out, item)
			continue
		}
		item.Readable = true
		mode := info.Mode().Perm()
		item.Mode = fmt.Sprintf("%04o", mode)
		if mode & ^c.maxMode != 0 {
			item.OK = false
			item.Issue = fmt.Sprintf("权限过宽: %04o (期望 <= %04o)", mode, c.maxMode)
		} else {
			item.OK = true
		}

		// shadow 对 others 可读直接判失败
		if (c.path == "/etc/shadow" || c.path == "/etc/gshadow" || c.path == "/etc/sudoers") && mode&0007 != 0 {
			item.OK = false
			item.Issue = "others 可访问，风险较高"
		}
		out = append(out, item)
	}
	return out
}

func collectKernelParams() []KernelParam {
	expect := []struct {
		name string
		want string
	}{
		{"kernel.randomize_va_space", "2"},
		{"net.ipv4.tcp_syncookies", "1"},
		{"net.ipv4.conf.all.accept_redirects", "0"},
		{"net.ipv4.conf.default.accept_redirects", "0"},
		{"net.ipv4.conf.all.accept_source_route", "0"},
		{"net.ipv4.conf.all.log_martians", "1"},
		{"net.ipv4.ip_forward", "0"},
		{"kernel.kptr_restrict", "1"},
		{"kernel.dmesg_restrict", "1"},
		{"fs.protected_hardlinks", "1"},
		{"fs.protected_symlinks", "1"},
	}

	out := make([]KernelParam, 0, len(expect))
	for _, e := range expect {
		val := readSysctl(e.name)
		item := KernelParam{Name: e.name, Value: val, Expected: e.want, OK: val == e.want}
		// ip_forward=1 在路由/网关场景可能合理，仅标记不符
		out = append(out, item)
	}
	return out
}

func readSysctl(name string) string {
	path := "/proc/sys/" + strings.ReplaceAll(name, ".", "/")
	return readTrimFile(path)
}

func collectListeningPorts() []ListenPort {
	ports := make([]ListenPort, 0)
	ports = append(ports, parseProcNetListen("/proc/net/tcp", "tcp")...)
	ports = append(ports, parseProcNetListen("/proc/net/tcp6", "tcp6")...)
	ports = append(ports, parseProcNetListen("/proc/net/udp", "udp")...)
	ports = append(ports, parseProcNetListen("/proc/net/udp6", "udp6")...)
	return uniqueListenPorts(ports)
}

func parseProcNetListen(path, proto string) []ListenPort {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := make([]ListenPort, 0)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		// TCP LISTEN=0A; UDP 无连接，状态常为 07
		st := fields[3]
		if strings.HasPrefix(proto, "tcp") && st != "0A" {
			continue
		}
		ip, port, err := parseHexIPPort(fields[1], strings.HasSuffix(proto, "6"))
		if err != nil {
			continue
		}
		out = append(out, ListenPort{Proto: proto, Address: ip, Port: port})
	}
	return out
}

func parseHexIPPort(s string, v6 bool) (string, int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("bad addr")
	}
	port64, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, err
	}
	if v6 {
		return parseIPv6Hex(parts[0]), int(port64), nil
	}
	return parseIPv4Hex(parts[0]), int(port64), nil
}

func parseIPv4Hex(h string) string {
	if len(h) != 8 {
		return h
	}
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return h
	}
	// 小端
	return fmt.Sprintf("%d.%d.%d.%d", byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
}

func parseIPv6Hex(h string) string {
	if len(h) != 32 {
		return h
	}
	// 简化展示
	b := make([]byte, 16)
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(h[i*2:i*2+2], 16, 8)
		if err != nil {
			return h
		}
		b[i] = byte(v)
	}
	// 按词小端重排
	for i := 0; i < 16; i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	parts := make([]string, 0, 8)
	for i := 0; i < 16; i += 2 {
		parts = append(parts, fmt.Sprintf("%x", uint16(b[i])<<8|uint16(b[i+1])))
	}
	return "[" + strings.Join(parts, ":") + "]"
}

func uniqueListenPorts(in []ListenPort) []ListenPort {
	seen := make(map[string]bool)
	out := make([]ListenPort, 0, len(in))
	for _, p := range in {
		key := fmt.Sprintf("%s|%s|%d", p.Proto, p.Address, p.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func collectSecurityServices() ServiceSecurity {
	return ServiceSecurity{
		Auditd:   serviceState("auditd"),
		Fail2ban: serviceState("fail2ban"),
		Chrony:   firstNonEmpty(serviceState("chronyd"), serviceState("chrony"), serviceState("ntpd"), serviceState("systemd-timesyncd")),
	}
}

func serviceState(name string) string {
	if serviceActive(name) {
		return "active"
	}
	if lookPath("systemctl") {
		out := strings.ToLower(runCmdOutput("systemctl", "is-enabled", name))
		if strings.Contains(out, "enabled") {
			return "enabled-inactive"
		}
		if strings.Contains(out, "disabled") || strings.Contains(out, "not-found") {
			return strings.TrimSpace(out)
		}
	}
	return ""
}

func serviceActive(name string) bool {
	if !lookPath("systemctl") {
		return false
	}
	return strings.TrimSpace(runCmdOutput("systemctl", "is-active", name)) == "active"
}

func detectSecureBoot() string {
	for _, p := range []string{
		"/sys/firmware/efi/efivars/SecureBoot-*",
		"/sys/firmware/efi/vars/SecureBoot-*/data",
	} {
		matches, _ := filepath.Glob(p)
		for _, m := range matches {
			data, err := os.ReadFile(m)
			if err != nil || len(data) == 0 {
				continue
			}
			// EFI 变量前有 4 字节属性
			v := data[len(data)-1]
			if v == 1 {
				return "enabled"
			}
			return "disabled"
		}
	}
	if fileExists("/sys/firmware/efi") {
		return "efi-unknown"
	}
	return "legacy-bios"
}

func detectAutoUpdates() string {
	// Debian/Ubuntu
	if fileExists("/etc/apt/apt.conf.d/20auto-upgrades") || fileExists("/etc/apt/apt.conf.d/50unattended-upgrades") {
		data, _ := os.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades")
		s := string(data)
		if strings.Contains(s, "Update-Package-Lists") && strings.Contains(s, `"1"`) {
			return "unattended-upgrades-configured"
		}
		return "unattended-upgrades-present"
	}
	// RHEL
	if serviceActive("dnf-automatic.timer") || serviceActive("yum-cron") {
		return "dnf/yum-automatic-active"
	}
	return "not-detected"
}

func lookPath(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func runCmdOutput(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}
