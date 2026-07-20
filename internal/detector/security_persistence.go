package detector

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// PersistenceInfo SUID/SGID、计划任务、启动项。
type PersistenceInfo struct {
	SUID            []string `json:"suid,omitempty"`
	SGID            []string `json:"sgid,omitempty"`
	SUIDCount       int      `json:"suid_count"`
	SGIDCount       int      `json:"sgid_count"`
	SuspiciousSUID  []string `json:"suspicious_suid,omitempty"`
	CronEntries     []string `json:"cron_entries,omitempty"`
	SuspiciousCron  []string `json:"suspicious_cron,omitempty"`
	EnabledServices []string `json:"enabled_services,omitempty"`
	RiskyServices   []string `json:"risky_services,omitempty"`
	RCLocal         string   `json:"rc_local,omitempty"`
}

var suspiciousSUIDNames = map[string]bool{
	"nmap": true, "perl": true, "python": true, "python2": true, "python3": true,
	"ruby": true, "lua": true, "find": true, "vim": true, "vi": true, "nano": true,
	"cp": true, "mv": true, "bash": true, "sh": true, "dash": true, "zsh": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "tcpdump": true,
	"docker": true, "podman": true,
}

var riskyServiceNames = []string{
	"telnet.socket", "telnet", "rsh.socket", "rlogin.socket", "rexec.socket",
	"vsftpd", "tftpd", "nfs-server", "rpcbind", "avahi-daemon",
	"cups", "bluetooth", "ypbind",
}

func collectPersistence() PersistenceInfo {
	info := PersistenceInfo{}
	info.SUID, info.SGID = findSUIDSGID()
	info.SUIDCount = len(info.SUID)
	info.SGIDCount = len(info.SGID)
	for _, p := range info.SUID {
		base := filepath.Base(p)
		if suspiciousSUIDNames[base] {
			info.SuspiciousSUID = append(info.SuspiciousSUID, p)
		}
	}
	info.CronEntries, info.SuspiciousCron = collectCron()
	info.EnabledServices, info.RiskyServices = collectEnabledServices()
	if data, err := os.ReadFile("/etc/rc.local"); err == nil {
		text := strings.TrimSpace(string(data))
		if text != "" && !isMostlyComments(text) {
			info.RCLocal = truncate(text, 300)
		}
	}
	return info
}

func findSUIDSGID() (suid, sgid []string) {
	// 限制扫描目录，避免全盘 find 过慢
	roots := []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt"}
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			mode := info.Mode()
			if mode&os.ModeSetuid != 0 {
				suid = append(suid, path)
			}
			if mode&os.ModeSetgid != 0 {
				sgid = append(sgid, path)
			}
			return nil
		})
	}
	return limitStrings(suid, 200), limitStrings(sgid, 200)
}

func collectCron() (entries, suspicious []string) {
	files := []string{"/etc/crontab"}
	for _, dir := range []string{"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly"} {
		if ents, err := os.ReadDir(dir); err == nil {
			for _, e := range ents {
				if !e.IsDir() {
					files = append(files, filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	// 用户 crontab
	if ents, err := os.ReadDir("/var/spool/cron/crontabs"); err == nil {
		for _, e := range ents {
			files = append(files, filepath.Join("/var/spool/cron/crontabs", e.Name()))
		}
	}
	if ents, err := os.ReadDir("/var/spool/cron"); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				files = append(files, filepath.Join("/var/spool/cron", e.Name()))
			}
		}
	}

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
			item := file + ": " + truncate(line, 120)
			entries = append(entries, item)
			low := strings.ToLower(line)
			if strings.Contains(low, "curl ") || strings.Contains(low, "wget ") ||
				strings.Contains(low, "base64") || strings.Contains(low, "/dev/tcp") ||
				strings.Contains(low, "bash -i") || strings.Contains(low, "nc -") ||
				strings.Contains(low, "python -c") || strings.Contains(low, "perl -e") {
				suspicious = append(suspicious, item)
			}
		}
	}
	return limitStrings(entries, 80), limitStrings(suspicious, 40)
}

func collectEnabledServices() (enabled, risky []string) {
	if !lookPath("systemctl") {
		return nil, nil
	}
	out := runCmdOutput("systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend")
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		enabled = append(enabled, name)
		base := strings.TrimSuffix(name, ".service")
		for _, r := range riskyServiceNames {
			if name == r || base == r || name == r+".service" {
				risky = append(risky, name)
			}
		}
	}
	// 补充 socket
	out2 := runCmdOutput("systemctl", "list-unit-files", "--type=socket", "--state=enabled", "--no-pager", "--no-legend")
	sc = bufio.NewScanner(strings.NewReader(out2))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		for _, r := range riskyServiceNames {
			if name == r || name == r+".socket" {
				risky = append(risky, name)
			}
		}
	}
	return limitStrings(enabled, 100), uniqueStrings(risky)
}

func isMostlyComments(text string) bool {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "exit 0" || line == "exit" {
			continue
		}
		return false
	}
	return true
}
