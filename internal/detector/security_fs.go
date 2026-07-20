package detector

import (
	"bufio"
	"os"
	"strings"
)

// FilesystemSecurity 挂载选项与磁盘加密。
type FilesystemSecurity struct {
	Mounts        []MountCheck `json:"mounts,omitempty"`
	LUKSDevices   []string     `json:"luks_devices,omitempty"`
	EncryptedRoot bool         `json:"encrypted_root"`
	Issues        []string     `json:"issues,omitempty"`
}

type MountCheck struct {
	MountPoint string   `json:"mount_point"`
	Device     string   `json:"device,omitempty"`
	FSType     string   `json:"fs_type,omitempty"`
	Options    []string `json:"options,omitempty"`
	HasNoexec  bool     `json:"has_noexec"`
	HasNosuid  bool     `json:"has_nosuid"`
	HasNodev   bool     `json:"has_nodev"`
	OK         bool     `json:"ok"`
	Issue      string   `json:"issue,omitempty"`
}

func collectFilesystemSecurity() FilesystemSecurity {
	info := FilesystemSecurity{
		Mounts:      checkSensitiveMounts(),
		LUKSDevices: detectLUKSDevices(),
	}
	for _, d := range info.LUKSDevices {
		if strings.Contains(d, "root") || strings.Contains(strings.ToLower(d), "crypt") {
			info.EncryptedRoot = true
		}
	}
	// 若根设备是 /dev/mapper/* 也近似认为可能加密
	if rootDev := findRootDevice(); strings.HasPrefix(rootDev, "/dev/mapper/") {
		info.EncryptedRoot = true
	}

	for _, m := range info.Mounts {
		if !m.OK && m.Issue != "" {
			info.Issues = append(info.Issues, m.MountPoint+": "+m.Issue)
		}
	}
	if !info.EncryptedRoot && len(info.LUKSDevices) == 0 {
		info.Issues = append(info.Issues, "未检测到根分区/磁盘 LUKS 加密")
	}
	return info
}

func checkSensitiveMounts() []MountCheck {
	targets := map[string][]string{
		"/tmp":     {"noexec", "nosuid", "nodev"},
		"/var/tmp": {"noexec", "nosuid", "nodev"},
		"/dev/shm": {"noexec", "nosuid", "nodev"},
		"/home":    {"nosuid", "nodev"},
	}

	mounts := parseProcMounts()
	out := make([]MountCheck, 0, len(targets))
	for mp, expect := range targets {
		m, ok := mounts[mp]
		if !ok {
			// /tmp 可能是根上的目录而非独立挂载
			out = append(out, MountCheck{
				MountPoint: mp,
				OK:         false,
				Issue:      "非独立挂载，无法强制 noexec/nosuid/nodev",
			})
			continue
		}
		optSet := make(map[string]bool)
		for _, o := range m.Options {
			optSet[o] = true
		}
		m.HasNoexec = optSet["noexec"]
		m.HasNosuid = optSet["nosuid"]
		m.HasNodev = optSet["nodev"]
		missing := make([]string, 0)
		for _, e := range expect {
			if !optSet[e] {
				missing = append(missing, e)
			}
		}
		if len(missing) > 0 {
			m.OK = false
			m.Issue = "缺少挂载选项: " + strings.Join(missing, ",")
		} else {
			m.OK = true
		}
		out = append(out, m)
	}
	return out
}

func parseProcMounts() map[string]MountCheck {
	out := make(map[string]MountCheck)
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mp := fields[1]
		// 反转义
		mp = strings.ReplaceAll(mp, "\\040", " ")
		out[mp] = MountCheck{
			Device:     fields[0],
			MountPoint: mp,
			FSType:     fields[2],
			Options:    strings.Split(fields[3], ","),
		}
	}
	return out
}

func detectLUKSDevices() []string {
	found := make([]string, 0)
	// /etc/crypttab
	if data, err := os.ReadFile("/etc/crypttab"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) > 0 {
				found = append(found, "crypttab:"+fields[0])
			}
		}
	}
	// lsblk FSTYPE
	if lookPath("lsblk") {
		out := runCmdOutput("lsblk", "-o", "NAME,FSTYPE,TYPE,MOUNTPOINT", "-n")
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(strings.ToLower(line), "crypto_luks") || strings.Contains(strings.ToLower(line), "luks") {
				found = append(found, strings.TrimSpace(line))
			}
		}
	}
	// /dev/mapper
	if ents, err := os.ReadDir("/dev/mapper"); err == nil {
		for _, e := range ents {
			name := e.Name()
			if name == "control" {
				continue
			}
			low := strings.ToLower(name)
			if strings.Contains(low, "crypt") || strings.Contains(low, "luks") || strings.Contains(low, "root") {
				found = append(found, "/dev/mapper/"+name)
			}
		}
	}
	return uniqueStrings(found)
}

func findRootDevice() string {
	mounts := parseProcMounts()
	if m, ok := mounts["/"]; ok {
		return m.Device
	}
	return ""
}
