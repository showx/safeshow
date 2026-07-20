package detector

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type installCandidate struct {
	at         time.Time
	method     string
	evidence   string
	confidence string
}

func estimateInstallTime() (Install, []string) {
	var warnings []string
	candidates := make([]installCandidate, 0, 8)

	// 1) Debian/Ubuntu installer 日志
	for _, p := range []string{
		"/var/log/installer/syslog",
		"/var/log/anaconda/anaconda.log",
		"/var/log/anaconda.log",
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			candidates = append(candidates, installCandidate{
				at:         info.ModTime(),
				method:     "installer_log",
				evidence:   p,
				confidence: "high",
			})
		}
	}

	// 2) 机器 ID 创建时间（systemd）
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
			candidates = append(candidates, installCandidate{
				at:         info.ModTime(),
				method:     "machine_id",
				evidence:   p,
				confidence: "medium",
			})
		}
	}

	// 3) 根文件系统或关键目录的 birth/ctime
	for _, p := range []string{"/", "/etc", "/var", "/boot"} {
		if t, ok := fileBirthOrCTime(p); ok {
			candidates = append(candidates, installCandidate{
				at:         t,
				method:     "filesystem_time",
				evidence:   p,
				confidence: "low",
			})
		}
	}

	// 4) 首个用户家目录创建时间
	if entries, err := os.ReadDir("/home"); err == nil {
		var oldest time.Time
		var path string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join("/home", e.Name())
			info, err := e.Info()
			if err != nil {
				continue
			}
			t := info.ModTime()
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
				path = p
			}
		}
		if !oldest.IsZero() {
			candidates = append(candidates, installCandidate{
				at:         oldest,
				method:     "home_directory",
				evidence:   path,
				confidence: "low",
			})
		}
	}

	if len(candidates) == 0 {
		warnings = append(warnings, "无法推断系统安装时间")
		return Install{}, warnings
	}

	best := pickBestInstallCandidate(candidates)
	return Install{
		EstimatedAt: best.at,
		Method:      best.method,
		Evidence:    best.evidence,
		Confidence:  best.confidence,
	}, warnings
}

func pickBestInstallCandidate(cands []installCandidate) installCandidate {
	rank := map[string]int{"high": 3, "medium": 2, "low": 1}
	best := cands[0]
	for _, c := range cands[1:] {
		if rank[c.confidence] > rank[best.confidence] {
			best = c
			continue
		}
		if rank[c.confidence] == rank[best.confidence] && c.at.Before(best.at) {
			best = c
		}
	}
	return best
}

func detectPackageManagers() []string {
	bins := []string{
		"apt", "apt-get", "dpkg",
		"yum", "dnf", "rpm",
		"pacman",
		"zypper",
		"apk",
		"emerge",
		"nix", "nix-env",
		"snap", "flatpak",
	}

	found := make([]string, 0)
	seen := make(map[string]bool)
	for _, b := range bins {
		if path, err := exec.LookPath(b); err == nil && path != "" {
			if !seen[b] {
				seen[b] = true
				found = append(found, b)
			}
		}
	}
	return found
}

// fileBirthOrCTime 尽量获取 birth time；不可用时退回 ModTime。
func fileBirthOrCTime(path string) (time.Time, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	if t, ok := birthTime(info); ok {
		return t, true
	}
	return info.ModTime(), true
}
