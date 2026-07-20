//go:build linux

package detector

import (
	"os"
	"os/exec"
	"strings"
)

func readKernel() Kernel {
	k := Kernel{
		Release: readTrimmed("/proc/sys/kernel/osrelease"),
		Version: readTrimmed("/proc/sys/kernel/version"),
	}

	if out, err := exec.Command("uname", "-m").Output(); err == nil {
		k.Machine = strings.TrimSpace(string(out))
	}

	// 兜底：整行 /proc/version
	if k.Release == "" && k.Version == "" {
		if data, err := os.ReadFile("/proc/version"); err == nil {
			k.Version = strings.TrimSpace(string(data))
		}
	}
	return k
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
