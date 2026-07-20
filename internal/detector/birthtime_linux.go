//go:build linux

package detector

import (
	"os"
	"syscall"
	"time"
)

func birthTime(info os.FileInfo) (time.Time, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}

	// 优先 birth time（部分文件系统支持）
	if stat.Ctim.Sec > 0 {
		// Linux 上 Stat_t 通常没有 Birthtimespec；用 Ctim 作为近似
		t := time.Unix(stat.Ctim.Sec, int64(stat.Ctim.Nsec))
		return t, true
	}
	return time.Time{}, false
}
