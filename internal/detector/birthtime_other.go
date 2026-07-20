//go:build !linux

package detector

import (
	"os"
	"time"
)

func birthTime(info os.FileInfo) (time.Time, bool) {
	return time.Time{}, false
}
