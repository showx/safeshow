package detector

import (
	"os"
	"strconv"
	"strings"
	"time"
)

func readBootAndUptime() (boot time.Time, uptime time.Duration, err error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}, 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return time.Time{}, 0, os.ErrInvalid
	}

	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return time.Time{}, 0, err
	}

	uptime = time.Duration(seconds * float64(time.Second))
	boot = time.Now().Add(-uptime)
	return boot, uptime, nil
}
