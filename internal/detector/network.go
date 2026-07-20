package detector

import (
	"bufio"
	"os"
	"strings"
)

// DNSInfo DNS 配置。
type DNSInfo struct {
	Nameservers []string `json:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	Source      string   `json:"source,omitempty"`
}

func collectDNS() DNSInfo {
	const path = "/etc/resolv.conf"
	data, err := os.ReadFile(path)
	if err != nil {
		return DNSInfo{}
	}

	info := DNSInfo{Source: path}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			info.Nameservers = append(info.Nameservers, fields[1])
		case "search":
			info.Search = append(info.Search, fields[1:]...)
		case "domain":
			info.Domain = fields[1]
		}
	}
	return info
}
