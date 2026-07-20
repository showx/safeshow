package detector

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// MirrorSource 一条软件源/镜像配置。
type MirrorSource struct {
	Manager string `json:"manager"`           // apt / yum/dnf / pacman / apk / zypper
	File    string `json:"file"`              // 配置文件路径
	URI     string `json:"uri"`               // 仓库地址
	Enabled *bool  `json:"enabled,omitempty"` // yum/dnf/zypper 可能有 enabled
	Name    string `json:"name,omitempty"`    // repo 名称
	Vendor  string `json:"vendor,omitempty"`  // 推断的镜像站（阿里云/清华等）
	Line    string `json:"line,omitempty"`    // 原始行（截断）
}

// ProxyConfig 代理相关配置。
type ProxyConfig struct {
	Env    map[string]string `json:"env,omitempty"`
	Apt    []string          `json:"apt,omitempty"`
	YumDnf []string          `json:"yum_dnf,omitempty"`
}

var (
	reAptURI       = regexp.MustCompile(`(?i)\b(?:deb|deb-src)\s+(?:\[[^\]]*]\s+)?(\S+)`)
	reDeb822URI    = regexp.MustCompile(`(?i)^URIs?:\s*(.+)$`)
	reRepoBaseURL  = regexp.MustCompile(`(?i)^(baseurl|mirrorlist|metalink)\s*=\s*(.+)$`)
	reRepoName     = regexp.MustCompile(`(?i)^\[(.+)]$`)
	reRepoEnabled  = regexp.MustCompile(`(?i)^enabled\s*=\s*(.+)$`)
	rePacmanServer = regexp.MustCompile(`(?i)^\s*Server\s*=\s*(.+)$`)
	reAptProxy     = regexp.MustCompile(`(?i)Acquire::(?:http|https|ftp)::Proxy\s+"([^"]+)"`)
	reYumProxy     = regexp.MustCompile(`(?i)^proxy\s*=\s*(.+)$`)
)

func collectMirrors() []MirrorSource {
	out := make([]MirrorSource, 0, 32)
	out = append(out, collectAptMirrors()...)
	out = append(out, collectYumStyleMirrors("/etc/yum.repos.d", "yum/dnf")...)
	out = append(out, collectPacmanMirrors()...)
	out = append(out, collectApkMirrors()...)
	out = append(out, collectYumStyleMirrors("/etc/zypp/repos.d", "zypper")...)
	return uniqueMirrors(out)
}

func collectAptMirrors() []MirrorSource {
	files := []string{"/etc/apt/sources.list"}
	if entries, err := os.ReadDir("/etc/apt/sources.list.d"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".list") || strings.HasSuffix(name, ".sources") {
				files = append(files, filepath.Join("/etc/apt/sources.list.d", name))
			}
		}
	}

	out := make([]MirrorSource, 0)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if strings.HasSuffix(file, ".sources") {
			out = append(out, parseDeb822Sources(file, string(data))...)
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			m := reAptURI.FindStringSubmatch(line)
			if len(m) < 2 {
				continue
			}
			out = append(out, MirrorSource{
				Manager: "apt",
				File:    file,
				URI:     m[1],
				Line:    truncate(line, 160),
			})
		}
	}
	return out
}

func parseDeb822Sources(file, content string) []MirrorSource {
	out := make([]MirrorSource, 0)
	var enabled *bool
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			enabled = nil
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if key, val, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(key), "Enabled") {
			v := strings.TrimSpace(val)
			b := strings.EqualFold(v, "yes") || v == "1" || strings.EqualFold(v, "true")
			enabled = &b
			continue
		}
		m := reDeb822URI.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		for _, uri := range strings.Fields(m[1]) {
			item := MirrorSource{
				Manager: "apt",
				File:    file,
				URI:     uri,
				Line:    truncate(line, 160),
			}
			if enabled != nil {
				v := *enabled
				item.Enabled = &v
			}
			out = append(out, item)
		}
	}
	return out
}

func collectYumStyleMirrors(dir, manager string) []MirrorSource {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]MirrorSource, 0)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".repo") {
			continue
		}
		file := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}

		var section string
		var enabled *bool
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if m := reRepoName.FindStringSubmatch(line); len(m) == 2 {
				section = m[1]
				enabled = nil
				continue
			}
			if m := reRepoEnabled.FindStringSubmatch(line); len(m) == 2 {
				val := strings.TrimSpace(m[1])
				b := val == "1" || strings.EqualFold(val, "true") || strings.EqualFold(val, "yes")
				enabled = &b
				continue
			}
			if m := reRepoBaseURL.FindStringSubmatch(line); len(m) == 3 {
				item := MirrorSource{
					Manager: manager,
					File:    file,
					Name:    section,
					URI:     strings.TrimSpace(m[2]),
					Line:    truncate(line, 160),
				}
				if enabled != nil {
					v := *enabled
					item.Enabled = &v
				}
				out = append(out, item)
			}
		}
	}
	return out
}

func collectPacmanMirrors() []MirrorSource {
	files := []string{"/etc/pacman.d/mirrorlist", "/etc/pacman.conf"}
	out := make([]MirrorSource, 0)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			raw := sc.Text()
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			// mirrorlist 里被注释的 Server 也算配置过的镜像候选
			enabled := true
			if strings.HasPrefix(line, "#") {
				line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
				if !strings.HasPrefix(strings.ToLower(line), "server") {
					continue
				}
				enabled = false
			}
			m := rePacmanServer.FindStringSubmatch(line)
			if len(m) < 2 {
				continue
			}
			b := enabled
			out = append(out, MirrorSource{
				Manager: "pacman",
				File:    file,
				URI:     strings.TrimSpace(m[1]),
				Enabled: &b,
				Line:    truncate(strings.TrimSpace(raw), 160),
			})
		}
	}
	return out
}

func collectApkMirrors() []MirrorSource {
	data, err := os.ReadFile("/etc/apk/repositories")
	if err != nil {
		return nil
	}
	out := make([]MirrorSource, 0)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 可能是 "@community https://..." 形式
		fields := strings.Fields(line)
		uri := fields[0]
		if strings.HasPrefix(uri, "@") && len(fields) > 1 {
			uri = fields[1]
		}
		out = append(out, MirrorSource{
			Manager: "apk",
			File:    "/etc/apk/repositories",
			URI:     uri,
			Line:    truncate(line, 160),
		})
	}
	return out
}

func collectProxy() ProxyConfig {
	p := ProxyConfig{Env: map[string]string{}}
	for _, key := range []string{
		"http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy",
		"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY",
	} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			p.Env[key] = v
		}
	}
	if len(p.Env) == 0 {
		p.Env = nil
	}

	// apt proxy
	aptDirs := []string{"/etc/apt/apt.conf", "/etc/apt/apt.conf.d"}
	for _, path := range aptDirs {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		files := []string{path}
		if info.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				continue
			}
			files = files[:0]
			for _, e := range entries {
				if !e.IsDir() {
					files = append(files, filepath.Join(path, e.Name()))
				}
			}
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			for _, m := range reAptProxy.FindAllStringSubmatch(string(data), -1) {
				if len(m) == 2 {
					p.Apt = append(p.Apt, m[1]+" ("+file+")")
				}
			}
		}
	}

	// yum/dnf proxy
	for _, file := range []string{"/etc/yum.conf", "/etc/dnf/dnf.conf"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if m := reYumProxy.FindStringSubmatch(line); len(m) == 2 {
				val := strings.TrimSpace(m[1])
				if val != "" && !strings.HasPrefix(val, "#") {
					p.YumDnf = append(p.YumDnf, val+" ("+file+")")
				}
			}
		}
	}
	return p
}

func uniqueMirrors(in []MirrorSource) []MirrorSource {
	seen := make(map[string]bool)
	out := make([]MirrorSource, 0, len(in))
	for _, m := range in {
		key := m.Manager + "|" + m.File + "|" + m.URI + "|" + m.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		if m.Vendor == "" {
			m.Vendor = guessMirrorVendor(m.URI)
		}
		out = append(out, m)
	}
	return out
}

func guessMirrorVendor(uri string) string {
	u := strings.ToLower(uri)
	switch {
	case strings.Contains(u, "mirrors.aliyun.com"), strings.Contains(u, "alibaba"):
		return "阿里云"
	case strings.Contains(u, "mirrors.tuna.tsinghua.edu.cn"), strings.Contains(u, "tsinghua"):
		return "清华大学"
	case strings.Contains(u, "mirrors.ustc.edu.cn"), strings.Contains(u, "ustc"):
		return "中科大"
	case strings.Contains(u, "mirrors.huaweicloud.com"), strings.Contains(u, "huawei"):
		return "华为云"
	case strings.Contains(u, "mirrors.cloud.tencent.com"), strings.Contains(u, "tencent"):
		return "腾讯云"
	case strings.Contains(u, "mirrors.163.com"), strings.Contains(u, "netease"):
		return "网易"
	case strings.Contains(u, "repo.huaweicloud.com"):
		return "华为云"
	case strings.Contains(u, "mirror.centos.org"):
		return "CentOS官方"
	case strings.Contains(u, "archive.ubuntu.com"), strings.Contains(u, "security.ubuntu.com"):
		return "Ubuntu官方"
	case strings.Contains(u, "deb.debian.org"), strings.Contains(u, "security.debian.org"):
		return "Debian官方"
	case strings.Contains(u, "download.docker.com"):
		return "Docker官方"
	case strings.Contains(u, "packages.microsoft.com"):
		return "Microsoft"
	case strings.Contains(u, "nodejs.org"), strings.Contains(u, "nodesource"):
		return "NodeSource"
	default:
		return ""
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
