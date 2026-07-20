package detector

import (
	"bufio"
	"os"
	"strings"
)

var osReleaseCandidates = []string{
	"/etc/os-release",
	"/usr/lib/os-release",
	"/etc/lsb-release",
}

func readDistro() Distro {
	for _, path := range osReleaseCandidates {
		kv, err := parseKeyValueFile(path)
		if err != nil || len(kv) == 0 {
			continue
		}

		d := Distro{Source: path}

		// os-release 风格
		d.ID = kv["ID"]
		d.Name = firstNonEmpty(kv["NAME"], kv["DISTRIB_ID"])
		d.PrettyName = firstNonEmpty(kv["PRETTY_NAME"], kv["DISTRIB_DESCRIPTION"])
		d.Version = firstNonEmpty(kv["VERSION"], kv["DISTRIB_RELEASE"])
		d.VersionID = kv["VERSION_ID"]
		d.Codename = firstNonEmpty(kv["VERSION_CODENAME"], kv["DISTRIB_CODENAME"])
		d.HomeURL = kv["HOME_URL"]
		d.IDLike = kv["ID_LIKE"]

		if d.Name != "" || d.PrettyName != "" || d.ID != "" {
			return d
		}
	}

	// 兜底：读取常见发行版标识文件
	fallbacks := map[string]string{
		"/etc/redhat-release": "rhel-like",
		"/etc/centos-release": "centos",
		"/etc/debian_version": "debian",
		"/etc/alpine-release": "alpine",
		"/etc/arch-release":   "arch",
		"/etc/SuSE-release":   "suse",
		"/etc/gentoo-release": "gentoo",
	}
	for path, id := range fallbacks {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := strings.TrimSpace(string(data))
		if text == "" {
			continue
		}
		return Distro{
			ID:         id,
			Name:       text,
			PrettyName: text,
			Version:    text,
			Source:     path,
		}
	}

	return Distro{}
}

func parseKeyValueFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)
		if key != "" {
			out[key] = val
		}
	}
	return out, sc.Err()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
