package detector

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RuntimeEnv 运行环境相关信息。
type RuntimeEnv struct {
	Timezone    string `json:"timezone,omitempty"`
	Locale      string `json:"locale,omitempty"`
	InitSystem  string `json:"init_system,omitempty"`
	Virt        string `json:"virt,omitempty"`
	Container   string `json:"container,omitempty"`
	SELinux     string `json:"selinux,omitempty"`
	AppArmor    string `json:"apparmor,omitempty"`
	CloudInit   bool   `json:"cloud_init,omitempty"`
	ProductName string `json:"product_name,omitempty"`
	SysVendor   string `json:"sys_vendor,omitempty"`
}

func collectRuntimeEnv() RuntimeEnv {
	env := RuntimeEnv{
		Timezone:    readTimezone(),
		Locale:      readLocale(),
		InitSystem:  detectInitSystem(),
		Virt:        detectVirt(),
		Container:   detectContainer(),
		SELinux:     detectSELinux(),
		AppArmor:    detectAppArmor(),
		CloudInit:   fileExists("/etc/cloud/cloud.cfg") || fileExists("/run/cloud-init"),
		ProductName: readTrimFile("/sys/class/dmi/id/product_name"),
		SysVendor:   readTrimFile("/sys/class/dmi/id/sys_vendor"),
	}
	return env
}

func readTimezone() string {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		if tz := strings.TrimSpace(string(data)); tz != "" {
			return tz
		}
	}
	if link, err := os.Readlink("/etc/localtime"); err == nil {
		// 常见: ../usr/share/zoneinfo/Asia/Shanghai
		const marker = "zoneinfo/"
		if i := strings.Index(link, marker); i >= 0 {
			return link[i+len(marker):]
		}
		return link
	}
	if out, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil {
		if tz := strings.TrimSpace(string(out)); tz != "" {
			return tz
		}
	}
	return ""
}

func readLocale() string {
	if v := strings.TrimSpace(os.Getenv("LANG")); v != "" {
		return v
	}
	for _, path := range []string{"/etc/default/locale", "/etc/locale.conf"} {
		kv, err := parseKeyValueFile(path)
		if err != nil {
			continue
		}
		if v := firstNonEmpty(kv["LANG"], kv["LC_ALL"]); v != "" {
			return v
		}
	}
	return ""
}

func detectInitSystem() string {
	if target, err := os.Readlink("/sbin/init"); err == nil {
		base := filepath.Base(target)
		switch {
		case strings.Contains(base, "systemd"):
			return "systemd"
		case strings.Contains(base, "openrc"):
			return "openrc"
		case strings.Contains(base, "runit"):
			return "runit"
		}
	}
	if fileExists("/run/systemd/system") {
		return "systemd"
	}
	if fileExists("/sbin/openrc") || fileExists("/etc/init.d/openrc") {
		return "openrc"
	}
	return ""
}

func detectVirt() string {
	if out, err := exec.Command("systemd-detect-virt").Output(); err == nil {
		v := strings.TrimSpace(string(out))
		if v != "" && v != "none" {
			return v
		}
	}
	// 简单 DMI 推断
	product := strings.ToLower(readTrimFile("/sys/class/dmi/id/product_name"))
	vendor := strings.ToLower(readTrimFile("/sys/class/dmi/id/sys_vendor"))
	switch {
	case strings.Contains(product, "virtualbox") || strings.Contains(vendor, "innotek"):
		return "virtualbox"
	case strings.Contains(product, "vmware") || strings.Contains(vendor, "vmware"):
		return "vmware"
	case strings.Contains(product, "kvm") || strings.Contains(vendor, "qemu"):
		return "kvm"
	case strings.Contains(product, "xen"):
		return "xen"
	case strings.Contains(product, "hyper-v") || strings.Contains(vendor, "microsoft"):
		return "microsoft"
	}
	return ""
}

func detectContainer() string {
	if fileExists("/.dockerenv") {
		return "docker"
	}
	if fileExists("/run/.containerenv") {
		return "podman"
	}
	if v := strings.TrimSpace(os.Getenv("container")); v != "" {
		return v
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(data)
		switch {
		case strings.Contains(s, "docker"):
			return "docker"
		case strings.Contains(s, "kubepods"):
			return "kubernetes"
		case strings.Contains(s, "lxc"):
			return "lxc"
		case strings.Contains(s, "containerd"):
			return "containerd"
		}
	}
	return ""
}

func detectSELinux() string {
	if out, err := exec.Command("getenforce").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	if data, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil {
		switch strings.TrimSpace(string(data)) {
		case "1":
			return "Enforcing"
		case "0":
			return "Permissive"
		}
	}
	if !fileExists("/etc/selinux/config") {
		return ""
	}
	return "unknown"
}

func detectAppArmor() string {
	if !fileExists("/sys/kernel/security/apparmor") {
		return ""
	}
	if data, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil {
		switch strings.TrimSpace(string(data)) {
		case "Y", "1":
			return "enabled"
		case "N", "0":
			return "disabled"
		}
	}
	return "present"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readTrimFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
