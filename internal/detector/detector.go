package detector

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

// Result 汇总 Linux 安装检测结果。
type Result struct {
	IsLinux      bool           `json:"is_linux"`
	Detected     bool           `json:"detected"`
	Hostname     string         `json:"hostname,omitempty"`
	Arch         string         `json:"arch,omitempty"`
	Kernel       Kernel         `json:"kernel,omitempty"`
	Distro       Distro         `json:"distro,omitempty"`
	Install      Install        `json:"install,omitempty"`
	PackageMgr   []string       `json:"package_managers,omitempty"`
	Mirrors      []MirrorSource `json:"mirrors,omitempty"`
	Proxy        ProxyConfig    `json:"proxy,omitempty"`
	DNS          DNSInfo        `json:"dns,omitempty"`
	Runtime      RuntimeEnv     `json:"runtime,omitempty"`
	Security     Security       `json:"security,omitempty"`
	Uptime       string         `json:"uptime,omitempty"`
	BootTime     time.Time      `json:"boot_time,omitempty"`
	CollectedAt  time.Time      `json:"collected_at"`
	Warnings     []string       `json:"warnings,omitempty"`
	ErrorMessage string         `json:"error,omitempty"`
}

// Distro 发行版信息。
type Distro struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	PrettyName string `json:"pretty_name,omitempty"`
	Version    string `json:"version,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	Codename   string `json:"codename,omitempty"`
	HomeURL    string `json:"home_url,omitempty"`
	IDLike     string `json:"id_like,omitempty"`
	Source     string `json:"source,omitempty"`
}

// Kernel 内核信息。
type Kernel struct {
	Release string `json:"release,omitempty"`
	Version string `json:"version,omitempty"`
	Machine string `json:"machine,omitempty"`
}

// Install 安装相关推断信息。
type Install struct {
	EstimatedAt time.Time `json:"estimated_at,omitempty"`
	Method      string    `json:"method,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	Confidence  string    `json:"confidence,omitempty"` // high / medium / low
}

// Detect 执行 Linux 安装检测。
func Detect() Result {
	res := Result{
		CollectedAt: time.Now(),
		Arch:        runtime.GOARCH,
		IsLinux:     runtime.GOOS == "linux",
	}

	if !res.IsLinux {
		res.ErrorMessage = fmt.Sprintf("当前系统为 %s/%s，本工具仅用于检测 Linux 安装环境", runtime.GOOS, runtime.GOARCH)
		return res
	}

	if h, err := os.Hostname(); err == nil {
		res.Hostname = h
	}

	res.Kernel = readKernel()
	res.Distro = readDistro()
	res.PackageMgr = detectPackageManagers()
	res.Mirrors = collectMirrors()
	res.Proxy = collectProxy()
	res.DNS = collectDNS()
	res.Runtime = collectRuntimeEnv()
	res.Security = collectSecurity()

	if boot, uptime, err := readBootAndUptime(); err == nil {
		res.BootTime = boot
		res.Uptime = formatDuration(uptime)
	} else {
		res.Warnings = append(res.Warnings, "无法读取开机时间: "+err.Error())
	}

	install, warns := estimateInstallTime()
	res.Install = install
	res.Warnings = append(res.Warnings, warns...)

	if len(res.Mirrors) == 0 {
		res.Warnings = append(res.Warnings, "未发现软件源/镜像配置")
	}

	res.Detected = res.Distro.Name != "" || res.Distro.PrettyName != "" || res.Kernel.Release != ""
	if !res.Detected {
		res.ErrorMessage = "未能识别到有效的 Linux 发行版或内核信息"
	}

	return res
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	secs := int(d.Seconds()) % 60

	parts := make([]string, 0, 4)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d天", days))
	}
	if hours > 0 || days > 0 {
		parts = append(parts, fmt.Sprintf("%d小时", hours))
	}
	if mins > 0 || hours > 0 || days > 0 {
		parts = append(parts, fmt.Sprintf("%d分", mins))
	}
	parts = append(parts, fmt.Sprintf("%d秒", secs))
	return strings.Join(parts, "")
}
