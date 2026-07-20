package detector

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// CloudSecurity 容器与云元数据相关风险。
type CloudSecurity struct {
	DockerInstalled   bool     `json:"docker_installed"`
	DockerRunning     bool     `json:"docker_running"`
	DockerTCPExposed  bool     `json:"docker_tcp_exposed"`
	DockerHosts       []string `json:"docker_hosts,omitempty"`
	DockerSocket      bool     `json:"docker_socket"`
	KubeletRunning    bool     `json:"kubelet_running"`
	KubeletAnonymous  bool     `json:"kubelet_anonymous_risk"`
	KubeletReadOnly   bool     `json:"kubelet_readonly_port_open"`
	KubeletPorts      []int    `json:"kubelet_ports,omitempty"`
	MetadataReachable bool     `json:"metadata_reachable"`
	MetadataProvider  string   `json:"metadata_provider,omitempty"`
	Issues            []string `json:"issues,omitempty"`
}

func collectCloudSecurity(ports []ListenPort) CloudSecurity {
	info := CloudSecurity{
		DockerInstalled: lookPath("docker") || fileExists("/var/run/docker.sock"),
		DockerRunning:   serviceActive("docker") || fileExists("/var/run/docker.sock"),
		DockerSocket:    fileExists("/var/run/docker.sock"),
		KubeletRunning:  serviceActive("kubelet") || lookPath("kubelet"),
	}

	if h := strings.TrimSpace(os.Getenv("DOCKER_HOST")); h != "" {
		info.DockerHosts = append(info.DockerHosts, h)
		if strings.HasPrefix(h, "tcp://") {
			info.DockerTCPExposed = true
		}
	}
	if data, err := os.ReadFile("/etc/docker/daemon.json"); err == nil {
		var cfg map[string]interface{}
		if json.Unmarshal(data, &cfg) == nil {
			if hosts, ok := cfg["hosts"].([]interface{}); ok {
				for _, h := range hosts {
					s, _ := h.(string)
					if s == "" {
						continue
					}
					info.DockerHosts = append(info.DockerHosts, s)
					if strings.HasPrefix(s, "tcp://") {
						info.DockerTCPExposed = true
					}
				}
			}
		}
	}
	for _, p := range ports {
		if p.Port == 2375 || p.Port == 2376 {
			info.DockerTCPExposed = true
			info.DockerHosts = append(info.DockerHosts, fmt.Sprintf("%s:%d", p.Address, p.Port))
		}
		if p.Port == 10250 || p.Port == 10255 {
			info.KubeletPorts = append(info.KubeletPorts, p.Port)
		}
	}
	info.DockerHosts = uniqueStrings(info.DockerHosts)

	if info.KubeletRunning || len(info.KubeletPorts) > 0 {
		info.KubeletAnonymous, info.KubeletReadOnly = probeKubelet()
	}
	info.MetadataReachable, info.MetadataProvider = probeCloudMetadata()

	if info.DockerTCPExposed {
		info.Issues = append(info.Issues, "Docker TCP API 可能对外暴露（2375/2376 或 hosts=tcp://）")
	}
	if info.KubeletAnonymous {
		info.Issues = append(info.Issues, "kubelet 可能允许匿名访问")
	}
	if info.KubeletReadOnly {
		info.Issues = append(info.Issues, "kubelet 只读端口 10255 可访问")
	}
	if info.MetadataReachable {
		info.Issues = append(info.Issues, "云元数据服务可达: "+info.MetadataProvider+"（注意 SSRF/凭据窃取）")
	}
	return info
}

func probeKubelet() (anonymous, readOnly bool) {
	client := &http.Client{Timeout: 2 * time.Second}
	for _, u := range []string{
		"https://127.0.0.1:10250/pods",
		"http://127.0.0.1:10250/pods",
	} {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			anonymous = true
		}
	}

	resp, err := client.Get("http://127.0.0.1:10255/pods")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			readOnly = true
		}
	}
	return anonymous, readOnly
}

func probeCloudMetadata() (bool, string) {
	client := &http.Client{Timeout: 1500 * time.Millisecond}

	// AWS / OpenStack 兼容
	if ok := httpOK(client, "http://169.254.169.254/latest/meta-data/", nil); ok {
		return true, "aws-or-compatible"
	}

	// GCP
	if ok := httpOK(client, "http://169.254.169.254/computeMetadata/v1/", map[string]string{
		"Metadata-Flavor": "Google",
	}); ok {
		return true, "gcp"
	}

	// Azure
	if ok := httpOK(client, "http://169.254.169.254/metadata/instance?api-version=2021-02-01", map[string]string{
		"Metadata": "true",
	}); ok {
		return true, "azure"
	}

	// 阿里云
	if ok := httpOK(client, "http://100.100.100.200/latest/meta-data/", nil); ok {
		return true, "alibaba"
	}

	// 腾讯云
	if ok := httpOK(client, "http://metadata.tencentyun.com/latest/meta-data/", nil); ok {
		return true, "tencent"
	}

	return false, ""
}

func httpOK(client *http.Client, url string, headers map[string]string) bool {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
