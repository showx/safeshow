package detector

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// AuthPolicy 密码与认证策略。
type AuthPolicy struct {
	PassMaxDays   string            `json:"pass_max_days,omitempty"`
	PassMinDays   string            `json:"pass_min_days,omitempty"`
	PassWarnAge   string            `json:"pass_warn_age,omitempty"`
	PassMinLen    string            `json:"pass_min_len,omitempty"`
	EncryptMethod string            `json:"encrypt_method,omitempty"`
	UMASK         string            `json:"umask,omitempty"`
	InactiveLock  string            `json:"inactive_lock,omitempty"`
	PAMPassword   []string          `json:"pam_password,omitempty"`
	PAMFaildelay  string            `json:"pam_faildelay,omitempty"`
	Pwquality     map[string]string `json:"pwquality,omitempty"`
	Issues        []string          `json:"issues,omitempty"`
}

func collectAuthPolicy() AuthPolicy {
	p := AuthPolicy{
		Pwquality: map[string]string{},
	}

	if kv, err := parseKeyValueFileLoose("/etc/login.defs"); err == nil {
		p.PassMaxDays = kv["PASS_MAX_DAYS"]
		p.PassMinDays = kv["PASS_MIN_DAYS"]
		p.PassWarnAge = kv["PASS_WARN_AGE"]
		p.PassMinLen = kv["PASS_MIN_LEN"]
		p.EncryptMethod = kv["ENCRYPT_METHOD"]
		p.UMASK = kv["UMASK"]
		p.InactiveLock = kv["INACTIVE"]
	}

	// pwquality
	for _, path := range []string{"/etc/security/pwquality.conf", "/etc/pwquality.conf"} {
		if kv, err := parseKeyValueFileLoose(path); err == nil && len(kv) > 0 {
			for k, v := range kv {
				p.Pwquality[k] = v
			}
			break
		}
	}

	// PAM 密码相关片段
	pamFiles := []string{
		"/etc/pam.d/common-password",
		"/etc/pam.d/system-auth",
		"/etc/pam.d/password-auth",
		"/etc/pam.d/login",
	}
	for _, f := range pamFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			low := strings.ToLower(line)
			if strings.Contains(low, "pam_pwquality") || strings.Contains(low, "pam_cracklib") ||
				strings.Contains(low, "pam_pwhistory") || strings.Contains(low, "pam_faillock") ||
				strings.Contains(low, "pam_tally2") || strings.Contains(low, "pam_unix.so") {
				p.PAMPassword = append(p.PAMPassword, filepath.Base(f)+": "+truncate(line, 140))
			}
			if strings.Contains(low, "pam_faildelay") {
				p.PAMFaildelay = line
			}
		}
	}
	p.PAMPassword = limitStrings(uniqueStrings(p.PAMPassword), 30)

	p.Issues = evaluateAuthIssues(p)
	if len(p.Pwquality) == 0 {
		p.Pwquality = nil
	}
	return p
}

func evaluateAuthIssues(p AuthPolicy) []string {
	issues := make([]string, 0)
	if n, err := strconv.Atoi(p.PassMaxDays); err == nil {
		if n == -1 || n > 90 {
			issues = append(issues, "PASS_MAX_DAYS 过大或未限制（建议 <=90）: "+p.PassMaxDays)
		}
	}
	if n, err := strconv.Atoi(p.PassMinDays); err == nil && n < 1 {
		issues = append(issues, "PASS_MIN_DAYS 过小（建议 >=1）: "+p.PassMinDays)
	}
	minLen := p.PassMinLen
	if v := p.Pwquality["minlen"]; v != "" {
		minLen = v
	}
	if n, err := strconv.Atoi(minLen); err == nil && n > 0 && n < 8 {
		issues = append(issues, "密码最小长度过短（建议 >=8）: "+minLen)
	} else if minLen == "" {
		issues = append(issues, "未明确配置密码最小长度")
	}

	hasQuality := false
	for _, line := range p.PAMPassword {
		low := strings.ToLower(line)
		if strings.Contains(low, "pam_pwquality") || strings.Contains(low, "pam_cracklib") {
			hasQuality = true
			break
		}
	}
	if !hasQuality && len(p.Pwquality) == 0 {
		issues = append(issues, "未检测到 pam_pwquality/pam_cracklib 密码复杂度模块")
	}

	hasLock := false
	for _, line := range p.PAMPassword {
		low := strings.ToLower(line)
		if strings.Contains(low, "pam_faillock") || strings.Contains(low, "pam_tally") {
			hasLock = true
			break
		}
	}
	if !hasLock {
		issues = append(issues, "未检测到登录失败锁定（pam_faillock/pam_tally）")
	}

	enc := strings.ToUpper(p.EncryptMethod)
	if enc != "" && enc != "SHA512" && enc != "YESCRYPT" {
		issues = append(issues, "ENCRYPT_METHOD 建议使用 SHA512/YESCRYPT，当前: "+p.EncryptMethod)
	}
	return issues
}

func parseKeyValueFileLoose(path string) (map[string]string, error) {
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
		// key = value 或 key value
		line = strings.ReplaceAll(line, "\t", " ")
		var key, val string
		if strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			key = strings.TrimSpace(parts[0])
			val = strings.TrimSpace(parts[1])
		} else {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key, val = fields[0], fields[1]
		}
		val = strings.Trim(val, `"'`)
		if strings.HasPrefix(key, "#") || key == "" {
			continue
		}
		out[key] = val
	}
	return out, sc.Err()
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
