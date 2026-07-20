# safeshow

Linux **安全巡检** 工具（Go）。采集系统与安全基线，输出分级 Findings，并映射 CIS / 等保2.0 简化条款。

## 检测范围

### 系统信息
- 发行版 / 内核 / 架构 / 主机名 / 安装时间推断
- 镜像源、代理、DNS、时区、虚拟化/容器、Cloud-Init

### 安全基线
| 类别 | 检查项 |
|------|--------|
| 访问控制 | SELinux / AppArmor |
| 防火墙 | ufw / firewalld / nftables / iptables |
| SSH | Root/密码/空密码/端口等 |
| 账户 | UID=0、空密码、sudo NOPASSWD |
| 文件权限 | passwd/shadow/sudoers/sshd_config |
| 内核加固 | ASLR、syncookies、redirects 等 |
| 暴露面 | 监听端口与高危端口 |
| 防护组件 | auditd、fail2ban、自动更新、Secure Boot |
| **补丁/CVE** | 待装安全更新、CVE 提示（基于本地包管理器） |
| **认证策略** | login.defs / pwquality / PAM |
| **持久化** | SUID/SGID、cron、高危服务、rc.local |
| **日志登录** | rsyslog/journal、失败登录、最近登录 |
| **容器/云** | Docker TCP、kubelet 匿名/10255、云元数据 |
| **文件系统** | /tmp 等挂载选项、LUKS 加密 |
| **逃逸检测** | 隐藏进程（/proc vs ps）、`(deleted)` 进程、LD_PRELOAD、可疑模块、history 清空/关闭 |
| **合规映射** | CIS / 等保2.0 简化对照 |

Findings 级别：`critical` / `high` / `medium` / `low` / `info`

### 防清 History / 防隐藏进程

单靠 bash history **防不住**（攻击者可 `history -c`、删文件、卸模块）。有效做法是 **auditd 命令审计 + 远程日志**：

```bash
# 1) 命令级审计（推荐）
sudo cp configs/audit-cmd.rules /etc/audit/rules.d/50-safeshow-cmd.rules
sudo augenrules --load

# 2) 强制保留 shell history（辅助）
sudo cp configs/profile-history-harden.sh /etc/profile.d/safeshow-history.sh

# 3) history 只追加、不可删（按用户评估后执行）
sudo chattr +a /root/.bash_history
```

## 构建

```bash
go build -o safeshow .

# PowerShell 交叉编译
$env:GOOS='linux'; $env:GOARCH='amd64'; go build -o safeshow-linux-amd64 .
```

## 使用

```bash
# 建议 root，以便读取 shadow、防火墙、完整日志等
sudo ./safeshow
sudo ./safeshow -format json
```

## 退出码

| 码 | 含义 |
|----|------|
| 0  | 检测到 Linux 环境 |
| 1  | 未检测到 / 输出失败 |
| 2  | 参数错误 |

## 说明

- 补丁检测依赖本地源与包管理器安全公告，**不是**完整 NVD/CVE 库比对。
- 合规映射为**辅助对照**，不能替代正式等保测评或 CIS 认证审计。
- 云元数据探测会短超时访问链路本地地址，仅用于判断可达性。
- 部分检查需要 root；无权限时对应项会降级或跳过。
