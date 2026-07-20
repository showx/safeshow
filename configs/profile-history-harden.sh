# 放到 /etc/profile.d/safeshow-history.sh
# 作用：降低 unset HISTFILE / 关闭 history 的成功率（无法防 root 强杀审计）

# 强制保留 history
export HISTFILE="${HISTFILE:-$HOME/.bash_history}"
export HISTSIZE=50000
export HISTFILESIZE=50000
export HISTTIMEFORMAT="%F %T "
export HISTCONTROL=""

# 只读，防止会话内 unset（root 仍可改）
readonly HISTFILE HISTSIZE HISTFILESIZE 2>/dev/null || true

# 退出时追加写入
shopt -s histappend 2>/dev/null || true
PROMPT_COMMAND="history -a; ${PROMPT_COMMAND}"
