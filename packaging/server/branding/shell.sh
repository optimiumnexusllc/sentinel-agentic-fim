# shellcheck shell=bash
# SENTINEL-AGENTIC-FIM — invite et environnement du shell de l'appliance.
# Installé dans /etc/profile.d/zz-sentinel-fim.sh (sessions de connexion) et
# chargé par /etc/bash.bashrc ou /etc/bashrc (autres shells interactifs).
# Pour garder votre propre invite : « export SENTINEL_PROMPT=0 » dans ~/.bashrc.
# © Optimium Nexus LLC.

# shells interactifs bash seulement, une seule fois
[ -n "${BASH_VERSION:-}" ] || return 0 2>/dev/null || exit 0
case $- in *i*) ;; *) return 0 ;; esac
[ -n "${__SENTINEL_SHELL:-}" ] && return 0
__SENTINEL_SHELL=1

# shellcheck disable=SC1091
[ -r /etc/sentinel-fim-server/branding.conf ] && . /etc/sentinel-fim-server/branding.conf
# shellcheck disable=SC1091
[ -r /etc/sentinel-fim-server/brand.env ] && . /etc/sentinel-fim-server/brand.env   # marque active (console)
__SG_LABEL=${B_PROMPT:-SENTINEL}; __SG_LABEL=${__SG_LABEL//[\$\`\\]/}
__SG_ACC=${B_ACCENT:-45}; __SG_ON=${B_ON_ACCENT:-16}

# ------------------------------------------------------------------ history (traceability)
HISTSIZE=10000
HISTFILESIZE=20000
HISTTIMEFORMAT='%F %T  '
shopt -s histappend 2>/dev/null

# ------------------------------------------------------------------ prompt
__sentinel_badge() {
  local l; l=$(printf '%s' "${ENV_LABEL:-}" | tr '[:lower:]' '[:upper:]')
  case "$l" in
    "") ;;
    PROD*) printf '\[\e[1;97;48;5;124m\] %s \[\e[0m\] ' "$ENV_LABEL" ;;
    RECETTE*|PREPROD*|UAT*|STAGING*) printf '\[\e[1;97;48;5;130m\] %s \[\e[0m\] ' "$ENV_LABEL" ;;
    *) printf '\[\e[1;97;48;5;24m\] %s \[\e[0m\] ' "$ENV_LABEL" ;;
  esac
}
__SENTINEL_BADGE=$(__sentinel_badge)
# the Linux text console has a 256-glyph font: plain symbols there
if [ "${TERM:-}" = linux ]; then __SG_MARK='*' __SG_ARROW='>' __SG_KO='x'; else __SG_MARK='◆' __SG_ARROW='❯' __SG_KO='✗'; fi

__sentinel_prompt() {
  local rc=$?
  history -a 2>/dev/null
  if [ -n "${SHELL_AUDIT:-}" ] && [ "${SHELL_AUDIT}" != 0 ]; then
    # command trail for the audit (PCI DSS 10.2) : syslog authpriv, tag sentinel-shell
    local last; last=$(HISTTIMEFORMAT='' history 1 | sed 's/^ *[0-9]* *//')
    if [ -n "$last" ] && [ "$last" != "${__SENTINEL_LAST:-}" ]; then
      logger -p authpriv.notice -t sentinel-shell "user=$(id -un) uid=$(id -u) tty=$(tty 2>/dev/null) pwd=$PWD cmd=$last" 2>/dev/null
      __SENTINEL_LAST=$last
    fi
  fi
  [ "${SENTINEL_PROMPT:-1}" = 0 ] && return $rc
  local who status=""
  if [ "$(id -u)" -eq 0 ]; then who='\[\e[1;38;5;203m\]\u\[\e[0;38;5;245m\]@\[\e[1;38;5;203m\]\h'
  else who='\[\e[1;38;5;42m\]\u\[\e[0;38;5;245m\]@\[\e[1;38;5;42m\]\h'; fi
  [ $rc -ne 0 ] && status="\[\e[38;5;203m\]$__SG_KO $rc \[\e[0m\]"
  printf '\e]0;%s · %s@%s:%s\a' "$__SG_LABEL" "$(id -un)" "$(hostname -s)" "${PWD/#$HOME/\~}"
  PS1="\[\e[1;38;5;${__SG_ON};48;5;${__SG_ACC}m\] $__SG_MARK $__SG_LABEL \[\e[0m\] ${__SENTINEL_BADGE}${who}\[\e[0;38;5;245m\]:\[\e[1;38;5;111m\]\w\[\e[0m\] ${status}\n\[\e[38;5;${__SG_ACC}m\]$__SG_ARROW\[\e[0m\] "
  return $rc
}
case "${PROMPT_COMMAND:-}" in *__sentinel_prompt*) ;; *) PROMPT_COMMAND="__sentinel_prompt${PROMPT_COMMAND:+; $PROMPT_COMMAND}" ;; esac

# ------------------------------------------------------------------ idle timeout (option)
if [ -n "${SHELL_TMOUT:-}" ] && [ "${SHELL_TMOUT}" -gt 0 ] 2>/dev/null; then
  TMOUT=$SHELL_TMOUT
  readonly TMOUT 2>/dev/null
  export TMOUT
fi

# ------------------------------------------------------------------ shortcuts
if [ "$(id -u)" -eq 0 ]; then alias sfim='sentinel-fim-server-setup'; else alias sfim='sudo sentinel-fim-server-setup'; fi
alias sfim-logs='journalctl -u sentinel-fim-server -f -o cat'
alias sfim-agent-logs='journalctl -u sentinel-fim-agent -f -o cat'
alias sfim-welcome='sentinel-fim-welcome'
complete -W "status agents agent-join join-command deploy backup restore rollback check branding uninstall" sentinel-fim-server-setup sfim 2>/dev/null
