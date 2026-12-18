# Sourced by the bash tools. Sets LOKI_DIR (this repo, found through any ~/.local/bin symlink)
# and the lab.env settings with their defaults. Parsed, never sourced, so lab.env cannot run code.
# The keys and defaults are also in labenv.py and lab.env.example: change all three together.
# shellcheck shell=bash

LOKI_DIR=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
MODEL_URL=http://127.0.0.1:8080/v1
MODEL_KEY=local
MODEL_NAME=local-big
MODEL_CONTEXT=32768
MODEL_SWITCHER=none
MODEL_UNIT=none
CTXKEEP_DIR=~/.local/src/ctxkeep

# LOKI_LAB_ENV points at another file (tests pin the defaults with a path that does not exist).
lab_env=${LOKI_LAB_ENV:-$LOKI_DIR/lab.env}
if [[ -f $lab_env ]]; then
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) || $line != *=* ]] && continue
    key=${line%%=*}
    value=${line#*=}
    key=${key#"${key%%[![:space:]]*}"} key=${key%"${key##*[![:space:]]}"}
    value=${value#"${value%%[![:space:]]*}"} value=${value%"${value##*[![:space:]]}"}
    case $key in
      MODEL_URL | MODEL_KEY | MODEL_NAME | MODEL_CONTEXT | MODEL_SWITCHER | MODEL_UNIT | CTXKEEP_DIR) printf -v "$key" '%s' "$value" ;;
      *) echo "lab.env: unknown key ignored: $key" >&2 ;;
    esac
  done <"$lab_env"
  unset line key value
fi
MODEL_SWITCHER=${MODEL_SWITCHER/#\~/$HOME}
CTXKEEP_DIR=${CTXKEEP_DIR/#\~/$HOME}

# The model switcher command, or nothing when it is off or not installed.
model_switcher() {
  [[ $MODEL_SWITCHER != none && -x $MODEL_SWITCHER ]] && echo "$MODEL_SWITCHER"
  return 0
}

# True when the switcher's model unit is set and running.
model_unit_active() {
  [[ $MODEL_UNIT != none ]] && systemctl --user is-active --quiet "$MODEL_UNIT"
}

# The ctxkeep checkout, or nothing when it is off, not present, or the model is not on this host
# (ctxkeep calls the model with no key). labenv.py ctxkeep_filter applies the same rule.
ctxkeep_dir() {
  [[ $CTXKEEP_DIR != none && -f $CTXKEEP_DIR/webui_filter.py && -n $(model_loopback_port) ]] && echo "$CTXKEEP_DIR"
  return 0
}

# The model server's port when it is on this host's loopback, so a container needs it forwarded.
model_loopback_port() {
  # Lowercased: hosts and schemes are case-insensitive, as labenv.py's urlsplit treats them.
  local url=${MODEL_URL,,}
  [[ $url =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:([0-9]+))?(/|$) ]] || return 0
  if [[ -n ${BASH_REMATCH[3]} ]]; then
    echo "${BASH_REMATCH[3]}"
  elif [[ $url == https:* ]]; then
    echo 443
  else
    echo 80
  fi
}

# The kali-mcp tool server is a user unit that ./onboard installs (units/kali-mcp.service.in).
# Shared by kali-vm and webui, so its start lives in one place. A failed unit is reset first,
# because systemd refuses to start it again otherwise.
start_tool_server() {
  systemctl --user is-active --quiet kali-mcp && return 0
  if ! systemctl --user cat kali-mcp.service >/dev/null 2>&1; then
    echo "kali-mcp unit is not installed: run $LOKI_DIR/onboard" >&2
    return 1
  fi
  systemctl --user reset-failed kali-mcp 2>/dev/null || true
  systemctl --user start kali-mcp
}
