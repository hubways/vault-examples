# Shared utilities for identity-aware-remote initialization scripts.
# Intended to be sourced, not executed directly.

if [[ -n "${_IDENTITY_AWARE_COMMON_SH:-}" ]]; then
  return 0
fi
readonly _IDENTITY_AWARE_COMMON_SH=1

WAIT_TIMEOUT="${WAIT_TIMEOUT:-60}"
WAIT_INTERVAL="${WAIT_INTERVAL:-2}"
CURL_CONNECT_TIMEOUT="${CURL_CONNECT_TIMEOUT:-5}"
CURL_MAX_TIME="${CURL_MAX_TIME:-15}"
CURL_VERBOSE="${CURL_VERBOSE:-0}"

declare -a TEMP_FILES=()

log()  { printf '[INFO] %s\n' "$*"; }
ok()   { printf '[OK]   %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
err()  { printf '[ERR]  %s\n' "$*" >&2; }

cleanup() {
  if ((${#TEMP_FILES[@]} > 0)); then
    rm -f -- "${TEMP_FILES[@]}"
  fi
}
trap cleanup EXIT

make_temp_file() {
  local __out_var="$1" __tmp
  __tmp="$(mktemp)"
  TEMP_FILES+=("$__tmp")
  printf -v "$__out_var" '%s' "$__tmp"
}

require_cmds() {
  local cmd
  local -a missing=()
  for cmd in "$@"; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if ((${#missing[@]} > 0)); then
    err "Missing required command(s): ${missing[*]}"
    return 1
  fi
}

# Usage: http_request <METHOD> <URL> [curl_args...]
# Prints response body on 2xx (or status matching HTTP_OK_REGEX); logs summary to stderr on failure.
http_request() {
  local method="$1" url="$2"
  shift 2

  local body_file http_code rc=0
  local ok_regex='^2[0-9]{2}$'
  if [[ -n "${HTTP_OK_REGEX:-}" ]]; then
    ok_regex="$HTTP_OK_REGEX"
  fi
  make_temp_file body_file

  local -a curl_opts=(
    -sS
    --connect-timeout "$CURL_CONNECT_TIMEOUT"
    --max-time "$CURL_MAX_TIME"
    -X "$method"
    -o "$body_file"
    -w '%{http_code}'
  )
  if [[ "${CURL_VERBOSE:-0}" == "1" ]]; then
    curl_opts+=(-v)
  fi

  http_code="$(curl "${curl_opts[@]}" "$@" "$url")" || rc=$?
  if ((rc != 0)) || [[ ! "$http_code" =~ $ok_regex ]]; then
    local snippet=""
    if [[ -s "$body_file" ]]; then
      snippet=" | $(head -c 200 "$body_file" | tr '\r\n' ' ')"
    fi
    err "HTTP ${method} ${url} failed (curl=${rc}, status=${http_code:-none})${snippet}"
    rm -f -- "$body_file"
    return $((rc != 0 ? rc : 1))
  fi

  cat "$body_file"
  rm -f -- "$body_file"
}

# Usage: wait_for_service <name> <timeout_sec> <interval_sec> <cmd...>
wait_for_service() {
  local name="$1" timeout="$2" interval="$3"
  shift 3

  local elapsed=0
  log "Waiting for ${name}..."
  until "$@" >/dev/null 2>&1; do
    if ((elapsed >= timeout)); then
      err "${name} did not become ready within ${timeout}s"
      return 1
    fi
    sleep "$interval"
    elapsed=$((elapsed + interval))
  done
  ok "${name} is ready"
}
