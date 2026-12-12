# Shared Keycloak helpers for identity-aware-remote initialization scripts.
# Intended to be sourced, not executed directly.

if [[ -n "${_IDENTITY_AWARE_KEYCLOAK_SH:-}" ]]; then
  return 0
fi
readonly _IDENTITY_AWARE_KEYCLOAK_SH=1

_KC_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${_KC_LIB_DIR}/common.sh"

KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"
KEYCLOAK_INTERNAL_URL="${KEYCLOAK_INTERNAL_URL:-http://keycloak:8080}"
KEYCLOAK_REALM="${KEYCLOAK_REALM:-mcp-demo}"
KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-admin}"
KEYCLOAK_ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-admin}"
KEYCLOAK_ADMIN_CLIENT_ID="${KEYCLOAK_ADMIN_CLIENT_ID:-admin-cli}"
KEYCLOAK_CLIENT_ID="${KEYCLOAK_CLIENT_ID:-mcp-client}"
KEYCLOAK_CLIENT_SECRET="${KEYCLOAK_CLIENT_SECRET:-mcp-client-secret}"
KEYCLOAK_TOKEN_RETRIES="${KEYCLOAK_TOKEN_RETRIES:-5}"
KEYCLOAK_TOKEN_RETRY_INTERVAL="${KEYCLOAK_TOKEN_RETRY_INTERVAL:-3}"

wait_for_keycloak() {
  wait_for_service "Keycloak" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" \
    http_request GET "${KEYCLOAK_URL}/realms/master"
}

wait_for_keycloak_realm() {
  wait_for_service "Keycloak realm '${KEYCLOAK_REALM}'" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" \
    http_request GET "${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/.well-known/openid-configuration" \
    || { err "Please make sure init-keycloak.sh has been run"; return 1; }
}

get_keycloak_token() {
  local attempt=0 resp token
  while ((attempt < KEYCLOAK_TOKEN_RETRIES)); do
    if resp="$(http_request POST "${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token" \
      -H "Content-Type: application/x-www-form-urlencoded" \
      --data-urlencode "username=${KEYCLOAK_ADMIN_USER}" \
      --data-urlencode "password=${KEYCLOAK_ADMIN_PASSWORD}" \
      --data-urlencode "grant_type=password" \
      --data-urlencode "client_id=${KEYCLOAK_ADMIN_CLIENT_ID}")"; then
      token="$(jq -r '.access_token // empty' <<<"$resp" 2>/dev/null || true)"
      if [[ -n "$token" ]]; then
        printf '%s\n' "$token"
        return 0
      fi
    fi

    attempt=$((attempt + 1))
    if ((attempt < KEYCLOAK_TOKEN_RETRIES)); then
      log "Retrying Keycloak token (${attempt}/${KEYCLOAK_TOKEN_RETRIES})..." >&2
      sleep "$KEYCLOAK_TOKEN_RETRY_INTERVAL"
    fi
  done
  return 1
}

# Usage: keycloak_api <METHOD> <TOKEN> <PATH> [curl_args...]
keycloak_api() {
  local method="$1" token="$2" path="$3"
  shift 3
  http_request "$method" "${KEYCLOAK_URL}${path}" \
    -H "Authorization: Bearer ${token}" \
    "$@"
}

# Idempotent JSON POST to Keycloak Admin API (accepts 2xx and 409 Conflict).
keycloak_post_idempotent() {
  local token="$1" path="$2" payload="$3"
  HTTP_OK_REGEX='^(2[0-9]{2}|409)$' keycloak_api POST "$token" "$path" \
    -H "Content-Type: application/json" \
    -d "$payload" >/dev/null
}

# Fetches Keycloak realm users and writes "user_id|username" lines to <out_file>.
fetch_keycloak_users() {
  local kc_token="$1" out_file="$2" users_json count
  log "Fetching users from Keycloak realm '${KEYCLOAK_REALM}'..."
  users_json="$(keycloak_api GET "$kc_token" "/admin/realms/${KEYCLOAK_REALM}/users")"

  if ! jq -e 'type == "array"' <<<"$users_json" >/dev/null 2>&1; then
    err "Invalid JSON array from Keycloak users API: ${users_json:0:200}"
    return 1
  fi

  jq -r '.[] | select((.id // "") != "" and (.username // "") != "") | "\(.id)|\(.username)"' \
    <<<"$users_json" >"$out_file"

  count="$(wc -l <"$out_file" | tr -d '[:space:]')"
  if [[ "$count" == "0" ]]; then
    err "No users found in realm '${KEYCLOAK_REALM}'. Ensure init-keycloak.sh has been run."
    return 1
  fi
  ok "Fetched ${count} Keycloak user(s)"
}
