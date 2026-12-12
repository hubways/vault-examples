#!/usr/bin/env bash
set -euo pipefail

if [[ "${DEBUG:-0}" == "1" ]]; then
  set -x
fi

# ==============================================================================
# Configuration (overridable via environment variables)
# ==============================================================================
VAULT_CONTAINER="${VAULT_CONTAINER:-vault}"
VAULT_TOKEN="${VAULT_TOKEN:-root-token}"
VAULT_POLICY_NAME="${VAULT_POLICY_NAME:-user-secrets}"
VAULT_KV_PATH="${VAULT_KV_PATH:-secret}"

KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"
KEYCLOAK_INTERNAL_URL="${KEYCLOAK_INTERNAL_URL:-http://keycloak:8080}"
KEYCLOAK_REALM="${KEYCLOAK_REALM:-mcp-demo}"
KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-admin}"
KEYCLOAK_ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-admin}"
KEYCLOAK_ADMIN_CLIENT_ID="${KEYCLOAK_ADMIN_CLIENT_ID:-admin-cli}"
KEYCLOAK_TOKEN_RETRIES="${KEYCLOAK_TOKEN_RETRIES:-5}"
KEYCLOAK_TOKEN_RETRY_INTERVAL="${KEYCLOAK_TOKEN_RETRY_INTERVAL:-3}"

PG_CONTAINER="${PG_CONTAINER:-postgresql}"
PG_SUPERUSER="${PG_SUPERUSER:-postgres}"
PG_HOST="${PG_HOST:-postgresql}"
PG_PORT="${PG_PORT:-5432}"
PG_DB="${PG_DB:-mcp_demo}"
PG_VAULT_USER="${PG_VAULT_USER:-vault_admin}"
PG_VAULT_PASSWORD="${PG_VAULT_PASSWORD:-vault-admin-password-12345}"

WAIT_TIMEOUT="${WAIT_TIMEOUT:-60}"
WAIT_INTERVAL="${WAIT_INTERVAL:-2}"
CURL_CONNECT_TIMEOUT="${CURL_CONNECT_TIMEOUT:-5}"
CURL_MAX_TIME="${CURL_MAX_TIME:-15}"
CURL_VERBOSE="${CURL_VERBOSE:-0}"

declare -a TEMP_FILES=()

# ==============================================================================
# Core Utilities
# ==============================================================================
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

vault_cmd() {
  docker exec -i -e VAULT_TOKEN="$VAULT_TOKEN" "$VAULT_CONTAINER" vault "$@"
}

# Usage: http_request <METHOD> <URL> [curl_args...]
http_request() {
  local method="$1" url="$2"
  shift 2

  local body_file http_code rc=0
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
  if ((rc != 0)) || [[ ! "$http_code" =~ ^2[0-9]{2}$ ]]; then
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

# ==============================================================================
# Vault Auth, Engines & Policy
# ==============================================================================
configure_jwt_auth() {
  log "Configuring JWT auth method..."
  vault_cmd auth enable jwt >/dev/null 2>&1 || true
  vault_cmd delete auth/jwt/config >/dev/null 2>&1 || true
  vault_cmd write auth/jwt/config \
    jwks_url="${KEYCLOAK_INTERNAL_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/certs" \
    bound_issuer="${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}" >/dev/null
  ok "JWT auth configured"
}

enable_secrets_engines() {
  log "Enabling KV v2 and Database secrets engines..."
  vault_cmd secrets enable -version=2 -path="$VAULT_KV_PATH" kv >/dev/null 2>&1 || true
  vault_cmd secrets enable database >/dev/null 2>&1 || true
  ok "Secrets engines enabled"
}

write_user_secrets_policy() {
  log "Writing policy '${VAULT_POLICY_NAME}'..."
  vault_cmd policy write "$VAULT_POLICY_NAME" - <<'EOF'
path "secret/data/users/{{identity.entity.name}}/*" {
  capabilities = ["read", "list"]
}

path "secret/metadata/users/{{identity.entity.name}}/*" {
  capabilities = ["list"]
}

path "identity/entity/name/{{identity.entity.name}}" {
  capabilities = ["read"]
}

path "database/creds/{{identity.entity.name}}" {
  capabilities = ["read"]
}

path "database/roles/{{identity.entity.name}}" {
  capabilities = ["read"]
}
EOF
  ok "Policy '${VAULT_POLICY_NAME}' written"
}

create_jwt_role() {
  log "Creating JWT role 'user'..."
  vault_cmd write auth/jwt/role/user \
    role_type="jwt" \
    bound_audiences="mcp-client,account" \
    user_claim="sub" \
    groups_claim="groups" \
    policies="$VAULT_POLICY_NAME" \
    ttl="1h" \
    max_ttl="24h" >/dev/null
  ok "JWT role 'user' configured"
}

# ==============================================================================
# Vault Identity (Entity & Alias)
# ==============================================================================
# Deletes an entity and its directly attached aliases (.data.aliases[]?.id).
delete_entity_and_aliases() {
  local name="$1" entity_json alias_id
  entity_json="$(vault_cmd read -format=json "identity/entity/name/${name}" 2>/dev/null || true)"
  [[ -n "$(jq -r '.data.id // empty' <<<"$entity_json" 2>/dev/null || true)" ]] || return 1

  while IFS= read -r -u 3 alias_id; do
    [[ -n "$alias_id" ]] || continue
    vault_cmd delete "identity/entity-alias/id/${alias_id}" >/dev/null 2>&1 || true
  done 3< <(jq -r '.data.aliases[]?.id // empty' <<<"$entity_json" 2>/dev/null || true)

  vault_cmd delete "identity/entity/name/${name}" >/dev/null 2>&1 || true
}

# Finds alias IDs matching alias_name (and optional canonical_id) in one Vault list call.
find_alias_ids_by_name() {
  local alias_name="$1" canonical_id="${2:-}" list_json
  list_json="$(vault_cmd list -detailed -format=json identity/entity-alias/id 2>/dev/null || true)"
  [[ -n "$list_json" ]] || return 0

  jq -r --arg name "$alias_name" --arg cid "$canonical_id" '
    (.data.key_info // .key_info // {})
    | to_entries[]
    | select(.value.name == $name and ($cid == "" or .value.canonical_id == $cid))
    | .key
  ' <<<"$list_json" 2>/dev/null || true
}

delete_aliases_by_name() {
  local alias_id
  while IFS= read -r -u 3 alias_id; do
    [[ -n "$alias_id" ]] || continue
    vault_cmd delete "identity/entity-alias/id/${alias_id}" >/dev/null 2>&1 || true
  done 3< <(find_alias_ids_by_name "$1")
}

cleanup_autogenerated_entities() {
  log "Cleaning up auto-generated entities (entity_*)..."
  local entities_json name
  entities_json="$(vault_cmd list -format=json identity/entity/name 2>/dev/null || true)"
  [[ -n "$entities_json" ]] || return 0

  while IFS= read -r -u 3 name; do
    [[ -n "$name" ]] || continue
    log "  Removing auto-generated entity: ${name}"
    delete_entity_and_aliases "$name" || true
  done 3< <(jq -r '(.data.keys // .) | .[]? | select(startswith("entity_"))' <<<"$entities_json" 2>/dev/null || true)
}

provision_user_entity() {
  local user_id="$1" username="$2" jwt_accessor="$3"
  local resp entity_id alias_id

  log "Provisioning entity for '${username}' (sub=${user_id})..."
  delete_entity_and_aliases "$username" || true
  delete_aliases_by_name "$user_id"

  resp="$(vault_cmd write -format=json identity/entity \
    name="$username" \
    policies="$VAULT_POLICY_NAME" \
    metadata="user_id=${user_id}" \
    metadata="source=keycloak")"
  entity_id="$(jq -r '.data.id // empty' <<<"$resp")"
  if [[ -z "$entity_id" ]]; then
    err "Failed to create entity for '${username}'"
    return 1
  fi

  resp="$(vault_cmd write -format=json identity/entity-alias \
    name="$user_id" \
    canonical_id="$entity_id" \
    mount_accessor="$jwt_accessor")"
  alias_id="$(jq -r '.data.id // empty' <<<"$resp")"
  if [[ -z "$alias_id" ]]; then
    err "Failed to create alias for '${username}'"
    return 1
  fi

  ok "Provisioned '${username}' (entity=${entity_id}, alias=${alias_id})"
}

verify_user_entity() {
  local user_id="$1" username="$2"
  local entity_json entity_id alias_id

  entity_json="$(vault_cmd read -format=json "identity/entity/name/${username}" 2>/dev/null || true)"
  entity_id="$(jq -r '.data.id // empty' <<<"$entity_json" 2>/dev/null || true)"
  if [[ -z "$entity_id" ]]; then
    err "Verify '${username}': entity not found"
    return 1
  fi

  if ! jq -e --arg p "$VAULT_POLICY_NAME" '(.data.policies // []) | index($p) != null' \
    <<<"$entity_json" >/dev/null 2>&1; then
    err "Verify '${username}': missing policy '${VAULT_POLICY_NAME}'"
    return 1
  fi

  alias_id="$(jq -r --arg name "$user_id" --arg eid "$entity_id" \
    '[.data.aliases[]? | select(.name == $name and .canonical_id == $eid) | .id] | first // empty' \
    <<<"$entity_json" 2>/dev/null || true)"
  if [[ -z "$alias_id" ]]; then
    err "Verify '${username}': alias '${user_id}' not linked to entity '${entity_id}'"
    return 1
  fi

  ok "Verified '${username}' (entity=${entity_id}, policy=${VAULT_POLICY_NAME}, alias=${alias_id})"
}

# ==============================================================================
# Keycloak Integration
# ==============================================================================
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

fetch_keycloak_users() {
  local kc_token="$1" out_file="$2" users_json count
  log "Fetching users from Keycloak realm '${KEYCLOAK_REALM}'..."
  users_json="$(http_request GET "${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/users" \
    -H "Authorization: Bearer ${kc_token}")"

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

# ==============================================================================
# KV v2 Secrets & PostgreSQL Dynamic Credentials
# ==============================================================================
put_kv_secret() {
  local path="$1"
  shift
  vault_cmd kv put "$path" "$@" >/dev/null
  ok "KV secret written: ${path}"
}

seed_kv_secrets() {
  log "Seeding KV v2 secrets (bob intentionally has no Jira secret)..."
  put_kv_secret "${VAULT_KV_PATH}/users/alice/jira" \
    username="alice-jira" password="alice-jira-password" api_token="alice-jira-token-12345"
  put_kv_secret "${VAULT_KV_PATH}/users/alice/github" \
    username="alice-github" token="alice-github-token-12345"
  put_kv_secret "${VAULT_KV_PATH}/users/bob/github" \
    username="bob-github" token="bob-github-token-67890"
}

create_pg_role() {
  local role_name="$1" creation_sql revocation_sql
  creation_sql="$(tr '\n' ' ' <<'SQL'
CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';
GRANT USAGE ON SCHEMA public TO "{{name}}";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{{name}}";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{{name}}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "{{name}}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO "{{name}}";
SQL
  )"
  revocation_sql="$(tr '\n' ' ' <<'SQL'
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM "{{name}}";
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM "{{name}}";
REVOKE USAGE ON SCHEMA public FROM "{{name}}";
DROP ROLE IF EXISTS "{{name}}";
SQL
  )"

  vault_cmd write "database/roles/${role_name}" \
    db_name="postgresql" \
    creation_statements="$creation_sql" \
    revocation_statements="$revocation_sql" \
    default_ttl="1h" \
    max_ttl="24h" >/dev/null

  vault_cmd read -format=json "database/roles/${role_name}" \
    | jq -e '.data.db_name == "postgresql"' >/dev/null
  ok "PostgreSQL dynamic role verified: ${role_name}"
}

configure_postgres_database() {
  wait_for_service "PostgreSQL" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" \
    docker exec "$PG_CONTAINER" pg_isready -U "$PG_SUPERUSER"

  log "Configuring PostgreSQL database secrets engine..."
  vault_cmd write database/config/postgresql \
    plugin_name="postgresql-database-plugin" \
    allowed_roles="*" \
    connection_url="postgresql://{{username}}:{{password}}@${PG_HOST}:${PG_PORT}/${PG_DB}?sslmode=disable" \
    username="$PG_VAULT_USER" \
    password="$PG_VAULT_PASSWORD" \
    verify_connection="false" >/dev/null
  ok "PostgreSQL plugin configured"

  create_pg_role "alice"
  create_pg_role "bob"
  vault_cmd list database/roles
}

# ==============================================================================
# Final Consistency Verification & Entrypoint
# ==============================================================================
verify_all_entities() {
  local users_file="${1:-}" kc_token="${2:-}"
  log "Verifying final Entity, Policy, and Alias consistency..."

  if [[ -z "$users_file" || ! -s "$users_file" ]]; then
    if [[ -z "$kc_token" ]]; then
      kc_token="$(get_keycloak_token || true)"
    fi
    if [[ -z "$kc_token" ]]; then
      warn "Skipping entity verification (could not obtain Keycloak token)"
      return 0
    fi
    make_temp_file users_file
    fetch_keycloak_users "$kc_token" "$users_file"
  fi

  local user_id username failed=0
  while IFS='|' read -r -u 3 user_id username; do
    [[ -n "$user_id" && -n "$username" ]] || continue
    verify_user_entity "$user_id" "$username" || failed=1
  done 3<"$users_file"

  return "$failed"
}

main() {
  log "Initializing Vault..."
  require_cmds docker curl jq

  wait_for_service "Vault" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" vault_cmd status
  wait_for_service "Keycloak" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" \
    http_request GET "${KEYCLOAK_URL}/realms/master"
  wait_for_service "Keycloak realm '${KEYCLOAK_REALM}'" "$WAIT_TIMEOUT" "$WAIT_INTERVAL" \
    http_request GET "${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/.well-known/openid-configuration" \
    || { err "Please make sure init-keycloak.sh has been run"; return 1; }

  configure_jwt_auth
  enable_secrets_engines
  write_user_secrets_policy

  local jwt_accessor kc_token="" users_file=""
  jwt_accessor="$(vault_cmd read -field=accessor sys/auth/jwt)"
  [[ -n "$jwt_accessor" ]] || { err "Could not read JWT mount accessor"; return 1; }
  log "JWT mount accessor: ${jwt_accessor}"

  cleanup_autogenerated_entities

  if kc_token="$(get_keycloak_token)"; then
    make_temp_file users_file
    fetch_keycloak_users "$kc_token" "$users_file"

    local user_id username
    while IFS='|' read -r -u 3 user_id username; do
      [[ -n "$user_id" && -n "$username" ]] || continue
      provision_user_entity "$user_id" "$username" "$jwt_accessor"
    done 3<"$users_file"
  else
    warn "Could not obtain Keycloak token after ${KEYCLOAK_TOKEN_RETRIES} attempts; skipping entity pre-creation"
  fi

  create_jwt_role
  seed_kv_secrets
  configure_postgres_database
  verify_all_entities "$users_file" "$kc_token"

  ok "Vault initialization completed!"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
