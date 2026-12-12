#!/usr/bin/env bash
set -euo pipefail

if [[ "${DEBUG:-0}" == "1" ]]; then
  set -x
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/scripts/lib/common.sh"
# shellcheck source=scripts/lib/keycloak.sh
source "${SCRIPT_DIR}/scripts/lib/keycloak.sh"

# ==============================================================================
# Configuration (overridable via environment variables)
# ==============================================================================
KEYCLOAK_REALM_DISPLAY_NAME="${KEYCLOAK_REALM_DISPLAY_NAME:-MCP Demo Realm}"
KEYCLOAK_REDIRECT_URI="${KEYCLOAK_REDIRECT_URI:-http://localhost:8501/*}"
KEYCLOAK_TOKEN_LIFESPAN="${KEYCLOAK_TOKEN_LIFESPAN:-3600}"

# ==============================================================================
# Keycloak Provisioning Functions
# ==============================================================================
ensure_realm() {
  local token="$1" payload
  log "Ensuring realm '${KEYCLOAK_REALM}'..."
  payload="$(jq -n \
    --arg realm "$KEYCLOAK_REALM" \
    --arg display "$KEYCLOAK_REALM_DISPLAY_NAME" \
    '{ realm: $realm, enabled: true, displayName: $display }')"
  keycloak_post_idempotent "$token" "/admin/realms" "$payload"
  ok "Realm ready: ${KEYCLOAK_REALM}"
}

ensure_client() {
  local token="$1" payload clients_json client_uuid
  log "Ensuring client '${KEYCLOAK_CLIENT_ID}'..." >&2
  payload="$(jq -n \
    --arg cid "$KEYCLOAK_CLIENT_ID" \
    --arg secret "$KEYCLOAK_CLIENT_SECRET" \
    --arg redirect "$KEYCLOAK_REDIRECT_URI" \
    --arg lifespan "$KEYCLOAK_TOKEN_LIFESPAN" \
    '{
      clientId: $cid,
      enabled: true,
      publicClient: false,
      secret: $secret,
      redirectUris: [$redirect],
      webOrigins: ["*"],
      protocol: "openid-connect",
      attributes: { "access.token.lifespan": $lifespan }
    }')"
  keycloak_post_idempotent "$token" "/admin/realms/${KEYCLOAK_REALM}/clients" "$payload"

  clients_json="$(keycloak_api GET "$token" "/admin/realms/${KEYCLOAK_REALM}/clients?clientId=${KEYCLOAK_CLIENT_ID}")"
  client_uuid="$(jq -r '.[0].id // empty' <<<"$clients_json")"
  if [[ -z "$client_uuid" ]]; then
    err "Failed to retrieve UUID for client '${KEYCLOAK_CLIENT_ID}'"
    return 1
  fi
  printf '%s\n' "$client_uuid"
}

ensure_client_mappers() {
  local token="$1" client_uuid="$2" groups_mapper audience_mapper
  local path="/admin/realms/${KEYCLOAK_REALM}/clients/${client_uuid}/protocol-mappers/models"

  log "Ensuring protocol mappers on client '${KEYCLOAK_CLIENT_ID}'..."
  groups_mapper="$(jq -n '{
    name: "groups",
    protocol: "openid-connect",
    protocolMapper: "oidc-usermodel-realm-role-mapper",
    config: {
      "claim.name": "groups",
      "jsonType.label": "String",
      "user.attribute": "groups",
      "id.token.claim": "true",
      "access.token.claim": "true"
    }
  }')"
  keycloak_post_idempotent "$token" "$path" "$groups_mapper"

  audience_mapper="$(jq -n --arg aud "$KEYCLOAK_CLIENT_ID" '{
    name: "audience-mapper",
    protocol: "openid-connect",
    protocolMapper: "oidc-audience-mapper",
    config: {
      "included.client.audience": $aud,
      "id.token.claim": "true",
      "access.token.claim": "true"
    }
  }')"
  keycloak_post_idempotent "$token" "$path" "$audience_mapper"
  ok "Protocol mappers ready (groups, audience-mapper)"
}

ensure_user() {
  local token="$1" username="$2" password="$3" email="$4" first_name="$5" last_name="$6"
  local payload users_json user_id

  log "Ensuring user '${username}'..."
  payload="$(jq -n \
    --arg username "$username" \
    --arg email "$email" \
    --arg first "$first_name" \
    --arg last "$last_name" \
    --arg password "$password" \
    '{
      username: $username,
      email: $email,
      firstName: $first,
      lastName: $last,
      enabled: true,
      credentials: [{ type: "password", value: $password, temporary: false }]
    }')"
  keycloak_post_idempotent "$token" "/admin/realms/${KEYCLOAK_REALM}/users" "$payload"

  users_json="$(keycloak_api GET "$token" "/admin/realms/${KEYCLOAK_REALM}/users?username=${username}&exact=true")"
  user_id="$(jq -r '.[0].id // empty' <<<"$users_json")"
  if [[ -z "$user_id" ]]; then
    err "Failed to retrieve user ID for '${username}'"
    return 1
  fi
  ok "User ready: ${username} (ID: ${user_id})"
}

# ==============================================================================
# Main Entrypoint
# ==============================================================================
main() {
  log "Initializing Keycloak..."
  require_cmds curl jq

  wait_for_keycloak

  local token client_uuid
  token="$(get_keycloak_token)" || { err "Failed to obtain Keycloak admin token"; return 1; }

  ensure_realm "$token"
  client_uuid="$(ensure_client "$token")"
  ok "Client ready: ${KEYCLOAK_CLIENT_ID} (UUID: ${client_uuid})"
  ensure_client_mappers "$token" "$client_uuid"

  ensure_user "$token" "alice" "alice123" "alice@example.com" "Alice" "Smith"
  ensure_user "$token" "bob"   "bob123"   "bob@example.com"   "Bob"   "Jones"

  ok "Keycloak initialization completed!"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
