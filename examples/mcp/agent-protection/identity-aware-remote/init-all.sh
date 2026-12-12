#!/usr/bin/env bash
set -euo pipefail

if [[ "${DEBUG:-0}" == "1" ]]; then
  set -x
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/scripts/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: ./init-all.sh [--up]

Initializes Keycloak and Vault in order.
  --up        Run 'docker compose up -d' before initialization.
  -h, --help  Show this help message.
EOF
}

main() {
  local start_stack=0
  while (($# > 0)); do
    case "$1" in
      --up) start_stack=1 ;;
      -h|--help) usage; return 0 ;;
      *) err "Unknown option: $1"; usage >&2; return 1 ;;
    esac
    shift
  done

  if ((start_stack == 1)); then
    require_cmds docker
    log "Starting Docker Compose stack..."
    (cd "$SCRIPT_DIR" && docker compose up -d)
  fi

  log "Step 1/2: Initializing Keycloak..."
  "${SCRIPT_DIR}/init-keycloak.sh"

  log "Step 2/2: Initializing Vault..."
  "${SCRIPT_DIR}/init-vault.sh"

  ok "All services initialized successfully!"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
