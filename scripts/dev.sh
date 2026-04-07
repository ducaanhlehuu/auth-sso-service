#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"
require_maven

MODULE="${1:-auth-server}"

case "$MODULE" in
  auth-server|auth-sdk-starter|auth-common) ;;
  -h|--help|help)
    cat <<'EOF'
Usage:
  ./scripts/dev.sh [module]

Modules:
  auth-server        Run Spring Boot (default)
  auth-common        Build-only module (no run)
  auth-sdk-starter   Build-only module (no run)
EOF
    exit 0
    ;;
  *)
    echo "ERROR: Unknown module '$MODULE' (try: auth-server)" >&2
    exit 2
    ;;
esac

if [[ "$MODULE" != "auth-server" ]]; then
  echo "NOTE: '$MODULE' has no dev server. Use ./scripts/build.sh instead." >&2
  exit 2
fi

mvn_local -pl auth-server spring-boot:run
