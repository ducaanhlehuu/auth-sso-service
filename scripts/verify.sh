#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"
require_maven

case "${1:-}" in
  -h|--help|help)
    cat <<'EOF'
Usage:
  ./scripts/verify.sh
EOF
    exit 0
    ;;
esac

mvn_local verify
