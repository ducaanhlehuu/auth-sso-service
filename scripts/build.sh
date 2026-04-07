#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"
require_maven

SKIP_TESTS="${SKIP_TESTS:-true}"

case "${1:-}" in
  -h|--help|help)
    cat <<'EOF'
Usage:
  ./scripts/build.sh

Env:
  SKIP_TESTS=true|false   (default: true)
  MVN_REPO_LOCAL=...      (default: ./.m2/repository)
EOF
    exit 0
    ;;
esac

if [[ "$SKIP_TESTS" == "true" ]]; then
  mvn_local install -DskipTests
else
  mvn_local install
fi
