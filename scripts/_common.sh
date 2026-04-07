#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MVN_REPO_LOCAL="${MVN_REPO_LOCAL:-$ROOT_DIR/.m2/repository}"

mvn_local() {
  mvn "-Dmaven.repo.local=${MVN_REPO_LOCAL}" "$@"
}

require_maven() {
  command -v mvn >/dev/null 2>&1 || {
    echo "ERROR: mvn not found in PATH" >&2
    exit 127
  }
}
