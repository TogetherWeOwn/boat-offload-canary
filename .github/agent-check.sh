#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
case "${#}:${1:-}" in
  1:test) cargo test --locked --offline ;;
  *)
    echo "usage: agent-check.sh test" >&2
    exit 64
    ;;
esac
