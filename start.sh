#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

export USER_HOST="${USER_HOST:-127.0.0.1}"
export USER_PORT="${USER_PORT:-3000}"
export ADMIN_HOST="${ADMIN_HOST:-127.0.0.1}"
export ADMIN_PORT="${ADMIN_PORT:-3001}"

exec python3 "$SCRIPT_DIR/server.py"
