#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export WPP_DESKTOP_DATA="${WPP_DESKTOP_DATA:-$PWD/.wpp-data}"
PYTHON_BIN="${PYTHON:-python3}"
exec "$PYTHON_BIN" -X utf8 -m wpp_desktop "$@"

