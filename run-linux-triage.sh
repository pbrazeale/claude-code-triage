#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
OUT_DIR="${OUT_DIR:-$PWD/triage-output}"
STAMP="$(date +%Y%m%d-%H%M%S)"
HOST="$(hostname 2>/dev/null || echo unknown-host)"
mkdir -p "$OUT_DIR"

JSON_OUT="$OUT_DIR/${HOST}-claude-triage-${STAMP}.json"
TEXT_OUT="$OUT_DIR/${HOST}-claude-triage-${STAMP}.txt"

"$PYTHON_BIN" "$SCRIPT_DIR/claude_triage_hardened.py" --pretty-json "$@" > "$JSON_OUT"
"$PYTHON_BIN" "$SCRIPT_DIR/claude_triage_hardened.py" "$@" > "$TEXT_OUT"

echo "Wrote: $JSON_OUT"
echo "Wrote: $TEXT_OUT"
