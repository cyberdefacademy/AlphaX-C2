#!/usr/bin/env bash
# AlphaX C2 — Linux quick-deploy bootstrap.
#
# Provisions a venv next to the python implant, installs the two runtime
# deps (aiohttp, cryptography), and launches the beacon in the background.
#
# Usage:
#   ./implant.sh [path-to-implant-config.json]
# Env: ALPHAX_DIR  target directory (default: the implants/py folder)
#      PYTHON      python3 binary
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CFG="${1:-$ROOT/config/implant.json}"
TARGET_DIR="${ALPHAX_DIR:-$ROOT/implants/py}"
PY="${PYTHON:-python3}"

if [ ! -f "$CFG" ]; then
  echo "[!] config not found: $CFG" >&2
  exit 1
fi

echo "[*] AlphaX quick-deploy"
echo "    config : $CFG"
echo "    dir    : $TARGET_DIR"

if [ ! -d "$TARGET_DIR/venv" ]; then
  "$PY" -m venv "$TARGET_DIR/venv"
fi
"$TARGET_DIR/venv/bin/pip" install -q --disable-pip-version-check aiohttp cryptography

mkdir -p "$ROOT/logs"
nohup "$TARGET_DIR/venv/bin/python" "$TARGET_DIR/python_implant.py" \
      --config "$CFG" >> "$ROOT/logs/implant.log" 2>&1 &
echo "[+] implant launched (pid $!) — logs: $ROOT/logs/implant.log"
