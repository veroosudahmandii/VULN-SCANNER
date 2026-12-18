#!/usr/bin/env bash
set -e
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] Python 3 belum terpasang. Install: sudo apt install python3"
  exit 1
fi

if [ ! -f "main.py" ]; then
  echo "[!] main.py tidak ditemukan."
  exit 1
fi

python3 main.py
