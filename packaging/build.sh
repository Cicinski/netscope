#!/usr/bin/env bash
# Build the desktop app (one-folder) for the current OS: dist/netscope/netscope[.exe]
set -euo pipefail
cd "$(dirname "$0")"
python -m PyInstaller --noconfirm --clean --distpath ../dist --workpath ../build netscope.spec
