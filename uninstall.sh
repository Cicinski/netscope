#!/usr/bin/env bash
# Remove netscope installed by install.sh.
#
#   ./uninstall.sh            remove the app, commands, menu entry and 'netscope' group; keep your data
#   ./uninstall.sh --purge    also remove history, settings, GeoIP files, build output, Docker image
#   ./uninstall.sh --dry-run  show what would be removed
#
# Options: --purge, --dry-run, -y/--yes, --prefix DIR (if you installed with a custom --prefix).
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
[[ -f install.sh ]] || { echo "uninstall.sh needs install.sh next to it." >&2; exit 1; }
exec bash ./install.sh --uninstall "$@"
