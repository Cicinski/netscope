#!/usr/bin/env bash
# netscope installer for Linux.
#
#   ./install.sh              build (if needed) and install to /opt/netscope, with capture rights
#   ./install.sh --clean      clean install: wipe the previous install and build, rebuild from scratch
#   ./install.sh --dry-run    show what would be done, change nothing
#   (run it as yourself; started with sudo it continues as you and uses sudo only where needed)
#   ./install.sh --uninstall  remove netscope (or ./uninstall.sh; add --purge to remove your data too)
#
# What it does:
#   1. installs libpcap with your package manager if it is missing
#   2. builds the desktop app (in Docker if available, else with a local Python 3.10-3.13)
#   3. copies it to /opt/netscope, owned by root
#   4. creates a 'netscope' group, adds you to it, and lets only that group run the app
#   5. gives the app packet-capture capabilities, so it runs without sudo
#   6. adds a menu entry and the 'netscope-gui' and 'netscope' commands (work right away, no re-login)
#
# Why the group: an executable with capabilities is privileged, and Qt reads environment variables
# (plugin paths) at start-up. Restricting it to a group you choose (as Wireshark does with dumpcap)
# means other local accounts cannot borrow those privileges.
set -euo pipefail
# ldconfig, setcap and getcap live in /sbin or /usr/sbin on Debian/Ubuntu, which is not on an
# ordinary user's PATH there
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

PREFIX=/opt/netscope
GROUP=netscope
BIN_LINK=/usr/local/bin/netscope-gui
CLI_LINK=/usr/local/bin/netscope
DESKTOP_FILE=/usr/share/applications/netscope.desktop
DESKTOP_CLI_FILE=/usr/share/applications/netscope-terminal.desktop
CAPS="cap_net_raw,cap_net_admin"
EXTRA_CAPS="cap_sys_ptrace,cap_dac_read_search"

DRY_RUN=0
UNINSTALL=0
ALL_PROCESSES=0
REBUILD=0
ASSUME_YES=0
PURGE=0
CLEAN=0

usage() {
  cat <<EOF
Usage: ./install.sh [options]

  --all-processes   also show which process owns *other users'* sockets (system services,
                    containers). Adds $EXTRA_CAPS, which lets netscope read any
                    process's details: only use this on a machine where you are the only user.
  --rebuild         rebuild even if dist/netscope is up to date
  --clean           clean install: remove the previous install and build, rebuild from scratch
                    (no Docker cache), install again. Keeps your history unless --purge.
  --prefix DIR      install location (default $PREFIX)
  -y, --yes         don't ask for confirmation
  --dry-run         print the commands instead of running them
  --uninstall       remove netscope (keeps your history and settings)
  --purge           with --uninstall or --clean: also remove your history, settings, GeoIP files
  -h, --help        this help
EOF
}

ORIG_ARGS=("$@")  # kept for re-running as the invoking user (see below)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all-processes) ALL_PROCESSES=1 ;;
    --rebuild) REBUILD=1 ;;
    --prefix) PREFIX="${2:?--prefix needs a directory}"; shift ;;
    -y|--yes) ASSUME_YES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    --clean) CLEAN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

cd "$(dirname "$(readlink -f "$0")")"
REPO_DIR=$(pwd)
BUILD_DIR="$REPO_DIR/dist/netscope"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mx %s\033[0m\n' "$*" >&2; exit 1; }

run() {  # run a command (as the current user)
  if [[ $DRY_RUN == 1 ]]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi
}
as_root() {  # run a command as root
  if [[ $DRY_RUN == 1 ]]; then printf '  [dry-run] sudo %s\n' "$*"; return; fi
  if [[ $EUID == 0 ]]; then "$@"; else sudo "$@"; fi
}
confirm() {
  [[ $ASSUME_YES == 1 || $DRY_RUN == 1 ]] && return 0
  read -r -p "$1 [Y/n] " answer
  [[ -z "$answer" || "$answer" =~ ^[Yy] ]]
}

[[ "$(uname -s)" == Linux ]] || die "This installer is for Linux. On Windows, install Npcap and run netscope.exe."
if [[ $EUID == 0 ]]; then
  if [[ -z "${SUDO_USER:-}" || "$SUDO_USER" == root ]]; then
    die "Run this as your normal user (it uses sudo where needed), not as root."
  fi
  # Started with 'sudo ./install.sh': continue as the user who ran sudo, so the build output in this
  # repository stays theirs and the capture check runs as them. Only the steps that need root use
  # sudo (the password just typed is normally still cached).
  info "Started with sudo: continuing as $SUDO_USER, using sudo only where root is needed."
  exec sudo -u "$SUDO_USER" -H -- bash "$REPO_DIR/install.sh" "${ORIG_ARGS[@]}"
fi
TARGET_USER=$(id -un)  # the user who gets added to the netscope group

# ---------------------------------------------------------------------------------------------
USER_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
DATA_DIRS=("$USER_HOME/.local/share/netscope" "$USER_HOME/.config/netscope")
[[ $CLEAN == 1 && $UNINSTALL == 1 ]] && die "--clean and --uninstall cannot be combined."

ours() { [[ -e "$1" ]] && grep 'written by install.sh' "$1" >/dev/null; }
running_pids() { pgrep -f -- "^$PREFIX/netscope( |$)" || true; }
stop_running() {  # a deleted executable keeps running from memory: stop it so nothing old is left
  local pids
  pids=$(running_pids)
  [[ -n "$pids" ]] || return 0
  info "Stopping the running netscope (PID $(echo $pids))."
  as_root kill $pids 2>/dev/null || true
  [[ $DRY_RUN == 1 ]] && return 0
  for _ in 1 2 3 4 5 6 7 8 9 10; do [[ -z "$(running_pids)" ]] && return 0; sleep 0.3; done
  as_root kill -9 $(running_pids) 2>/dev/null || true
}
remove_installed() {  # remove_installed KEEP_GROUP
  stop_running
  # only delete the install directory if it really is a netscope install (guards a bad --prefix)
  if [[ -f "$PREFIX/netscope" && -d "$PREFIX/_internal" ]]; then
    as_root rm -rf -- "$PREFIX"
  elif [[ -e "$PREFIX" ]]; then
    warn "$PREFIX does not look like a netscope install; not removing it."
  fi
  for f in "$BIN_LINK" "$CLI_LINK"; do
    if ours "$f"; then as_root rm -f -- "$f"; elif [[ -e "$f" ]]; then warn "$f was not written by this installer; kept."; fi
  done
  if [[ -e "$DESKTOP_FILE" || -e "$DESKTOP_CLI_FILE" ]]; then
    as_root rm -f -- "$DESKTOP_FILE" "$DESKTOP_CLI_FILE"
    command -v update-desktop-database >/dev/null && as_root update-desktop-database -q "$(dirname "$DESKTOP_FILE")" || true
  fi
  if [[ $1 == 0 ]] && getent group "$GROUP" >/dev/null; then
    as_root groupdel "$GROUP" || warn "Could not remove group '$GROUP'; remove it with: sudo groupdel $GROUP"
  fi
}
remove_build_files() {
  run rm -rf -- "$REPO_DIR/dist/netscope" "$REPO_DIR/build"
  if command -v docker >/dev/null && docker image inspect netscope-build >/dev/null 2>&1; then
    run docker image rm netscope-build
  fi
}
remove_user_data() { run rm -rf -- "${DATA_DIRS[@]}"; }

if [[ $UNINSTALL == 0 ]]; then  # never install over, or wipe, a directory that is not ours
  if [[ -e "$PREFIX" && ! ( -f "$PREFIX/netscope" && -d "$PREFIX/_internal" ) ]] \
       && [[ -n "$(ls -A "$PREFIX" 2>/dev/null)" ]]; then
    die "$PREFIX exists, is not empty and is not a netscope install. Choose another --prefix."
  fi
fi

# ---------------------------------------------------------------------------------------------
if [[ $UNINSTALL == 1 ]]; then
  bold "Uninstalling netscope"
  info "Removes: $PREFIX, the netscope and netscope-gui commands, the menu entries, the '$GROUP' group."
  if [[ $PURGE == 1 ]]; then
    info "--purge also removes: ${DATA_DIRS[*]} (history, alert memory, settings, GeoIP files),"
    info "                      dist/netscope, build/ and the 'netscope-build' Docker image."
  else
    info "Kept: your history and settings (${DATA_DIRS[*]}). Add --purge to remove them too."
  fi
  [[ -n "$(running_pids)" ]] && info "netscope is running; it will be closed."
  confirm "Continue?" || exit 0
  remove_installed 0
  if [[ $PURGE == 1 ]]; then remove_build_files; remove_user_data; fi
  info "netscope is uninstalled."
  [[ $PURGE == 1 ]] || info "Your history and settings are still in ${DATA_DIRS[*]}."
  exit 0
fi

if [[ $CLEAN == 1 ]]; then
  bold "0/6 Clean install: removing the previous install and build"
  info "Removes: $PREFIX, the commands, the menu entry, dist/netscope, build/, the 'netscope-build' Docker image."
  info "Then rebuilds from scratch (no cached layers or packages). The '$GROUP' group and its members are kept."
  [[ -n "$(running_pids)" ]] && info "netscope is running; it will be closed."
  if [[ $PURGE == 1 ]]; then
    info "--purge also removes: ${DATA_DIRS[*]} (history, alert memory, settings, GeoIP files)."
  else
    info "Kept: your history and settings (${DATA_DIRS[*]}). Add --purge to start with none."
  fi
  confirm "Continue (needs sudo)?" || exit 0
  remove_installed 1
  remove_build_files
  [[ $PURGE == 1 ]] && remove_user_data
  REBUILD=1
  ASSUME_YES=1  # already confirmed
fi

# ---------------------------------------------------------------------------------------------
bold "1/6 Packet capture library (libpcap)"
have_libpcap() { ldconfig -p 2>/dev/null | grep 'libpcap\.so' >/dev/null; }  # not grep -q: SIGPIPE + pipefail
if have_libpcap; then
  info "libpcap found."
else
  if   command -v pacman  >/dev/null; then cmd=(pacman -S --needed --noconfirm libpcap)
  elif command -v apt-get >/dev/null; then cmd=(apt-get install -y libpcap0.8)
  elif command -v dnf     >/dev/null; then cmd=(dnf install -y libpcap)
  elif command -v zypper  >/dev/null; then cmd=(zypper --non-interactive install libpcap1)
  else die "libpcap is missing and no known package manager was found. Install libpcap, then re-run."
  fi
  confirm "libpcap is missing. Install it with '${cmd[*]}'?" || die "libpcap is required."
  as_root "${cmd[@]}"
fi
command -v setcap >/dev/null || die "'setcap' is missing (package libcap / libcap2-bin). Install it, then re-run."

# ---------------------------------------------------------------------------------------------
bold "2/6 Building the desktop app"
# An earlier 'sudo ./install.sh' (before it switched back to the user) left root-owned build output.
for d in "$REPO_DIR/dist" "$REPO_DIR/build"; do
  if [[ -e "$d" ]] && [[ -n "$(find "$d" ! -user "$(id -u)" -print -quit 2>/dev/null)" ]]; then
    info "${d#"$REPO_DIR"/}/ has files owned by another user (from an earlier sudo run); taking them back."
    as_root chown -R "$(id -u):$(id -g)" -- "$d"
  fi
done
build_with_docker() {
  info "Building in Docker (Debian bookworm, pinned versions; takes a few minutes the first time)…"
  local nocache=(); [[ $CLEAN == 1 ]] && nocache=(--no-cache)
  run docker build "${nocache[@]}" -f packaging/Dockerfile.linux -t netscope-build .
  if [[ $DRY_RUN == 1 ]]; then return; fi
  local cid
  cid=$(docker create netscope-build)
  rm -rf "$BUILD_DIR"
  mkdir -p "$REPO_DIR/dist"
  docker cp "$cid:/src/dist/netscope" "$BUILD_DIR"
  docker rm "$cid" >/dev/null
}
build_with_python() {
  local py=""
  for v in 3.12 3.13 3.11 3.10; do
    if command -v "python$v" >/dev/null; then py="python$v"; break; fi
  done
  [[ -n "$py" ]] || die "Building needs Docker, or Python 3.10-3.13 (the pinned PySide6 has no wheels for newer Python). Install one of them, then re-run."
  info "Building with $py…"
  run "$py" -m venv "$REPO_DIR/build/venv"
  run "$REPO_DIR/build/venv/bin/pip" install -q --no-cache-dir ".[gui,geoip]" -r packaging/requirements-build.txt
  run env PATH="$REPO_DIR/build/venv/bin:$PATH" bash packaging/build.sh
}
if [[ -x "$BUILD_DIR/netscope" && $REBUILD == 0 ]] \
   && [[ -z "$(find src packaging pyproject.toml -newer "$BUILD_DIR/netscope" -print -quit)" ]]; then
  info "Using the existing build in dist/netscope (pass --rebuild to build again)."
elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  build_with_docker
else
  build_with_python
fi
if [[ $DRY_RUN == 0 ]]; then
  [[ -x "$BUILD_DIR/netscope" ]] || die "Build failed: $BUILD_DIR/netscope not found."
  info "Smoke test…"
  QT_QPA_PLATFORM=offscreen NETSCOPE_DATA_DIR="$(mktemp -d)" "$BUILD_DIR/netscope" --smoke-test >/dev/null 2>&1 \
    || die "The built app failed its smoke test. Try: ./install.sh --rebuild"
fi

# ---------------------------------------------------------------------------------------------
bold "3/6 Installing to $PREFIX"
WAS_RUNNING=0
[[ -n "$(running_pids)" ]] && WAS_RUNNING=1
caps="$CAPS"
[[ $ALL_PROCESSES == 1 ]] && caps="$CAPS,$EXTRA_CAPS"
info "netscope will get these capabilities: $caps"
info "Only members of the '$GROUP' group (you: $TARGET_USER) will be able to run it."
confirm "Continue (needs sudo)?" || exit 0
as_root rm -rf -- "$PREFIX"
as_root mkdir -p -- "$PREFIX"
as_root cp -a -- "$BUILD_DIR/." "$PREFIX/"
as_root chown -R root:root -- "$PREFIX"
as_root chmod -R u=rwX,go=rX -- "$PREFIX"

# ---------------------------------------------------------------------------------------------
bold "4/6 Group '$GROUP'"
if getent group "$GROUP" >/dev/null; then info "Group exists."; else as_root groupadd --system "$GROUP"; fi
if id -nG "$TARGET_USER" | tr ' ' '\n' | grep -x "$GROUP" >/dev/null; then
  info "$TARGET_USER is already a member."
else
  as_root usermod -aG "$GROUP" "$TARGET_USER"
fi
as_root chgrp -- "$GROUP" "$PREFIX/netscope"
as_root chmod 0750 -- "$PREFIX/netscope"   # root:netscope, not executable by others

# ---------------------------------------------------------------------------------------------
bold "5/6 Capture capabilities"
as_root setcap "$caps+eip" "$PREFIX/netscope"
[[ $DRY_RUN == 1 ]] || info "$(getcap "$PREFIX/netscope")"

# ---------------------------------------------------------------------------------------------
bold "6/6 Menu entry and commands"
# Right after install, the current login session does not have the new group yet. The launcher
# then starts netscope with the group through 'sg' (Debian, Fedora) or 'newgrp' (Arch has no sg),
# so there is no need to log out and back in.
# shellcheck disable=SC2016  # the template is expanded by the launcher, not here
launcher_template='#!/usr/bin/env bash
# netscope launcher (written by install.sh)
BIN=@PREFIX@/netscope
args=(@MODE@ "$@")
in_list() { tr ", " "\n\n" | grep -x "$1" >/dev/null; }
if id -nG | in_list @GROUP@; then exec "$BIN" "${args[@]}"; fi
if getent group @GROUP@ | cut -d: -f4 | in_list "$(id -un)"; then
  # in the group, but this login session started before you were added
  cmd="exec $BIN"
  if [[ ${#args[@]} -gt 0 ]]; then cmd+=$(printf " %q" "${args[@]}"); fi
  if command -v sg >/dev/null; then exec sg @GROUP@ -c "$cmd"; fi
  # newgrp runs your login shell and reads the command from stdin (works for bash, zsh, fish)
  NETSCOPE_LAUNCH=$cmd exec newgrp @GROUP@ <<<"exec bash -c \"\$NETSCOPE_LAUNCH\""
fi
echo "netscope: $(id -un) is not allowed to run netscope (not in the @GROUP@ group)." >&2
echo "An administrator can allow it with: sudo usermod -aG @GROUP@ $(id -un)" >&2
exit 1'
write_launcher() {  # write_launcher PATH MODE
  local path=$1 text=$launcher_template
  text=${text//@PREFIX@/$PREFIX}; text=${text//@GROUP@/$GROUP}; text=${text//@MODE@/$2}
  if [[ -e "$path" ]] && ! grep 'written by install.sh' "$path" >/dev/null; then
    warn "$path exists and was not written by this installer; leaving it alone."
    return
  fi
  if [[ $DRY_RUN == 1 ]]; then printf '  [dry-run] write %s\n' "$path"; return; fi
  printf '%s\n' "$text" | as_root tee "$path" >/dev/null
  as_root chmod 0755 "$path"
}
write_launcher "$BIN_LINK" ""
write_launcher "$CLI_LINK" "cli"
info "Commands: netscope-gui (desktop app), netscope (command line)"
# Two menu entries: the desktop app (default), and the live command-line view in a terminal.
desktop_gui="[Desktop Entry]
Type=Application
Name=netscope
GenericName=Network Monitor
Comment=Which process talks to which IP, on which port, and how much
Exec=$BIN_LINK
Icon=network-wired
Terminal=false
Categories=System;Monitor;
Keywords=network;bandwidth;connections;ports;firewall;pcap;"
desktop_cli="[Desktop Entry]
Type=Application
Name=netscope (terminal)
GenericName=Network Monitor (command line)
Comment=Live per-process network view in a terminal, refreshed every 2 seconds
Exec=$CLI_LINK --watch
Icon=utilities-terminal
Terminal=true
Categories=System;Monitor;ConsoleOnly;
Keywords=network;bandwidth;connections;ports;cli;top;"
if [[ $DRY_RUN == 1 ]]; then
  printf '  [dry-run] write %s\n' "$DESKTOP_FILE" "$DESKTOP_CLI_FILE"
else
  as_root mkdir -p -- "$(dirname "$DESKTOP_FILE")"
  printf '%s\n' "$desktop_gui" | as_root tee "$DESKTOP_FILE" >/dev/null
  printf '%s\n' "$desktop_cli" | as_root tee "$DESKTOP_CLI_FILE" >/dev/null
  command -v update-desktop-database >/dev/null && as_root update-desktop-database -q "$(dirname "$DESKTOP_FILE")" || true
fi
info "Menu: 'netscope' (desktop app) and 'netscope (terminal)' (live command-line view)"

echo
bold "Checking packet capture as $TARGET_USER…"
if [[ $DRY_RUN == 1 ]]; then
  info "[dry-run] $BIN_LINK --check-capture"
elif ! "$BIN_LINK" --check-capture; then
  warn "Capture check failed: netscope will run in sockets-only mode (no byte counts)."
fi

echo
bold "netscope is installed."
info "Start it from your application menu ('netscope'), or run: netscope-gui"
info "Command line: 'netscope (terminal)' in the menu, or run: netscope --watch"
[[ $ALL_PROCESSES == 1 ]] || info "Other users' sockets show as (unattributed). To see them: ./install.sh --all-processes"
info "Optional: put GeoLite2 / DB-IP Lite .mmdb files in ~/.local/share/netscope/ for country and network owner."
info "Remove with: ./uninstall.sh"
if [[ $WAS_RUNNING == 1 ]]; then
  warn "netscope was running during the install: close it and start it again to use the new version."
fi
