"""Which application a process belongs to, so a browser's many processes show as one app.

Firefox runs dozens of processes with names like "Isolated Web Co" or "Socket Process"; Chrome
and Brave run helpers named after their role. All of them share the browser's executable (or live
in its install directory), so a process is attributed to the top-most ancestor that runs from the
same directory, and named after the desktop menu entry for that executable.

Flatpak and Snap apps run behind wrappers; on Linux their systemd scope names the app.
"""
from __future__ import annotations

import configparser
import os
import re
import sys
from pathlib import Path

import psutil

# names for executables without (or with an unhelpful) desktop entry
KNOWN = {
    "firefox": "Firefox", "firefox-esr": "Firefox", "librewolf": "LibreWolf", "zen": "Zen Browser",
    "chrome": "Google Chrome", "chromium": "Chromium", "brave": "Brave", "msedge": "Microsoft Edge",
    "opera": "Opera", "vivaldi-bin": "Vivaldi", "thunderbird": "Thunderbird", "code": "VS Code",
    "steamwebhelper": "Steam", "steam": "Steam", "discord": "Discord", "slack": "Slack", "spotify": "Spotify",
    "teams": "Microsoft Teams", "ms-teams": "Microsoft Teams", "zoom": "Zoom", "signal-desktop": "Signal",
    "telegram-desktop": "Telegram", "obs": "OBS Studio", "kdeconnectd": "KDE Connect",
    "systemd-resolved": "systemd-resolved", "explorer": "Windows Explorer", "svchost": "Windows services",
}

_SCOPE = re.compile(r"app-(?:flatpak|snap)-?([A-Za-z0-9_.\-]+?)(?:-\d+)?\.scope")
_SNAP = re.compile(r"snap\.([A-Za-z0-9\-]+)\.")


def _stem(path: str) -> str:
    name = os.path.basename(path)
    return name[:-4] if name.lower().endswith(".exe") else name


class DesktopNames:
    """Executable name / desktop id -> menu name, from the .desktop files on this system."""

    def __init__(self, dirs: list[Path] | None = None):
        self._dirs = dirs
        self._by_exec: dict[str, str] | None = None
        self._by_id: dict[str, str] = {}

    def _load(self) -> None:
        self._by_exec = {}
        if sys.platform == "win32":
            return
        for d in self._dirs if self._dirs is not None else _desktop_dirs():
            try:
                files = sorted(d.glob("*.desktop"))
            except OSError:
                continue
            for f in files:
                name, execs = _read_desktop(f)
                if not name:
                    continue
                self._by_id.setdefault(f.stem.lower(), name)
                for e in execs:
                    self._by_exec.setdefault(e, name)

    def for_exec(self, exe_name: str) -> str | None:
        if self._by_exec is None:
            self._load()
        return self._by_exec.get(exe_name.lower())

    def for_id(self, app_id: str) -> str | None:
        if self._by_exec is None:
            self._load()
        return self._by_id.get(app_id.lower())


def _desktop_dirs() -> list[Path]:
    data = os.environ.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share"
    home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    dirs = [home, *data.split(":"), "/var/lib/flatpak/exports/share", os.path.expanduser("~/.local/share/flatpak/exports/share")]
    return [Path(d) / "applications" for d in dict.fromkeys(dirs) if d]


def _read_desktop(path: Path) -> tuple[str, list[str]]:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read(path, encoding="utf-8")
        entry = cp["Desktop Entry"]
    except (configparser.Error, KeyError, OSError, UnicodeDecodeError):
        return "", []
    if entry.get("Type", "Application") != "Application" or entry.get("NoDisplay", "").lower() == "true":
        return "", []
    name = entry.get("Name", "").strip()
    execs = []
    tokens = entry.get("Exec", "").split()
    while tokens and (tokens[0] == "env" or "=" in tokens[0]):   # Exec=env FOO=1 /usr/bin/app
        tokens.pop(0)
    if tokens:
        execs.append(_stem(tokens[0]).lower())
    for key in ("StartupWMClass", "TryExec"):
        if entry.get(key):
            execs.append(_stem(entry[key]).lower())
    return name, execs


class AppResolver:
    """pid -> application name. Results are cached per process (pid + start time)."""

    def __init__(self, desktop: DesktopNames | None = None):
        self.desktop = desktop or DesktopNames()
        self._cache: dict[tuple[int, float], str] = {}

    def app_for(self, pid: int, name: str = "", exe: str = "") -> str:
        try:
            p = psutil.Process(pid)
            key = (pid, p.create_time())
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return self.name_for_exe(exe) if exe else name
        hit = self._cache.get(key)
        if hit:
            return hit
        app = self._sandbox_app(pid) or self._from_exe(p, exe) or name
        if len(self._cache) > 5000:
            self._cache.clear()
        self._cache[key] = app
        return app

    def _sandbox_app(self, pid: int) -> str | None:
        """Flatpak / Snap: the systemd scope names the app (Linux)."""
        if not sys.platform.startswith("linux"):
            return None
        try:
            cgroup = Path(f"/proc/{pid}/cgroup").read_text()
        except OSError:
            return None
        if "flatpak" in cgroup or "snap" in cgroup:
            m = _SCOPE.search(cgroup)
            if m:
                app_id = m.group(1)
                return self.desktop.for_id(app_id) or app_id.rsplit(".", 1)[-1]
            m = _SNAP.search(cgroup)
            if m:
                return self.desktop.for_id(m.group(1)) or m.group(1)
        return None

    def _from_exe(self, p: psutil.Process, exe: str) -> str | None:
        exe = exe or _exe(p)
        if not exe:
            return None
        top = exe
        folder = os.path.dirname(exe)
        try:
            parent = p.parent()
            for _ in range(32):   # climb while the parent runs from the same install directory
                if parent is None or parent.pid <= 1:
                    break
                pexe = _exe(parent)
                if not pexe or os.path.dirname(pexe) != folder:
                    break
                top = pexe
                parent = parent.parent()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
        return self.name_for_exe(top)

    def name_for_exe(self, exe: str) -> str:
        stem = _stem(exe)
        lower = stem.lower()
        return self.desktop.for_exec(lower) or KNOWN.get(lower) or stem


def _exe(p: psutil.Process) -> str:
    try:
        return p.exe() or ""
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return ""
