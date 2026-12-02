"""The OS socket table (via psutil): which process owns which local address and port."""
from __future__ import annotations

import time
from dataclasses import dataclass

import psutil

WILDCARDS = {"0.0.0.0", "::", ""}


def norm_ip(ip: str) -> str:
    """'::ffff:1.2.3.4' (dual-stack socket) -> '1.2.3.4', and drop IPv6 zone ids."""
    if ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip.split("%", 1)[0]


@dataclass(frozen=True, slots=True)
class Socket:
    proto: str           # "tcp" / "udp"
    lip: str
    lport: int
    rip: str             # "" when not connected
    rport: int
    state: str           # "LISTEN", "ESTABLISHED", ... ; "" for UDP
    pid: int | None

    @property
    def listening(self) -> bool:
        return self.state == "LISTEN" or (self.proto == "udp" and not self.rip)


class SocketTable:
    """An immutable snapshot of the socket table with fast lookups."""

    def __init__(self, sockets: list[Socket], taken_at: float | None = None):
        self.sockets = sockets
        self.taken_at = taken_at if taken_at is not None else time.time()
        self._exact: dict[tuple, int] = {}
        self._bound: dict[tuple, int] = {}
        self._any: dict[tuple, int] = {}
        for s in sockets:
            if s.pid is None:
                continue
            if s.rip:
                self._exact[(s.proto, s.lip, s.lport, s.rip, s.rport)] = s.pid
            if s.lip not in WILDCARDS:
                self._bound.setdefault((s.proto, s.lip, s.lport), s.pid)
            # wildcard listeners, and connected sockets, both tell us who owns a local port
            if s.lip in WILDCARDS or s.rip:
                self._any.setdefault((s.proto, s.lport), s.pid)

    def lookup(self, proto: str, lip: str, lport: int, rip: str, rport: int) -> int | None:
        return (self._exact.get((proto, lip, lport, rip, rport))
                or self._bound.get((proto, lip, lport))
                or self._any.get((proto, lport)))

    @classmethod
    def read(cls) -> "SocketTable":
        out = []
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:  # macOS without root; Linux and Windows return what they can
            conns = []
        for c in conns:
            proto = "tcp" if c.type == 1 else "udp"  # socket.SOCK_STREAM == 1 on all supported OSes
            lip, lport = (norm_ip(c.laddr.ip), c.laddr.port) if c.laddr else ("", 0)
            rip, rport = (norm_ip(c.raddr.ip), c.raddr.port) if c.raddr else ("", 0)
            state = c.status if proto == "tcp" else ""
            out.append(Socket(proto, lip, lport, rip, rport, "" if state == "NONE" else state, c.pid))
        return cls(out)


def local_addresses() -> set[str]:
    addrs = {"127.0.0.1", "::1"}
    for entries in psutil.net_if_addrs().values():
        for a in entries:
            if a.family.name in ("AF_INET", "AF_INET6"):
                addrs.add(norm_ip(a.address))
    return addrs


@dataclass(slots=True)
class ProcessInfo:
    pid: int
    name: str
    exe: str = ""
    user: str = ""
    cmdline: str = ""


class ProcessCache:
    """pid -> name/exe/user, cached; refreshed when a pid is reused by a new process."""

    def __init__(self):
        self._cache: dict[int, tuple[float, ProcessInfo]] = {}

    def get(self, pid: int | None) -> ProcessInfo:
        if pid is None:
            return ProcessInfo(-1, "(unattributed)")
        if pid == 0:
            return ProcessInfo(0, "System Idle / kernel")
        hit = self._cache.get(pid)
        try:
            p = psutil.Process(pid)
            created = p.create_time()
            if hit and hit[0] == created:
                return hit[1]
            with p.oneshot():
                info = ProcessInfo(pid, p.name(), _safe(p.exe), _safe(p.username), " ".join(_safe(p.cmdline, []))[:500])
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return hit[1] if hit else ProcessInfo(pid, f"(exited {pid})")
        except psutil.AccessDenied:
            info, created = ProcessInfo(pid, f"pid {pid}"), 0.0
        self._cache[pid] = (created, info)
        return info


def _safe(fn, default=""):
    try:
        return fn() or default
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return default
