"""Grouping connections (by site, host, process, port, ...) and describing what a graph shows.

Used by the GUI (group rows, multi-item graphs) and by alerts (one "new host" per site, not per
server name). No Qt imports here, so it is testable on its own.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .fmt import endpoint

if TYPE_CHECKING:
    from .engine import ConnRow

# second-level labels under which country-code domains are registered ("bbc.co.uk", "abc.net.au")
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic", "ltd", "plc"}


def site_of(host: str) -> str:
    """The registrable part of a host name: 'r3.o.lencr.org' -> 'lencr.org', 'www.bbc.co.uk' ->
    'bbc.co.uk'. A heuristic (no public-suffix list): good enough to group a browser's connections."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def conn_site(c: "ConnRow") -> str:
    return site_of(c.host) if c.host else c.rip


@dataclass(frozen=True)
class GroupField:
    name: str
    title: str
    value: Callable[["ConnRow"], Any]     # what connections are grouped on (hashable)
    label: Callable[["ConnRow"], str]     # group label, from any member


def _pid_label(c: "ConnRow") -> str:
    return f"{c.process} ({c.pid})" if c.pid is not None and c.pid >= 0 else c.process


FIELDS: dict[str, GroupField] = {f.name: f for f in (
    GroupField("site", "Site", conn_site, conn_site),
    GroupField("host", "Host", lambda c: c.host or c.rip, lambda c: c.host or c.rip),
    GroupField("ip", "Remote IP", lambda c: c.rip, lambda c: c.rip + (f"  {c.host}" if c.host else "")),
    GroupField("port", "Remote port", lambda c: (c.proto, c.rport),
               lambda c: f"{c.proto}/{c.rport}" + (f"  {c.app}" if c.app else "")),
    GroupField("app", "App", lambda c: c.app, lambda c: c.app or "(unknown)"),
    GroupField("process", "Process", lambda c: c.pid, _pid_label),
    GroupField("country", "Country", lambda c: c.country, lambda c: c.country or "(unknown)"),
    GroupField("network", "Network", lambda c: c.org, lambda c: c.org or "(unknown)"),
)}


def match_key(c: "ConnRow", fields: tuple[str, ...]) -> tuple:
    """((field, value), ...): identifies the group `c` belongs to."""
    return tuple((f, FIELDS[f].value(c)) for f in fields)


def matcher(match: tuple) -> Callable[["ConnRow"], bool]:
    return lambda c: all(FIELDS[f].value(c) == v for f, v in match)


def group_rows(conns: list["ConnRow"], fields: tuple[str, ...]) -> dict[tuple, list["ConnRow"]]:
    out: dict[tuple, list] = {}
    for c in conns:
        out.setdefault(match_key(c, fields), []).append(c)
    return out


# ---------------------------------------------------------------------------- graph targets

@dataclass(frozen=True)
class Target:
    """Something that can be drawn as a download/upload pair of lines.

    `key` is the engine series key: ("flow", ...), ("pid", pid), ("ip", ip), ("port", port),
    ("total", None) or ("match", match) for a group of connections."""
    key: tuple
    label: str
    members: tuple = field(default=(), compare=False)   # flow keys, to back-fill a new group series


def conn_label(c: "ConnRow") -> str:
    return f"{c.process} → {endpoint(c.rip, c.rport)}" + (f" {c.host}" if c.host else "")


def flow_target(c: "ConnRow") -> Target:
    return Target(("flow", c.key), conn_label(c))


def pid_target(pid, name: str) -> Target:
    return Target(("pid", pid), f"Process {name}")


def group_target(match: tuple, label: str, members: list["ConnRow"]) -> Target:
    return Target(("match", match), label, tuple(c.key for c in members))


def conn_aspects(c: "ConnRow") -> list[tuple[str, list[Target]]]:
    """The ways one connection can be graphed: itself, its remote IP, its port, its process."""
    who = c.host or c.rip
    return [(f"Connection {conn_label(c)}", [flow_target(c)]),
            (f"Remote IP {c.rip}" + (f" ({who})" if who != c.rip else ""), [Target(("ip", c.rip), f"IP {c.rip}")]),
            (f"Remote port {c.proto}/{c.rport}", [Target(("port", c.rport), f"Port {c.proto}/{c.rport}")]),
            (f"Process {c.process}", [pid_target(c.pid, c.process)])]


def selection_options(targets: list[Target], conns: list["ConnRow"]) -> list[tuple[str, list[Target]]]:
    """Choices for the Selection graph: for one connection its aspects; for several items all of
    them together, plus their processes / remote IPs when connections are among them."""
    if not targets:
        return []
    if len(targets) == 1:
        if len(conns) == 1 and targets[0].key[0] == "flow":
            return conn_aspects(conns[0])
        return [(targets[0].label, targets)]
    opts = [(f"{len(targets)} selected items", targets)]
    if conns:
        procs = list({c.pid: pid_target(c.pid, c.process) for c in conns}.values())
        ips = list({c.rip: Target(("ip", c.rip), f"IP {c.rip}" + (f" {c.host}" if c.host else "")) for c in conns}.values())
        if len(procs) > 1 or len(targets) > len(conns):
            opts.append((f"Their processes ({len(procs)})", procs))
        opts.append((f"Their remote IPs ({len(ips)})", ips))
    return opts
