"""Alert rules: a process contacts a host it never contacted before, a new port starts listening,
or traffic stays above a threshold. Known peers and listeners persist in the history database,
so "new" means new since netscope started recording on this machine."""
from __future__ import annotations

import ipaddress
import time
from dataclasses import asdict, dataclass

from .engine import Snapshot


@dataclass
class Alert:
    ts: float
    kind: str          # "new-peer", "new-listener", "threshold"
    process: str
    pid: int | None
    message: str


@dataclass
class AlertRules:
    new_peer: bool = True
    new_listener: bool = True
    threshold_mbps: float = 0.0       # 0 = off; megabytes per second, upload + download
    threshold_seconds: int = 10
    learning_seconds: int = 300       # on a fresh database: learn what is normal before alerting

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "AlertRules":
        known = cls.__dataclass_fields__
        return cls(**{k: type(getattr(cls, k))(v) for k, v in d.items() if k in known})


class _MemoryStore:
    """Used when history is disabled."""

    def __init__(self):
        self.peers: set = set()
        self.listeners: set = set()

    def remember_peer(self, process, peer, ts) -> bool:
        new = (process, peer) not in self.peers
        self.peers.add((process, peer))
        return new

    def remember_listener(self, process, proto, port, ts) -> bool:
        new = (process, proto, port) not in self.listeners
        self.listeners.add((process, proto, port))
        return new


class AlertEngine:
    def __init__(self, store=None, rules: AlertRules | None = None, now: float | None = None):
        self.store = store or _MemoryStore()
        self.rules = rules or AlertRules()
        fresh = True
        if hasattr(self.store, "db"):
            fresh = self.store.db.execute("SELECT COUNT(*) FROM peers").fetchone()[0] == 0
        start = now if now is not None else time.time()
        self.learn_until = start + self.rules.learning_seconds if fresh else 0.0
        self._over: dict = {}

    @property
    def learning(self) -> bool:
        return time.time() < self.learn_until

    def check(self, snap: Snapshot) -> list[Alert]:
        alerts: list[Alert] = []
        quiet = snap.ts < self.learn_until
        r = self.rules
        if r.new_peer:
            for c in snap.conns:
                if c.loopback or not c.rip or _is_group(c.rip) or not (c.rx or c.tx or c.state == "ESTABLISHED"):
                    continue
                peer = c.host if c.host_src in ("sni", "http", "dns") else c.rip
                if self.store.remember_peer(c.process, peer, snap.ts) and not quiet:
                    where = f"{peer} ({c.rip})" if peer != c.rip else c.rip
                    alerts.append(Alert(snap.ts, "new-peer", c.process, c.pid,
                                        f"{c.process} contacted {where} on {c.proto}/{c.rport} for the first time"))
        if r.new_listener:
            for lst in snap.listening:
                if lst.proto == "udp" and (lst.lport >= 32768 or lst.exposure == "loopback only"):
                    continue  # ephemeral client UDP sockets (QUIC, WebRTC) are not services
                if self.store.remember_listener(lst.process, lst.proto, lst.lport, snap.ts) and not quiet:
                    alerts.append(Alert(snap.ts, "new-listener", lst.process, lst.pid,
                                        f"{lst.process} is listening on {lst.proto}/{lst.lport} ({lst.exposure})"))
        if r.threshold_mbps > 0:
            limit = r.threshold_mbps * 1_000_000
            rates = {("total", None): ("All traffic", None, snap.rx_rate + snap.tx_rate)}
            for p in snap.procs:
                rates[("pid", p.pid)] = (p.name, p.pid, p.rx_rate + p.tx_rate)
            for key in set(self._over) - set(rates):
                del self._over[key]
            for key, (name, pid, rate) in rates.items():
                if rate < limit:
                    self._over.pop(key, None)
                    continue
                n = self._over.get(key, 0) + 1
                self._over[key] = n
                if n == r.threshold_seconds:  # fire once per episode
                    alerts.append(Alert(snap.ts, "threshold", name, pid,
                                        f"{name} above {r.threshold_mbps:g} MB/s for {r.threshold_seconds} s"))
        if hasattr(self.store, "db"):
            self.store.db.commit()
        return alerts


def _is_group(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or ip == "255.255.255.255" or ip.endswith(".255")
