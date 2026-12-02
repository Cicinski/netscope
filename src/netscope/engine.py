"""Accounting engine: turns captured packets + the socket table into per-flow and per-process stats.

Thread model: capture threads call `ingest()` for every packet; one consumer (the GUI timer or
the CLI loop) calls `tick()` once per interval to get a `Snapshot`. Both take a short lock.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable
from dataclasses import dataclass, field

from . import packets as pk
from .sockets import ProcessCache, ProcessInfo, SocketTable

FlowKey = tuple  # (proto, local ip, local port, remote ip, remote port)

_TCP_FIN, _TCP_RST = 0x01, 0x04
_MAX_INSPECT_PACKETS = 8
_MAX_TLS_BUFFER = 16 * 1024
_MAX_DNS_NAMES = 50_000


class Flow:
    __slots__ = ("key", "pid", "rx", "tx", "rx_i", "tx_i", "first", "last", "app", "host", "host_src",
                 "loopback", "closed", "inspect_left", "tls_buf", "tls_dir")

    def __init__(self, key: FlowKey, now: float, loopback: bool):
        self.key = key
        self.pid: int | None = None
        self.rx = self.tx = self.rx_i = self.tx_i = 0
        self.first = self.last = now
        self.app: str | None = pk.guess_by_port(key[0], key[2], key[4]) if key[0] != "icmp" else "ICMP"
        self.host: str | None = None
        self.host_src: str = ""
        self.loopback = loopback
        self.closed = False
        self.inspect_left = _MAX_INSPECT_PACKETS if key[0] in ("tcp", "udp") else 0
        self.tls_buf: bytearray | None = None
        self.tls_dir: str | None = None


@dataclass(slots=True)
class ConnRow:
    proto: str
    lip: str
    lport: int
    rip: str
    rport: int
    state: str
    pid: int | None
    process: str
    rx: int = 0
    tx: int = 0
    rx_rate: float = 0.0
    tx_rate: float = 0.0
    app: str = ""
    host: str = ""
    host_src: str = ""      # "sni", "http", "dns", "rdns"
    country: str = ""
    org: str = ""
    last_seen: float = 0.0
    loopback: bool = False

    @property
    def key(self) -> FlowKey:
        return (self.proto, self.lip, self.lport, self.rip, self.rport)


@dataclass(slots=True)
class ProcRow:
    pid: int | None
    name: str
    exe: str = ""
    user: str = ""
    rx_rate: float = 0.0
    tx_rate: float = 0.0
    rx: int = 0
    tx: int = 0
    conns: int = 0
    listening: int = 0


@dataclass(slots=True)
class ListenRow:
    proto: str
    lip: str
    lport: int
    pid: int | None
    process: str
    exposure: str           # "loopback only", "all interfaces", "this address"

    @property
    def key(self) -> tuple:
        return (self.proto, self.lip, self.lport)


@dataclass
class Snapshot:
    ts: float
    interval: float
    procs: list[ProcRow] = field(default_factory=list)
    conns: list[ConnRow] = field(default_factory=list)
    listening: list[ListenRow] = field(default_factory=list)
    rx_rate: float = 0.0           # whole machine, loopback excluded
    tx_rate: float = 0.0
    rx_total: int = 0
    tx_total: int = 0
    packets: int = 0
    capturing: bool = False


def exposure_of(lip: str) -> str:
    if lip in ("", "0.0.0.0", "::"):
        return "all interfaces"
    if lip.startswith("127.") or lip == "::1":
        return "loopback only"
    return "this address"


class Engine:
    def __init__(self, processes: ProcessCache | None = None, enricher=None,
                 flow_idle_timeout: float = 60.0, series_len: int = 300):
        self._lock = threading.Lock()
        self.processes = processes or ProcessCache()
        self.enricher = enricher
        self.flow_idle_timeout = flow_idle_timeout
        self.include_loopback = False  # count loopback traffic in per-process rates and totals
        self.series_len = series_len
        self.flows: dict[FlowKey, Flow] = {}
        self.table = SocketTable([])
        self.local_ips: set[str] = {"127.0.0.1", "::1"}
        self.dns_names: dict[str, str] = {}
        self.proc_totals: dict[int | None, list[int]] = {}
        self.rx_total = self.tx_total = 0
        self.packets = 0
        self.capturing = False
        self.series: dict[tuple, deque] = {}
        self._series_idle: dict[tuple, int] = {}
        self.tracked: dict[tuple, Callable[[ConnRow], bool]] = {}   # group series, see track()
        self._last_tick: float | None = None

    # ------------------------------------------------------------------ inputs

    def set_local_addresses(self, addrs: set[str]) -> None:
        self.local_ips = set(addrs) | {"127.0.0.1", "::1"}

    def set_socket_table(self, table: SocketTable) -> None:
        with self._lock:
            self.table = table
            for f in self.flows.values():
                if f.pid is None and f.key[0] in ("tcp", "udp"):
                    f.pid = table.lookup(*f.key)

    def ingest(self, p: pk.PacketInfo) -> None:
        local = self.local_ips
        direction = p.direction
        s_local, d_local = p.src in local, p.dst in local
        both_local = s_local and d_local
        if both_local:
            # Loopback: credit the sender's upload and the receiver's download from ONE copy of the
            # packet. Linux libpcap drops the outgoing copy on 'any'; ignore it if a version doesn't.
            if direction == "out":
                with self._lock:
                    self.packets += 1
                return
            direction = "out"
        elif direction is None:
            if s_local:
                direction = "out"
            else:
                direction = "in"       # to us, or broadcast / multicast we received
        with self._lock:
            self.packets += 1
            if direction == "out":
                self._account(p, (p.proto, p.src, p.sport, p.dst, p.dport), outgoing=True)
                if both_local:
                    self._account(p, (p.proto, p.dst, p.dport, p.src, p.sport), outgoing=False)
            else:
                self._account(p, (p.proto, p.dst, p.dport, p.src, p.sport), outgoing=False)

    def _account(self, p: pk.PacketInfo, key: FlowKey, outgoing: bool) -> None:
        f = self.flows.get(key)
        if f is None:
            f = self.flows[key] = Flow(key, p.ts or time.time(), key[3] in self.local_ips)
            if key[0] in ("tcp", "udp"):
                f.pid = self.table.lookup(*key)
        f.last = p.ts or time.time()
        if outgoing:
            f.tx_i += p.length
        else:
            f.rx_i += p.length
        if p.tcp_flags & (_TCP_FIN | _TCP_RST):
            f.closed = True
        if p.payload and f.inspect_left:
            f.inspect_left -= 1
            self._inspect(f, p, outgoing)

    def _inspect(self, f: Flow, p: pk.PacketInfo, outgoing: bool) -> None:
        """Protocol detection on the first payload packets. Nothing from the payload is kept
        except the detected protocol name, the TLS server name / HTTP Host, and DNS answers."""
        data = p.payload
        if p.proto == "udp":
            if not outgoing and p.sport in (53, 5353, 5355):
                for name, ip in pk.parse_dns_answers(data):
                    if len(self.dns_names) >= _MAX_DNS_NAMES:
                        self.dns_names.pop(next(iter(self.dns_names)))
                    self.dns_names.pop(ip, None)
                    self.dns_names[ip] = name
                f.inspect_left = _MAX_INSPECT_PACKETS  # keep reading answers on this resolver flow
            return
        direction = "out" if outgoing else "in"
        if f.tls_buf is not None:
            if f.tls_dir == direction:
                self._feed_tls(f, data)
            return
        if pk.looks_like_tls_handshake(data) and len(data) > 5 and data[5] == 1:  # ClientHello
            f.app, f.tls_buf, f.tls_dir = "TLS", bytearray(), direction
            self._feed_tls(f, data)
            return
        is_http, host = pk.parse_http_host(data)
        if is_http:
            f.app, f.inspect_left = "HTTP", 0
            if host:
                f.host, f.host_src = host, "http"
            return
        if data.startswith(b"SSH-"):
            f.app, f.inspect_left = "SSH", 0

    def _feed_tls(self, f: Flow, data: bytes) -> None:
        f.tls_buf += data
        status, sni = pk.parse_tls_sni(bytes(f.tls_buf))
        if status == pk.TLS_INCOMPLETE and len(f.tls_buf) < _MAX_TLS_BUFFER and f.inspect_left:
            return
        if sni:
            f.host, f.host_src = sni, "sni"
        f.tls_buf = None  # drop the buffered handshake bytes
        f.inspect_left = 0

    # ------------------------------------------------------------------ output

    def tick(self, now: float | None = None) -> Snapshot:
        now = now if now is not None else time.time()
        dt = max(now - self._last_tick, 0.05) if self._last_tick else 1.0
        self._last_tick = now
        table = self.table

        with self._lock:
            flow_data = []
            expired: set[FlowKey] = set()
            for key, f in self.flows.items():
                rx_i, tx_i = f.rx_i, f.tx_i
                f.rx += rx_i
                f.tx += tx_i
                f.rx_i = f.tx_i = 0
                if not f.loopback or self.include_loopback:
                    tot = self.proc_totals.setdefault(f.pid, [0, 0])
                    tot[0] += rx_i
                    tot[1] += tx_i
                if not f.loopback:
                    self.rx_total += rx_i
                    self.tx_total += tx_i
                flow_data.append((key, f.pid, f.rx, f.tx, rx_i / dt, tx_i / dt, f.app, f.host, f.host_src,
                                  f.last, f.loopback, f.closed))
                if now - f.last > self.flow_idle_timeout:
                    expired.add(key)
            for key in expired:
                del self.flows[key]
            dns = self.dns_names
            packets, capturing = self.packets, self.capturing
            proc_totals = {pid: tuple(v) for pid, v in self.proc_totals.items()}
            rx_total, tx_total = self.rx_total, self.tx_total

        socket_state = {(s.proto, s.lip, s.lport, s.rip, s.rport): s for s in table.sockets if s.rip}
        conns: list[ConnRow] = []
        seen: set[FlowKey] = set()
        for key, pid, rx, tx, rxr, txr, app, host, host_src, last, loop, closed in flow_data:
            if key in expired and key not in socket_state:
                continue
            seen.add(key)
            sock = socket_state.get(key)
            state = sock.state if sock else ("CLOSED" if closed else "")
            pid = pid if pid is not None else (sock.pid if sock else None)
            conns.append(ConnRow(*key, state, pid, "", rx, tx, rxr, txr, app or "", host or "", host_src,
                                 last_seen=last, loopback=loop))
        for key, s in socket_state.items():
            if key not in seen:
                conns.append(ConnRow(*key, s.state, s.pid, "", app=pk.guess_by_port(s.proto, s.lport, s.rport) or "",
                                     loopback=s.rip in self.local_ips))

        # names, hostnames, geo
        procs: dict[int | None, ProcRow] = {}

        def proc(pid) -> ProcRow:
            row = procs.get(pid)
            if row is None:
                info: ProcessInfo = self.processes.get(pid)
                rx, tx = proc_totals.get(pid, (0, 0))
                row = procs[pid] = ProcRow(pid, info.name, info.exe, info.user, rx=rx, tx=tx)
            return row

        for c in conns:
            pr = proc(c.pid)
            c.process = pr.name
            pr.conns += 1
            if not c.loopback or self.include_loopback:
                pr.rx_rate += c.rx_rate
                pr.tx_rate += c.tx_rate
            if not c.host and c.rip:
                name = dns.get(c.rip)
                if name:
                    c.host, c.host_src = name, "dns"
                elif self.enricher and not c.loopback:
                    name = self.enricher.hostname(c.rip)
                    if name:
                        c.host, c.host_src = name, "rdns"
            if self.enricher and c.rip:
                c.country, c.org = self.enricher.geo(c.rip)

        listening = []
        for s in table.sockets:
            if s.listening:
                pr = proc(s.pid)
                pr.listening += 1
                listening.append(ListenRow(s.proto, s.lip, s.lport, s.pid, pr.name, exposure_of(s.lip)))

        snap = Snapshot(now, dt, list(procs.values()), conns, listening,
                        sum(c.rx_rate for c in conns if not c.loopback),
                        sum(c.tx_rate for c in conns if not c.loopback),
                        rx_total, tx_total, packets, capturing)
        self._update_series(snap)
        return snap

    # ------------------------------------------------------------------ rolling graphs

    def _update_series(self, snap: Snapshot) -> None:
        points: dict[tuple, list[float]] = {("total", None): [snap.rx_rate, snap.tx_rate]}
        for p in snap.procs:
            points[("pid", p.pid)] = [p.rx_rate, p.tx_rate]
        for c in snap.conns:
            if c.loopback:
                continue
            for key in (("ip", c.rip), ("port", c.rport), ("flow", c.key)):
                acc = points.setdefault(key, [0.0, 0.0])
                acc[0] += c.rx_rate
                acc[1] += c.tx_rate
        for key, pred in self.tracked.items():
            acc = points.setdefault(key, [0.0, 0.0])
            for c in snap.conns:
                if not c.loopback and pred(c):
                    acc[0] += c.rx_rate
                    acc[1] += c.tx_rate
        for key in set(self.series) | set(points):
            rx, tx = points.get(key, (0.0, 0.0))
            if key not in self.series:
                if not (rx or tx or key in self.tracked):
                    continue
                self.series[key] = deque(maxlen=self.series_len)
            self.series[key].append((snap.ts, rx, tx))
            keep = rx or tx or key == ("total", None) or key in self.tracked
            idle = 0 if keep else self._series_idle.get(key, 0) + 1
            if idle >= self.series_len:
                del self.series[key]
                self._series_idle.pop(key, None)
            else:
                self._series_idle[key] = idle

    def series_for(self, kind: str, key) -> list[tuple[float, float, float]]:
        return list(self.series.get((kind, key), ()))

    def track(self, key: tuple, predicate: Callable[[ConnRow], bool], members=()) -> None:
        """Keep a series for every connection matching `predicate` (a group graph). The series is
        back-filled from the current members' own flow series, so the graph has a past."""
        if key in self.tracked:
            return
        self.tracked[key] = predicate
        if key in self.series:
            return
        acc: dict[float, list[float]] = {}
        for fk in members:
            for ts, rx, tx in self.series.get(("flow", fk), ()):
                a = acc.setdefault(ts, [0.0, 0.0])
                a[0] += rx
                a[1] += tx
        if acc:
            self.series[key] = deque(((ts, rx, tx) for ts, (rx, tx) in sorted(acc.items())), maxlen=self.series_len)

    def untrack(self, key: tuple) -> None:
        self.tracked.pop(key, None)
