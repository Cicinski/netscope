"""Command-line front end: live snapshot, pcap replay, interface list."""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from dataclasses import asdict

from . import __version__, pcap
from .capture import Monitor
from .engine import Engine, Snapshot
from .enrich import Enricher
from .fmt import endpoint, human_bytes, human_rate
from .packets import parse_frame
from .sockets import ProcessCache, ProcessInfo


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netscope", description="Per-process network activity, locally.")
    ap.add_argument("--version", action="version", version=f"netscope {__version__}")
    ap.add_argument("--interfaces", action="store_true", help="list capture devices and exit")
    ap.add_argument("--read", metavar="FILE", help="analyse a pcap / pcapng file instead of live traffic")
    ap.add_argument("--local", metavar="IP", action="append", default=[],
                    help="with --read: an address that belongs to the captured machine (repeatable); "
                         "default: private and loopback addresses")
    ap.add_argument("--duration", type=float, default=5.0, help="live mode: seconds to measure (default 5)")
    ap.add_argument("--no-capture", action="store_true", help="live mode: socket table only, no packet capture")
    ap.add_argument("--no-dns", action="store_true", help="do not reverse-resolve remote addresses")
    ap.add_argument("--json", action="store_true", help="print JSON instead of tables")
    ap.add_argument("--top", type=int, default=None, help="rows per table (default 25, or what fits with --watch)")
    ap.add_argument("--watch", metavar="SECONDS", type=float, nargs="?", const=2.0, default=None,
                    help="live view that refreshes every SECONDS (default 2) until Ctrl+C, like top")
    args = ap.parse_args(argv)

    if args.interfaces:
        return _interfaces()
    if args.watch is not None:
        if args.read or args.json:
            ap.error("--watch cannot be combined with --read or --json")
        return watch(max(args.watch, 0.5), not args.no_capture, not args.no_dns, args.top)
    if args.top is None:
        args.top = 25
    if args.read:
        snap = replay(args.read, set(args.local))
    else:
        snap = live(args.duration, not args.no_capture, not args.no_dns)
    if snap is None:
        return 2
    if args.json:
        json.dump({"processes": [asdict(p) for p in snap.procs], "connections": [asdict(c) for c in snap.conns],
                   "listening": [asdict(x) for x in snap.listening]}, sys.stdout, indent=1)
        print()
    else:
        print_snapshot(snap, args.top, totals=bool(args.read))
    return 0


def _interfaces() -> int:
    try:
        print(pcap.lib_version())
        for d in pcap.list_devices():
            flags = ",".join(f for f, on in (("loopback", d.loopback), ("usable", d.usable)) if on)
            print(f"  {d.name:<40} {d.description[:40]:<40} {flags:<18} {' '.join(d.addresses)}")
    except (pcap.PcapUnavailable, pcap.PcapError) as exc:
        print(f"netscope: {exc}", file=sys.stderr)
        return 2
    return 0


def live(duration: float, capture: bool, rdns: bool) -> Snapshot | None:
    enricher = Enricher(reverse_dns=rdns)
    engine = Engine(enricher=enricher)
    mon = Monitor(engine, capture=capture)
    status = mon.start()
    if status.mode != "packets":
        print(f"netscope: sockets only, no byte counts. {status.message}".rstrip(), file=sys.stderr)
    engine.tick()
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    snap = engine.tick()
    mon.stop()
    if rdns:  # give reverse lookups a moment, then re-label
        time.sleep(0.3)
        for c in snap.conns:
            if not c.host and c.rip:
                c.host = enricher.hostname(c.rip) or ""
    enricher.close()
    return snap


def watch(interval: float, capture: bool, rdns: bool, top: int | None) -> int:
    """Redraw processes and the busiest connections every `interval` seconds until Ctrl+C."""
    import shutil

    enricher = Enricher(reverse_dns=rdns)
    engine = Engine(enricher=enricher)
    mon = Monitor(engine, capture=capture)
    status = mon.start()
    mode = "capturing on " + ", ".join(status.devices) if status.mode == "packets" else \
        f"sockets only, no byte counts ({status.message})"
    engine.tick()
    try:
        while True:
            time.sleep(interval)
            snap = engine.tick()
            for c in snap.conns:
                if not c.host and c.rip:
                    c.host = enricher.hostname(c.rip) or ""
            rows = top or max(3, (shutil.get_terminal_size((100, 30)).lines - 10) // 2)
            sys.stdout.write("\033[H\033[2J")  # clear the screen
            print(f"netscope  {time.strftime('%H:%M:%S')}  down {human_rate(snap.rx_rate) or '0 B/s'}  "
                  f"up {human_rate(snap.tx_rate) or '0 B/s'}  {mode}  (Ctrl+C to quit)")
            print_snapshot(snap, rows, by_rate=True, listening=False)
            sys.stdout.flush()
    except KeyboardInterrupt:
        print()
    finally:
        mon.stop()
        enricher.close()
    return 0


class _OfflineProcesses(ProcessCache):
    def get(self, pid):
        return ProcessInfo(-1, "(pcap file)")


def replay(path: str, local: set[str]) -> Snapshot | None:
    try:
        handle = pcap.Handle.open_offline(path)
    except (pcap.PcapUnavailable, pcap.PcapError) as exc:
        print(f"netscope: {exc}", file=sys.stderr)
        return None
    engine = Engine(processes=_OfflineProcesses(), flow_idle_timeout=float("inf"))
    if local:
        engine.set_local_addresses(local)
    first = last = None
    with handle:
        while (item := handle.next()) is not False:
            if item is None:
                continue
            ts, frame, wire_len = item
            p = parse_frame(handle.linktype, frame, wire_len, ts)
            if p is None:
                continue
            if not local:  # learn local addresses: private/loopback ends of the first packets
                for ip in (p.src, p.dst):
                    if _private(ip):
                        engine.local_ips.add(ip)
            first = first or ts
            last = ts
            engine.ingest(p)
    engine._last_tick = first or 0.0
    return engine.tick(last or 1.0)


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


def print_snapshot(snap: Snapshot, top: int, totals: bool = False, by_rate: bool = False,
                   listening: bool = True) -> None:
    rate_or_total = (lambda r, t: human_bytes(t)) if totals else (lambda r, t: human_rate(r))
    head = "total" if totals else "rate"
    print(f"\n{'PROCESS':<28} {'PID':>7} {'DOWN ' + head:>14} {'UP ' + head:>14} {'CONNS':>6} {'LISTEN':>6}")
    if by_rate:
        procs = sorted(snap.procs, key=lambda p: (p.rx_rate + p.tx_rate, p.rx + p.tx, p.conns), reverse=True)
    else:
        procs = sorted(snap.procs, key=lambda p: (p.rx + p.tx, p.rx_rate + p.tx_rate, p.conns), reverse=True)
    for p in procs[:top]:
        print(f"{p.name[:28]:<28} {p.pid if p.pid is not None and p.pid >= 0 else '-':>7} "
              f"{rate_or_total(p.rx_rate, p.rx):>14} {rate_or_total(p.tx_rate, p.tx):>14} {p.conns:>6} {p.listening:>6}")
    print(f"\n{'PROTO':<5} {'LOCAL':<24} {'REMOTE':<30} {'STATE':<12} {'APP':<6} {'DOWN':>10} {'UP':>10}  PROCESS / HOST")
    if by_rate:
        conns = sorted(snap.conns, key=lambda c: (c.rx_rate + c.tx_rate, c.rx + c.tx), reverse=True)
    else:
        conns = sorted(snap.conns, key=lambda c: (c.rx + c.tx, c.state == "ESTABLISHED"), reverse=True)
    for c in conns[:top]:
        print(f"{c.proto:<5} {endpoint(c.lip, c.lport)[:24]:<24} {endpoint(c.rip, c.rport)[:30]:<30} {c.state[:12]:<12} "
              f"{c.app[:6]:<6} {human_bytes(c.rx):>10} {human_bytes(c.tx):>10}  {c.process}  {c.host}")
    if listening and snap.listening and not totals:
        print(f"\n{'LISTENING':<5} {'ADDRESS':<30} {'EXPOSURE':<16} PROCESS")
        for lst in sorted(snap.listening, key=lambda x: (x.proto, x.lport))[:top * 2]:
            if lst.proto == "udp" and lst.lport >= 32768:
                continue
            print(f"{lst.proto:<9} {endpoint(lst.lip, lst.lport)[:30]:<30} {lst.exposure:<16} {lst.process}")


if __name__ == "__main__":
    sys.exit(main())
