"""Capture threads (one per device) and the socket-table watcher that feed the Engine."""
from __future__ import annotations

import logging
import sys
import threading
import time
from dataclasses import dataclass, field

from . import pcap
from .engine import Engine
from .packets import parse_frame
from .sockets import SocketTable, local_addresses

log = logging.getLogger(__name__)

SNAPLEN = 2048  # enough for headers + a ClientHello segment; byte counts use the wire length


@dataclass
class CaptureStatus:
    mode: str = "off"                  # "packets", "sockets-only", "off"
    devices: list[str] = field(default_factory=list)
    message: str = ""
    permission_problem: bool = False


def choose_devices() -> list[str]:
    """Linux: the 'any' pseudo-device (all interfaces, with in/out direction).
    Windows: every connected adapter plus the Npcap loopback adapter."""
    if sys.platform.startswith("linux"):
        return ["any"]
    devices = [d for d in pcap.list_devices() if d.usable and (d.addresses or d.loopback)]
    return [d.name for d in devices]


class CaptureThread(threading.Thread):
    def __init__(self, handle: pcap.Handle, engine: Engine, stop: threading.Event):
        super().__init__(name=f"capture:{handle.source}", daemon=True)
        self.handle, self.engine, self.stop_event = handle, engine, stop
        self.error: str | None = None

    def run(self) -> None:
        h, ingest, linktype = self.handle, self.engine.ingest, self.handle.linktype
        try:
            while not self.stop_event.is_set():
                item = h.next()
                if item is None:
                    continue
                if item is False:
                    break
                ts, frame, wire_len = item
                p = parse_frame(linktype, frame, wire_len, ts)
                if p is not None:
                    ingest(p)
        except pcap.PcapError as exc:
            if not self.stop_event.is_set():
                self.error = str(exc)
                log.warning("capture on %s stopped: %s", h.source, exc)
        finally:
            h.close()


class SocketWatcher(threading.Thread):
    """Refreshes the socket table so new connections are attributed to their process quickly."""

    def __init__(self, engine: Engine, stop: threading.Event, interval: float = 0.5):
        super().__init__(name="socket-watcher", daemon=True)
        self.engine, self.stop_event, self.interval = engine, stop, interval

    def refresh(self) -> None:
        self.engine.set_local_addresses(local_addresses())
        self.engine.set_socket_table(SocketTable.read())

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.refresh()
            except Exception:  # never let a psutil hiccup kill the watcher
                log.exception("socket table refresh failed")
            self.stop_event.wait(self.interval)


class Monitor:
    """Starts and stops everything that feeds one Engine."""

    def __init__(self, engine: Engine, capture: bool = True, devices: list[str] | None = None):
        self.engine = engine
        self.want_capture = capture
        self.devices = devices
        self._stop = threading.Event()
        self.threads: list[CaptureThread] = []
        self.watcher = SocketWatcher(engine, self._stop)
        self.status = CaptureStatus()

    def start(self) -> CaptureStatus:
        self.watcher.refresh()  # attribute the very first packets too
        self.watcher.start()
        if not self.want_capture:
            self.status = CaptureStatus("sockets-only", message="Packet capture disabled.")
            return self.status
        try:
            devices = self.devices or choose_devices()
            opened, errors, perm = [], [], False
            for dev in devices:
                try:
                    h = pcap.Handle.open_live(dev, snaplen=SNAPLEN)
                except pcap.PcapError as exc:
                    errors.append(str(exc))
                    perm = perm or exc.permission
                    continue
                t = CaptureThread(h, self.engine, self._stop)
                t.start()
                self.threads.append(t)
                opened.append(dev)
        except (pcap.PcapUnavailable, pcap.PcapError) as exc:
            self.status = CaptureStatus("sockets-only", message=str(exc))
            return self.status
        if opened:
            self.engine.capturing = True
            self.status = CaptureStatus("packets", opened, "; ".join(errors))
        else:
            hint = permission_hint() if perm or not errors else ""
            self.status = CaptureStatus("sockets-only", [], " ".join(filter(None, ["; ".join(errors), hint])),
                                        permission_problem=perm)
        return self.status

    def stop(self) -> None:
        self._stop.set()
        for t in self.threads:
            t.handle.breakloop()
        deadline = time.time() + 2
        for t in self.threads:
            t.join(max(0.0, deadline - time.time()))
        self.engine.capturing = False


def permission_hint() -> str:
    if sys.platform == "win32":
        return "Run netscope as Administrator, or install Npcap without 'Restrict Npcap driver's access to Administrators only'."
    return ("Packet capture needs root or the CAP_NET_RAW and CAP_NET_ADMIN capabilities, e.g. "
            "'sudo setcap cap_net_raw,cap_net_admin=eip /path/to/netscope'.")
