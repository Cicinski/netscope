"""Minimal ctypes binding to libpcap (Linux) and Npcap's wpcap.dll (Windows).

Only the calls netscope needs. Using the C library directly (instead of scapy) keeps the
per-packet cost low and keeps the licence simple: libpcap is BSD-licensed and Npcap is installed
by the user, never redistributed.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import select
import socket
import sys
from dataclasses import dataclass, field

PCAP_ERRBUF_SIZE = 256
PCAP_ERROR_PERM_DENIED = -8
PCAP_IF_LOOPBACK, PCAP_IF_UP, PCAP_IF_RUNNING = 0x1, 0x2, 0x4
PCAP_IF_CONNECTION_STATUS, PCAP_IF_DISCONNECTED = 0x30, 0x20

NPCAP_URL = "https://npcap.com/#download"


class PcapUnavailable(RuntimeError):
    """libpcap / Npcap is not installed."""


class PcapError(RuntimeError):
    def __init__(self, message: str, permission: bool = False):
        super().__init__(message)
        self.permission = permission


class _Timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PktHdr(ctypes.Structure):
    _fields_ = [("ts", _Timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class _SockAddr(ctypes.Structure):
    _fields_ = [("sa_family", ctypes.c_uint16), ("sa_data", ctypes.c_ubyte * 26)]


class _PcapAddr(ctypes.Structure):
    pass


_PcapAddr._fields_ = [
    ("next", ctypes.POINTER(_PcapAddr)), ("addr", ctypes.POINTER(_SockAddr)),
    ("netmask", ctypes.POINTER(_SockAddr)), ("broadaddr", ctypes.POINTER(_SockAddr)),
    ("dstaddr", ctypes.POINTER(_SockAddr)),
]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)), ("name", ctypes.c_char_p), ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(_PcapAddr)), ("flags", ctypes.c_uint32),
]


class _BpfProgram(ctypes.Structure):
    _fields_ = [("bf_len", ctypes.c_uint), ("bf_insns", ctypes.c_void_p)]


_AF_INET6_VALUES = {10, 23, 24, 28, 30}  # Linux, Windows, BSD/macOS variants

_lib = None


def load_library():
    """Load libpcap / wpcap.dll once. Raises PcapUnavailable with a helpful message."""
    global _lib
    if _lib is not None:
        return _lib
    candidates: list[str] = []
    if sys.platform == "win32":
        npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
        if os.path.isdir(npcap_dir):
            os.add_dll_directory(npcap_dir)
            candidates.append(os.path.join(npcap_dir, "wpcap.dll"))
        candidates.append("wpcap.dll")
    else:
        found = ctypes.util.find_library("pcap")
        candidates += [c for c in (found, "libpcap.so.1", "libpcap.so", "libpcap.dylib") if c]
    errors = []
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError as exc:
            errors.append(f"{name}: {exc}")
    else:
        hint = (f"Install Npcap ({NPCAP_URL}) with 'WinPcap API-compatible mode' enabled."
                if sys.platform == "win32" else "Install libpcap (e.g. 'apt install libpcap0.8' or 'pacman -S libpcap').")
        raise PcapUnavailable(f"Packet capture library not found. {hint}")

    P = ctypes.c_void_p
    sig = {
        "pcap_findalldevs": (ctypes.c_int, [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]),
        "pcap_freealldevs": (None, [ctypes.POINTER(_PcapIf)]),
        "pcap_create": (P, [ctypes.c_char_p, ctypes.c_char_p]),
        "pcap_open_offline": (P, [ctypes.c_char_p, ctypes.c_char_p]),
        "pcap_set_snaplen": (ctypes.c_int, [P, ctypes.c_int]),
        "pcap_set_promisc": (ctypes.c_int, [P, ctypes.c_int]),
        "pcap_set_timeout": (ctypes.c_int, [P, ctypes.c_int]),
        "pcap_set_buffer_size": (ctypes.c_int, [P, ctypes.c_int]),
        "pcap_activate": (ctypes.c_int, [P]),
        "pcap_datalink": (ctypes.c_int, [P]),
        "pcap_compile": (ctypes.c_int, [P, ctypes.POINTER(_BpfProgram), ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32]),
        "pcap_setfilter": (ctypes.c_int, [P, ctypes.POINTER(_BpfProgram)]),
        "pcap_freecode": (None, [ctypes.POINTER(_BpfProgram)]),
        "pcap_next_ex": (ctypes.c_int, [P, ctypes.POINTER(ctypes.POINTER(_PktHdr)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]),
        "pcap_breakloop": (None, [P]),
        "pcap_geterr": (ctypes.c_char_p, [P]),
        "pcap_statustostr": (ctypes.c_char_p, [ctypes.c_int]),
        "pcap_close": (None, [P]),
        "pcap_lib_version": (ctypes.c_char_p, []),
        "pcap_setnonblock": (ctypes.c_int, [P, ctypes.c_int, ctypes.c_char_p]),
    }
    if sys.platform != "win32":
        sig["pcap_get_selectable_fd"] = (ctypes.c_int, [P])
    for fname, (restype, argtypes) in sig.items():
        fn = getattr(lib, fname)
        fn.restype, fn.argtypes = restype, argtypes
    _lib = lib
    return lib


def lib_version() -> str:
    return load_library().pcap_lib_version().decode(errors="replace")


@dataclass
class Device:
    name: str
    description: str
    flags: int
    addresses: list[str] = field(default_factory=list)

    @property
    def loopback(self) -> bool:
        return bool(self.flags & PCAP_IF_LOOPBACK)

    @property
    def usable(self) -> bool:
        """Up, and not reported as disconnected."""
        up = bool(self.flags & PCAP_IF_UP) or sys.platform == "win32"  # Npcap does not always set UP
        return up and (self.flags & PCAP_IF_CONNECTION_STATUS) != PCAP_IF_DISCONNECTED


def list_devices() -> list[Device]:
    lib = load_library()
    errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
    head = ctypes.POINTER(_PcapIf)()
    if lib.pcap_findalldevs(ctypes.byref(head), errbuf) != 0:
        raise PcapError(errbuf.value.decode(errors="replace"))
    devices: list[Device] = []
    try:
        node = head
        while node:
            item = node.contents
            devices.append(Device(
                name=item.name.decode(errors="replace"),
                description=(item.description or b"").decode(errors="replace"),
                flags=item.flags,
                addresses=_addresses(item.addresses),
            ))
            node = item.next
    finally:
        if head:
            lib.pcap_freealldevs(head)
    return devices


def _addresses(ptr) -> list[str]:
    out = []
    while ptr:
        a = ptr.contents
        if a.addr:
            family = a.addr.contents.sa_family
            # read only as many bytes as that address family's sockaddr really has
            if family == socket.AF_INET:
                raw = ctypes.string_at(a.addr, 8)
                out.append(socket.inet_ntop(socket.AF_INET, raw[4:8]))
            elif family in _AF_INET6_VALUES:
                raw = ctypes.string_at(a.addr, 24)
                out.append(socket.inet_ntop(socket.AF_INET6, raw[8:24]))
        ptr = a.next
    return out


class Handle:
    """An open capture (live device or pcap file)."""

    def __init__(self, ptr, lib, source: str, timeout: float | None = None):
        self._p, self._lib, self.source = ptr, lib, source
        self.linktype = lib.pcap_datalink(ptr)
        self._fd = -1
        self._timeout = timeout
        self._hdr = ctypes.POINTER(_PktHdr)()
        self._data = ctypes.POINTER(ctypes.c_ubyte)()

    @classmethod
    def open_live(cls, device: str, snaplen: int = 2048, timeout_ms: int = 250,
                  buffer_size: int = 8 * 1024 * 1024, bpf: str | None = "ip or ip6") -> "Handle":
        lib = load_library()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        p = lib.pcap_create(device.encode(), errbuf)
        if not p:
            raise PcapError(errbuf.value.decode(errors="replace"))
        lib.pcap_set_snaplen(p, snaplen)
        lib.pcap_set_promisc(p, 0)  # only this machine's traffic
        lib.pcap_set_timeout(p, timeout_ms)
        lib.pcap_set_buffer_size(p, buffer_size)
        rc = lib.pcap_activate(p)
        if rc < 0:
            msg = (lib.pcap_geterr(p) or b"").decode(errors="replace") or lib.pcap_statustostr(rc).decode()
            lib.pcap_close(p)
            raise PcapError(f"{device}: {msg}", permission=(rc == PCAP_ERROR_PERM_DENIED))
        h = cls(p, lib, device, timeout_ms / 1000)
        if bpf:
            h.set_filter(bpf)
        if sys.platform != "win32":
            # Linux (TPACKET_V3) does not return on the read timeout while no packets arrive, so a
            # capture thread could never be stopped. Use non-blocking reads and wait with select().
            fd = lib.pcap_get_selectable_fd(p)
            errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
            if fd >= 0 and lib.pcap_setnonblock(p, 1, errbuf) == 0:
                h._fd = fd
        return h

    @classmethod
    def open_offline(cls, path: str) -> "Handle":
        lib = load_library()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        p = lib.pcap_open_offline(os.fsencode(path), errbuf)
        if not p:
            raise PcapError(errbuf.value.decode(errors="replace"))
        return cls(p, lib, path)

    def set_filter(self, expression: str) -> None:
        prog = _BpfProgram()
        if self._lib.pcap_compile(self._p, ctypes.byref(prog), expression.encode(), 1, 0xFFFFFFFF) != 0:
            raise PcapError(f"bad filter {expression!r}: {self._lib.pcap_geterr(self._p).decode(errors='replace')}")
        try:
            if self._lib.pcap_setfilter(self._p, ctypes.byref(prog)) != 0:
                raise PcapError(self._lib.pcap_geterr(self._p).decode(errors="replace"))
        finally:
            self._lib.pcap_freecode(ctypes.byref(prog))

    def next(self) -> tuple[float, bytes, int] | None | bool:
        """(timestamp, captured bytes, wire length); None on timeout; False at end of file."""
        rc = self._lib.pcap_next_ex(self._p, ctypes.byref(self._hdr), ctypes.byref(self._data))
        if rc == 0 and self._fd >= 0:
            select.select([self._fd], [], [], self._timeout)
            rc = self._lib.pcap_next_ex(self._p, ctypes.byref(self._hdr), ctypes.byref(self._data))
        if rc == 1:
            h = self._hdr.contents
            return h.ts.tv_sec + h.ts.tv_usec / 1e6, ctypes.string_at(self._data, h.caplen), h.len
        if rc == 0:
            return None
        if rc == -2:
            return False
        raise PcapError((self._lib.pcap_geterr(self._p) or b"").decode(errors="replace"))

    def breakloop(self) -> None:
        if self._p:
            self._lib.pcap_breakloop(self._p)

    def close(self) -> None:
        if self._p:
            self._lib.pcap_close(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
