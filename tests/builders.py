"""Build synthetic frames, DNS answers, TLS ClientHellos and pcap files for tests."""
from __future__ import annotations

import socket
import struct


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def ipv6(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + payload


def tcp(sport: int, dport: int, payload: bytes = b"", flags: int = 0x18) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ether(ip_packet: bytes, v6: bool = False, vlan: bool = False) -> bytes:
    macs = b"\x02" * 6 + b"\x04" * 6
    ethertype = 0x86DD if v6 else 0x0800
    if vlan:
        return macs + struct.pack("!HHH", 0x8100, 42, ethertype) + ip_packet
    return macs + struct.pack("!H", ethertype) + ip_packet


def sll(ip_packet: bytes, pkttype: int, v6: bool = False) -> bytes:
    return struct.pack("!HHH8sH", pkttype, 1, 6, b"\x02" * 8, 0x86DD if v6 else 0x0800) + ip_packet


def sll2(ip_packet: bytes, pkttype: int) -> bytes:
    return struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, pkttype, 6, b"\x02" * 8) + ip_packet


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def dns_response(qname: str, answers: list[tuple[str, int, bytes]]) -> bytes:
    """answers: (owner, rtype, rdata). Owner == qname is written as a compression pointer."""
    msg = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    msg += dns_name(qname) + struct.pack("!HH", 1, 1)
    for owner, rtype, rdata in answers:
        owner_bytes = b"\xc0\x0c" if owner == qname else dns_name(owner)
        msg += owner_bytes + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return msg


def client_hello(sni: str | None, padding_ext: int = 0, sni_last: bool = False) -> bytes:
    exts = b""
    pad = struct.pack("!HH", 21, padding_ext) + b"\x00" * padding_ext if padding_ext else b""
    sni_ext = b""
    if sni:
        name = sni.encode()
        server_name_list = struct.pack("!BH", 0, len(name)) + name
        sni_ext = struct.pack("!HHH", 0, len(server_name_list) + 2, len(server_name_list)) + server_name_list
    exts = (pad + sni_ext) if sni_last else (sni_ext + pad)
    exts += struct.pack("!HH", 43, 3) + b"\x02\x03\x04"  # supported_versions
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def write_pcap(path, frames: list[tuple[float, bytes]], linktype: int = 1) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, frame in frames:
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame), len(frame)))
            fh.write(frame)
