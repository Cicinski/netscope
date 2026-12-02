"""Header parsing for captured frames.

Only what netscope needs is decoded: link layer -> IPv4/IPv6 -> TCP/UDP ports, plus three small
application-layer readers (DNS answers, TLS ClientHello SNI, HTTP Host). Payload bytes are passed
on transiently for those readers and are never stored.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

# libpcap link-layer types (https://www.tcpdump.org/linktypes.html)
DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW = 12
DLT_RAW_ALT = 101
DLT_LOOP = 108
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

# Linux "cooked" capture packet types
_SLL_HOST, _SLL_BROADCAST, _SLL_MULTICAST, _SLL_OTHERHOST, _SLL_OUTGOING = 0, 1, 2, 3, 4

_ETH_IPV4, _ETH_IPV6, _ETH_VLAN, _ETH_QINQ = 0x0800, 0x86DD, 0x8100, 0x88A8

_PROTO_NAMES = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}
_IPV6_EXT_HEADERS = {0, 43, 60, 51}  # hop-by-hop, routing, destination options, AH
_IPV6_FRAGMENT = 44


@dataclass(slots=True)
class PacketInfo:
    """One IP packet, reduced to the fields netscope accounts on."""

    ts: float
    src: str
    dst: str
    proto: str            # "tcp", "udp", "icmp" or "ip:<n>"
    sport: int            # 0 when the protocol has no ports
    dport: int
    length: int           # bytes on the wire at the IP layer
    direction: str | None = None   # "in" / "out" when the link layer says so (Linux cooked capture)
    tcp_flags: int = 0
    payload: bytes = b""  # transport payload, transient: used for protocol detection, then dropped


def parse_frame(linktype: int, frame: bytes, wire_len: int, ts: float = 0.0) -> PacketInfo | None:
    """Decode one captured frame. Returns None for non-IP traffic or truncated headers."""
    direction = None
    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        off, ethertype = 14, struct.unpack_from("!H", frame, 12)[0]
        while ethertype in (_ETH_VLAN, _ETH_QINQ) and len(frame) >= off + 4:
            ethertype = struct.unpack_from("!H", frame, off + 2)[0]
            off += 4
        if ethertype not in (_ETH_IPV4, _ETH_IPV6):
            return None
    elif linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        pkttype = struct.unpack_from("!H", frame, 0)[0]
        if struct.unpack_from("!H", frame, 14)[0] not in (_ETH_IPV4, _ETH_IPV6):
            return None
        direction, off = _sll_direction(pkttype), 16
        if direction == "skip":
            return None
    elif linktype == DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None
        if struct.unpack_from("!H", frame, 0)[0] not in (_ETH_IPV4, _ETH_IPV6):
            return None
        direction, off = _sll_direction(frame[10]), 20
        if direction == "skip":
            return None
    elif linktype in (DLT_NULL, DLT_LOOP):
        off = 4
    elif linktype in (DLT_RAW, DLT_RAW_ALT, 14):
        off = 0
    else:
        return None
    return parse_ip(frame, off, wire_len - off, ts, direction)


def _sll_direction(pkttype: int) -> str | None:
    if pkttype == _SLL_OUTGOING:
        return "out"
    if pkttype in (_SLL_HOST, _SLL_BROADCAST, _SLL_MULTICAST):
        return "in"
    return "skip"  # another host's traffic seen in promiscuous mode: not this machine's


def parse_ip(buf: bytes, off: int, wire_len: int, ts: float = 0.0, direction: str | None = None) -> PacketInfo | None:
    if len(buf) < off + 1:
        return None
    version = buf[off] >> 4
    if version == 4:
        if len(buf) < off + 20:
            return None
        ihl = (buf[off] & 0x0F) * 4
        total = struct.unpack_from("!H", buf, off + 2)[0]
        frag = struct.unpack_from("!H", buf, off + 6)[0] & 0x1FFF
        proto_num = buf[off + 9]
        src = socket.inet_ntop(socket.AF_INET, buf[off + 12:off + 16])
        dst = socket.inet_ntop(socket.AF_INET, buf[off + 16:off + 20])
        if total == 0:  # TCP segmentation offload: the kernel leaves the length unset
            total = wire_len
        l4, end = off + ihl, off + total
        if frag:  # a non-first fragment carries no transport header
            return PacketInfo(ts, src, dst, _proto_name(proto_num), 0, 0, total, direction)
    elif version == 6:
        if len(buf) < off + 40:
            return None
        payload_len = struct.unpack_from("!H", buf, off + 4)[0]
        proto_num = buf[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, buf[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, buf[off + 24:off + 40])
        total = (payload_len + 40) if payload_len else wire_len
        l4, end = off + 40, off + total
        while proto_num in _IPV6_EXT_HEADERS or proto_num == _IPV6_FRAGMENT:
            if len(buf) < l4 + 8:
                return PacketInfo(ts, src, dst, _proto_name(proto_num), 0, 0, total, direction)
            if proto_num == _IPV6_FRAGMENT:
                frag_off = struct.unpack_from("!H", buf, l4 + 2)[0] >> 3
                proto_num, l4 = buf[l4], l4 + 8
                if frag_off:
                    return PacketInfo(ts, src, dst, _proto_name(proto_num), 0, 0, total, direction)
            elif proto_num == 51:  # AH length is in 4-byte units
                proto_num, l4 = buf[l4], l4 + (buf[l4 + 1] + 2) * 4
            else:
                proto_num, l4 = buf[l4], l4 + (buf[l4 + 1] + 1) * 8
    else:
        return None

    name = _proto_name(proto_num)
    end = min(end, len(buf))
    if proto_num == 6 and len(buf) >= l4 + 20:
        sport, dport = struct.unpack_from("!HH", buf, l4)
        data_off = (buf[l4 + 12] >> 4) * 4
        flags = buf[l4 + 13]
        return PacketInfo(ts, src, dst, name, sport, dport, total, direction, flags, bytes(buf[l4 + data_off:end]))
    if proto_num == 17 and len(buf) >= l4 + 8:
        sport, dport = struct.unpack_from("!HH", buf, l4)
        return PacketInfo(ts, src, dst, name, sport, dport, total, direction, 0, bytes(buf[l4 + 8:end]))
    return PacketInfo(ts, src, dst, name, 0, 0, total, direction)


def _proto_name(num: int) -> str:
    return _PROTO_NAMES.get(num, f"ip:{num}")


# --------------------------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------------------------

def parse_dns_answers(msg: bytes) -> list[tuple[str, str]]:
    """Return (queried name, address) pairs from the A/AAAA answers of a DNS response.

    CNAME chains are followed back to the name that was asked for, because that is the name a
    person recognises ("www.example.com", not "e1234.cdn.example.net").
    """
    try:
        if len(msg) < 12:
            return []
        flags, qdcount, ancount = struct.unpack_from("!HHH", msg, 2)
        if not flags & 0x8000 or flags & 0x000F:  # not a response, or an error rcode
            return []
        off = 12
        for _ in range(qdcount):
            _, off = _dns_name(msg, off)
            off += 4
        cname_to_owner: dict[str, str] = {}
        out: list[tuple[str, str]] = []
        for _ in range(ancount):
            owner, off = _dns_name(msg, off)
            rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
            off += 10
            rdata_off = off
            off += rdlen
            if off > len(msg):
                break
            if rtype == 5:  # CNAME
                target, _ = _dns_name(msg, rdata_off)
                cname_to_owner[target] = cname_to_owner.get(owner, owner)
            elif rtype == 1 and rdlen == 4:
                out.append((cname_to_owner.get(owner, owner), socket.inet_ntop(socket.AF_INET, msg[rdata_off:off])))
            elif rtype == 28 and rdlen == 16:
                out.append((cname_to_owner.get(owner, owner), socket.inet_ntop(socket.AF_INET6, msg[rdata_off:off])))
        return out
    except (struct.error, IndexError, ValueError):
        return []


def _dns_name(msg: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    end, jumps = None, 0
    while True:
        length = msg[off]
        if length & 0xC0 == 0xC0:
            if jumps > 20:
                raise ValueError("DNS compression loop")
            ptr = struct.unpack_from("!H", msg, off)[0] & 0x3FFF
            end = end if end is not None else off + 2
            off, jumps = ptr, jumps + 1
            continue
        if length == 0:
            off += 1
            break
        labels.append(msg[off + 1:off + 1 + length].decode("ascii", "replace"))
        off += 1 + length
    return ".".join(labels).lower(), (end if end is not None else off)


# --------------------------------------------------------------------------------------------
# TLS ClientHello SNI
# --------------------------------------------------------------------------------------------

TLS_INCOMPLETE, TLS_DONE, TLS_NOT_TLS = "incomplete", "done", "not_tls"


def looks_like_tls_handshake(data: bytes) -> bool:
    return len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04


def parse_tls_sni(stream: bytes) -> tuple[str, str | None]:
    """Read the server name from the start of a client->server TLS stream.

    `stream` is the first bytes the client sent, possibly spread over several TCP segments.
    Returns (TLS_INCOMPLETE, None) when more bytes are needed, (TLS_DONE, sni_or_None) once the
    ClientHello has been read, or (TLS_NOT_TLS, None).
    """
    # Reassemble the handshake layer from (possibly several) TLS records.
    hs = bytearray()
    off = 0
    while True:
        if len(stream) < off + 5:
            break
        if stream[off] != 0x16 or stream[off + 1] != 0x03:
            return (TLS_NOT_TLS, None) if off == 0 else (TLS_DONE, None)
        rec_len = struct.unpack_from("!H", stream, off + 3)[0]
        hs += stream[off + 5:off + 5 + rec_len]
        if len(stream) < off + 5 + rec_len:
            break
        off += 5 + rec_len
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            break
    if len(hs) < 4:
        return TLS_INCOMPLETE, None
    if hs[0] != 1:  # not a ClientHello
        return TLS_NOT_TLS, None
    body_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + body_len:
        return TLS_INCOMPLETE, None
    try:
        return TLS_DONE, _sni_from_client_hello(bytes(hs[4:4 + body_len]))
    except (struct.error, IndexError, UnicodeDecodeError):
        return TLS_DONE, None


def _sni_from_client_hello(body: bytes) -> str | None:
    off = 2 + 32                                   # legacy_version, random
    off += 1 + body[off]                           # session id
    off += 2 + struct.unpack_from("!H", body, off)[0]   # cipher suites
    off += 1 + body[off]                           # compression methods
    if off + 2 > len(body):
        return None
    ext_end = off + 2 + struct.unpack_from("!H", body, off)[0]
    off += 2
    while off + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", body, off)
        off += 4
        if ext_type == 0:  # server_name
            p = off + 2
            while p + 3 <= off + ext_len:
                name_type, name_len = body[p], struct.unpack_from("!H", body, p + 1)[0]
                if name_type == 0:
                    return body[p + 3:p + 3 + name_len].decode("ascii").lower()
                p += 3 + name_len
            return None
        off += ext_len
    return None


# --------------------------------------------------------------------------------------------
# HTTP/1.x and other cleartext signatures
# --------------------------------------------------------------------------------------------

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http_host(data: bytes) -> tuple[bool, str | None]:
    """(is_http_request, Host header) for the first client segment of a TCP connection."""
    if not data.startswith(_HTTP_METHODS):
        return False, None
    head = data.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            return True, value.strip().decode("ascii", "replace").lower() or None
    return True, None


WELL_KNOWN_PORTS = {
    ("udp", 53): "DNS", ("tcp", 53): "DNS", ("udp", 5353): "mDNS", ("udp", 5355): "LLMNR",
    ("udp", 443): "QUIC", ("tcp", 443): "HTTPS", ("tcp", 80): "HTTP", ("tcp", 22): "SSH",
    ("udp", 123): "NTP", ("udp", 67): "DHCP", ("udp", 68): "DHCP", ("udp", 546): "DHCPv6",
    ("udp", 547): "DHCPv6", ("tcp", 853): "DoT", ("tcp", 993): "IMAPS", ("tcp", 995): "POP3S",
    ("tcp", 465): "SMTPS", ("tcp", 587): "SMTP", ("tcp", 25): "SMTP", ("tcp", 3389): "RDP",
    ("udp", 1900): "SSDP", ("udp", 137): "NetBIOS", ("udp", 138): "NetBIOS", ("tcp", 445): "SMB",
    ("tcp", 139): "NetBIOS", ("tcp", 389): "LDAP", ("tcp", 636): "LDAPS", ("tcp", 88): "Kerberos",
    ("udp", 88): "Kerberos", ("tcp", 5432): "PostgreSQL", ("tcp", 3306): "MySQL",
    ("tcp", 6379): "Redis", ("tcp", 27017): "MongoDB", ("udp", 51820): "WireGuard",
    ("udp", 1194): "OpenVPN", ("udp", 3478): "STUN", ("udp", 19302): "STUN",
}


def guess_by_port(proto: str, lport: int, rport: int) -> str | None:
    return WELL_KNOWN_PORTS.get((proto, rport)) or WELL_KNOWN_PORTS.get((proto, lport))
