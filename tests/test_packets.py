import socket

import pytest

from netscope import packets as pk
from builders import (client_hello, dns_response, ether, ipv4, ipv6, sll, sll2, tcp, udp)


def test_ethernet_ipv4_tcp():
    frame = ether(ipv4("192.168.1.10", "93.184.216.34", 6, tcp(50000, 443, b"hello")))
    p = pk.parse_frame(pk.DLT_EN10MB, frame, len(frame), 1.5)
    assert (p.src, p.dst, p.proto, p.sport, p.dport) == ("192.168.1.10", "93.184.216.34", "tcp", 50000, 443)
    assert p.length == 20 + 20 + 5
    assert p.payload == b"hello"
    assert p.direction is None


def test_vlan_and_ipv6_udp():
    frame = ether(ipv6("2001:db8::1", "2001:db8::2", 17, udp(5353, 53, b"q")), v6=True, vlan=True)
    p = pk.parse_frame(pk.DLT_EN10MB, frame, len(frame))
    assert (p.src, p.dst, p.proto, p.sport, p.dport, p.payload) == ("2001:db8::1", "2001:db8::2", "udp", 5353, 53, b"q")
    assert p.length == 40 + 8 + 1


def test_ipv6_extension_header_is_skipped():
    hop_by_hop = bytes([17, 0]) + b"\x00" * 6  # next header UDP, length 0 (= 8 bytes)
    pkt = ipv6("fe80::1", "ff02::fb", 0, hop_by_hop + udp(5353, 5353, b"x"))
    p = pk.parse_ip(pkt, 0, len(pkt))
    assert (p.proto, p.sport, p.dport) == ("udp", 5353, 5353)


@pytest.mark.parametrize("pkttype,expected", [(4, "out"), (0, "in"), (2, "in")])
def test_linux_cooked_direction(pkttype, expected):
    frame = sll(ipv4("10.0.0.2", "1.1.1.1", 17, udp(40000, 53)), pkttype)
    assert pk.parse_frame(pk.DLT_LINUX_SLL, frame, len(frame)).direction == expected
    frame2 = sll2(ipv4("10.0.0.2", "1.1.1.1", 17, udp(40000, 53)), pkttype)
    assert pk.parse_frame(pk.DLT_LINUX_SLL2, frame2, len(frame2)).direction == expected


def test_other_hosts_traffic_is_ignored():
    frame = sll(ipv4("10.0.0.7", "10.0.0.8", 6, tcp(1, 2)), 3)
    assert pk.parse_frame(pk.DLT_LINUX_SLL, frame, len(frame)) is None


def test_non_ip_and_truncated_frames():
    arp = b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28
    assert pk.parse_frame(pk.DLT_EN10MB, arp, len(arp)) is None
    assert pk.parse_frame(pk.DLT_EN10MB, b"\x00" * 10, 10) is None
    assert pk.parse_frame(pk.DLT_EN10MB, ether(b"\x45\x00"), 16) is None
    assert pk.parse_frame(999, b"\x00" * 60, 60) is None


def test_ipv4_tso_zero_length_uses_wire_length():
    pkt = bytearray(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1, 2, b"abc")))
    pkt[2:4] = b"\x00\x00"
    p = pk.parse_frame(pk.DLT_RAW, bytes(pkt), 9000)
    assert p.length == 9000


def test_ipv4_non_first_fragment_has_no_ports():
    pkt = bytearray(ipv4("10.0.0.1", "10.0.0.2", 17, udp(1, 2, b"x" * 20)))
    pkt[6:8] = (185).to_bytes(2, "big")
    p = pk.parse_ip(bytes(pkt), 0, len(pkt))
    assert (p.proto, p.sport, p.dport) == ("udp", 0, 0)


def test_dns_answers_follow_cname_to_question():
    a = socket.inet_aton("93.184.216.34")
    msg = dns_response("www.example.com", [
        ("www.example.com", 5, b"\x03cdn\x07example\x03net\x00"),
        ("cdn.example.net", 1, a),
        ("cdn.example.net", 28, socket.inet_pton(socket.AF_INET6, "2606:2800::1")),
    ])
    assert pk.parse_dns_answers(msg) == [("www.example.com", "93.184.216.34"), ("www.example.com", "2606:2800::1")]


def test_dns_query_and_garbage_return_nothing():
    query = bytearray(dns_response("x.test", []))
    query[2] = 0x01  # QR bit cleared: a query
    assert pk.parse_dns_answers(bytes(query)) == []
    assert pk.parse_dns_answers(b"\x00" * 5) == []
    assert pk.parse_dns_answers(b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\xc0\x0c") == []  # pointer loop


def test_tls_sni_single_segment():
    assert pk.parse_tls_sni(client_hello("Login.Example.COM")) == (pk.TLS_DONE, "login.example.com")


def test_tls_sni_split_over_segments_after_large_key_share():
    hello = client_hello("api.example.org", padding_ext=1800, sni_last=True)  # like a post-quantum key share
    assert pk.parse_tls_sni(hello[:1200]) == (pk.TLS_INCOMPLETE, None)
    assert pk.parse_tls_sni(hello) == (pk.TLS_DONE, "api.example.org")


def test_tls_without_sni_and_non_tls():
    assert pk.parse_tls_sni(client_hello(None)) == (pk.TLS_DONE, None)
    assert pk.parse_tls_sni(b"GET / HTTP/1.1\r\n")[0] == pk.TLS_NOT_TLS


def test_http_host():
    assert pk.parse_http_host(b"GET /x HTTP/1.1\r\nHost: Example.org\r\nAccept: */*\r\n\r\n") == (True, "example.org")
    assert pk.parse_http_host(b"\x16\x03\x01") == (False, None)


def test_port_guess():
    assert pk.guess_by_port("udp", 50000, 53) == "DNS"
    assert pk.guess_by_port("tcp", 22, 51234) == "SSH"
    assert pk.guess_by_port("tcp", 50000, 50001) is None
