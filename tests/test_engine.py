import socket

from netscope import packets as pk
from netscope.engine import Engine
from netscope.sockets import ProcessCache, ProcessInfo, Socket, SocketTable
from builders import client_hello, dns_response, ipv4, tcp, udp

LOCAL = "192.168.1.10"
REMOTE = "203.0.113.5"


class FakeProcesses(ProcessCache):
    def get(self, pid):
        return ProcessInfo(-1 if pid is None else pid, {None: "(unattributed)", 100: "browser", 200: "sshd"}.get(pid, f"p{pid}"))


def engine_with(sockets) -> Engine:
    e = Engine(processes=FakeProcesses())
    e.set_local_addresses({LOCAL})
    e.set_socket_table(SocketTable(sockets))
    return e


def pkt(src, dst, proto, sport, dport, payload=b"", ts=1000.0, direction=None, flags=0x18):
    ip = ipv4(src, dst, 6 if proto == "tcp" else 17,
              tcp(sport, dport, payload, flags) if proto == "tcp" else udp(sport, dport, payload))
    p = pk.parse_ip(ip, 0, len(ip), ts, direction)
    return p


def test_bytes_are_attributed_to_the_owning_process_and_direction():
    e = engine_with([Socket("tcp", LOCAL, 50000, REMOTE, 443, "ESTABLISHED", 100)])
    e.tick(999.0)
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50000, 443, b"x" * 60))          # upload: 100 bytes on the wire
    e.ingest(pkt(REMOTE, LOCAL, "tcp", 443, 50000, b"y" * 960))         # download: 1000 bytes
    snap = e.tick(1001.0)  # 2 seconds later
    (c,) = snap.conns
    assert (c.pid, c.process, c.state, c.tx, c.rx) == (100, "browser", "ESTABLISHED", 100, 1000)
    assert (c.tx_rate, c.rx_rate) == (50.0, 500.0)
    proc = next(p for p in snap.procs if p.pid == 100)
    assert (proc.rx, proc.tx, proc.rx_rate, proc.conns) == (1000, 100, 500.0, 1)
    assert (snap.rx_total, snap.tx_total) == (1000, 100)


def test_rates_reset_each_tick_but_totals_accumulate():
    e = engine_with([Socket("tcp", LOCAL, 50000, REMOTE, 443, "ESTABLISHED", 100)])
    e.tick(0.5)
    e.ingest(pkt(REMOTE, LOCAL, "tcp", 443, 50000, b"y" * 960))
    e.tick(1.5)
    snap = e.tick(2.5)
    (c,) = snap.conns
    assert c.rx == 1000 and c.rx_rate == 0


def test_udp_to_many_remotes_is_attributed_through_the_bound_port():
    e = engine_with([Socket("udp", "0.0.0.0", 41000, "", 0, "", 100)])
    e.ingest(pkt(LOCAL, "1.1.1.1", "udp", 41000, 53, b"q"))
    e.ingest(pkt(LOCAL, "8.8.8.8", "udp", 41000, 53, b"q"))
    snap = e.tick(1001.0)
    assert {c.rip for c in snap.conns} == {"1.1.1.1", "8.8.8.8"}
    assert all(c.pid == 100 and c.app == "DNS" for c in snap.conns)


def test_late_socket_table_resolves_unattributed_flows():
    e = engine_with([])
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50001, 443))
    e.set_socket_table(SocketTable([Socket("tcp", LOCAL, 50001, REMOTE, 443, "ESTABLISHED", 100)]))
    (c,) = e.tick(1001.0).conns
    assert c.pid == 100


def test_unknown_owner_is_grouped_as_unattributed():
    e = engine_with([])
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50002, 443))
    snap = e.tick(1001.0)
    assert snap.conns[0].process == "(unattributed)"
    assert snap.procs[0].pid is None


def test_sni_dns_and_http_labels():
    e = engine_with([])
    hello = client_hello("accounts.example.com", padding_ext=1800, sni_last=True)
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50003, 443, hello[:1400]))
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50003, 443, hello[1400:]))
    e.ingest(pkt("198.51.100.1", LOCAL, "udp", 53, 41000,
                 dns_response("cdn.example.net", [("cdn.example.net", 1, socket.inet_aton("198.51.100.20"))])))
    e.ingest(pkt(LOCAL, "198.51.100.20", "tcp", 50004, 8080, b"x"))
    e.ingest(pkt(LOCAL, "198.51.100.30", "tcp", 50005, 80, b"GET / HTTP/1.1\r\nHost: plain.example\r\n\r\n"))
    by_port = {c.lport: c for c in e.tick(1001.0).conns}
    assert (by_port[50003].app, by_port[50003].host, by_port[50003].host_src) == ("TLS", "accounts.example.com", "sni")
    assert (by_port[50004].host, by_port[50004].host_src) == ("cdn.example.net", "dns")
    assert (by_port[50005].app, by_port[50005].host) == ("HTTP", "plain.example")


def test_tls_buffer_is_dropped_after_detection():
    e = engine_with([])
    e.ingest(pkt(LOCAL, REMOTE, "tcp", 50006, 443, client_hello("a.example")))
    f = next(iter(e.flows.values()))
    assert f.tls_buf is None and f.inspect_left == 0


def test_loopback_without_direction_credits_both_ends_and_is_not_in_totals():
    e = engine_with([Socket("tcp", "127.0.0.1", 5432, "127.0.0.1", 50010, "ESTABLISHED", 200),
                     Socket("tcp", "127.0.0.1", 50010, "127.0.0.1", 5432, "ESTABLISHED", 100)])
    e.ingest(pkt("127.0.0.1", "127.0.0.1", "tcp", 50010, 5432, b"x" * 60))
    snap = e.tick(1001.0)
    by_pid = {c.pid: c for c in snap.conns}
    assert by_pid[100].tx == 100 and by_pid[200].rx == 100
    assert all(c.loopback for c in snap.conns)
    assert snap.rx_rate == snap.tx_rate == 0 and snap.rx_total == 0


def test_cooked_capture_direction_wins_over_address_guess():
    e = engine_with([])
    e.ingest(pkt(LOCAL, "203.0.113.1", "udp", 1, 2, b"x", direction="in"))  # e.g. our own SNAT'd address
    (c,) = e.tick(1001.0).conns
    assert (c.lip, c.lport, c.rport, c.rx, c.tx) == ("203.0.113.1", 2, 1, 29, 0)


def test_linux_loopback_incoming_copy_credits_both_ends_and_outgoing_copy_is_ignored():
    e = engine_with([])
    e.ingest(pkt("127.0.0.1", "127.0.0.1", "tcp", 50010, 5432, b"x" * 60, direction="out"))
    e.ingest(pkt("127.0.0.1", "127.0.0.1", "tcp", 50010, 5432, b"x" * 60, direction="in"))
    by_port = {c.lport: c for c in e.tick(1001.0).conns}
    assert (by_port[50010].tx, by_port[50010].rx) == (100, 0)
    assert (by_port[5432].rx, by_port[5432].tx) == (100, 0)


def test_listening_sockets_and_socket_only_connections():
    e = engine_with([Socket("tcp", "0.0.0.0", 22, "", 0, "LISTEN", 200),
                     Socket("tcp", "127.0.0.1", 631, "", 0, "LISTEN", 300),
                     Socket("tcp", LOCAL, 22, REMOTE, 60000, "ESTABLISHED", 200)])
    snap = e.tick(1001.0)
    assert {(x.lport, x.exposure) for x in snap.listening} == {(22, "all interfaces"), (631, "loopback only")}
    (c,) = snap.conns
    assert (c.state, c.app, c.rx) == ("ESTABLISHED", "SSH", 0)
    sshd = next(p for p in snap.procs if p.pid == 200)
    assert (sshd.listening, sshd.conns) == (1, 1)


def test_idle_flows_expire():
    e = engine_with([])
    e.flow_idle_timeout = 5
    e.ingest(pkt(LOCAL, REMOTE, "udp", 41000, 9999, b"x", ts=1000.0))
    assert len(e.tick(1001.0).conns) == 1
    e.tick(1010.0)
    assert e.tick(1011.0).conns == []


def test_series_track_total_process_and_remote():
    e = engine_with([Socket("tcp", LOCAL, 50000, REMOTE, 443, "ESTABLISHED", 100)])
    e.tick(999.0)
    e.ingest(pkt(REMOTE, LOCAL, "tcp", 443, 50000, b"y" * 960))
    e.tick(1000.0)
    assert e.series_for("total", None)[-1][1] == 1000
    assert e.series_for("pid", 100)[-1][1] == 1000
    assert e.series_for("ip", REMOTE)[-1][1] == 1000
    assert e.series_for("port", 443)[-1][1] == 1000
