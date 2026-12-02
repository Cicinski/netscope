import json
import socket

import pytest

from netscope import cli, pcap
from netscope.alerts import AlertEngine, AlertRules
from netscope.engine import ConnRow, ListenRow, ProcRow, Snapshot
from netscope.history import History
from builders import client_hello, dns_response, ether, ipv4, tcp, udp, write_pcap

try:
    pcap.load_library()
    HAVE_PCAP = True
except pcap.PcapUnavailable:
    HAVE_PCAP = False

needs_pcap = pytest.mark.skipif(not HAVE_PCAP, reason="libpcap / Npcap not installed")


def sample_capture(path):
    frames = [
        (100.0, ether(ipv4("192.168.1.10", "198.51.100.1", 17, udp(41000, 53, b"q")))),
        (100.1, ether(ipv4("198.51.100.1", "192.168.1.10", 17, udp(53, 41000, dns_response(
            "auth.example.com", [("auth.example.com", 1, socket.inet_aton("203.0.113.9"))]))))),
        (100.2, ether(ipv4("192.168.1.10", "203.0.113.9", 6, tcp(50000, 443, client_hello("auth.example.com"))))),
        (100.3, ether(ipv4("203.0.113.9", "192.168.1.10", 6, tcp(443, 50000, b"z" * 1000)))),
        (101.0, ether(b"\x00" * 20)),  # junk, must be skipped
    ]
    write_pcap(path, frames)


@needs_pcap
def test_offline_handle_reads_frames(tmp_path):
    f = tmp_path / "c.pcap"
    sample_capture(f)
    with pcap.Handle.open_offline(str(f)) as h:
        assert h.linktype == 1
        first = h.next()
        assert first[0] == pytest.approx(100.0) and first[2] == len(first[1])
        n = 1
        while h.next() is not False:
            n += 1
    assert n == 5


@needs_pcap
def test_offline_handle_rejects_garbage(tmp_path):
    f = tmp_path / "bad.pcap"
    f.write_bytes(b"not a capture")
    with pytest.raises(pcap.PcapError):
        pcap.Handle.open_offline(str(f))


@needs_pcap
def test_bpf_filter_compiles_on_offline_handle(tmp_path):
    f = tmp_path / "c.pcap"
    sample_capture(f)
    with pcap.Handle.open_offline(str(f)) as h:
        h.set_filter("tcp port 443")
        n = 0
        while h.next() is not False:
            n += 1
    assert n == 2
    with pcap.Handle.open_offline(str(f)) as h, pytest.raises(pcap.PcapError):
        h.set_filter("this is not bpf")


@needs_pcap
def test_cli_replay_json(tmp_path, capsys):
    f = tmp_path / "c.pcap"
    sample_capture(f)
    assert cli.main(["--read", str(f), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    tls = next(c for c in out["connections"] if c["rport"] == 443)
    assert (tls["host"], tls["host_src"], tls["app"], tls["rx"]) == ("auth.example.com", "sni", "TLS", 1040)
    dns = next(c for c in out["connections"] if c["rport"] == 53)
    assert dns["app"] == "DNS" and dns["rx"] > 0


@needs_pcap
def test_cli_replay_table(tmp_path, capsys):
    f = tmp_path / "c.pcap"
    sample_capture(f)
    assert cli.main(["--read", str(f)]) == 0
    out = capsys.readouterr().out
    assert "auth.example.com" in out and "(pcap file)" in out


def snap(ts, conns=(), listening=(), procs=(), interval=1.0, rx_rate=0.0, tx_rate=0.0):
    return Snapshot(ts, interval, list(procs), list(conns), list(listening), rx_rate, tx_rate)


def conn(process="browser", rip="203.0.113.9", rport=443, host="", host_src="", rx_rate=0.0, rx=1, state="ESTABLISHED"):
    return ConnRow("tcp", "192.168.1.10", 50000, rip, rport, state, 100, process, rx=rx, rx_rate=rx_rate,
                   host=host, host_src=host_src)


def test_history_records_minutes_and_exports(tmp_path):
    h = History(tmp_path / "h.sqlite3")
    h.record(snap(6000.0, [conn(rx_rate=500.0, host="a.example", host_src="sni")], rx_rate=500.0))
    h.record(snap(6001.0, [conn(rx_rate=300.0, host="a.example", host_src="sni")], rx_rate=300.0))
    h.record(snap(6061.0, [conn(process="curl", rip="198.51.100.7", rx_rate=100.0)], rx_rate=100.0))
    assert h.top_processes(5000, 7000) == [("browser", 800, 0, 1), ("curl", 100, 0, 1)]
    remotes = h.top_remotes(5000, 7000)
    assert remotes[0][:4] == ("a.example", "203.0.113.9", 800, 0)
    assert sum(rx for _, rx, _ in h.totals(5000, 7000)) == 900
    out = tmp_path / "x.csv"
    assert h.export(5000, 7000, out) == 2
    assert out.read_text().splitlines()[0].startswith("time,process,pid")
    js = tmp_path / "x.json"
    h.export(5000, 7000, js)
    assert {r["process"] for r in json.loads(js.read_text())} == {"browser", "curl"}
    h.close()


def test_history_retention_prunes_old_rows(tmp_path):
    h = History(tmp_path / "h.sqlite3", retention_days=1)
    h.record(snap(1000.0, [conn(rx_rate=10.0)], rx_rate=10.0))
    h.flush()
    h.prune(1000.0 + 2 * 86400)
    assert h.totals(0, 10**9) == [] and h.top_processes(0, 10**9) == []


def test_csv_export_neutralises_formulas(tmp_path):
    h = History(tmp_path / "h.sqlite3")
    h.record(snap(6000.0, [conn(process="=HYPERLINK(\"x\")", rx_rate=10.0)], rx_rate=10.0))
    out = tmp_path / "x.csv"
    h.export(0, 10**9, out)
    assert "'=HYPERLINK" in out.read_text()


def test_alerts_new_peer_listener_and_learning(tmp_path):
    h = History(tmp_path / "h.sqlite3")
    a = AlertEngine(h, AlertRules(learning_seconds=60), now=1000.0)
    # during learning on a fresh database: remembered, not alerted
    assert a.check(snap(1010.0, [conn(rip="203.0.113.1")])) == []
    alerts = a.check(snap(1100.0, [conn(rip="203.0.113.1"), conn(rip="203.0.113.2", host="new.example", host_src="sni")],
                          [ListenRow("tcp", "0.0.0.0", 8080, 300, "devserver", "all interfaces"),
                           ListenRow("udp", "0.0.0.0", 51234, 100, "browser", "all interfaces")]))
    assert [x.kind for x in alerts] == ["new-peer", "new-listener"]
    assert "new.example (203.0.113.2)" in alerts[0].message and "8080" in alerts[1].message
    # a second engine on the same (no longer fresh) database alerts immediately, but not for known peers
    b = AlertEngine(h, AlertRules(), now=2000.0)
    assert b.learn_until == 0
    assert b.check(snap(2001.0, [conn(rip="203.0.113.1")])) == []
    h.close()


def test_alerts_ignore_multicast_and_idle_sockets():
    a = AlertEngine(rules=AlertRules(learning_seconds=0), now=0)
    assert a.check(snap(1.0, [conn(rip="224.0.0.251"), conn(rip="203.0.113.3", rx=0, state="TIME_WAIT")])) == []


def test_threshold_fires_once_per_episode():
    a = AlertEngine(rules=AlertRules(threshold_mbps=1, threshold_seconds=3, new_peer=False, new_listener=False), now=0)
    procs = [ProcRow(100, "updater", rx_rate=2e6)]
    fired = [a.check(snap(float(t), procs=procs, rx_rate=2e6)) for t in range(6)]
    assert [len(x) for x in fired] == [0, 0, 2, 0, 0, 0]  # total + process, once
    a.check(snap(7.0, procs=[ProcRow(100, "updater")]))
    assert [len(a.check(snap(float(t), procs=procs, rx_rate=2e6))) for t in range(8, 11)] == [0, 0, 2]


def test_rules_round_trip():
    r = AlertRules(new_peer=False, threshold_mbps=2.5)
    assert AlertRules.from_dict(r.to_dict() | {"unknown": 1}) == r
