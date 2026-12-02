"""Grouping connections, group graph series, and alert noise controls."""
import time

from netscope.alerts import AlertEngine, AlertRules
from netscope.engine import ConnRow, Engine, Snapshot
from netscope.grouping import (conn_aspects, group_rows, group_target, matcher, match_key, selection_options,
                               site_of, flow_target)


def conn(rip, host="", pid=100, process="browser", rport=443, rx=1000, **kw):
    return ConnRow("tcp", "10.0.0.2", 40000 + hash((rip, rport)) % 20000, rip, rport, "ESTABLISHED", pid, process,
                   rx=rx, host=host, host_src="sni" if host else "", **kw)


def test_site_of():
    assert site_of("r3.o.lencr.org") == "lencr.org"
    assert site_of("www.bbc.co.uk") == "bbc.co.uk"
    assert site_of("abc.net.au") == "abc.net.au"
    assert site_of("93.243.107.34.bc.googleusercontent.com") == "googleusercontent.com"
    assert site_of("example.com.") == "example.com"
    assert site_of("localhost") == "localhost"
    assert site_of("1.2.3.4") == "1.2.3.4"
    assert site_of("") == ""


def test_group_rows_by_site_and_matcher():
    rows = [conn("1.1.1.1", "a.example.com"), conn("2.2.2.2", "b.example.com"), conn("3.3.3.3", "x.other.org"),
            conn("4.4.4.4")]
    groups = group_rows(rows, ("site",))
    assert sorted(len(v) for v in groups.values()) == [1, 1, 2]
    assert (("site", "4.4.4.4"),) in groups       # no host name: grouped by IP
    m = matcher((("site", "example.com"),))
    assert [c.rip for c in rows if m(c)] == ["1.1.1.1", "2.2.2.2"]
    assert match_key(rows[0], ("process", "site")) == (("process", 100), ("site", "example.com"))


def test_selection_options():
    a, b = conn("1.1.1.1", "a.example.com"), conn("2.2.2.2", "b.example.com", pid=200, process="mail")
    assert [label.split()[0] for label, _ in selection_options([flow_target(a)], [a])] == \
        [label.split()[0] for label, _ in conn_aspects(a)]
    opts = selection_options([flow_target(a), flow_target(b)], [a, b])
    assert opts[0][0] == "2 selected items" and len(opts[0][1]) == 2
    assert any(label.startswith("Their processes") for label, _ in opts)
    assert any(label.startswith("Their remote IPs") for label, _ in opts)


def test_engine_tracks_group_series_with_backfill():
    e = Engine()
    snap_conns = [conn("1.1.1.1", "a.example.com", rx_rate=100.0), conn("2.2.2.2", "b.example.com", rx_rate=50.0),
                  conn("3.3.3.3", "x.other.org", rx_rate=7.0)]
    for i in range(3):
        e._update_series(Snapshot(ts=1000.0 + i, interval=1, conns=snap_conns))
    members = [c for c in snap_conns if c.host.endswith("example.com")]
    t = group_target((("site", "example.com"),), "example.com", members)
    e.track(t.key, matcher(t.key[1]), t.members)
    assert [rx for _, rx, _ in e.series_for(*t.key)] == [150.0, 150.0, 150.0]   # back-filled
    e._update_series(Snapshot(ts=1003.0, interval=1, conns=snap_conns))
    assert e.series_for(*t.key)[-1][1] == 150.0
    e._update_series(Snapshot(ts=1004.0, interval=1, conns=[]))
    assert e.series_for(*t.key)[-1][1] == 0.0      # tracked: kept while idle
    e.untrack(t.key)
    assert t.key not in e.tracked


def _snap(conns):
    return Snapshot(ts=time.time(), interval=1, conns=conns)


def test_new_peer_alerts_once_per_site_and_list_only_by_default():
    eng = AlertEngine(rules=AlertRules(learning_seconds=0))
    alerts = eng.check(_snap([conn("1.1.1.1", "a.example.com"), conn("2.2.2.2", "b.example.com")]))
    assert len(alerts) == 1 and alerts[0].kind == "new-peer"
    assert alerts[0].notify is False                       # new sites: list only
    assert eng.check(_snap([conn("5.5.5.5", "c.example.com")])) == []


def test_muted_process_and_rules_round_trip():
    rules = AlertRules(learning_seconds=0, muted=["browser"])
    eng = AlertEngine(rules=rules)
    assert eng.check(_snap([conn("1.1.1.1", "a.example.com")])) == []
    assert eng.check(_snap([conn("9.9.9.9", "z.test.net", pid=5, process="curl")]))[0].process == "curl"
    back = AlertRules.from_dict(rules.to_dict())
    assert back.muted == ["browser"] and back.notify_new_listener is True
    bad = AlertRules.from_dict({"muted": "oops", "threshold_mbps": "x", "new_peer": 0})
    assert bad.muted == [] and bad.threshold_mbps == 0.0 and bad.new_peer is False
