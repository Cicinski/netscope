"""CLI options and table output."""
import pytest

from netscope import cli
from netscope.engine import ConnRow, ProcRow, Snapshot


def test_watch_rejects_read_and_json(capsys):
    for extra in (["--read", "x.pcap"], ["--json"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(["--watch", *extra])
        assert exc.value.code == 2
    assert "--watch cannot be combined" in capsys.readouterr().err


def test_print_snapshot_by_rate_orders_by_current_rate(capsys):
    snap = Snapshot(ts=0, interval=1, procs=[
        ProcRow(pid=1, name="old-download", rx=10_000_000),
        ProcRow(pid=2, name="busy-now", rx=1000, rx_rate=50_000),
    ], conns=[
        ConnRow("tcp", "10.0.0.2", 1000, "1.1.1.1", 443, "ESTABLISHED", 1, "old-download", rx=10_000_000),
        ConnRow("tcp", "10.0.0.2", 1001, "8.8.8.8", 443, "ESTABLISHED", 2, "busy-now", rx=1000, rx_rate=50_000),
    ])
    cli.print_snapshot(snap, 5, by_rate=True, listening=False)
    out = capsys.readouterr().out
    assert out.index("busy-now") < out.index("old-download")
    assert "LISTENING" not in out
    cli.print_snapshot(snap, 5)
    out = capsys.readouterr().out
    assert out.index("old-download") < out.index("busy-now")
