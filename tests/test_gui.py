import csv
import time

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("pyqtgraph")

from netscope import packets as pk  # noqa: E402
from netscope.alerts import AlertEngine, AlertRules  # noqa: E402
from netscope.capture import CaptureStatus  # noqa: E402
from netscope.engine import Engine  # noqa: E402
from netscope.gui.models import ROW_ROLE  # noqa: E402
from netscope.gui.window import MainWindow  # noqa: E402
from netscope.history import History  # noqa: E402
from netscope.sockets import ProcessCache, ProcessInfo, Socket, SocketTable  # noqa: E402
from builders import client_hello, ipv4, tcp  # noqa: E402

LOCAL = "192.168.1.10"


class FakeProcesses(ProcessCache):
    NAMES = {100: "browser", 200: "sshd", 300: "postgres"}

    def get(self, pid):
        return ProcessInfo(-1 if pid is None else pid, self.NAMES.get(pid, "(unattributed)"), user="alice")


def feed(engine: Engine, now: float) -> None:
    for i, (rip, host) in enumerate((("203.0.113.9", "login.example.com"), ("198.51.100.4", "cdn.example.net"))):
        out = ipv4(LOCAL, rip, 6, tcp(50000 + i, 443, client_hello(host)))
        back = ipv4(rip, LOCAL, 6, tcp(443, 50000 + i, b"z" * (5000 * (i + 1))))
        engine.ingest(pk.parse_ip(out, 0, len(out), now))
        engine.ingest(pk.parse_ip(back, 0, len(back), now))


@pytest.fixture
def window(qtbot, tmp_path):
    engine = Engine(processes=FakeProcesses())
    engine.set_local_addresses({LOCAL})
    engine.set_socket_table(SocketTable([
        Socket("tcp", LOCAL, 50000, "203.0.113.9", 443, "ESTABLISHED", 100),
        Socket("tcp", LOCAL, 50001, "198.51.100.4", 443, "ESTABLISHED", 100),
        Socket("tcp", "0.0.0.0", 22, "", 0, "LISTEN", 200),
        Socket("tcp", "127.0.0.1", 5432, "", 0, "LISTEN", 300),
        Socket("udp", "0.0.0.0", 51000, "", 0, "", 100),
    ]))
    engine.capturing = True
    history = History(tmp_path / "h.sqlite3")
    alerts = AlertEngine(history, AlertRules(learning_seconds=0))
    win = MainWindow(engine, CaptureStatus("packets", ["test0"]), history, alerts, interval_ms=60_000)
    qtbot.addWidget(win)
    win.show()
    engine.tick(time.time() - 1)
    feed(engine, time.time())
    win.refresh()
    yield win
    history.close()


def test_processes_tab_shows_rates_and_connections(window):
    tree = window.proc_tree
    names = {tree.topLevelItem(i).text(0): tree.topLevelItem(i) for i in range(tree.topLevelItemCount())}
    assert {"browser", "sshd", "postgres"} <= set(names)
    browser = names["browser"]
    assert browser.text(2).endswith("/s") and browser.text(6) == "2"
    children = [browser.child(i).text(0) for i in range(browser.childCount())]
    assert any("login.example.com" in c for c in children)
    # second refresh updates items in place (no duplicates)
    window.refresh()
    assert tree.topLevelItemCount() == len(names)


def test_filter_narrows_processes_and_connections(window):
    window.filter_edit.setText("cdn.example")
    tree = window.proc_tree
    assert [tree.topLevelItem(i).text(0) for i in range(tree.topLevelItemCount())] == ["browser"]
    window.tabs.setCurrentIndex(1)
    assert window.conn_proxy.rowCount() == 1
    assert window.conn_proxy.index(0, 0).data(ROW_ROLE).host == "cdn.example.net"


def test_connections_and_listening_tabs(window):
    window.tabs.setCurrentIndex(1)
    assert window.conn_proxy.rowCount() == 2
    window.tabs.setCurrentIndex(2)
    rows = {window.listen_proxy.index(r, 0).data(ROW_ROLE).lport for r in range(window.listen_proxy.rowCount())}
    assert rows == {22, 5432}  # ephemeral UDP 51000 hidden by default
    window.hide_ephemeral.setChecked(False)
    assert window.listen_proxy.rowCount() == 3


def test_selection_drives_performance_graph(window):
    window.tabs.setCurrentIndex(1)
    window.conn_view.selectRow(0)
    assert window.focus[0] == "flow"
    assert window.focus_combo.count() == 4
    window.tabs.setCurrentIndex(3)
    xs, ys = window.total_down.getData()
    assert len(xs) >= 1 and max(ys) > 0


def test_alerts_tab_lists_new_peers_and_listeners(window):
    kinds = {window.alert_table.item(r, 1).text() for r in range(window.alert_table.rowCount())}
    assert kinds == {"new-peer", "new-listener"}


def test_history_tab(window):
    window.history.flush()
    window.tabs.setCurrentIndex(4)
    assert window.hist_procs.rowCount() == 1 and window.hist_procs.item(0, 0).text() == "browser"
    assert window.hist_remotes.rowCount() == 2


def test_export_view_csv(window, tmp_path, monkeypatch):
    out = tmp_path / "conns.csv"
    monkeypatch.setattr("netscope.gui.window.QFileDialog.getSaveFileName", lambda *a, **k: (str(out), ""))
    window.tabs.setCurrentIndex(1)
    window.export_view()
    rows = list(csv.DictReader(out.open()))
    assert {r["Host"] for r in rows} == {"login.example.com", "cdn.example.net"}


def test_end_process_asks_first(window, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    called = []
    monkeypatch.setattr("netscope.gui.window.QMessageBox.question", lambda *a, **k: QMessageBox.Cancel)
    monkeypatch.setattr("netscope.gui.window.end_process", lambda *a: called.append(a))
    window.end_process(100, "browser", False)
    assert called == []


def test_sockets_only_banner(window):
    window.set_status(CaptureStatus("sockets-only", message="needs root"))
    assert window.banner.isVisibleTo(window) and "needs root" in window.banner.text()


def test_screenshot(window, tmp_path, request):
    shot = request.config.getoption("--screenshot", default=None)
    if not shot:
        pytest.skip("pass --screenshot DIR to save screenshots")
    for i in range(4):
        window.tabs.setCurrentIndex(i)
        window.refresh()
        window.grab().save(f"{shot}/tab{i}.png")
