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
    assert window.sel_panel.targets and window.keep_button.isEnabled()
    assert window.focus[0] == "flow"
    assert window.focus_combo.count() == 4
    window.tabs.setCurrentIndex(3)
    xs, ys = window.total_down.getData()
    assert len(xs) >= 1 and max(ys) > 0


def _group_index(combo, text):
    return next(i for i in range(combo.count()) if combo.itemText(i) == text)


def test_processes_grouped_by_site(window):
    window.proc_group.setCurrentIndex(_group_index(window.proc_group, "Site"))
    tree = window.proc_tree
    browser = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount())
                   if tree.topLevelItem(i).text(0) == "browser")
    groups = {browser.child(i).text(0): browser.child(i) for i in range(browser.childCount())}
    assert set(groups) == {"example.com  (1)", "example.net  (1)"}
    g = groups["example.net  (1)"]
    assert g.data(0, ROW_ROLE)[0] == "group" and g.text(2).endswith("/s")
    assert "cdn.example.net" in g.child(0).text(0)
    window.refresh()   # refresh keeps the same group items
    assert browser.childCount() == 2


def test_connections_grouped_tree_and_export(window, tmp_path, monkeypatch):
    window.tabs.setCurrentIndex(1)
    window.conn_group.setCurrentIndex(_group_index(window.conn_group, "App"))
    assert window.conn_stack.currentWidget() is window.conn_tree
    tree = window.conn_tree
    assert tree.topLevelItemCount() == 1                  # both connections are HTTPS
    top = tree.topLevelItem(0)
    assert top.childCount() == 2 and top.text(0).endswith("(2)")
    window.filter_edit.setText("cdn.example")
    assert tree.topLevelItem(0).childCount() == 1
    out = tmp_path / "grouped.csv"
    monkeypatch.setattr("netscope.gui.window.QFileDialog.getSaveFileName", lambda *a, **k: (str(out), ""))
    window.export_view()
    rows = list(csv.DictReader(out.open()))
    assert rows and "Group (App)" in rows[0]
    window.conn_group.setCurrentIndex(0)
    assert window.conn_stack.currentWidget() is window.conn_view


def test_multi_select_graphs(window):
    window.tabs.setCurrentIndex(1)
    view = window.conn_view
    view.selectAll()
    assert window.focus == ("multi", 2)
    assert len(window.sel_panel.targets) == 2
    assert window.focus_combo.itemText(0) == "2 selected items"
    targets = list(window.sel_panel.targets)
    together = window.new_graph(targets)
    window.graph_each(targets)
    assert len(window.pinned) == 3 and len(together.targets) == 2
    window.add_to_graph(window.pinned[1], [targets[1]])
    assert len(window.pinned[1].targets) == 2
    together.total_box.setChecked(True)                     # one total line
    window.update_graphs()
    xs, ys = together._curves[0][1].getData()
    assert len(together._curves) == 1 and max(ys) > 0
    window._close_graph(together)
    assert len(window.pinned) == 2


def test_group_graph_is_tracked_and_released(window):
    window.tabs.setCurrentIndex(1)
    window.conn_group.setCurrentIndex(_group_index(window.conn_group, "Site"))
    item = window.conn_tree.topLevelItem(0)
    target = item.data(0, ROW_ROLE)[1]
    panel = window.new_graph([target])
    assert target.key in window.engine.tracked
    window.refresh()
    window.update_graphs()
    assert len(panel._curves[0][1].getData()[0]) >= 1
    window._close_graph(panel)
    assert target.key not in window.engine.tracked


def test_notifications_are_batched_and_muting(window, monkeypatch):
    from netscope.alerts import Alert
    shown = []

    class Tray:
        def isVisible(self): return True
        def show(self): pass
        def showMessage(self, title, text, *a): shown.append((title, text))

    window.tray = Tray()
    window._note_timer.stop()
    for i in range(5):
        window.add_alert(Alert(time.time(), "new-listener", "svc", 1, f"svc is listening on tcp/{9000 + i}", True))
    window.add_alert(Alert(time.time(), "new-peer", "browser", 1, "browser contacted x", False))
    assert len(shown) == 1                                   # first one at once, the rest wait
    window._flush_notifications()
    assert len(shown) == 2 and shown[1][0] == "netscope: 4 alerts" and "1 more" in shown[1][1]
    window.mute("browser")
    assert "browser" in window.alerts.rules.muted and "browser" in window.muted_label.text()
    window._unmute_all()
    assert window.alerts.rules.muted == []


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
    # grouped views and several graphs
    window.tabs.setCurrentIndex(0)
    window.proc_group.setCurrentIndex(_group_index(window.proc_group, "Site"))
    window.proc_tree.expandAll()
    window.grab().save(f"{shot}/processes-grouped.png")
    window.tabs.setCurrentIndex(1)
    window.conn_group.setCurrentIndex(_group_index(window.conn_group, "Site"))
    window.conn_tree.expandAll()
    window.grab().save(f"{shot}/connections-grouped.png")
    window.conn_group.setCurrentIndex(0)
    window.conn_view.selectAll()
    window.new_graph(list(window.sel_panel.targets)).total_box.setChecked(True)
    window.tabs.setCurrentIndex(3)
    window.update_graphs()
    window.grab().save(f"{shot}/graphs.png")
