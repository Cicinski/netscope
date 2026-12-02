"""netscope main window: Processes, Connections, Listening, Performance, History, Alerts."""
from __future__ import annotations

import json
import time

import pyqtgraph as pg
from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QPushButton, QSplitter,
    QSystemTrayIcon, QTableView, QTableWidget, QTableWidgetItem, QTabWidget, QToolBar, QTreeWidget,
    QVBoxLayout, QWidget,
)

from .. import __version__
from ..actions import ActionError, end_process
from ..alerts import Alert, AlertEngine, AlertRules
from ..capture import CaptureStatus
from ..engine import ConnRow, Engine, ProcRow, Snapshot
from ..fmt import endpoint, human_bytes, human_rate
from ..history import History, write_rows
from .models import (ROW_ROLE, SORT_ROLE, FilterProxy, KeyedTableModel, SortItem, connection_columns,
                     listening_columns, pid_text)

DOWN_COLOR = "#8b5cf6"   # violet
UP_COLOR = "#f59e0b"     # amber
WINDOW_SECONDS = 300

PROC_HEADERS = ["Name", "PID", "↓ Rate", "↑ Rate", "↓ Total", "↑ Total", "Connections", "Listening", "User"]


class MainWindow(QMainWindow):
    def __init__(self, engine: Engine, status: CaptureStatus, history: History | None = None,
                 alerts: AlertEngine | None = None, interval_ms: int = 1000):
        super().__init__()
        self.engine, self.status, self.history, self.alerts = engine, status, history, alerts
        self.settings = QSettings("netscope", "netscope")
        self.paused = False
        self.last_snapshot: Snapshot | None = None
        self.focus: tuple | None = None        # what the "selection" graph shows
        self.focus_label = ""
        self.setWindowTitle(f"netscope {__version__}")
        self.resize(1280, 780)

        self._build_toolbar()
        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.setStyleSheet("QLabel { background: #fef3c7; color: #78350f; padding: 6px 10px; }")
        self.banner.setTextInteractionFlags(Qt.TextSelectableByMouse)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_processes(), "Processes")
        self.tabs.addTab(self._build_connections(), "Connections")
        self.tabs.addTab(self._build_listening(), "Listening ports")
        self.tabs.addTab(self._build_performance(), "Performance")
        self.tabs.addTab(self._build_history(), "History")
        self.tabs.addTab(self._build_alerts(), "Alerts")
        self.tabs.currentChanged.connect(lambda _: self._tab_changed())

        central = QWidget()
        lay = QVBoxLayout(central)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self.banner)
        lay.addWidget(self.tabs)
        self.setCentralWidget(central)

        self.mode_label, self.rate_label, self.packets_label = QLabel(), QLabel(), QLabel()
        for w in (self.mode_label, self.rate_label, self.packets_label):
            self.statusBar().addPermanentWidget(w)

        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.windowIcon(), self)
            self.tray.setToolTip("netscope")

        self.set_status(status)
        self._restore_settings()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(interval_ms)

    # ------------------------------------------------------------------ construction

    def _build_toolbar(self) -> None:
        tb = QToolBar("Main")
        tb.setMovable(False)
        self.addToolBar(tb)
        self.pause_action = QAction("Pause", self, checkable=True, shortcut=QKeySequence("Space"))
        self.pause_action.setToolTip("Freeze the tables (counting continues in the background)")
        self.pause_action.toggled.connect(self._set_paused)
        tb.addAction(self.pause_action)
        tb.addSeparator()
        self.filter_edit = QLineEdit(placeholderText="Filter by process, IP, port, host, protocol…  (Ctrl+F)")
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.setMinimumWidth(360)
        self.filter_edit.textChanged.connect(self._filter_changed)
        find = QAction(self)
        find.setShortcut(QKeySequence.Find)
        find.triggered.connect(lambda: (self.filter_edit.setFocus(), self.filter_edit.selectAll()))
        self.addAction(find)
        tb.addWidget(self.filter_edit)
        self.loopback_box = QCheckBox("Show loopback")
        self.loopback_box.setToolTip("Show connections between programs on this machine (127.0.0.1, ::1)")
        self.loopback_box.toggled.connect(self._loopback_changed)
        tb.addWidget(self.loopback_box)
        tb.addSeparator()
        export = QAction("Export view…", self)
        export.setToolTip("Save the rows of the current tab as CSV or JSON")
        export.triggered.connect(self.export_view)
        tb.addAction(export)

    def _build_processes(self) -> QWidget:
        self.proc_tree = QTreeWidget()
        self.proc_tree.setHeaderLabels(PROC_HEADERS)
        self.proc_tree.setSortingEnabled(True)
        self.proc_tree.sortByColumn(2, Qt.DescendingOrder)
        self.proc_tree.setUniformRowHeights(True)
        self.proc_tree.setAlternatingRowColors(True)
        self.proc_tree.setSelectionMode(QAbstractItemView.SingleSelection)
        self.proc_tree.header().setSectionResizeMode(QHeaderView.Interactive)
        for col, width in enumerate((260, 70, 95, 95, 90, 90, 90, 75)):
            self.proc_tree.setColumnWidth(col, width)
        self.proc_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.proc_tree.customContextMenuRequested.connect(self._proc_menu)
        self.proc_tree.itemSelectionChanged.connect(self._proc_selected)
        self._proc_items: dict = {}
        return self.proc_tree

    def _table(self, model: KeyedTableModel, sort_col: int) -> tuple[QTableView, FilterProxy]:
        proxy = FilterProxy(self)
        proxy.setSourceModel(model)
        view = QTableView()
        view.setModel(proxy)
        view.setSortingEnabled(True)
        view.sortByColumn(sort_col, Qt.DescendingOrder)
        view.setSelectionBehavior(QAbstractItemView.SelectRows)
        view.setSelectionMode(QAbstractItemView.SingleSelection)
        view.setAlternatingRowColors(True)
        view.verticalHeader().hide()
        view.verticalHeader().setDefaultSectionSize(22)
        view.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        view.horizontalHeader().setStretchLastSection(True)
        view.setWordWrap(False)
        view.setContextMenuPolicy(Qt.CustomContextMenu)
        return view, proxy

    def _build_connections(self) -> QWidget:
        self.conn_model = KeyedTableModel(connection_columns(), key=lambda c: c.key, parent=self)
        self.conn_view, self.conn_proxy = self._table(self.conn_model, 9)
        self.conn_proxy.predicate = self._conn_visible
        for col, width in enumerate((140, 60, 50, 170, 200, 210, 50, 95, 55, 80, 80, 80, 80, 60)):
            self.conn_view.setColumnWidth(col, width)
        self.conn_view.customContextMenuRequested.connect(self._conn_menu)
        self.conn_view.selectionModel().selectionChanged.connect(lambda *_: self._conn_selected())
        return self.conn_view

    def _build_listening(self) -> QWidget:
        self.listen_model = KeyedTableModel(listening_columns(), key=lambda x: x.key, parent=self)
        self.listen_view, self.listen_proxy = self._table(self.listen_model, 4)
        self.listen_view.sortByColumn(5, Qt.AscendingOrder)
        self.hide_ephemeral = QCheckBox("Hide ephemeral UDP client sockets (port ≥ 32768)")
        self.hide_ephemeral.setChecked(True)
        self.hide_ephemeral.toggled.connect(lambda _: self.listen_proxy.refilter())
        self.listen_proxy.predicate = lambda x: not (self.hide_ephemeral.isChecked() and x.proto == "udp" and x.lport >= 32768)
        for col, width in enumerate((200, 60, 50, 240, 60)):
            self.listen_view.setColumnWidth(col, width)
        self.listen_view.customContextMenuRequested.connect(self._listen_menu)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.addWidget(self.hide_ephemeral)
        lay.addWidget(self.listen_view)
        return w

    def _plot(self, title: str) -> tuple[pg.PlotWidget, pg.PlotDataItem, pg.PlotDataItem]:
        pw = pg.PlotWidget(title=title)
        pw.setBackground(None)
        pw.showGrid(x=True, y=True, alpha=0.2)
        pw.setLabel("left", "rate", units="B/s")
        pw.setLabel("bottom", "seconds ago")
        pw.setXRange(-WINDOW_SECONDS, 0, padding=0)
        pw.setMouseEnabled(x=False, y=False)
        pw.addLegend(offset=(10, 10))
        down = pw.plot(name="Download", pen=pg.mkPen(DOWN_COLOR, width=2), fillLevel=0,
                       brush=pg.mkBrush(DOWN_COLOR + "40"))
        up = pw.plot(name="Upload", pen=pg.mkPen(UP_COLOR, width=2))
        return pw, down, up

    def _build_performance(self) -> QWidget:
        pg.setConfigOptions(antialias=True, foreground=self.palette().text().color())
        self.total_plot, self.total_down, self.total_up = self._plot("All traffic (loopback excluded)")
        self.sel_plot, self.sel_down, self.sel_up = self._plot("Selection")
        self.focus_combo = QComboBox()
        self.focus_combo.currentIndexChanged.connect(self._focus_combo_changed)
        self.focus_hint = QLabel("Select a process or connection in the other tabs (or right-click → Graph) to plot it here.")
        top = QHBoxLayout()
        top.addWidget(QLabel("Graph:"))
        top.addWidget(self.focus_combo, 1)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(self.total_plot, 1)
        lay.addLayout(top)
        lay.addWidget(self.focus_hint)
        lay.addWidget(self.sel_plot, 1)
        return w

    def _build_history(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        if not self.history:
            lay.addWidget(QLabel("History is disabled (started with --no-history)."))
            return w
        bar = QHBoxLayout()
        self.range_combo = QComboBox()
        self.ranges = [("Last 15 minutes", 900), ("Last hour", 3600), ("Last 6 hours", 21600),
                       ("Last 24 hours", 86400), ("Last 7 days", 7 * 86400)]
        for label, _ in self.ranges:
            self.range_combo.addItem(label)
        self.range_combo.setCurrentIndex(1)
        self.range_combo.currentIndexChanged.connect(lambda _: self.refresh_history())
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_history)
        export = QPushButton("Export range…")
        export.setToolTip("Per-minute traffic per process and remote endpoint, as CSV or JSON")
        export.clicked.connect(self.export_history)
        bar.addWidget(QLabel("Range:"))
        bar.addWidget(self.range_combo)
        bar.addWidget(refresh)
        bar.addStretch(1)
        bar.addWidget(QLabel(f"Stored in {self.history.path}"))
        bar.addWidget(export)
        lay.addLayout(bar)

        self.hist_plot = pg.PlotWidget(axisItems={"bottom": pg.DateAxisItem()})
        self.hist_plot.setBackground(None)
        self.hist_plot.showGrid(x=True, y=True, alpha=0.2)
        self.hist_plot.setLabel("left", "per bucket", units="B")
        self.hist_plot.addLegend(offset=(10, 10))
        self.hist_down = self.hist_plot.plot(name="Download", pen=pg.mkPen(DOWN_COLOR, width=2))
        self.hist_up = self.hist_plot.plot(name="Upload", pen=pg.mkPen(UP_COLOR, width=2))

        self.hist_procs = self._simple_table(["Process", "↓ Total", "↑ Total", "Remote hosts"])
        self.hist_remotes = self._simple_table(["Host", "IP", "↓ Total", "↑ Total", "Processes"])
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.hist_plot)
        tables = QSplitter(Qt.Horizontal)
        tables.addWidget(self.hist_procs)
        tables.addWidget(self.hist_remotes)
        split.addWidget(tables)
        split.setSizes([260, 400])
        lay.addWidget(split, 1)
        return w

    @staticmethod
    def _simple_table(headers: list[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.verticalHeader().hide()
        t.horizontalHeader().setStretchLastSection(True)
        t.setSortingEnabled(True)
        t.setAlternatingRowColors(True)
        return t

    def _build_alerts(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        form = QFormLayout()
        rules = self.alerts.rules if self.alerts else AlertRules()
        self.rule_peer = QCheckBox("A process contacts a host it has never contacted before")
        self.rule_peer.setChecked(rules.new_peer)
        self.rule_listen = QCheckBox("A new port starts listening")
        self.rule_listen.setChecked(rules.new_listener)
        self.rule_threshold = QDoubleSpinBox(suffix=" MB/s", decimals=1, maximum=10000, singleStep=1)
        self.rule_threshold.setSpecialValueText("off")
        self.rule_threshold.setValue(rules.threshold_mbps)
        self.rule_tray = QCheckBox("Desktop notification")
        self.rule_tray.setChecked(True)
        for wdg in (self.rule_peer, self.rule_listen, self.rule_tray):
            wdg.toggled.connect(self._rules_changed)
        self.rule_threshold.valueChanged.connect(self._rules_changed)
        form.addRow(self.rule_peer)
        form.addRow(self.rule_listen)
        form.addRow(f"Traffic above (for {rules.threshold_seconds} s):", self.rule_threshold)
        form.addRow(self.rule_tray)
        self.learning_label = QLabel()
        form.addRow(self.learning_label)
        lay.addLayout(form)
        self.alert_table = self._simple_table(["Time", "Rule", "Process", "PID", "Details"])
        self.alert_table.setSortingEnabled(False)
        lay.addWidget(self.alert_table, 1)
        clear = QPushButton("Clear list")
        clear.clicked.connect(lambda: self.alert_table.setRowCount(0))
        lay.addWidget(clear, 0, Qt.AlignLeft)
        if not self.alerts:
            w.setEnabled(False)
        return w

    # ------------------------------------------------------------------ status

    def set_status(self, status: CaptureStatus) -> None:
        self.status = status
        if status.mode == "packets":
            self.mode_label.setText(f"Capturing on {', '.join(status.devices)}")
            self.banner.setVisible(bool(status.message))
            self.banner.setText(f"Some devices could not be opened: {status.message}")
        else:
            self.mode_label.setText("Sockets only")
            self.banner.setText("<b>No packet capture: connections and listening ports are shown, but not "
                                f"bytes or rates.</b> {status.message}")
            self.banner.setVisible(True)

    # ------------------------------------------------------------------ refresh loop

    def refresh(self) -> None:
        snap = self.engine.tick()
        if self.history:
            self.history.record(snap)
        if self.alerts:
            for a in self.alerts.check(snap):
                self.add_alert(a)
            self.learning_label.setText(
                "Learning what is normal on this machine; alerts start in "
                f"{max(0, int(self.alerts.learn_until - time.time()))} s." if self.alerts.learning else "")
        self.last_snapshot = snap
        self.rate_label.setText(f"↓ {human_rate(snap.rx_rate) or '0 B/s'}   ↑ {human_rate(snap.tx_rate) or '0 B/s'}")
        self.packets_label.setText(f"{snap.packets:,} packets" if snap.capturing else "")
        if self.paused:
            return
        idx = self.tabs.currentIndex()
        if idx == 0:
            self.update_processes(snap)
        elif idx == 1:
            self.conn_model.set_rows(snap.conns)
        elif idx == 2:
            self.listen_model.set_rows(snap.listening)
        elif idx == 3:
            self.update_graphs()

    def _tab_changed(self) -> None:
        if self.last_snapshot and not self.paused:
            idx, snap = self.tabs.currentIndex(), self.last_snapshot
            if idx == 0:
                self.update_processes(snap)
            elif idx == 1:
                self.conn_model.set_rows(snap.conns)
            elif idx == 2:
                self.listen_model.set_rows(snap.listening)
            elif idx == 3:
                self.update_graphs()
        if self.tabs.currentIndex() == 4 and self.history:
            self.refresh_history()

    def _set_paused(self, on: bool) -> None:
        self.paused = on
        self.pause_action.setText("Resume" if on else "Pause")

    # ------------------------------------------------------------------ processes tab

    def _conn_visible(self, c: ConnRow) -> bool:
        return self.loopback_box.isChecked() or not c.loopback

    def update_processes(self, snap: Snapshot) -> None:
        tree = self.proc_tree
        needle = self.filter_edit.text().strip().lower()
        by_pid: dict = {}
        for c in snap.conns:
            if self._conn_visible(c):
                by_pid.setdefault(c.pid, []).append(c)
        tree.setSortingEnabled(False)
        tree.setUpdatesEnabled(False)
        seen = set()
        for p in snap.procs:
            conns = by_pid.get(p.pid, [])
            if not conns and not p.listening and not (p.rx or p.tx):
                continue
            if needle and not self._proc_matches(p, conns, needle):
                continue
            seen.add(p.pid)
            item = self._proc_items.get(p.pid)
            if item is None:
                item = SortItem(tree)
                item.setData(0, ROW_ROLE, ("pid", p.pid))
                self._proc_items[p.pid] = item
                item.children_by_key = {}
            self._fill_proc(item, p)
            self._fill_children(item, conns)
        for pid in list(self._proc_items):
            if pid not in seen:
                item = self._proc_items.pop(pid)
                tree.takeTopLevelItem(tree.indexOfTopLevelItem(item))
        tree.setUpdatesEnabled(True)
        tree.setSortingEnabled(True)

    @staticmethod
    def _proc_matches(p: ProcRow, conns: list[ConnRow], needle: str) -> bool:
        hay = [p.name, pid_text(p.pid), p.user, p.exe]
        for c in conns:
            hay += [c.rip, c.host, str(c.rport), str(c.lport), c.app, c.proto]
        return any(needle in (h or "").lower() for h in hay)

    @staticmethod
    def _set(item, col: int, text: str, sort_value, right: bool = False) -> None:
        item.setText(col, text)
        item.setData(col, SORT_ROLE, sort_value)
        if right:
            item.setTextAlignment(col, Qt.AlignRight | Qt.AlignVCenter)

    def _fill_proc(self, item, p: ProcRow) -> None:
        s = self._set
        s(item, 0, p.name, p.name.lower())
        item.setToolTip(0, p.exe or p.name)
        s(item, 1, pid_text(p.pid), p.pid if p.pid is not None else -1, True)
        s(item, 2, human_rate(p.rx_rate), p.rx_rate, True)
        s(item, 3, human_rate(p.tx_rate), p.tx_rate, True)
        s(item, 4, human_bytes(p.rx) if p.rx else "", p.rx, True)
        s(item, 5, human_bytes(p.tx) if p.tx else "", p.tx, True)
        s(item, 6, str(p.conns), p.conns, True)
        s(item, 7, str(p.listening) if p.listening else "", p.listening, True)
        s(item, 8, p.user, p.user)

    def _fill_children(self, parent, conns: list[ConnRow]) -> None:
        keep = set()
        for c in conns:
            keep.add(c.key)
            child = parent.children_by_key.get(c.key)
            if child is None:
                child = SortItem(parent)
                parent.children_by_key[c.key] = child
            child.setData(0, ROW_ROLE, ("conn", c))
            label = f"{c.proto} → {endpoint(c.rip, c.rport)}"
            if c.host:
                label += f"  {c.host}"
            s = self._set
            s(child, 0, label, label)
            child.setToolTip(0, f"local {endpoint(c.lip, c.lport)}  {c.state}  {c.app}")
            s(child, 1, c.state or c.app, c.state)
            s(child, 2, human_rate(c.rx_rate), c.rx_rate, True)
            s(child, 3, human_rate(c.tx_rate), c.tx_rate, True)
            s(child, 4, human_bytes(c.rx) if c.rx else "", c.rx, True)
            s(child, 5, human_bytes(c.tx) if c.tx else "", c.tx, True)
            s(child, 6, c.app, c.app)
            s(child, 7, c.country, c.country)
            s(child, 8, c.org, c.org)
        for key in list(parent.children_by_key):
            if key not in keep:
                child = parent.children_by_key.pop(key)
                parent.removeChild(child)

    def _selected_proc_data(self):
        items = self.proc_tree.selectedItems()
        return items[0].data(0, ROW_ROLE) if items else None

    def _proc_selected(self) -> None:
        d = self._selected_proc_data()
        if not d:
            return
        if d[0] == "pid":
            item = self._proc_items.get(d[1])
            self.set_focus([(("pid", d[1]), f"Process {item.text(0) if item else d[1]}")])
        else:
            self.set_focus(self._conn_focus_options(d[1]))

    # ------------------------------------------------------------------ connections tab

    def _selected_conn(self) -> ConnRow | None:
        rows = self.conn_view.selectionModel().selectedRows()
        return rows[0].data(ROW_ROLE) if rows else None

    def _conn_selected(self) -> None:
        c = self._selected_conn()
        if c:
            self.set_focus(self._conn_focus_options(c))

    @staticmethod
    def _conn_focus_options(c: ConnRow) -> list[tuple]:
        who = c.host or c.rip
        return [(("flow", c.key), f"Connection {c.process} → {endpoint(c.rip, c.rport)}"),
                (("ip", c.rip), f"Remote IP {c.rip}" + (f" ({who})" if who != c.rip else "")),
                (("port", c.rport), f"Remote port {c.proto}/{c.rport}"),
                (("pid", c.pid), f"Process {c.process}")]

    # ------------------------------------------------------------------ performance tab

    def set_focus(self, options: list[tuple]) -> None:
        self.focus_combo.blockSignals(True)
        self.focus_combo.clear()
        for key, label in options:
            self.focus_combo.addItem(label, key)
        self.focus_combo.blockSignals(False)
        self._focus_combo_changed(0)

    def _focus_combo_changed(self, i: int) -> None:
        if i < 0 or self.focus_combo.count() == 0:
            return
        self.focus = self.focus_combo.itemData(i)
        self.focus_label = self.focus_combo.itemText(i)
        self.focus_hint.setVisible(False)
        self.sel_plot.setTitle(self.focus_label)
        self.update_graphs()

    def update_graphs(self) -> None:
        now = time.time()
        for (kind, key), down, up in ((("total", None), self.total_down, self.total_up),
                                      (self.focus or ("none", None), self.sel_down, self.sel_up)):
            pts = self.engine.series_for(kind, key)
            xs = [t - now for t, _, _ in pts]
            down.setData(xs, [rx for _, rx, _ in pts])
            up.setData(xs, [tx for _, _, tx in pts])

    def graph(self, options: list[tuple]) -> None:
        self.set_focus(options)
        self.tabs.setCurrentIndex(3)

    # ------------------------------------------------------------------ history tab

    def refresh_history(self) -> None:
        if not self.history:
            return
        span = self.ranges[self.range_combo.currentIndex()][1]
        until = time.time()
        since = until - span
        bucket = 1 if span <= 900 else 10 if span <= 3600 else 60 if span <= 86400 else 600
        pts = self.history.totals(since, until, bucket)
        self.hist_down.setData([t for t, _, _ in pts], [rx for _, rx, _ in pts])
        self.hist_up.setData([t for t, _, _ in pts], [tx for _, _, tx in pts])
        self.hist_plot.setLabel("left", f"per {bucket} s" if bucket < 60 else f"per {bucket // 60} min", units="B")
        self._fill_table(self.hist_procs, [
            (name, (human_bytes(rx), rx), (human_bytes(tx), tx), (str(n), n))
            for name, rx, tx, n in self.history.top_processes(since, until)])
        self._fill_table(self.hist_remotes, [
            (host, ip, (human_bytes(rx), rx), (human_bytes(tx), tx), procs or "")
            for host, ip, rx, tx, procs in self.history.top_remotes(since, until)])

    @staticmethod
    def _fill_table(t: QTableWidget, rows: list[tuple]) -> None:
        t.setSortingEnabled(False)
        t.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, v in enumerate(row):
                if isinstance(v, tuple):
                    item = _NumItem(v[0])
                    item.setData(SORT_ROLE, v[1])
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                else:
                    item = QTableWidgetItem(str(v))
                t.setItem(r, c, item)
        t.setSortingEnabled(True)
        t.resizeColumnsToContents()

    def export_history(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export history", "netscope-history.csv", "CSV (*.csv);;JSON (*.json)")
        if not path:
            return
        span = self.ranges[self.range_combo.currentIndex()][1]
        n = self.history.export(time.time() - span, time.time(), path)
        self.statusBar().showMessage(f"Exported {n} rows to {path}", 6000)

    # ------------------------------------------------------------------ alerts

    def add_alert(self, a: Alert) -> None:
        t = self.alert_table
        t.insertRow(0)
        for col, text in enumerate((time.strftime("%H:%M:%S", time.localtime(a.ts)), a.kind, a.process,
                                    pid_text(a.pid), a.message)):
            t.setItem(0, col, QTableWidgetItem(text))
        if t.rowCount() > 1000:
            t.removeRow(t.rowCount() - 1)
        if self.tray and self.rule_tray.isChecked():
            if not self.tray.isVisible():
                self.tray.show()
            self.tray.showMessage("netscope", a.message, QSystemTrayIcon.Information, 5000)

    def _rules_changed(self) -> None:
        if not self.alerts:
            return
        r = self.alerts.rules
        r.new_peer, r.new_listener = self.rule_peer.isChecked(), self.rule_listen.isChecked()
        r.threshold_mbps = self.rule_threshold.value()
        self.settings.setValue("alerts/rules", json.dumps(r.to_dict()))
        self.settings.setValue("alerts/tray", self.rule_tray.isChecked())

    # ------------------------------------------------------------------ context menus and actions

    def _proc_menu(self, pos) -> None:
        d = self._selected_proc_data()
        if not d:
            return
        m = QMenu(self)
        if d[0] == "pid":
            pid = d[1]
            m.addAction("Graph this process", lambda: self.graph([(("pid", pid), f"Process {pid}")]))
            m.addAction("Copy name", lambda: self._copy(self.proc_tree.selectedItems()[0].text(0)))
            m.addSeparator()
            self._add_end_actions(m, pid, self.proc_tree.selectedItems()[0].text(0))
        else:
            self._add_conn_actions(m, d[1])
        m.exec(self.proc_tree.viewport().mapToGlobal(pos))

    def _conn_menu(self, pos) -> None:
        c = self._selected_conn()
        if not c:
            return
        m = QMenu(self)
        self._add_conn_actions(m, c)
        m.exec(self.conn_view.viewport().mapToGlobal(pos))

    def _listen_menu(self, pos) -> None:
        rows = self.listen_view.selectionModel().selectedRows()
        if not rows:
            return
        x = rows[0].data(ROW_ROLE)
        m = QMenu(self)
        m.addAction("Copy address", lambda: self._copy(endpoint(x.lip, x.lport)))
        m.addSeparator()
        self._add_end_actions(m, x.pid, x.process)
        m.exec(self.listen_view.viewport().mapToGlobal(pos))

    def _add_conn_actions(self, m: QMenu, c: ConnRow) -> None:
        m.addAction("Graph this connection", lambda: self.graph(self._conn_focus_options(c)))
        m.addAction("Copy remote address", lambda: self._copy(c.rip))
        if c.host:
            m.addAction("Copy host name", lambda: self._copy(c.host))
        m.addSeparator()
        self._add_end_actions(m, c.pid, c.process)

    def _add_end_actions(self, m: QMenu, pid, name: str) -> None:
        end = m.addAction("End process…", lambda: self.end_process(pid, name, False))
        kill = m.addAction("End process (force)…", lambda: self.end_process(pid, name, True))
        enabled = pid is not None and pid > 0
        end.setEnabled(enabled)
        kill.setEnabled(enabled)

    def end_process(self, pid: int, name: str, force: bool) -> None:
        verb = "Force-kill" if force else "End"
        if QMessageBox.question(self, f"{verb} process",
                                f"{verb} {name} (PID {pid})?\n\nUnsaved work in that program will be lost.",
                                QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) != QMessageBox.Yes:
            return
        try:
            self.statusBar().showMessage(end_process(pid, force), 8000)
        except ActionError as exc:
            QMessageBox.warning(self, f"{verb} process", str(exc))

    @staticmethod
    def _copy(text: str) -> None:
        QGuiApplication.clipboard().setText(text)

    # ------------------------------------------------------------------ filter, export, settings

    def _filter_changed(self, text: str) -> None:
        self.conn_proxy.set_needle(text)
        self.listen_proxy.set_needle(text)
        if self.last_snapshot:
            self.update_processes(self.last_snapshot)

    def _loopback_changed(self, on: bool) -> None:
        self.engine.include_loopback = on
        self.conn_proxy.refilter()
        if self.last_snapshot:
            self.update_processes(self.last_snapshot)
        self.settings.setValue("view/loopback", on)

    def export_view(self) -> None:
        idx = self.tabs.currentIndex()
        snap = self.last_snapshot
        if idx == 1:
            model, proxy = self.conn_model, self.conn_proxy
            rows = [proxy.index(r, 0).data(ROW_ROLE) for r in range(proxy.rowCount())]
            data = model.export_rows(rows)
        elif idx == 2:
            model, proxy = self.listen_model, self.listen_proxy
            data = model.export_rows([proxy.index(r, 0).data(ROW_ROLE) for r in range(proxy.rowCount())])
        elif idx == 0 and snap:
            data = [{"Name": p.name, "PID": p.pid, "Download B/s": round(p.rx_rate), "Upload B/s": round(p.tx_rate),
                     "Downloaded B": p.rx, "Uploaded B": p.tx, "Connections": p.conns, "Listening": p.listening,
                     "User": p.user, "Path": p.exe} for p in snap.procs]
        elif idx == 4 and self.history:
            return self.export_history()
        else:
            self.statusBar().showMessage("Nothing to export on this tab.", 4000)
            return
        if not data:
            self.statusBar().showMessage("No rows to export.", 4000)
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export view", f"netscope-{self.tabs.tabText(idx).split()[0].lower()}.csv",
                                              "CSV (*.csv);;JSON (*.json)")
        if path:
            write_rows(data, path, list(data[0].keys()))
            self.statusBar().showMessage(f"Exported {len(data)} rows to {path}", 6000)

    def _restore_settings(self) -> None:
        geo = self.settings.value("window/geometry")
        if geo is not None:
            self.restoreGeometry(geo)
        self.loopback_box.setChecked(self.settings.value("view/loopback", False, type=bool))
        self.rule_tray.setChecked(self.settings.value("alerts/tray", True, type=bool))

    def closeEvent(self, event) -> None:
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.timer.stop()
        super().closeEvent(event)


class _NumItem(QTableWidgetItem):
    def __lt__(self, other):
        a, b = self.data(SORT_ROLE), other.data(SORT_ROLE)
        if a is None or b is None:
            return super().__lt__(other)
        return a < b
