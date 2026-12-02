"""netscope main window: Processes, Connections, Listening, Performance, History, Alerts."""
from __future__ import annotations

import json
import time

import pyqtgraph as pg
from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QPushButton, QScrollArea, QSplitter,
    QStackedWidget, QSystemTrayIcon, QTableView, QTableWidget, QTableWidgetItem, QTabWidget, QToolBar,
    QTreeWidget, QVBoxLayout, QWidget,
)

from .. import __version__
from ..actions import ActionError, end_process
from ..alerts import Alert, AlertEngine, AlertRules
from ..capture import CaptureStatus
from ..engine import ConnRow, Engine, ProcRow, Snapshot
from ..fmt import endpoint, human_bytes, human_rate
from ..grouping import (FIELDS, Target, flow_target, group_rows, group_target, matcher, pid_target,
                        selection_options)
from ..history import History, write_rows
from .graphs import DOWN_COLOR, MAX_SERIES, UP_COLOR, GraphPanel, make_plot
from .models import (ROW_ROLE, SORT_ROLE, FilterProxy, KeyedTableModel, SortItem, _str, connection_columns,
                     listening_columns, pid_text)

PROC_HEADERS = ["Name", "PID", "↓ Rate", "↑ Rate", "↓ Total", "↑ Total", "Connections", "Listening", "User"]
# "Group by" choices: label -> grouping fields
PROC_GROUPS = [("None", ()), ("Site", ("site",)), ("Host", ("host",)), ("Remote IP", ("ip",)),
               ("Remote port", ("port",)), ("App", ("app",))]
CONN_GROUPS = [("None", ()), ("Site", ("site",)), ("Process", ("process",)), ("Host", ("host",)),
               ("Remote IP", ("ip",)), ("Remote port", ("port",)), ("App", ("app",)),
               ("Country", ("country",)), ("Network", ("network",))]
NOTIFY_GAP_MS = 30_000   # at most one desktop notification per 30 s; the rest are summarised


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

    @staticmethod
    def _group_bar(label: str, choices: list[tuple], on_change) -> tuple[QHBoxLayout, QComboBox]:
        combo = QComboBox()
        for text, fields in choices:
            combo.addItem(text, fields)
        combo.currentIndexChanged.connect(lambda _: on_change())
        bar = QHBoxLayout()
        bar.setContentsMargins(4, 4, 4, 0)
        bar.addWidget(QLabel(label))
        bar.addWidget(combo)
        bar.addStretch(1)
        hint = QLabel("Ctrl/Shift+click to select several rows; right-click to graph them")
        hint.setStyleSheet("color: gray;")
        bar.addWidget(hint)
        return bar, combo

    def _build_processes(self) -> QWidget:
        self.proc_tree = QTreeWidget()
        self.proc_tree.setHeaderLabels(PROC_HEADERS)
        self.proc_tree.setSortingEnabled(True)
        self.proc_tree.sortByColumn(2, Qt.DescendingOrder)
        self.proc_tree.setUniformRowHeights(True)
        self.proc_tree.setAlternatingRowColors(True)
        self.proc_tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.proc_tree.header().setSectionResizeMode(QHeaderView.Interactive)
        for col, width in enumerate((300, 70, 95, 95, 90, 90, 90, 75)):
            self.proc_tree.setColumnWidth(col, width)
        self.proc_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.proc_tree.customContextMenuRequested.connect(self._proc_menu)
        self.proc_tree.itemSelectionChanged.connect(lambda: self._selection_changed(self.proc_tree))
        self._proc_items: dict = {}
        bar, self.proc_group = self._group_bar("Group each process's connections by:", PROC_GROUPS,
                                               self._proc_grouping_changed)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(bar)
        lay.addWidget(self.proc_tree)
        return w

    def _proc_grouping_changed(self) -> None:
        self.proc_tree.clear()   # the item layout changes: rebuild
        self._proc_items = {}
        if self.last_snapshot:
            self.update_processes(self.last_snapshot)
        self.settings.setValue("view/proc_group", self.proc_group.currentIndex())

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
        cols = connection_columns()
        self.conn_model = KeyedTableModel(cols, key=lambda c: c.key, parent=self)
        self.conn_view, self.conn_proxy = self._table(self.conn_model, 9)
        self.conn_view.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.conn_proxy.predicate = self._conn_visible
        widths = (140, 60, 50, 170, 200, 210, 50, 95, 55, 80, 80, 80, 80, 60)
        for col, width in enumerate(widths):
            self.conn_view.setColumnWidth(col, width)
        self.conn_view.customContextMenuRequested.connect(lambda pos: self._conn_menu(self.conn_view, pos))
        self.conn_view.selectionModel().selectionChanged.connect(lambda *_: self._selection_changed(self.conn_view))

        # grouped view: the same columns, with a group row above its connections
        self._conn_num_cols = tuple(i for i, c in enumerate(cols) if c.title in ("↓ Rate", "↑ Rate", "↓ Total", "↑ Total"))
        self.conn_tree = QTreeWidget()
        self.conn_tree.setHeaderLabels(["Group / process"] + [c.title for c in cols[1:]])
        self.conn_tree.setSortingEnabled(True)
        self.conn_tree.sortByColumn(self._conn_num_cols[0], Qt.DescendingOrder)
        self.conn_tree.setUniformRowHeights(True)
        self.conn_tree.setAlternatingRowColors(True)
        self.conn_tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        for col, width in enumerate((260,) + widths[1:]):
            self.conn_tree.setColumnWidth(col, width)
        self.conn_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.conn_tree.customContextMenuRequested.connect(lambda pos: self._conn_menu(self.conn_tree, pos))
        self.conn_tree.itemSelectionChanged.connect(lambda: self._selection_changed(self.conn_tree))
        self._conn_groups: dict = {}

        self.conn_stack = QStackedWidget()
        self.conn_stack.addWidget(self.conn_view)
        self.conn_stack.addWidget(self.conn_tree)
        bar, self.conn_group = self._group_bar("Group by:", CONN_GROUPS, self._conn_grouping_changed)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(bar)
        lay.addWidget(self.conn_stack)
        return w

    def _conn_grouping_changed(self) -> None:
        grouped = bool(self.conn_group.currentData())
        self.conn_tree.clear()
        self._conn_groups = {}
        self.conn_stack.setCurrentIndex(1 if grouped else 0)
        if self.last_snapshot:
            self.update_connections(self.last_snapshot)
        self.settings.setValue("view/conn_group", self.conn_group.currentIndex())

    def update_connections(self, snap: Snapshot) -> None:
        self.conn_model.set_rows(snap.conns)
        fields = self.conn_group.currentData() or ()
        if not fields:
            return
        # the proxy applies the loopback setting and the filter text; group what it lets through
        visible = [self.conn_proxy.index(r, 0).data(ROW_ROLE) for r in range(self.conn_proxy.rowCount())]
        groups = group_rows(visible, fields)
        tree = self.conn_tree
        tree.setSortingEnabled(False)
        tree.setUpdatesEnabled(False)
        root = tree.invisibleRootItem()
        for match, members in groups.items():
            item = self._conn_groups.get(match)
            if item is None:
                item = SortItem(tree)
                item.children_by_key = {}
                self._conn_groups[match] = item
            label = FIELDS[fields[0]].label(members[0])
            self._fill_group_item(item, f"{label}  ({len(members)})", members,
                                  group_target(match, label, members), proc_columns=False)
            self._sync_children(item, {c.key: c for c in members}, self._conn_tree_child)
        for match in list(self._conn_groups):
            if match not in groups:
                root.removeChild(self._conn_groups.pop(match))
        tree.setUpdatesEnabled(True)
        tree.setSortingEnabled(True)

    def _conn_tree_child(self, child, _key, c: ConnRow) -> None:
        child.setData(0, ROW_ROLE, ("conn", c))
        for i, col in enumerate(self.conn_model.columns):
            text = col.text(c) if col.text else _str(col.value(c))
            v = col.value(c)
            self._set(child, i, text, v if v is not None else (-1 if col.numeric else ""), col.numeric)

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

    def _build_performance(self) -> QWidget:
        pg.setConfigOptions(antialias=True, foreground=self.palette().text().color())
        self.total_plot = make_plot("All traffic (loopback excluded)")
        self.total_plot.setMinimumHeight(200)
        self.total_down = self.total_plot.plot(name="Download", pen=pg.mkPen(DOWN_COLOR, width=2), fillLevel=0,
                                               brush=pg.mkBrush(DOWN_COLOR + "40"))
        self.total_up = self.total_plot.plot(name="Upload", pen=pg.mkPen(UP_COLOR, width=2))

        self.focus_combo = QComboBox()
        self.focus_combo.currentIndexChanged.connect(self._focus_combo_changed)
        self._focus_options: list[tuple[str, list[Target]]] = []
        self.keep_button = QPushButton("Keep as a separate graph")
        self.keep_button.setToolTip("Copy what the Selection graph shows into its own graph below, "
                                    "so you can select something else")
        self.keep_button.clicked.connect(lambda: self.new_graph(self.sel_panel.targets, self.sel_panel.title))
        self.keep_button.setEnabled(False)
        top = QHBoxLayout()
        top.addWidget(QLabel("Selection:"))
        top.addWidget(self.focus_combo, 1)
        top.addWidget(self.keep_button)
        self.focus_hint = QLabel("Select one or more rows in Processes or Connections (Ctrl/Shift+click for several) "
                                 "to graph them here. Right-click rows to put them in graphs of their own.")
        self.focus_hint.setWordWrap(True)
        self.sel_panel = GraphPanel("Selection", closable=False)
        self.pinned: list[GraphPanel] = []
        self.pinned_layout = QVBoxLayout()

        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.addWidget(self.total_plot, 1)
        lay.addLayout(top)
        lay.addWidget(self.focus_hint)
        lay.addWidget(self.sel_panel, 1)
        lay.addLayout(self.pinned_layout)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(inner)
        self.perf_scroll = scroll
        return scroll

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
        rules = self.alerts.rules if self.alerts else AlertRules()
        grid = QGridLayout()
        grid.setColumnStretch(0, 1)
        self.rule_peer = QCheckBox("A process contacts a site it has never contacted before")
        self.rule_peer.setToolTip("Sites, not single servers: a.example.com and b.example.com count as one")
        self.rule_listen = QCheckBox("A new port starts listening")
        self.rule_threshold = QDoubleSpinBox(suffix=" MB/s", decimals=1, maximum=10000, singleStep=1)
        self.rule_threshold.setSpecialValueText("off")
        self.notify_peer = QCheckBox("Desktop notification")
        self.notify_peer.setToolTip("Browsers contact new sites all the time, so this is off by default: "
                                    "new sites are listed below without a notification")
        self.notify_listen = QCheckBox("Desktop notification")
        self.notify_threshold = QCheckBox("Desktop notification")
        thr = QHBoxLayout()
        thr.addWidget(QLabel(f"Traffic stays above (for {rules.threshold_seconds} s):"))
        thr.addWidget(self.rule_threshold)
        thr.addStretch(1)
        grid.addWidget(self.rule_peer, 0, 0)
        grid.addWidget(self.notify_peer, 0, 1)
        grid.addWidget(self.rule_listen, 1, 0)
        grid.addWidget(self.notify_listen, 1, 1)
        grid.addLayout(thr, 2, 0)
        grid.addWidget(self.notify_threshold, 2, 1)
        self._load_rules(rules)
        for wdg in (self.rule_peer, self.rule_listen, self.notify_peer, self.notify_listen, self.notify_threshold):
            wdg.toggled.connect(self._rules_changed)
        self.rule_threshold.valueChanged.connect(self._rules_changed)
        lay.addLayout(grid)

        muted = QHBoxLayout()
        self.muted_label = QLabel()
        self.unmute_button = QPushButton("Unmute all")
        self.unmute_button.clicked.connect(self._unmute_all)
        muted.addWidget(self.muted_label, 1)
        muted.addWidget(self.unmute_button)
        lay.addLayout(muted)
        self.learning_label = QLabel()
        lay.addWidget(self.learning_label)

        self.alert_table = self._simple_table(["Time", "Rule", "Process", "PID", "Details"])
        self.alert_table.setSortingEnabled(False)
        self.alert_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.alert_table.customContextMenuRequested.connect(self._alert_menu)
        lay.addWidget(self.alert_table, 1)
        clear = QPushButton("Clear list")
        clear.clicked.connect(lambda: self.alert_table.setRowCount(0))
        lay.addWidget(clear, 0, Qt.AlignLeft)

        self._pending_notes: list[Alert] = []
        self._note_timer = QTimer(self)
        self._note_timer.setSingleShot(True)
        self._note_timer.timeout.connect(self._flush_notifications)
        self._update_muted_label()
        if not self.alerts:
            w.setEnabled(False)
        return w

    def _load_rules(self, r: AlertRules) -> None:
        self.rule_peer.setChecked(r.new_peer)
        self.rule_listen.setChecked(r.new_listener)
        self.rule_threshold.setValue(r.threshold_mbps)
        self.notify_peer.setChecked(r.notify_new_peer)
        self.notify_listen.setChecked(r.notify_new_listener)
        self.notify_threshold.setChecked(r.notify_threshold)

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
            self.update_connections(snap)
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
                self.update_connections(snap)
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
        """A process's connections, directly or under group rows (Group by)."""
        fields = self.proc_group.currentData() or ()
        if not fields:
            self._sync_children(parent, {c.key: c for c in conns}, self._conn_child)
            return
        pid = parent.data(0, ROW_ROLE)[1]
        groups = group_rows(conns, fields)

        def fill_group(item, match, members):
            label = FIELDS[fields[0]].label(members[0])
            target = group_target((("process", pid),) + match, f"{members[0].process}: {label}", members)
            self._fill_group_item(item, f"{label}  ({len(members)})", members, target, proc_columns=True)
            self._sync_children(item, {c.key: c for c in members}, self._conn_child)

        self._sync_children(parent, groups, fill_group)

    @staticmethod
    def _sync_children(parent, wanted: dict, fill) -> None:
        """Make parent's children match `wanted` (key -> data), reusing items so expansion and
        selection survive refreshes. fill(item, key, data) draws one child."""
        if not hasattr(parent, "children_by_key"):
            parent.children_by_key = {}
        for key in wanted:
            child = parent.children_by_key.get(key)
            if child is None:
                child = SortItem(parent)
                parent.children_by_key[key] = child
            fill(child, key, wanted[key])
        for key in list(parent.children_by_key):
            if key not in wanted:
                parent.removeChild(parent.children_by_key.pop(key))

    def _conn_child(self, child, _key, c: ConnRow) -> None:
        self._fill_conn_item(child, c)

    def _fill_conn_item(self, child, c: ConnRow) -> None:
        """A connection row in the Processes tree."""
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

    def _fill_group_item(self, item, label: str, members: list[ConnRow], target: Target,
                         proc_columns: bool) -> None:
        """A group row: summed rates and totals of its connections."""
        item.setData(0, ROW_ROLE, ("group", target))
        rx_rate = sum(c.rx_rate for c in members)
        tx_rate = sum(c.tx_rate for c in members)
        rx, tx = sum(c.rx for c in members), sum(c.tx for c in members)
        s = self._set
        s(item, 0, label, label.lower())
        item.setToolTip(0, f"{len(members)} connection(s)")
        f = item.font(0)
        f.setBold(True)
        item.setFont(0, f)
        cols = (2, 3, 4, 5) if proc_columns else self._conn_num_cols
        s(item, cols[0], human_rate(rx_rate), rx_rate, True)
        s(item, cols[1], human_rate(tx_rate), tx_rate, True)
        s(item, cols[2], human_bytes(rx) if rx else "", rx, True)
        s(item, cols[3], human_bytes(tx) if tx else "", tx, True)
        if proc_columns:
            s(item, 6, str(len(members)), len(members), True)

    # ------------------------------------------------------------------ selection

    def _selected(self, view) -> tuple[list[Target], list[ConnRow]]:
        """What is selected in a table or tree: graph targets, and the connections among them."""
        targets: list[Target] = []
        conns: list[ConnRow] = []
        if view is self.conn_view:
            for idx in view.selectionModel().selectedRows():
                c = idx.data(ROW_ROLE)
                conns.append(c)
                targets.append(flow_target(c))
            return targets, conns
        for item in view.selectedItems():
            d = item.data(0, ROW_ROLE)
            if not d:
                continue
            if d[0] == "pid":
                targets.append(pid_target(d[1], item.text(0)))
            elif d[0] == "conn":
                conns.append(d[1])
                targets.append(flow_target(d[1]))
            elif d[0] == "group":
                targets.append(d[1])
        return targets, conns

    def _selection_changed(self, view) -> None:
        targets, conns = self._selected(view)
        if targets:
            self.set_focus(selection_options(targets, conns))

    # ------------------------------------------------------------------ performance tab

    def set_focus(self, options: list[tuple[str, list[Target]]]) -> None:
        """Offer `options` (label, targets) in the Selection combo and show the first."""
        self._focus_options = options
        self.focus_combo.blockSignals(True)
        self.focus_combo.clear()
        for label, _ in options:
            self.focus_combo.addItem(label)
        self.focus_combo.blockSignals(False)
        self._focus_combo_changed(0)

    def _focus_combo_changed(self, i: int) -> None:
        if not (0 <= i < len(self._focus_options)):
            return
        label, targets = self._focus_options[i]
        self.focus = targets[0].key if len(targets) == 1 else ("multi", len(targets))
        self.focus_label = label
        self.focus_hint.setVisible(False)
        self._track(targets)
        left = self.sel_panel.set_targets(targets, title=label)
        self._too_many(left)
        self.keep_button.setEnabled(bool(targets))
        self._sync_tracking()
        self.update_graphs()

    def _track(self, targets: list[Target]) -> None:
        """Group targets need the engine to keep a series for them."""
        for t in targets:
            if t.key[0] == "match":
                self.engine.track(t.key, matcher(t.key[1]), t.members)

    def _sync_tracking(self) -> None:
        used = {t.key for panel in [self.sel_panel, *self.pinned] for t in panel.targets}
        for key in list(self.engine.tracked):
            if key not in used:
                self.engine.untrack(key)

    def _too_many(self, left: int) -> None:
        if left > 0:
            self.statusBar().showMessage(f"A graph shows at most {MAX_SERIES} items; {left} left out. "
                                         "Use 'One graph each', or group the rows first.", 8000)

    def new_graph(self, targets: list[Target], title: str | None = None) -> GraphPanel | None:
        if not targets:
            return None
        panel = GraphPanel()
        self._track(targets)
        self._too_many(panel.set_targets(targets, title))
        panel.closed.connect(self._close_graph)
        self.pinned_layout.addWidget(panel)
        self.pinned.append(panel)
        panel.refresh(self.engine)
        return panel

    def graph_each(self, targets: list[Target]) -> None:
        for t in targets:
            self.new_graph([t])

    def add_to_graph(self, panel: GraphPanel, targets: list[Target]) -> None:
        self._track(targets)
        self._too_many(panel.add_targets(targets))
        panel.refresh(self.engine)

    def _close_graph(self, panel: GraphPanel) -> None:
        self.pinned.remove(panel)
        self.pinned_layout.removeWidget(panel)
        panel.deleteLater()
        self._sync_tracking()

    def _show_graphs(self, action) -> None:
        """Run a graph action from a context menu, then show the Performance tab at the new graph."""
        panel = action()
        self.tabs.setCurrentIndex(3)
        self.update_graphs()
        if isinstance(panel, GraphPanel):
            QTimer.singleShot(0, lambda: self.perf_scroll.ensureWidgetVisible(panel))

    def update_graphs(self) -> None:
        now = time.time()
        pts = self.engine.series_for("total", None)
        xs = [t - now for t, _, _ in pts]
        self.total_down.setData(xs, [rx for _, rx, _ in pts])
        self.total_up.setData(xs, [tx for _, _, tx in pts])
        for panel in [self.sel_panel, *self.pinned]:
            panel.refresh(self.engine, now)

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
        if a.notify and self.tray:
            self._pending_notes.append(a)
            if not self._note_timer.isActive():
                self._flush_notifications()

    def _flush_notifications(self) -> None:
        """Show what is pending as one notification, then wait NOTIFY_GAP_MS before the next."""
        notes, self._pending_notes = self._pending_notes, []
        if not notes or not self.tray:
            return
        if len(notes) == 1:
            text = notes[0].message
        else:
            text = "\n".join(n.message for n in notes[:3])
            if len(notes) > 3:
                text += f"\n… and {len(notes) - 3} more (see the Alerts tab)"
        if not self.tray.isVisible():
            self.tray.show()
        self.tray.showMessage(f"netscope: {len(notes)} alerts" if len(notes) > 1 else "netscope", text,
                              QSystemTrayIcon.Information, 6000)
        self._note_timer.start(NOTIFY_GAP_MS)

    def _rules_changed(self) -> None:
        if not self.alerts:
            return
        r = self.alerts.rules
        r.new_peer, r.new_listener = self.rule_peer.isChecked(), self.rule_listen.isChecked()
        r.threshold_mbps = self.rule_threshold.value()
        r.notify_new_peer = self.notify_peer.isChecked()
        r.notify_new_listener = self.notify_listen.isChecked()
        r.notify_threshold = self.notify_threshold.isChecked()
        self.notify_peer.setEnabled(r.new_peer)
        self.notify_listen.setEnabled(r.new_listener)
        self.notify_threshold.setEnabled(r.threshold_mbps > 0)
        self._save_rules()

    def _save_rules(self) -> None:
        if self.alerts:
            self.settings.setValue("alerts/rules", json.dumps(self.alerts.rules.to_dict()))

    def mute(self, process: str) -> None:
        if self.alerts and process and process not in self.alerts.rules.muted:
            self.alerts.rules.muted.append(process)
            self._save_rules()
            self._update_muted_label()

    def _unmute_all(self) -> None:
        if self.alerts:
            self.alerts.rules.muted.clear()
            self._save_rules()
            self._update_muted_label()

    def _update_muted_label(self) -> None:
        muted = self.alerts.rules.muted if self.alerts else []
        self.muted_label.setText(f"No alerts for: {', '.join(sorted(muted))}" if muted else
                                 "Right-click an alert to stop alerts for that process.")
        self.unmute_button.setVisible(bool(muted))

    def _alert_menu(self, pos) -> None:
        row = self.alert_table.rowAt(pos.y())
        if row < 0:
            return
        process = self.alert_table.item(row, 2).text()
        details = self.alert_table.item(row, 4).text()
        m = QMenu(self)
        m.addAction(f"Don't alert for {process}", lambda: self.mute(process)).setEnabled(bool(self.alerts))
        m.addAction("Copy details", lambda: self._copy(details))
        m.exec(self.alert_table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------ context menus and actions

    def _proc_menu(self, pos) -> None:
        targets, conns = self._selected(self.proc_tree)
        if not targets:
            return
        m = QMenu(self)
        self._add_graph_actions(m, targets)
        items = self.proc_tree.selectedItems()
        if len(items) == 1:
            d = items[0].data(0, ROW_ROLE)
            if d[0] == "pid":
                m.addAction("Copy name", lambda: self._copy(items[0].text(0)))
                m.addSeparator()
                self._add_end_actions(m, d[1], items[0].text(0))
            elif d[0] == "conn":
                self._add_conn_actions(m, d[1])
        m.exec(self.proc_tree.viewport().mapToGlobal(pos))

    def _conn_menu(self, view, pos) -> None:
        targets, conns = self._selected(view)
        if not targets:
            return
        m = QMenu(self)
        self._add_graph_actions(m, targets)
        if len(targets) == 1 and len(conns) == 1:
            self._add_conn_actions(m, conns[0])
        m.exec(view.viewport().mapToGlobal(pos))

    def _add_graph_actions(self, m: QMenu, targets: list[Target]) -> None:
        n = len(targets)
        if n == 1:
            m.addAction("Graph in a new graph", lambda: self._show_graphs(lambda: self.new_graph(targets)))
        else:
            m.addAction(f"Graph these {n} together", lambda: self._show_graphs(lambda: self.new_graph(targets)))
            m.addAction(f"Graph these {n}, one graph each", lambda: self._show_graphs(lambda: self.graph_each(targets)))
        sub = m.addMenu("Add to graph")
        for panel in self.pinned:
            sub.addAction(panel.title[:60], lambda p=panel: self._show_graphs(lambda: self.add_to_graph(p, targets)))
        sub.setEnabled(bool(self.pinned))
        m.addSeparator()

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
            self.update_connections(self.last_snapshot)

    def _loopback_changed(self, on: bool) -> None:
        self.engine.include_loopback = on
        self.conn_proxy.refilter()
        if self.last_snapshot:
            self.update_processes(self.last_snapshot)
            self.update_connections(self.last_snapshot)
        self.settings.setValue("view/loopback", on)

    def export_view(self) -> None:
        idx = self.tabs.currentIndex()
        snap = self.last_snapshot
        if idx == 1:
            model, proxy = self.conn_model, self.conn_proxy
            rows = [proxy.index(r, 0).data(ROW_ROLE) for r in range(proxy.rowCount())]
            data = model.export_rows(rows)
            fields = self.conn_group.currentData() or ()
            if fields:  # grouped view: say which group each connection is in
                f = FIELDS[fields[0]]
                data = [{f"Group ({f.title})": f.label(c), **row} for c, row in zip(rows, data)]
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
        self.proc_group.setCurrentIndex(self.settings.value("view/proc_group", 0, type=int))
        self.conn_group.setCurrentIndex(self.settings.value("view/conn_group", 0, type=int))
        self._rules_changed()  # enable/disable the notification boxes to match the rules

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
