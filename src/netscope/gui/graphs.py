"""Graph panels for the Performance tab: one or more items (connections, processes, groups...)
drawn as download/upload lines, or added up into one total."""
from __future__ import annotations

import time

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QCheckBox, QFrame, QHBoxLayout, QLabel, QToolButton, QVBoxLayout

from ..grouping import Target

DOWN_COLOR = "#8b5cf6"   # violet
UP_COLOR = "#f59e0b"     # amber
# one colour per item when several share a graph (no teal / green)
SERIES_COLORS = ["#8b5cf6", "#f59e0b", "#ec4899", "#3b82f6", "#ef4444", "#a855f7",
                 "#f97316", "#6366f1", "#d946ef", "#0ea5e9", "#f43f5e", "#eab308"]
MAX_SERIES = len(SERIES_COLORS)
WINDOW_SECONDS = 300


def make_plot(title: str = "") -> pg.PlotWidget:
    pw = pg.PlotWidget(title=title or None)  # no title: no empty strip above the plot
    pw.setBackground(None)
    pw.showGrid(x=True, y=True, alpha=0.2)
    pw.setLabel("left", "rate", units="B/s")
    pw.setLabel("bottom", "seconds ago")
    pw.setXRange(-WINDOW_SECONDS, 0, padding=0)
    pw.setYRange(0, 1024)
    pw.enableAutoRange(axis="y")
    pw.setMouseEnabled(x=False, y=False)
    pw.addLegend(offset=(10, 10))
    return pw


def _short(text: str, n: int = 48) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


class GraphPanel(QFrame):
    """A titled graph of one or more Targets. Emits `closed` when its ✕ is pressed."""

    closed = Signal(object)

    def __init__(self, title: str = "", closable: bool = True, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.StyledPanel)
        self.setMinimumHeight(240)
        self.targets: list[Target] = []
        self._curves: list[tuple[Target | None, pg.PlotDataItem, pg.PlotDataItem]] = []
        self._fixed_title = title

        self.title_label = QLabel()
        self.title_label.setTextFormat(Qt.PlainText)
        f = self.title_label.font()
        f.setBold(True)
        self.title_label.setFont(f)
        self.note = QLabel("solid = download, dashed = upload")
        self.note.setStyleSheet("color: gray;")
        self.total_box = QCheckBox("One total")
        self.total_box.setToolTip("Add all items in this graph up into one download and one upload line")
        self.total_box.toggled.connect(lambda _: self._rebuild())
        head = QHBoxLayout()
        head.addWidget(self.title_label, 1)
        head.addWidget(self.note)
        head.addWidget(self.total_box)
        if closable:
            close = QToolButton(text="✕")
            close.setToolTip("Remove this graph")
            close.setAutoRaise(True)
            close.clicked.connect(lambda: self.closed.emit(self))
            head.addWidget(close)
        self.plot = make_plot()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 4, 6, 6)
        lay.addLayout(head)
        lay.addWidget(self.plot, 1)
        self._rebuild()

    # ------------------------------------------------------------------ contents

    @property
    def title(self) -> str:
        if self._fixed_title:
            return self._fixed_title
        if len(self.targets) == 1:
            return self.targets[0].label
        return f"{len(self.targets)} items" if self.targets else "Nothing selected"

    def set_targets(self, targets: list[Target], title: str | None = None) -> int:
        """Replace the contents; returns how many items were left out (over MAX_SERIES)."""
        if title is not None:
            self._fixed_title = title
        unique = list({t.key: t for t in targets}.values())
        self.targets = unique[:MAX_SERIES]
        self._rebuild()
        return len(unique) - len(self.targets)

    def add_targets(self, targets: list[Target]) -> int:
        return self.set_targets(self.targets + list(targets))

    def _rebuild(self) -> None:
        self.plot.clear()
        self._curves = []
        combined = self.total_box.isChecked() or len(self.targets) <= 1
        self.total_box.setVisible(len(self.targets) > 1)
        self.note.setVisible(not combined)
        if combined:
            down = self.plot.plot(name="Download", pen=pg.mkPen(DOWN_COLOR, width=2), fillLevel=0,
                                  brush=pg.mkBrush(DOWN_COLOR + "40"))
            up = self.plot.plot(name="Upload", pen=pg.mkPen(UP_COLOR, width=2))
            self._curves.append((None, down, up))
        else:
            for i, t in enumerate(self.targets):
                color = SERIES_COLORS[i % len(SERIES_COLORS)]
                down = self.plot.plot(name=_short(t.label), pen=pg.mkPen(color, width=2))
                up = self.plot.plot(pen=pg.mkPen(color, width=1.5, style=Qt.DashLine))
                self._curves.append((t, down, up))
        self.title_label.setText(self.title)
        self.title_label.setToolTip("\n".join(t.label for t in self.targets))

    # ------------------------------------------------------------------ data

    def refresh(self, engine, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        for target, down, up in self._curves:
            if target is None:  # combined: add every item up, point by point
                acc: dict[float, list[float]] = {}
                for t in self.targets:
                    for ts, rx, tx in engine.series_for(*t.key):
                        a = acc.setdefault(ts, [0.0, 0.0])
                        a[0] += rx
                        a[1] += tx
                pts = [(ts, rx, tx) for ts, (rx, tx) in sorted(acc.items())]
            else:
                pts = engine.series_for(*target.key)
            xs = [t - now for t, _, _ in pts]
            down.setData(xs, [rx for _, rx, _ in pts])
            up.setData(xs, [tx for _, _, tx in pts])
