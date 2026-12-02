"""Qt models that update in place (rows keyed by identity), so live refreshes keep the user's
selection, scroll position and sort order."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtWidgets import QTreeWidgetItem

from ..fmt import endpoint, human_bytes, human_rate

SORT_ROLE = Qt.UserRole + 1
ROW_ROLE = Qt.UserRole + 2


@dataclass
class Column:
    title: str
    value: Callable[[Any], Any]                 # raw value, used for sorting and export
    text: Callable[[Any], str] | None = None    # display text (defaults to str(value))
    numeric: bool = False
    tip: str = ""


class KeyedTableModel(QAbstractTableModel):
    def __init__(self, columns: list[Column], key: Callable[[Any], Any], parent=None):
        super().__init__(parent)
        self.columns, self.key = columns, key
        self.rows: list = []
        self._index: dict = {}

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation != Qt.Horizontal:
            return None
        col = self.columns[section]
        if role == Qt.DisplayRole:
            return col.title
        if role == Qt.ToolTipRole and col.tip:
            return col.tip
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row, col = self.rows[index.row()], self.columns[index.column()]
        if role == Qt.DisplayRole:
            return col.text(row) if col.text else _str(col.value(row))
        if role == SORT_ROLE:
            v = col.value(row)
            return v if v is not None else (-1 if col.numeric else "")
        if role == ROW_ROLE:
            return row
        if role == Qt.TextAlignmentRole and col.numeric:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None

    def set_rows(self, rows: list) -> None:
        new = {self.key(r): r for r in rows}
        # remove vanished rows (from the bottom so indices stay valid)
        for i in range(len(self.rows) - 1, -1, -1):
            if self.key(self.rows[i]) not in new:
                self.beginRemoveRows(QModelIndex(), i, i)
                del self.rows[i]
                self.endRemoveRows()
        self._index = {self.key(r): i for i, r in enumerate(self.rows)}
        for i, r in enumerate(self.rows):
            self.rows[i] = new[self.key(r)]
        if self.rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.rows) - 1, len(self.columns) - 1))
        added = [r for k, r in new.items() if k not in self._index]
        if added:
            start = len(self.rows)
            self.beginInsertRows(QModelIndex(), start, start + len(added) - 1)
            self.rows.extend(added)
            self.endInsertRows()
        self._index = {self.key(r): i for i, r in enumerate(self.rows)}

    def export_rows(self, rows: list | None = None) -> list[dict]:
        return [{c.title: c.value(r) for c in self.columns} for r in (self.rows if rows is None else rows)]


def _str(v) -> str:
    return "" if v is None else str(v)


class FilterProxy(QSortFilterProxyModel):
    """Case-insensitive text filter across all columns, plus an optional row predicate."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSortRole(SORT_ROLE)
        self.setDynamicSortFilter(True)
        self._needle = ""
        self.predicate: Callable[[Any], bool] | None = None

    def set_needle(self, text: str) -> None:
        self._needle = text.strip().lower()
        self.refilter()

    def refilter(self) -> None:
        if hasattr(self, "beginFilterChange"):  # Qt >= 6.9; invalidateFilter() is deprecated in 6.10
            self.beginFilterChange()
            self.endFilterChange()
        else:
            self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        m: KeyedTableModel = self.sourceModel()
        row = m.rows[source_row]
        if self.predicate and not self.predicate(row):
            return False
        if not self._needle:
            return True
        return any(self._needle in (c.text(row) if c.text else _str(c.value(row))).lower() for c in m.columns)


class SortItem(QTreeWidgetItem):
    """Tree item that sorts numerically using SORT_ROLE data."""

    def __lt__(self, other):
        col = self.treeWidget().sortColumn() if self.treeWidget() else 0
        a, b = self.data(col, SORT_ROLE), other.data(col, SORT_ROLE)
        if a is None or b is None or type(a) is not type(b):
            return str(self.text(col)).lower() < str(other.text(col)).lower()
        return a < b


# ---------------------------------------------------------------------------- column sets

def pid_text(pid) -> str:
    return "" if pid is None or pid < 0 else str(pid)


def connection_columns() -> list[Column]:
    return [
        Column("Process", lambda c: c.process),
        Column("PID", lambda c: c.pid, lambda c: pid_text(c.pid), numeric=True),
        Column("Proto", lambda c: c.proto),
        Column("Local", lambda c: endpoint(c.lip, c.lport)),
        Column("Remote", lambda c: endpoint(c.rip, c.rport)),
        Column("Host", lambda c: c.host, tip="TLS server name (SNI), HTTP Host, a DNS answer seen on the wire, or reverse DNS"),
        Column("Source", lambda c: c.host_src, tip="Where the host name came from: sni, http, dns, rdns"),
        Column("State", lambda c: c.state),
        Column("App", lambda c: c.app, tip="Detected from traffic (TLS, HTTP, SSH, DNS) or guessed from the port"),
        Column("↓ Rate", lambda c: c.rx_rate, lambda c: human_rate(c.rx_rate), numeric=True),
        Column("↑ Rate", lambda c: c.tx_rate, lambda c: human_rate(c.tx_rate), numeric=True),
        Column("↓ Total", lambda c: c.rx, lambda c: human_bytes(c.rx) if c.rx else "", numeric=True),
        Column("↑ Total", lambda c: c.tx, lambda c: human_bytes(c.tx) if c.tx else "", numeric=True),
        Column("Country", lambda c: c.country),
        Column("Network", lambda c: c.org, tip="Autonomous system (network owner), from an offline GeoIP/ASN database"),
    ]


def listening_columns() -> list[Column]:
    return [
        Column("Process", lambda x: x.process),
        Column("PID", lambda x: x.pid, lambda x: pid_text(x.pid), numeric=True),
        Column("Proto", lambda x: x.proto),
        Column("Address", lambda x: endpoint(x.lip, x.lport)),
        Column("Port", lambda x: x.lport, numeric=True),
        Column("Exposure", lambda x: x.exposure,
               tip="all interfaces = reachable from the network unless a firewall blocks it; loopback only = this machine"),
    ]
