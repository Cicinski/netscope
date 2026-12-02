"""Rolling history in a local SQLite database, plus CSV / JSON export.

Resolution: machine totals per tick (1 s); per-process and per-remote-endpoint traffic in
1-minute buckets (local ephemeral ports are dropped so a week of history stays small).
Only metadata is stored: addresses, ports, process names, protocol, host names, byte counts.
"""
from __future__ import annotations

import csv
import json
import sqlite3
import time
from pathlib import Path

from .engine import Snapshot
from .paths import data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS totals (ts REAL NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS totals_ts ON totals(ts);
CREATE TABLE IF NOT EXISTS traffic (
  minute INTEGER NOT NULL, process TEXT NOT NULL, pid INTEGER, proto TEXT NOT NULL,
  remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL, app TEXT, host TEXT,
  rx INTEGER NOT NULL, tx INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_minute ON traffic(minute);
CREATE TABLE IF NOT EXISTS peers (
  process TEXT NOT NULL, peer TEXT NOT NULL, first_seen REAL NOT NULL, PRIMARY KEY (process, peer)
);
CREATE TABLE IF NOT EXISTS listeners (
  process TEXT NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL, first_seen REAL NOT NULL,
  PRIMARY KEY (process, proto, port)
);
"""

EXPORT_COLUMNS = ["time", "process", "pid", "proto", "remote_ip", "remote_port", "app", "host", "rx_bytes", "tx_bytes"]


class History:
    def __init__(self, path: Path | str | None = None, retention_days: float = 7.0):
        self.path = str(path or data_dir() / "history.sqlite3")
        self.retention = retention_days * 86400
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA journal_mode=WAL")
        self._bucket: dict[tuple, list[int]] = {}
        self._minute: int | None = None
        self._last_prune = 0.0
        self.prune()

    # ---------------------------------------------------------------- writing

    def record(self, snap: Snapshot) -> None:
        rx = round(snap.rx_rate * snap.interval)
        tx = round(snap.tx_rate * snap.interval)
        self.db.execute("INSERT INTO totals VALUES (?,?,?)", (snap.ts, rx, tx))
        minute = int(snap.ts // 60 * 60)
        if self._minute is not None and minute != self._minute:
            self.flush()
        self._minute = minute
        for c in snap.conns:
            if c.loopback:
                continue
            crx, ctx = round(c.rx_rate * snap.interval), round(c.tx_rate * snap.interval)
            if not (crx or ctx):
                continue
            key = (c.process, c.pid, c.proto, c.rip, c.rport, c.app or None, c.host or None)
            acc = self._bucket.setdefault(key, [0, 0])
            acc[0] += crx
            acc[1] += ctx
        self.db.commit()
        if snap.ts - self._last_prune > 3600:
            self.prune(snap.ts)

    def flush(self) -> None:
        if self._bucket and self._minute is not None:
            self.db.executemany(
                "INSERT INTO traffic VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(self._minute, *key, rx, tx) for key, (rx, tx) in self._bucket.items()])
            self.db.commit()
        self._bucket = {}

    def prune(self, now: float | None = None) -> None:
        now = now or time.time()
        cutoff = now - self.retention
        self.db.execute("DELETE FROM totals WHERE ts < ?", (cutoff,))
        self.db.execute("DELETE FROM traffic WHERE minute < ?", (cutoff,))
        self.db.commit()
        self._last_prune = now

    # ---------------------------------------------------------------- known peers / listeners (alerts)

    def remember_peer(self, process: str, peer: str, ts: float) -> bool:
        """True if this process had never talked to this peer before."""
        cur = self.db.execute("INSERT OR IGNORE INTO peers VALUES (?,?,?)", (process, peer, ts))
        return cur.rowcount == 1

    def remember_listener(self, process: str, proto: str, port: int, ts: float) -> bool:
        cur = self.db.execute("INSERT OR IGNORE INTO listeners VALUES (?,?,?,?)", (process, proto, port, ts))
        return cur.rowcount == 1

    # ---------------------------------------------------------------- reading

    def totals(self, since: float, until: float, bucket: int = 60) -> list[tuple[float, int, int]]:
        rows = self.db.execute(
            "SELECT CAST(ts / ? AS INTEGER) * ? AS b, SUM(rx), SUM(tx) FROM totals "
            "WHERE ts BETWEEN ? AND ? GROUP BY b ORDER BY b", (bucket, bucket, since, until)).fetchall()
        return [(float(b), rx, tx) for b, rx, tx in rows]

    def top_processes(self, since: float, until: float, limit: int = 50) -> list[tuple[str, int, int, int]]:
        self.flush()
        return self.db.execute(
            "SELECT process, SUM(rx), SUM(tx), COUNT(DISTINCT remote_ip) FROM traffic "
            "WHERE minute BETWEEN ? AND ? GROUP BY process ORDER BY SUM(rx) + SUM(tx) DESC LIMIT ?",
            (since - 60, until, limit)).fetchall()

    def top_remotes(self, since: float, until: float, limit: int = 100) -> list[tuple]:
        self.flush()
        return self.db.execute(
            "SELECT COALESCE(MAX(host), remote_ip), remote_ip, SUM(rx), SUM(tx), "
            "GROUP_CONCAT(DISTINCT process) FROM traffic WHERE minute BETWEEN ? AND ? "
            "GROUP BY remote_ip ORDER BY SUM(rx) + SUM(tx) DESC LIMIT ?", (since - 60, until, limit)).fetchall()

    def rows(self, since: float, until: float) -> list[dict]:
        self.flush()
        cur = self.db.execute(
            "SELECT minute, process, pid, proto, remote_ip, remote_port, app, host, rx, tx FROM traffic "
            "WHERE minute BETWEEN ? AND ? ORDER BY minute", (since - 60, until))
        return [dict(zip(EXPORT_COLUMNS, (_iso(r[0]), *r[1:]))) for r in cur]

    def export(self, since: float, until: float, path: str | Path) -> int:
        rows = self.rows(since, until)
        write_rows(rows, path, EXPORT_COLUMNS)
        return len(rows)

    def close(self) -> None:
        self.flush()
        self.db.close()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


def write_rows(rows: list[dict], path: str | Path, columns: list[str]) -> None:
    """CSV or JSON depending on the file extension. CSV cells are neutralised against formula
    injection, because host names and process names come from the network and other programs."""
    path = Path(path)
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: _csv_safe(v) for k, v in r.items()})


def _csv_safe(v):
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v
