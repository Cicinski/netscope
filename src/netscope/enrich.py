"""IP enrichment: reverse DNS (background, cached) and offline GeoIP / ASN from local .mmdb files.

Nothing is sent to a web service. Reverse DNS goes to the system resolver, like any other app.
GeoIP needs MaxMind GeoLite2 or DB-IP Lite databases placed in the data directory by the user.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .paths import data_dir

COUNTRY_FILES = ("GeoLite2-Country.mmdb", "dbip-country-lite.mmdb", "GeoLite2-City.mmdb", "dbip-city-lite.mmdb")
ASN_FILES = ("GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb")


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class Enricher:
    def __init__(self, reverse_dns: bool = True, db_dir: Path | None = None, workers: int = 4):
        self.reverse_dns = reverse_dns
        self._names: dict[str, str | None] = {}
        self._pending: set[str] = set()
        self._geo: dict[str, tuple[str, str]] = {}
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rdns") if reverse_dns else None
        self.country_db = self.asn_db = None
        self.db_dir = db_dir or data_dir()
        self._open_dbs()

    def _open_dbs(self) -> None:
        try:
            import maxminddb
        except ImportError:
            return
        for attr, names in (("country_db", COUNTRY_FILES), ("asn_db", ASN_FILES)):
            for name in names:
                path = self.db_dir / name
                if path.is_file():
                    try:
                        setattr(self, attr, maxminddb.open_database(str(path)))
                        break
                    except (OSError, ValueError):
                        continue

    @property
    def geo_available(self) -> bool:
        return bool(self.country_db or self.asn_db)

    def hostname(self, ip: str) -> str | None:
        """Cached reverse DNS name, or None (a lookup is started in the background)."""
        with self._lock:
            if ip in self._names:
                return self._names[ip]
            if not self._pool or ip in self._pending:
                return None
            self._pending.add(ip)
        self._pool.submit(self._resolve, ip)
        return None

    def _resolve(self, ip: str) -> None:
        try:
            name = socket.gethostbyaddr(ip)[0].lower()
        except (OSError, UnicodeError):
            name = None
        with self._lock:
            self._names[ip] = name
            self._pending.discard(ip)

    def geo(self, ip: str) -> tuple[str, str]:
        """(country ISO code, network owner) or ("", "")."""
        hit = self._geo.get(ip)
        if hit is not None:
            return hit
        country = org = ""
        if is_public(ip):
            try:
                if self.country_db:
                    rec = self.country_db.get(ip) or {}
                    country = (rec.get("country") or rec.get("registered_country") or {}).get("iso_code", "")
                if self.asn_db:
                    rec = self.asn_db.get(ip) or {}
                    org = rec.get("autonomous_system_organization", "")
                    asn = rec.get("autonomous_system_number")
                    org = f"AS{asn} {org}".strip() if asn else org
            except ValueError:
                pass
        elif ip:
            country = "LAN" if _is_private(ip) else ""
        self._geo[ip] = (country, org)
        return country, org

    def close(self) -> None:
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)
        for db in (self.country_db, self.asn_db):
            if db:
                db.close()


def _is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False
