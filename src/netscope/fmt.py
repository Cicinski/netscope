"""Human-readable formatting shared by the CLI and the GUI."""
from __future__ import annotations

_UNITS = ("B", "KB", "MB", "GB", "TB")


def human_bytes(n: float) -> str:
    n = float(n)
    for unit in _UNITS:
        if abs(n) < 1000 or unit == _UNITS[-1]:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"


def human_rate(bps: float) -> str:
    return "" if bps < 0.5 else human_bytes(bps) + "/s"


def endpoint(ip: str, port: int) -> str:
    if not ip:
        return "*" if not port else f"*:{port}"
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
