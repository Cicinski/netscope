"""Desktop entry point: netscope-gui."""
from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netscope-gui", description="netscope desktop app")
    ap.add_argument("--no-capture", action="store_true", help="socket table only, no packet capture")
    ap.add_argument("--no-history", action="store_true", help="do not record history to disk")
    ap.add_argument("--no-dns", action="store_true", help="do not reverse-resolve remote addresses")
    ap.add_argument("--retention-days", type=float, default=7.0, help="history retention (default 7 days)")
    ap.add_argument("--smoke-test", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--check-capture", action="store_true",
                    help="check that packet capture works with the current permissions, then exit")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.check_capture:
        return check_capture()

    from PySide6.QtCore import QSettings, QTimer
    from PySide6.QtWidgets import QApplication

    from ..alerts import AlertEngine, AlertRules
    from ..capture import Monitor
    from ..engine import Engine
    from ..enrich import Enricher
    from ..history import History
    from .window import MainWindow

    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("netscope")
    app.setOrganizationName("netscope")

    enricher = Enricher(reverse_dns=not args.no_dns and not args.smoke_test)
    engine = Engine(enricher=enricher)
    monitor = Monitor(engine, capture=not args.no_capture and not args.smoke_test)
    status = monitor.start()

    history = None if args.no_history else History(retention_days=args.retention_days)
    try:
        rules = AlertRules.from_dict(json.loads(QSettings().value("alerts/rules", "{}")))
    except (ValueError, TypeError):
        rules = AlertRules()
    alerts = AlertEngine(history, rules)

    win = MainWindow(engine, status, history, alerts)
    win.show()
    if args.smoke_test:
        def finish():
            win.refresh()
            ok = win.last_snapshot is not None
            app.exit(0 if ok else 1)
        QTimer.singleShot(1500, finish)
    rc = app.exec()
    monitor.stop()
    enricher.close()
    if history:
        history.close()
    return rc


def check_capture() -> int:
    """Exit 0 if packets can be captured, 3 if only the socket table is available."""
    from ..capture import Monitor
    from ..engine import Engine

    mon = Monitor(Engine())
    status = mon.start()
    mon.stop()
    if status.mode == "packets":
        print(f"netscope: packet capture OK on {', '.join(status.devices)}")
        return 0
    print(f"netscope: sockets only. {status.message}")
    return 3


if __name__ == "__main__":
    sys.exit(main())
