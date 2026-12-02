import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # tests/builders.py
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSCOPE_DATA_DIR", str(tmp_path / "data"))


@pytest.fixture(autouse=True, scope="session")
def _isolated_qsettings(tmp_path_factory):
    try:
        from PySide6.QtCore import QSettings
    except ImportError:
        return
    path = str(tmp_path_factory.mktemp("qsettings"))
    for fmt in (QSettings.NativeFormat, QSettings.IniFormat):
        QSettings.setPath(fmt, QSettings.UserScope, path)


def pytest_addoption(parser):
    parser.addoption("--screenshot", default=None, help="directory to save GUI screenshots into")
