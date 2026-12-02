# PyInstaller spec for the netscope desktop app (Windows and Linux).
# One-folder build on purpose: on Linux the executable gets file capabilities (setcap), and a
# one-file build would unpack its libraries to a temporary directory before running them.
# -*- mode: python -*-
import sys

a = Analysis(
    ["netscope_gui.py"],
    excludes=["tkinter", "PySide6.QtNetwork", "PySide6.QtWebEngineCore", "PySide6.QtQml", "PySide6.QtQuick",
              "pyqtgraph.opengl", "OpenGL", "matplotlib", "scipy", "h5py", "cupy", "numba"],
)
# libpcap / Npcap always come from the system: never bundle a capture library.
a.binaries = [b for b in a.binaries if not b[0].lower().startswith(("libpcap", "wpcap", "packet.dll"))]
if sys.platform.startswith("linux"):
    # Use the desktop's own fontconfig/freetype: a bundled older fontconfig cannot read newer
    # system font configuration and floods the terminal with warnings.
    a.binaries = [b for b in a.binaries if not b[0].startswith(("libfontconfig", "libfreetype"))]

pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="netscope",
    console=False,
    uac_admin=False,      # capture works without elevation when Npcap allows non-admin access
    upx=False,
    strip=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="netscope", upx=False, strip=False)
