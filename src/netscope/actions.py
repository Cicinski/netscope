"""Actions on what netscope shows. The GUI always asks for confirmation before calling these."""
from __future__ import annotations

import os

import psutil

PROTECTED_PIDS = {0, 1, 4}  # idle/kernel, init/systemd, Windows "System"


class ActionError(RuntimeError):
    pass


def end_process(pid: int | None, force: bool = False, timeout: float = 3.0) -> str:
    """Terminate (or kill) a process. Returns a short description of what happened."""
    if pid is None or pid in PROTECTED_PIDS or pid == os.getpid():
        raise ActionError("This process cannot be ended from netscope.")
    try:
        p = psutil.Process(pid)
        name = p.name()
        p.kill() if force else p.terminate()
        try:
            p.wait(timeout)
        except psutil.TimeoutExpired:
            return f"{name} ({pid}) did not exit within {timeout:g} s; try End process (force)."
        return f"{name} ({pid}) ended."
    except psutil.NoSuchProcess:
        return f"Process {pid} had already exited."
    except psutil.AccessDenied as exc:
        raise ActionError(f"Access denied ending process {pid}. Run netscope with administrator rights.") from exc
