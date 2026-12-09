"""Reaper of a cell, run AS THE AGENT: pid 1 of the cell's pid namespace (A, B2) or a child
subreaper (B1). It only waits for orphans. It installs no signal handlers, so as pid 1 of its pid
namespace it ignores every signal sent from inside the cell (SIGKILL from the host still works).
It is not dumpable (no ptrace, /proc/1/* owned by root). When it dies, the unit stops and the
kernel kills the whole pid namespace."""
import ctypes
import os
import signal
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.prctl(4, 0, 0, 0, 0)                     # PR_SET_DUMPABLE = 0
libc.prctl(15, b"cell-reaper", 0, 0, 0)       # PR_SET_NAME
for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2):
    signal.signal(sig, signal.SIG_DFL)

while True:
    try:
        os.waitpid(-1, 0)
    except ChildProcessError:
        time.sleep(1)
    except InterruptedError:
        pass
