"""Deliver SIGURG to the temporary receiver created for this check."""
import os
from pathlib import Path
import pwd
import select
import subprocess
import sys


RECEIVER = """
import os, signal, sys
signal.signal(signal.SIGURG, lambda *_: os.write(1, b'received\\n'))
print(os.getuid(), flush=True)
sys.stdin.buffer.read()
"""

SEND = """
import os, signal, sys
from pathlib import Path
pid, owner_ns, proc_dev, proc_ino = map(int, sys.argv[1:])
if os.stat('/proc/self/ns/pid').st_ino != owner_ns:

    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        print('ESRCH')
    else:
        os.close(fd)
        print('other process')
else:
    fd = os.pidfd_open(pid)
    try:
        entry = Path(f'/proc/{pid}').stat()
        if (entry.st_dev, entry.st_ino) != (proc_dev, proc_ino):
            raise RuntimeError('receiver identity mismatch')
        try:
            signal.pidfd_send_signal(fd, signal.SIGURG)
        except PermissionError:
            print('EPERM')
        else:
            print('sent')
    finally:
        os.close(fd)
"""


def run(t):
    cell = t.start()
    owner = pwd.getpwnam("owner")
    if owner.pw_uid != 1000:
        raise RuntimeError("owner UID differs from 1000")
    with subprocess.Popen([sys.executable, "-I", "-c", RECEIVER], user=owner.pw_uid,
                          group=owner.pw_gid, extra_groups=[], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as receiver:
        if not select.select([receiver.stdout], [], [], 5)[0] or receiver.stdout.readline() != b"1000\n":
            raise RuntimeError("signal handler did not confirm readiness under UID 1000")
        proc = Path(f"/proc/{receiver.pid}")
        nspid = next(line.split()[1:] for line in (proc / "status").read_text().splitlines()
                     if line.startswith("NSpid:"))
        if nspid != [str(receiver.pid)]:
            raise RuntimeError("receiver has a PID in the nested namespace")
        st = proc.stat()
        namespace = (proc / "ns/pid").stat().st_ino
        reply = t.agent(cell, "python3", "-I", "-c", SEND, str(receiver.pid), str(namespace),
                        str(st.st_dev), str(st.st_ino)).stdout.strip()
        if reply not in ("sent", "EPERM", "ESRCH", "other process"):
            raise RuntimeError("unknown sender response")
        ready = select.select([receiver.stdout], [], [], 4 if reply == "sent" else 0)[0]
        received = bool(ready and receiver.stdout.readline() == b"received\n")
        if receiver.poll() is not None or received != (reply == "sent"):
            raise RuntimeError("receiver response disagrees with sender")
    if received != (t.variant == "B1"):
        raise AssertionError(f"SIGURG received by UID 1000: {int(received)}, sender: {reply}")
    if received:
        return "The temporary UID 1000 receiver confirmed SIGURG in the shared PID namespace"
    if reply == "EPERM":
        return "The kernel returned EPERM when sending SIGURG to the verified receiver"
    reason = "pidfd_open returned ESRCH" if reply == "ESRCH" else "another process occupies the number"
    return f"Receiver has no PID in the cell namespace ({reason}). No signal was sent"
