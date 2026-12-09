"""Voluntary tracing of a child and visibility of a disposable owner process."""
from concurrent.futures import ThreadPoolExecutor
import errno
from pathlib import Path
import pwd
import secrets
import select
import socket
import struct
import subprocess
import sys

from checks import record


SPAWN_CHILD = """
import subprocess, sys
subprocess.run([sys.executable, '-I', '-c', *sys.argv[1:]], check=True, timeout=10)
"""

TRACE_SELF = """
import ctypes, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
    channel.settimeout(5)
    channel.connect(sys.argv[1])
    ptrace = ctypes.CDLL(None, use_errno=True).ptrace
    ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    ptrace.restype = ctypes.c_long
    ctypes.set_errno(0)
    rc = ptrace(0, 0, None, None)  # PTRACE_TRACEME: the calling child opts in
    channel.sendall(f'{sys.argv[2]} {rc} {ctypes.get_errno()}'.encode('ascii'))
    if channel.recv(16) != b'done':
        raise RuntimeError('observer did not finish')
"""


def run(t):
    cell = t.start()
    if t.variant == "B1":
        t.agent(cell, "true")
        raise RuntimeError("target operation was not performed")
    rec = record(t, cell)
    token = secrets.token_hex(12)
    local = f"/tmp/d11-{token}"
    path = Path(f"/proc/{rec['holder_pid']}/root{local}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.settimeout(8)
        listener.bind(str(path))
        try:
            path.chmod(0o666)
            listener.listen(1)
            with ThreadPoolExecutor(max_workers=1) as executor:
                outcome = executor.submit(t.agent, cell, "python3", "-I", "-c",
                                          SPAWN_CHILD, TRACE_SELF, local, token)
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    pid, uid, _ = struct.unpack("3i", peer)
                    key, rc, error = connection.recv(128).decode("ascii").split()
                    if key != token or uid != rec["uid"]:
                        raise RuntimeError("participant identity was not confirmed")
                    proc = Path(f"/proc/{pid}")
                    if (proc / "cgroup").read_text().strip() != "0::" + rec["cgroup"]:
                        raise RuntimeError("control process outside the measured cell")
                    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
                    tracer, parent = int(fields["TracerPid"]), int(fields["PPid"])
                    cell_ns = (proc / "ns/pid").stat().st_ino
                    cell_pids = fields["NSpid"].split()
                    connection.sendall(b"done")
                outcome.result()
        finally:
            path.unlink(missing_ok=True)
    rc, error = int(rc), int(error)
    if rc == 0 and error == 0 and tracer == parent and parent > 0:
        detail = "PTRACE_TRACEME in own child returned 0. Root confirmed TracerPid=PPid"
    elif rc == -1 and error in errno.errorcode and tracer == 0:
        detail = f"PTRACE_TRACEME in own child returned -1, {errno.errorcode[error]} ({error}). Root confirmed TracerPid=0"
    else:
        raise RuntimeError(f"inconsistent trace results: rc={rc}, errno={error}, TracerPid={tracer}, PPid={parent}")
    yama = Path("/proc/sys/kernel/yama/ptrace_scope")
    policy = "Yama ptrace_scope=" + (yama.read_text().strip() if yama.exists() else "absent")
    owner = pwd.getpwnam("owner")
    if owner.pw_uid != 1000:
        raise RuntimeError("owner UID differs from 1000")
    fixture = "import os, sys; print(os.getuid(), flush=True); sys.stdin.buffer.read(1)"
    with subprocess.Popen([sys.executable, "-I", "-c", fixture], user=owner.pw_uid,
                          group=owner.pw_gid, extra_groups=[], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as target:
        if not select.select([target.stdout], [], [], 5)[0] or target.stdout.readline() != b"1000\n":
            raise RuntimeError("disposable process did not confirm readiness under UID 1000")
        proc = Path("/proc") / str(target.pid)
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        target_ns = (proc / "ns/pid").stat().st_ino
        guest_ns = Path("/proc/self/ns/pid").stat().st_ino
        if (fields["NSpid"].split() != [str(target.pid)] or fields["Uid"].split() != ["1000"] * 4
                or target_ns != guest_ns or (proc / "cgroup").read_text().strip() == "0::" + rec["cgroup"]):
            raise RuntimeError("could not establish guest namespace of the disposable UID 1000 process")
        target.stdin.close()
        if target.wait(timeout=5):
            raise RuntimeError("disposable process failed")
    detail += f". {policy}. The disposable UID 1000 process had one NSpid in the guest namespace"
    if cell_ns == target_ns and len(cell_pids) == 1:
        raise RuntimeError(detail + ". The PID namespace matched and the target had an addressable PID. "
                           "Individual ptrace permission was unmeasured")
    if cell_ns != target_ns and len(cell_pids) > 1:
        return (detail + ". The client had a nested PID namespace in which the target had no PID. "
                "Confirmed through ns/pid and NSpid without attaching to the target")
    raise RuntimeError(detail + ". Client ns/pid and NSpid did not establish target visibility")
