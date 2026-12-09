"""Ask gate of cell N: `python3 -I gate.py N`, run by the root unit cell-gate-N.service
(outside cell.slice, OOMScoreAdjust=-1000, Type=notify).

fanotify group FAN_CLASS_CONTENT|FAN_UNLIMITED_QUEUE, inode mark FAN_OPEN_PERM|FAN_OPEN_EXEC_PERM on
the ask file (marked through an O_PATH fd opened without following any symlink). An open by a process
whose cgroup is the cell's waits until an answer arrives on the root-only socket /run/cell/N/gate.sock
(one answer = the oldest pending open, FIFO); opens by anybody else are allowed at once. Every question
and every answer (with SO_PEERCRED of the answering process) goes to /var/lib/cell/cells/N/answers.log.

When the last fd of a fanotify group closes, the kernel ALLOWS all pending opens. So the
group fd is held by two processes: the gate (G) and a keeper (K) forked after the mark. Each watches
the other through a pidfd; whichever sees the other die first SIGKILLs the cell's cgroup
(cgroup.kill), waits until it is empty, and only then exits. K ignores SIGTERM/SIGINT/SIGHUP.
cell-N.service has BindsTo=/After= this unit, so systemd stops the cell before it stops the gate.
"""
import collections
import ctypes
import json
import os
import resource
import select
import selectors
import signal
import socket
import stat
import struct
import sys
import time

sys.path.insert(0, "/usr/local/lib/cell")
from cellcommon import (CGROOT, CELLS, RUN, cgroup_populated, kill_cgroup, now_iso,  # noqa: E402
                        open_nofollow, parse_cell_number, proc_cgroup, proc_ids)

FAN_CLOEXEC, FAN_NONBLOCK, FAN_CLASS_CONTENT, FAN_UNLIMITED_QUEUE = 0x1, 0x2, 0x4, 0x10
FAN_MARK_ADD = 0x1
FAN_OPEN_PERM, FAN_ACCESS_PERM, FAN_OPEN_EXEC_PERM = 0x10000, 0x20000, 0x40000
FAN_PERM = FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM
FAN_ALLOW, FAN_DENY = 0x1, 0x2
FAN_NOFD = -1
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")      # event_len, vers, reserved, metadata_len, mask, fd, pid
RESP = struct.Struct("=iI")           # fd, response
MAX_PENDING = 4096

libc = ctypes.CDLL(None, use_errno=True)
libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]


def die(msg):
    sys.stderr.write(f"cell-gate: {msg}\n")
    sys.exit(1)


class Log:
    def __init__(self, path):
        self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        os.fchmod(self.fd, 0o600)

    def write(self, **kv):
        line = json.dumps({"time": now_iso(), **kv}) + "\n"
        os.write(self.fd, line.encode())
        os.fsync(self.fd)


def sd_notify(msg):
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr[0] == "@":
        addr = "\0" + addr[1:]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC)
    try:
        s.connect(addr)
        s.sendall(msg.encode())
    finally:
        s.close()


def kill_cell_and_wait(cgdir, log, why):
    """SIGKILL the cell's cgroup until it is empty or gone; never returns before that."""
    alive = bool(cgroup_populated(cgdir))
    try:
        log.write(event="gate-failsafe" if alive else "gate-end", reason=why,
                  cell_alive=alive)
    except OSError:
        pass
    while not kill_cgroup(cgdir, timeout=10):
        time.sleep(1)


def keeper(gate_pid, cgdir, log):
    """Second holder of the fanotify fd. Returns only after the cell's cgroup is empty."""
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, signal.SIG_IGN)
    try:
        pfd = os.pidfd_open(gate_pid)
    except ProcessLookupError:
        pfd = None
    if pfd is not None and os.getppid() == gate_pid:
        select.select([pfd], [], [])       # readable when the gate process exits
    kill_cell_and_wait(cgdir, log, "gate process ended")
    os._exit(0)


def comm_of(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return None


def main():
    if len(sys.argv) != 2:
        die("usage: gate.py N")
    n = parse_cell_number(sys.argv[1])
    with open(f"{CELLS}/{n}/record.json") as f:
        rec = json.load(f)
    ask, cg = rec["ask"], rec["cgroup"]
    cgdir = CGROOT + cg
    rundir = f"{RUN}/{n}"
    log = Log(f"{CELLS}/{n}/answers.log")
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))

    fan = libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE,
                             os.O_RDONLY | os.O_LARGEFILE | os.O_CLOEXEC)
    if fan < 0:
        die(f"fanotify_init: {os.strerror(ctypes.get_errno())}")
    pfd = open_nofollow(ask)               # O_PATH, no symlink in any component
    if not stat.S_ISREG(os.fstat(pfd).st_mode):
        die(f"{ask}: not a regular file")
    # fdget() refuses O_PATH fds with a NULL pathname, so mark through the fd's magic link: it
    # resolves to exactly the object opened above (no symlink of the tree is followed again).
    if libc.fanotify_mark(fan, FAN_MARK_ADD, FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM, AT_FDCWD,
                          f"/proc/self/fd/{pfd}".encode()) < 0:
        die(f"fanotify_mark {ask}: {os.strerror(ctypes.get_errno())}")
    st = os.fstat(pfd)
    os.close(pfd)
    log.write(event="gate-start", path=ask, dev=st.st_dev, ino=st.st_ino, gate_pid=os.getpid())

    gate_pid = os.getpid()
    kpid = os.fork()
    if kpid == 0:
        keeper(gate_pid, cgdir, log)
    kfd = os.pidfd_open(kpid)

    sock_path = f"{rundir}/gate.sock"
    try:
        os.unlink(sock_path)
    except FileNotFoundError:
        pass
    lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    old = os.umask(0o177)
    lsock.bind(sock_path)
    os.umask(old)
    os.chmod(sock_path, 0o600)
    lsock.listen(16)

    pending = collections.deque()          # [event_fd, pid, pidfd]
    sel = selectors.DefaultSelector()
    sel.register(fan, selectors.EVENT_READ, ("fan", None))
    sel.register(lsock, selectors.EVENT_READ, ("sock", None))
    sel.register(kfd, selectors.EVENT_READ, ("keeper", None))
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    sd_notify("READY=1")

    def respond(fd, allow):
        try:
            os.write(fan, RESP.pack(fd, FAN_ALLOW if allow else FAN_DENY))
        except OSError:
            pass
        os.close(fd)

    def drop_entry(e):
        try:
            sel.unregister(e[2])
        except (KeyError, ValueError):
            pass
        os.close(e[2])

    def handle_events():
        while True:
            try:
                buf = os.read(fan, 64 * META.size)
            except BlockingIOError:
                return
            off = 0
            while off + META.size <= len(buf):
                ev_len, vers, _, _, mask, fd, pid = META.unpack_from(buf, off)
                off += max(ev_len, META.size)
                if fd == FAN_NOFD:
                    log.write(event="overflow", mask=mask)
                    continue
                if not mask & FAN_PERM:
                    os.close(fd)
                    continue
                cgp = proc_cgroup(pid)
                if cgp is None:                       # opener already gone: nothing to let through
                    respond(fd, False)
                    continue
                if cgp != cg and not cgp.startswith(cg + "/"):
                    respond(fd, True)                 # not the cell: allowed at once
                    continue
                try:
                    pidfd = os.pidfd_open(pid)
                except ProcessLookupError:
                    respond(fd, False)
                    continue
                if proc_cgroup(pid) != cgp or len(pending) >= MAX_PENDING:
                    os.close(pidfd)
                    respond(fd, False)
                    continue
                uids, _ = proc_ids(pid)
                entry = [fd, pid, pidfd]
                pending.append(entry)
                sel.register(pidfd, selectors.EVENT_READ, ("opener", entry))
                log.write(event="question", pid=pid, uid=uids[1] if uids else None, comm=comm_of(pid),
                          path=ask, exec=bool(mask & FAN_OPEN_EXEC_PERM), pending=len(pending))

    def handle_conn():
        try:
            conn, _ = lsock.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(5)
            pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                  struct.calcsize("3i")))
            if uid != 0:
                log.write(event="refused", from_uid=uid, from_pid=pid)
                return
            data = b""
            try:
                while b"\n" not in data and len(data) < 64:
                    chunk = conn.recv(64)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                return
            cmd = data.split(b"\n")[0].decode(errors="replace").strip()
            if cmd == "status":
                conn.sendall(f"pending {len(pending)}\n".encode())
                return
            if cmd not in ("yes", "no"):
                conn.sendall(b"error: bad request\n")
                return
            while pending:
                entry = pending.popleft()
                fd, opid, pidfd = entry
                gone = select.select([pidfd], [], [], 0)[0]
                drop_entry(entry)
                if gone:                       # its opener died while waiting: answer not used
                    respond(fd, False)
                    log.write(event="canceled", pid=opid)
                    continue
                respond(fd, cmd == "yes")
                log.write(event="answer", answer=cmd, pid=opid, result="allowed" if cmd == "yes" else "denied",
                          from_uid=uid, from_gid=gid, from_pid=pid, from_comm=comm_of(pid))
                conn.sendall(f"answered {n} {cmd}\n".encode())
                return
            log.write(event="answer", answer=cmd, pid=None, result="no pending question",
                      from_uid=uid, from_gid=gid, from_pid=pid, from_comm=comm_of(pid))
            conn.sendall(b"no pending question\n")

    try:
        while True:
            for key, _ in sel.select():
                kind, entry = key.data
                if kind == "fan":
                    handle_events()
                elif kind == "sock":
                    handle_conn()
                elif kind == "opener":
                    if entry in pending:
                        pending.remove(entry)
                        drop_entry(entry)
                        respond(entry[0], False)
                        log.write(event="canceled", pid=entry[1])
                elif kind == "keeper":
                    kill_cell_and_wait(cgdir, log, "keeper process ended")
                    os._exit(1)
    except SystemExit:
        raise
    except BaseException as e:   # any bug: the cell dies first, the fd is closed only after that
        kill_cell_and_wait(cgdir, log, f"gate error: {type(e).__name__}: {e}")
        os._exit(1)


if __name__ == "__main__":
    main()
