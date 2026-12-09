"""Shared constants and small helpers of the agent cell launcher (runs as root only).

Everything that touches a path the agent can write (the given folders, the cell's tmpfs) goes through
open_nofollow(): component by component, O_PATH|O_NOFOLLOW, never following a symlink, never opening
a FIFO for reading or writing (O_PATH does not open the file's contents).
"""
import datetime
import fcntl
import json
import os
import re
import stat
import subprocess
import time

LIB = "/usr/local/lib/cell"
CELL_BIN = "/usr/local/sbin/cell"
STATE = "/var/lib/cell"
CELLS = STATE + "/cells"
COUNTER = STATE + "/next"
RUN = "/run/cell"
CGROOT = "/sys/fs/cgroup"
SLICE = "cell.slice"
OWNER = "owner"
OWNER_UID = 1000
OWNER_GID = 1000
OWNER_HOME = "/home/owner"
AGENT_LOGIN = "/mnt/agent-login"
AGENT_NAME = "agent"
UID_BASE = 3000000
DNS = "10.0.2.3"
PYTHON = "/usr/bin/python3"
MAX_CELL = 999999  # numbers above this are refused everywhere (interface names stay short)


class CellError(Exception):
    """Runtime failure (exit 1)."""


class UsageError(Exception):
    """Bad command line, bad description or refused folder (exit 2)."""


def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def boot_id():
    with open("/proc/sys/kernel/random/boot_id") as f:
        return f.read().strip()


def parse_cell_number(s):
    """Strict decimal cell number 1..MAX_CELL (no signs, no spaces, no leading zeros)."""
    if not isinstance(s, str) or not re.fullmatch(r"[1-9][0-9]{0,5}", s):
        raise UsageError(f"bad cell number: {s!r}")
    return int(s)


def cell_dir(n):
    return f"{CELLS}/{int(n)}"


def run_dir(n):
    return f"{RUN}/{int(n)}"


def record_path(n):
    return f"{CELLS}/{int(n)}/record.json"


def write_all(fd, data):
    view = memoryview(data)
    while view:
        k = os.write(fd, view)
        view = view[k:]


def write_atomic(path, data, mode=0o644):
    """Write a root-owned file in a root-only directory atomically (tmp + fsync + rename)."""
    if isinstance(data, str):
        data = data.encode()
    tmp = f"{path}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    dfd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def load_record(n):
    try:
        with open(record_path(n)) as f:
            return json.load(f)
    except FileNotFoundError:
        raise CellError(f"no such cell: {n}") from None


def save_record(rec):
    write_atomic(record_path(rec["cell"]), json.dumps(rec, indent=2) + "\n", 0o644)


class CellLock:
    """flock on /var/lib/cell/cells/N/lock: serialises record updates and cleanups of one cell."""

    def __init__(self, n):
        self.path = f"{cell_dir(n)}/lock"
        self.fd = -1

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        return False


def open_nofollow(path):
    """Return an O_PATH fd for the absolute canonical PATH, walking it component by component with
    O_NOFOLLOW. Any symlink (intermediate or final) -> UsageError. Mount points are crossed normally."""
    if not path.startswith("/"):
        raise UsageError(f"{path}: not an absolute path")
    parts = path.split("/")[1:]
    if any(p in ("", ".", "..") for p in parts):
        raise UsageError(f"{path}: not a canonical path")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for i, part in enumerate(parts):
            flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            if i < len(parts) - 1:
                flags |= os.O_DIRECTORY
            try:
                nfd = os.open(part, flags, dir_fd=fd)
            except OSError as e:
                raise UsageError(f"{path}: {e.strerror} (symlinks are refused)") from None
            os.close(fd)
            fd = nfd
        if stat.S_ISLNK(os.fstat(fd).st_mode):
            raise UsageError(f"{path}: is a symlink (refused)")
        return fd
    except BaseException:
        os.close(fd)
        raise


def proc_cgroup(pid):
    """cgroup v2 path of PID as seen from the host (root cgroup namespace), or None if gone."""
    try:
        with open(f"/proc/{int(pid)}/cgroup") as f:
            for line in f:
                if line.startswith("0::"):
                    return line[3:].rstrip("\n")
    except (FileNotFoundError, ProcessLookupError):
        return None
    return None


def proc_ids(pid):
    """([ruid, euid, suid, fsuid], [rgid, egid, sgid, fsgid]) of PID or (None, None) if gone."""
    uids = gids = None
    try:
        with open(f"/proc/{int(pid)}/status") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uids = [int(x) for x in line.split()[1:5]]
                elif line.startswith("Gid:"):
                    gids = [int(x) for x in line.split()[1:5]]
    except (FileNotFoundError, ProcessLookupError):
        return None, None
    return uids, gids


CELL_CG_RE = re.compile(r"^/cell\.slice/cell-([1-9][0-9]{0,5})\.service(?:/.*)?$")


def cell_of_cgroup(cg):
    m = CELL_CG_RE.match(cg or "")
    return int(m.group(1)) if m else None


def cell_numbers():
    try:
        names = os.listdir(CELLS)
    except FileNotFoundError:
        return []
    return sorted(int(x) for x in names if re.fullmatch(r"[1-9][0-9]{0,5}", x))


def cgroup_dir(rec):
    return CGROOT + rec["cgroup"]


def cgroup_populated(path):
    """True/False from cgroup.events, None if the cgroup does not exist."""
    try:
        with open(path + "/cgroup.events") as f:
            for line in f:
                k, _, v = line.partition(" ")
                if k == "populated":
                    return v.strip() == "1"
    except (FileNotFoundError, NotADirectoryError):
        return None
    return False


def kill_cgroup(path, timeout=20.0):
    """SIGKILL every process of the cgroup tree (cgroup.kill) and wait until it is empty or gone.
    Returns True when empty or gone, False on timeout."""
    deadline = time.monotonic() + timeout
    while True:
        pop = cgroup_populated(path)
        if not pop:
            return True
        try:
            with open(path + "/cgroup.kill", "w") as f:
                f.write("1")
        except FileNotFoundError:
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


def cgroup_pids(path):
    try:
        with open(path + "/cgroup.procs") as f:
            return [int(x) for x in f.read().split()]
    except FileNotFoundError:
        return []


def systemctl_show(unit, props):
    out = subprocess.run(["systemctl", "show", unit] + [f"--property={p}" for p in props],
                         capture_output=True, text=True).stdout
    res = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            res[k] = v
    return res


def run(cmd, check=True, input=None):
    """Run a command (list, no shell), capture output. On failure with check=True raise CellError."""
    p = subprocess.run(cmd, input=input, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise CellError(f"{' '.join(cmd)} failed ({p.returncode}): {(p.stderr or p.stdout).strip()}")
    return p


def cap_last_cap():
    with open("/proc/sys/kernel/cap_last_cap") as f:
        return int(f.read())
