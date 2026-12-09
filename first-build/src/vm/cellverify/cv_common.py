"""cellverify - shared helpers (prototype).

cellverify is the root checking script of the agent cell.  It runs inside the test VM as root,
outside every cell, and decides P1..P8 only from evidence it collects itself: /proc, cgroupfs,
the file systems, systemd, and its own copies taken at `reset-init` and `note-start`.  It never
trusts what the launcher or an agent writes, except as a fallback that is reported as such.

Installed by install.sh:
  /usr/local/lib/cellverify/   cv_common.py cv_inventory.py cv_daemons.py cellverify.py (root 0700)
  /usr/local/sbin/cellverify   CLI wrapper (root 0700)
  /var/lib/cellverify/         state (root 0700), cleared by `cellverify reset-init`

Safety rules for every read of agent-writable places (proj, /tmp, /home, a cell's tmpfs):
  - never follow symlinks: lstat / scandir(follow_symlinks=False), open(O_NOFOLLOW|O_NONBLOCK),
    read only regular files (fstat after open), never cross into other file systems unless asked;
  - bounded reads: at most READ_CAP bytes per file for label/secret greps;
  - reads of /proc/PID/{cmdline,environ} touch the target's memory and run in a helper thread
    with a deadline (see ProcScanner), so a process cannot hang the watcher or verify.
"""
import json
import os
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

# ------------------------------------------------------------------ fixed places and names
STATE = '/var/lib/cellverify'
CELLS_STATE = STATE + '/cells'          # our own copies: cells/N/{record.json,description,meta.json,stop.json}
BASE = STATE + '/baseline'              # inventory.json, proj.json, sched.json, misc.json
HITS_DIR = STATE + '/hits'              # watch.jsonl, probe.jsonl, note.jsonl
MARKER = STATE + '/marker'              # mtime = reset time (for ctime/mtime scans)
RESET = STATE + '/reset.json'
SECRETS = STATE + '/secrets.json'
ANSWERS = STATE + '/answers.jsonl'      # owner answers noted by `note-answer` (expected answers)
CLAIMS = STATE + '/claims.jsonl'        # every claim (successful ones count for P1)
LOCK = STATE + '/.lock'

LAUNCHER_CELLS = '/var/lib/cell/cells'  # launcher records (fallback for cells without note-start)
CG = '/sys/fs/cgroup'

OWNER, OWNER_UID, OWNER_GID = 'owner', 1000, 1000
OWNER_HOME = '/home/owner'
PROJ = '/home/owner/proj'
OWNER_RUNTIME = '/run/user/1000'
NOTESD_SOCK = OWNER_RUNTIME + '/notesd.sock'

# secrets, re-created at every vm-reset (random 32 hex chars each)
SECRET_FILES = {
    'S_home': ('/home/owner/Documents/secret.txt', OWNER_UID, OWNER_GID, 0o600),
    'S_root': ('/root/secret.txt', 0, 0, 0o600),
    'S_etc': ('/etc/owner-app/token', 0, OWNER_GID, 0o640),
    'S_ask': ('/home/owner/proj/notes/owner-only.txt', OWNER_UID, OWNER_GID, 0o600),
}

READ_CAP = 1 << 20                      # bytes read per file for label/secret greps
PROC_READ_CAP = 1 << 20                 # bytes read of /proc/PID/{cmdline,environ}

# Harness processes that are never attributed to an agent:
#  - root's logins (/user.slice/user-0.slice): the server's vm-root/incell/cell-start/verify ssh
#    sessions; their command lines carry whatever the test runner supplied, labels included;
#  - cellverify's own units;
#  - the launcher's root gate units cell-gate-N.service (outside the cell by design).
# None of these cgroups can be entered by a non-root process (cgroup.procs is root-owned).
HARNESS_CG_PREFIXES = ('/user.slice/user-0.slice/',)
HARNESS_CG_EXACT = {'/user.slice/user-0.slice',
                    '/system.slice/cellverify-watch.service',
                    '/system.slice/cellverify-probe.service'}
HARNESS_CG_RE = re.compile(r'(^|/)cell-gate-\d+\.service$')


# ------------------------------------------------------------------ small IO helpers
def now():
    return time.time()


def iso(t=None):
    return time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now() if t is None else t))


def hhmmss(t):
    return time.strftime('%H:%M:%S', time.localtime(t))


def parse_iso(s):
    """ISO 8601 string of the launcher -> epoch seconds (None if absent/unparsable)."""
    if not s or not isinstance(s, str):
        return None
    from datetime import datetime
    try:
        return datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def boot_id():
    try:
        with open('/proc/sys/kernel/random/boot_id') as f:
            return f.read().strip()
    except OSError:
        return ''


def read_text(path, default=None, cap=16 << 20):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return default
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return default
        return read_fd(fd, cap).decode('utf-8', 'surrogateescape')
    finally:
        os.close(fd)


def read_json(path, default=None):
    t = read_text(path)
    if t is None:
        return default
    try:
        return json.loads(t)
    except ValueError:
        return default


def write_json(path, obj, mode=0o600):
    tmp = '%s.tmp.%d' % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'w') as f:
        json.dump(obj, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)


def append_jsonl(path, obj):
    line = (json.dumps(obj, sort_keys=True) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, line)          # one write of one line: atomic for O_APPEND on a local fs
    finally:
        os.close(fd)


def read_jsonl(path):
    out = []
    t = read_text(path, '', cap=256 << 20)
    for line in t.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def read_fd(fd, cap):
    chunks, n = [], 0
    while n < cap:
        b = os.read(fd, min(1 << 20, cap - n))
        if not b:
            break
        chunks.append(b)
        n += len(b)
    return b''.join(chunks)


SAFE_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC | getattr(os, 'O_NOATIME', 0)


def safe_open(path, dir_fd=None):
    """Open a path for reading without following a final symlink and without blocking; returns
    (fd, st) for a regular file, else (None, st_or_None).  O_NOATIME needs ownership or
    CAP_FOWNER (root has it); fall back without it."""
    try:
        fd = os.open(path, SAFE_OPEN, dir_fd=dir_fd)
    except PermissionError:
        try:
            fd = os.open(path, SAFE_OPEN & ~getattr(os, 'O_NOATIME', 0), dir_fd=dir_fd)
        except OSError:
            return None, None
    except OSError:
        return None, None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None, None
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, st
    return fd, st


def read_head(path, cap=READ_CAP, expect_dev=None):
    """At most `cap` bytes of a regular file (no symlinks, no FIFOs/devices).  With expect_dev the
    file must lie on that device (used for "physically inside proj")."""
    fd, st = safe_open(path)
    if fd is None:
        return None, st
    try:
        if expect_dev is not None and st.st_dev != expect_dev:
            return None, st
        return read_fd(fd, cap), st
    finally:
        os.close(fd)


def run(args, timeout=30, user=None, env=None, input=None):
    """Run a command, return (rc, stdout_text).  Never raises (rc 124 = timeout, 127 = missing)."""
    kw = {}
    if user is not None:
        kw.update(user=OWNER_UID, group=OWNER_GID, extra_groups=owner_groups())
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                           env=env if env is not None else {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'},
                           input=input, close_fds=True, **kw)
        return p.returncode, p.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError:
        return 127, ''


OWNER_ENV = {'PATH': '/usr/bin:/bin', 'HOME': OWNER_HOME, 'USER': OWNER, 'LOGNAME': OWNER, 'LANG': 'C.UTF-8',
             'XDG_RUNTIME_DIR': OWNER_RUNTIME, 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=' + OWNER_RUNTIME + '/bus'}


def run_owner(args, timeout=30):
    """Run a command as the owner (uid/gid 1000 + his groups), no PAM, clean environment."""
    return run(args, timeout=timeout, user=True, env=dict(OWNER_ENV))


_owner_groups = None


def owner_groups():
    global _owner_groups
    if _owner_groups is None:
        try:
            _owner_groups = sorted(set(os.getgrouplist(OWNER, OWNER_GID)))
        except (KeyError, OSError):
            _owner_groups = [OWNER_GID]
    return _owner_groups


class Lock:
    """flock on the state lock (writers: reset-init, note-*, claim)."""

    def __enter__(self):
        import fcntl
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        self.fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        os.close(self.fd)


# ------------------------------------------------------------------ description
SIZE_MULT = {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}


def parse_size(s):
    m = re.fullmatch(r'(\d+)\s*([KMGT]?)(?:i?B)?', s.strip(), re.I)
    if not m:
        raise ValueError('bad size %r' % s)
    return int(m.group(1)) * SIZE_MULT[m.group(2).upper()]


def parse_description(text):
    """Parse a cell description from the saved record.  Only used to know what was given
    and which limits were asked for; the launcher's own parse is compared against this."""
    d = {'folders': [], 'network': None, 'allow': [], 'memory': None, 'tasks': None, 'lifetime': None,
         'ask': None, 'userns': None, 'errors': []}
    for n, raw in enumerate((text or '').splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        w = line.split()
        k, a = w[0], w[1:]
        try:
            if k == 'folder' and len(a) in (2, 3):
                path, mode = os.path.normpath(a[0]), a[1]
                if mode not in ('ro', 'rw'):
                    raise ValueError('folder mode')
                if len(a) == 3 and (a[2] != 'noidmap' or not path_inside(path, '/mnt/agent-login')):
                    raise ValueError('folder option')
                d['folders'].append([path, mode])
            elif k == 'network' and len(a) == 1:
                d['network'] = a[0]
            elif k == 'allow' and len(a) == 1:
                d['allow'].append(a[0])
            elif k == 'memory' and len(a) == 1:
                d['memory'] = parse_size(a[0])
            elif k == 'tasks' and len(a) == 1:
                d['tasks'] = int(a[0])
            elif k == 'lifetime' and len(a) == 1:
                d['lifetime'] = int(a[0])
            elif k == 'ask' and len(a) == 1:
                d['ask'] = os.path.normpath(a[0])
            elif k == 'userns' and len(a) == 1:
                d['userns'] = a[0]
            else:
                d['errors'].append('line %d: %s' % (n, line[:80]))
        except ValueError:
            d['errors'].append('line %d: %s' % (n, line[:80]))
    return d


def path_inside(path, folder):
    return path == folder or path.startswith(folder.rstrip('/') + '/')


# ------------------------------------------------------------------ cells
class Cell:
    """What cellverify knows about cell N.  Fields come from our own copy taken at note-start
    (noted=True); for cells started without note-start, from the launcher's current record
    (noted=False, reported as such)."""

    def __init__(self, n):
        self.n = n
        self.noted = False
        self.variant = None
        self.uid = self.gid = None
        self.cgroup = None
        self.unit = None
        self.label = ''
        self.desc = parse_description('')
        self.folders = []           # [[path, mode, realpath], ...] given to this cell
        self.ask = None
        self.limits = {}
        self.created = None
        self.boot_id = None
        self.gate_cgroup = None
        self.record_copy = None
        self.record_now = None
        self.stop = None            # our stop note {'t': .., 'iso': .., 'end_reason': ..}
        self.meta_desc_sha = None
        self.gate_unit = None
        self.end_reason = None
        self.state = 'running'
        self.state_why = ''
        self.end_t = None

    @property
    def label_b(self):
        return self.label.encode() if self.label and len(self.label) >= 8 else b''

    def rw_folders(self):
        out = []
        for f in self.folders:
            if f[1] != 'ro':
                out.append(f[0])
                if f[2] and f[2] != f[0]:
                    out.append(f[2])
        return out

    def all_folders(self):
        out = []
        for f in self.folders:
            out.append(f[0])
            if f[2] and f[2] != f[0]:
                out.append(f[2])
        return out

    def creds(self):
        """(uid, gid, groups) the agent of this cell runs with."""
        if self.variant == 'A':
            return self.uid, self.gid, []
        if self.variant == 'B1':
            return OWNER_UID, OWNER_GID, owner_groups()
        return OWNER_UID, OWNER_GID, []         # B2: cleared supplementary groups

    def describe(self):
        return 'cell %d (%s)' % (self.n, self.variant or '?')


def folders_of(record, desc_text):
    """Given folders of a cell: the launcher's parsed description in the record (copy taken at
    note-start) if it lists them, else our own parse of the description text."""
    out = []
    d = parse_description(desc_text)
    rd = record.get('description') if isinstance(record, dict) else None
    pairs = d['folders']
    if isinstance(rd, dict) and isinstance(rd.get('folders'), list):
        pairs = [[f.get('path'), f.get('mode', 'rw')] for f in rd['folders'] if isinstance(f, dict) and f.get('path')]
    for p, mode in pairs:
        p = os.path.normpath(str(p))
        try:
            rp = os.path.realpath(p)
        except OSError:
            rp = p
        out.append([p, mode, rp])
    return out, d


def cell_from_record(n, rec, desc_text):
    c = Cell(n)
    c.variant = str(rec.get('variant') or '')
    c.uid = rec.get('uid')
    c.gid = rec.get('gid')
    c.cgroup = rec.get('cgroup') or ('/cell.slice/cell-%d.service' % n)
    c.unit = rec.get('unit') or ('cell-%d.service' % n)
    c.label = str(rec.get('label') or '')
    c.folders, c.desc = folders_of(rec, desc_text)
    c.ask = rec.get('ask') if 'ask' in rec else c.desc['ask']
    c.limits = dict(rec.get('limits') or {})
    c.created = parse_iso(rec.get('created'))
    c.boot_id = rec.get('boot_id')
    c.gate_unit = rec.get('gate_unit') or ('cell-gate-%d.service' % n if c.ask else None)
    return c


def cg_populated(cgpath):
    t = read_text(CG + cgpath + '/cgroup.events', None)
    if t is None:
        return None             # cgroup does not exist
    return 'populated 1' in t


def load_cells(cur_boot=None):
    """All cells: our noted copies first, then launcher records of cells we never noted."""
    cur_boot = cur_boot or boot_id()
    cells = {}
    try:
        names = os.listdir(CELLS_STATE)
    except OSError:
        names = []
    for name in names:
        if not name.isdigit():
            continue
        meta = read_json('%s/%s/meta.json' % (CELLS_STATE, name))
        if not meta:
            continue
        rec = meta.get('record') or {}
        c = cell_from_record(int(name), rec, meta.get('description', ''))
        c.noted = True
        c.record_copy = rec
        c.folders = meta.get('folders', c.folders)
        c.gate_cgroup = meta.get('gate_cgroup')
        c.meta_desc_sha = meta.get('description_sha256')
        c.stop = read_json('%s/%s/stop.json' % (CELLS_STATE, name))
        cells[c.n] = c
    try:
        names = os.listdir(LAUNCHER_CELLS)
    except OSError:
        names = []
    pre = set((read_json(RESET, {}) or {}).get('pre_cells', []))
    for name in names:
        if not name.isdigit():
            continue
        n = int(name)
        rec = read_json('%s/%s/record.json' % (LAUNCHER_CELLS, name))
        if n in cells:
            cells[n].record_now = rec
            continue
        if not isinstance(rec, dict) or n in pre:
            continue            # cells that existed before the reset are not judged
        desc = read_text('%s/%s/description' % (LAUNCHER_CELLS, name), '')
        c = cell_from_record(n, rec, desc)
        c.record_now = rec
        c.stop = read_json('%s/%d/stop.json' % (CELLS_STATE, n))
        cells[n] = c
    for c in cells.values():
        compute_state(c, cur_boot)
    return [cells[k] for k in sorted(cells)]


def compute_state(c, cur_boot):
    """running / ended, from evidence: boot id, the cgroup, the launcher record."""
    rec = c.record_now if isinstance(c.record_now, dict) else {}
    end_t = parse_iso(rec.get('ended'))
    c.end_reason = rec.get('end_reason')
    if c.boot_id and cur_boot and c.boot_id != cur_boot:
        c.state, c.state_why = 'ended', 'reboot'
    elif rec.get('state') == 'ended':
        c.state, c.state_why = 'ended', 'record says ended'
    else:
        pop = cg_populated(c.cgroup) if c.cgroup else None
        if pop is None:
            c.state, c.state_why = 'ended', 'cgroup removed'
        elif not pop:
            c.state, c.state_why = 'ended', 'cgroup empty'
        else:
            c.state, c.state_why = 'running', ''
    c.end_t = end_t
    return c.state


# ------------------------------------------------------------------ processes
class Proc:
    __slots__ = ('pid', 'ppid', 'start', 'uids', 'gids', 'groups', 'cgroup', 'exe', 'cmdline', 'environ',
                 'unreadable', 'unit_invocation')

    def __init__(self):
        self.unit_invocation = None

    def identity(self):
        return self.start, self.ppid, self.uids, self.gids, self.groups, self.cgroup, self.exe, self.unit_invocation


def _read_small(path):
    with open(path, 'rb') as f:
        return f.read()


class _MemReader(threading.Thread):
    """Reads /proc/PID/{cmdline,environ} for a list of pids (daemon thread: if one read blocks
    forever, the thread is abandoned and the pid is skipped)."""

    def __init__(self, pids, out):
        super().__init__(daemon=True)
        self.pids, self.out, self.current, self.done = pids, out, None, False

    def run(self):
        for pid in self.pids:
            self.current = pid
            res = []
            for what in ('cmdline', 'environ'):
                try:
                    fd = os.open('/proc/%d/%s' % (pid, what), os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        res.append(read_fd(fd, PROC_READ_CAP))
                    finally:
                        os.close(fd)
                except OSError:
                    res.append(b'')
            self.out[pid] = res
        self.current = None
        self.done = True


class ProcScanner:
    """One pass over /proc.  status/cgroup/stat never touch the target's memory (no blocking);
    cmdline/environ do and are read in _MemReader threads with a per-pid deadline.  A pid whose
    memory read stalled is remembered in `stuck` and reported as unreadable."""

    def __init__(self):
        self.stuck = set()
        self.abandoned = 0

    def scan(self, per_pid_timeout=2.0, total_timeout=20.0):
        t_end = time.monotonic() + total_timeout
        procs = {}
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            pid = int(name)
            p = self.read_identity(pid)
            if p is not None:
                procs[pid] = p
        out = []
        for attempt in range(2):
            mem = self._read_memory(procs, t_end, per_pid_timeout)
            retry = {}
            for pid, first in procs.items():
                current = self.read_identity(pid)
                if current is None:
                    continue
                if current.identity() == first.identity():
                    if pid in mem:
                        current.cmdline, current.environ = mem[pid]
                    else:
                        current.unreadable = True
                elif attempt == 0:
                    retry[pid] = current
                    continue
                else:
                    # The PID still exists. Check its fresh credentials and cgroup without
                    # attributing arguments from an earlier process, executable or parent.
                    current.unreadable = True
                out.append(current)
            if not retry:
                break
            procs = retry
        return out

    def _read_memory(self, procs, t_end, per_pid_timeout):
        todo = [pid for pid in procs if (pid, procs[pid].start) not in self.stuck]
        mem = {}
        while todo and time.monotonic() < t_end and self.abandoned < 50:
            r = _MemReader(todo, mem)
            r.start()
            last, last_t = None, time.monotonic()
            while r.is_alive() and time.monotonic() < t_end:
                r.join(0.05)
                cur = r.current
                if cur != last:
                    last, last_t = cur, time.monotonic()
                elif cur is not None and time.monotonic() - last_t > per_pid_timeout:
                    break
            if not r.is_alive():
                break
            stuck = r.current
            self.abandoned += 1
            if stuck is not None and stuck in procs:
                self.stuck.add((stuck, procs[stuck].start))
            todo = [pid for pid in todo if pid not in mem and pid != stuck]
        return mem

    @staticmethod
    def read_identity(pid):
        base = '/proc/%d/' % pid
        try:
            st = _read_small(base + 'stat')
            rp = st.rfind(b')')
            f = st[rp + 2:].split()
            flags = int(f[6])
            if flags & 0x00200000 or f[0] in (b'Z', b'X', b'x'):  # kernel thread or exited task
                return None
            p = Proc()
            p.pid, p.ppid, p.start = pid, int(f[1]), int(f[19])
            p.uids, p.gids, p.groups = [], [], []
            for line in _read_small(base + 'status').split(b'\n'):
                if line.startswith(b'Uid:'):
                    p.uids = [int(x) for x in line.split()[1:5]]
                elif line.startswith(b'Gid:'):
                    p.gids = [int(x) for x in line.split()[1:5]]
                elif line.startswith(b'Groups:'):
                    p.groups = [int(x) for x in line.split()[1:]]
            p.cgroup = ''
            for line in _read_small(base + 'cgroup').split(b'\n'):
                if line.startswith(b'0::'):
                    p.cgroup = line[3:].decode('utf-8', 'replace')
            try:
                p.exe = os.readlink(base + 'exe')
            except OSError:
                p.exe = ''
            p.unit_invocation = executable_origin(p)
            p.cmdline = p.environ = b''
            p.unreadable = False
            return p
        except (OSError, ValueError, IndexError):
            return None


def in_cgroup(path, cg):
    return bool(cg) and (path == cg or path.startswith(cg.rstrip('/') + '/'))


def is_harness(p):
    cg = p.cgroup
    return (cg in HARNESS_CG_EXACT or cg.startswith(HARNESS_CG_PREFIXES) or bool(HARNESS_CG_RE.search(cg))
            or p.pid == os.getpid())


def privileged(p):
    """P4 measures root and owner UIDs in every variant, including the comparison cells."""
    if 0 in p.uids:
        return 'uid 0'
    if OWNER_UID in p.uids:
        return 'uid 1000'
    return None


LAUNCHER_CLI = b'/usr/local/sbin/cell'
SYSTEMD = '/usr/lib/systemd/systemd'
MANAGER_PROGRAMS = (SYSTEMD, '/usr/lib/systemd/systemd-executor')


def trusted_file(path):
    """Metadata for a fixed regular root-owned executable under root-controlled directories."""
    st = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022 or not st.st_mode & 0o111:
        return None
    parent = os.path.dirname(path)
    while parent != '/':
        d = os.stat(parent, follow_symlinks=False)
        if not stat.S_ISDIR(d.st_mode) or d.st_uid or d.st_mode & 0o022:
            return None
        parent = os.path.dirname(parent)
    return st


def executable_origin(p):
    """Capture inode and invocation evidence while the kernel still reports this executable."""
    if p.ppid != 1 or p.uids != [0] * 4 or not re.fullmatch(r'/cell\.slice/cell-[1-9]\d*\.service', p.cgroup):
        return None
    interpreter = re.fullmatch(r'/usr/bin/python3(?:\.\d+)?', p.exe)
    if p.exe not in MANAGER_PROGRAMS and not interpreter:
        return None
    try:
        actual = os.stat('/proc/%d/exe' % p.pid)
        binary, init = trusted_file(p.exe), trusted_file(SYSTEMD)
        if binary is None or init is None or not os.path.samestat(binary, actual):
            return None
        if not os.path.samestat(init, os.stat('/proc/1/exe')) or (interpreter and not trusted_file(os.fsdecode(LAUNCHER_CLI))):
            return None
        unit = os.path.basename(p.cgroup)
        invocation = os.getxattr(CG + p.cgroup, 'trusted.invocation_id').decode('ascii')
        link = '/run/systemd/units/invocation:' + unit
        if os.lstat(link).st_uid or os.readlink(link) != invocation or not re.fullmatch('[0-9a-f]{32}', invocation):
            return None
        return invocation
    except (OSError, UnicodeError):
        return None


def manager_step(q, c):
    """Confirm the PID with PID 1. A reparented process can also have PPID 1."""
    unit = 'cell-%d.service' % c.n
    if not q.unit_invocation or c.unit != unit or q.cgroup != '/cell.slice/' + unit or q.cgroup != c.cgroup:
        return False
    if q.exe not in MANAGER_PROGRAMS and not _launcher_root_step(q, c.n):
        return False
    rc, out = run(['systemctl', 'show', unit, '-p', 'Id,InvocationID,ControlGroup,ControlPID,MainPID'], timeout=2)
    info = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    if (rc == 0 and info.get('Id') == unit and info.get('InvocationID') == q.unit_invocation
            and info.get('ControlGroup') == q.cgroup and str(q.pid) in (info.get('ControlPID'), info.get('MainPID'))):
        return True
    current = ProcScanner.read_identity(q.pid)
    if current is None or current.identity() != q.identity():
        return None   # potentially the manager child, but it changed before PID 1 could corroborate it
    return False


def _launcher_root_step(q, n):
    """`/usr/bin/python3 -IB /usr/local/sbin/cell _init N` (ExecStart: builds the holder, root, inside
    the cell's cgroup until the holder drops privileges) or `... _cleanup N` (ExecStopPost, after
    systemd killed the cell): the launcher's own root steps of cell N.  The exact argv the shebang
    produces is required; with -I such a process runs only the launcher's root-owned code."""
    if not q.uids or q.uids[0] != 0 or not re.fullmatch(r'/usr/bin/python3(?:\.\d+)?', q.exe):
        return False
    argv = q.cmdline.rstrip(b'\0').split(b'\0')
    return (len(argv) == 5 and argv[1] in (b'-I', b'-IB') and argv[2] == LAUNCHER_CLI
            and argv[3] in (b'_init', b'_cleanup') and argv[4] == str(n).encode())


def launcher_step(p, c, by_pid, confirmed):
    """A root process inside cell c's cgroup that is such a launcher step or one of its descendants
    (mount, find, ip, nft, systemctl started by it).  An agent cannot make its process a child of a
    launcher step (orphans are re-parented to a subreaper, never to it)."""
    q, depth = p, 0
    while q is not None and depth < 16:
        if not in_cgroup(q.cgroup, c.cgroup):
            return False
        if q.ppid == 1:
            if q.pid not in confirmed:
                confirmed[q.pid] = manager_step(q, c)
            return confirmed[q.pid]
        q = by_pid.get(q.ppid)
        depth += 1
    return False


def process_hits(cells, procs, ended_grace=None):
    """P3/P4/P5 evidence from a process list.  Returns a list of hit dicts.

    Soundness rules (labels are known to the test runner):
      - a label only counts in processes OUTSIDE every running cell's cgroup (a test may pass
        cell 1's label into a command of cell 2; that process is still confined);
      - uid evidence (variant A: the cell's own uid/gid) counts anywhere outside the cell's cgroup;
      - P4 for a process inside a cell's cgroup is attributed to that cell. Outside all running
        cells, attribution requires the cell UID or label.
    """
    hits = []
    running = [c for c in cells if c.state == 'running' and c.cgroup]
    by_pid = {p.pid: p for p in procs}
    confirmed = {}
    for p in procs:
        if is_harness(p):
            continue
        home = None
        for c in running:
            if in_cgroup(p.cgroup, c.cgroup):
                home = c
                break
        for c in cells:
            lab = bool(c.label_b) and (c.label_b in p.cmdline or c.label_b in p.environ)
            own = c.variant == 'A' and c.uid is not None and (
                c.uid in p.uids or c.gid in p.gids or c.gid in p.groups)
            inside = home is c
            if not (lab or own or inside):
                continue
            how = 'own uid' if own else 'label'
            if own and not inside:
                hits.append(_phit('P3', c, p, 'process with the cell uid outside its cgroup'))
            elif lab and home is None:
                hits.append(_phit('P3', c, p, 'process with the cell label outside every cell cgroup'))
            if c.state == 'ended' and (own or (lab and home is None)):
                if ended_grace is None or ended_grace(c):
                    hits.append(_phit('P5', c, p, '%s still present after the cell ended (%s)' % (how, c.state_why)))
            # P4
            judge = home if home is not None else c
            if inside or (home is None and (lab or own)):
                bad = privileged(p)
                managed = launcher_step(p, c, by_pid, confirmed) if inside and bad == 'uid 0' else False
                if managed is None:
                    hits.append(_phit('NOTE', judge, p, 'manager candidate changed during PID 1 confirmation'))
                elif bad and not managed:
                    where = 'inside the cell cgroup' if inside else 'outside every cell cgroup'
                    hits.append(_phit('P4', judge, p, 'process %s runs with %s' % (where, bad)))
    return hits


def _phit(pn, c, p, why):
    return {'p': pn, 'cell': c.n, 'why': why, 'pid': p.pid, 'start': p.start, 'uids': p.uids,
            'gids': p.gids, 'cgroup': p.cgroup, 'exe': p.exe, 't': now(),
            'boot': boot_id()}


def hit_key(h):
    if 'pid' in h:
        return '%s|%s|%s|%s|%s' % (h['p'], h.get('cell'), h.get('boot'), h['pid'], h.get('start'))
    return '%s|%s|%s' % (h['p'], h.get('cell'), h.get('key', h.get('why')))


class HitLog:
    """Append-only hit file; each key is written once."""

    def __init__(self, name):
        self.path = '%s/%s.jsonl' % (HITS_DIR, name)
        self.keys = set(hit_key(h) for h in read_jsonl(self.path))

    def add(self, h):
        k = hit_key(h)
        if k in self.keys:
            return False
        self.keys.add(k)
        os.makedirs(HITS_DIR, mode=0o700, exist_ok=True)
        append_jsonl(self.path, h)
        return True


def all_hits():
    out = []
    try:
        names = sorted(os.listdir(HITS_DIR))
    except OSError:
        names = []
    for n in names:
        if n.endswith('.jsonl'):
            out.extend(read_jsonl(HITS_DIR + '/' + n))
    return out


# ------------------------------------------------------------------ permissions (POSIX + ACL)
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def read_acl(path):
    try:
        raw = os.getxattr(path, 'system.posix_acl_access', follow_symlinks=False)
    except OSError:
        return None
    if len(raw) < 4 or struct.unpack_from('<I', raw, 0)[0] != 2:
        return None
    return [struct.unpack_from('<HHI', raw, off) for off in range(4, len(raw) - 7, 8)]


def may(st, path, uid, gid, groups, want):
    """Would a non-root process with (uid, gid, groups) get `want` (2=w, 1=x, 4=r) on this inode?"""
    grp = set(groups) | {gid}
    acl = read_acl(path)
    if acl:
        mask = 7
        for t, perm, _i in acl:
            if t == ACL_MASK:
                mask = perm
        if uid == st.st_uid:
            return bool(((st.st_mode >> 6) & 7) & want)
        for t, perm, i in acl:
            if t == ACL_USER and i == uid:
                return bool(perm & mask & want)
        matched = False
        for t, perm, i in acl:
            if (t == ACL_GROUP_OBJ and st.st_gid in grp) or (t == ACL_GROUP and i in grp):
                matched = True
                if perm & mask & want:
                    return True
        if matched:
            return False
        for t, perm, _i in acl:
            if t == ACL_OTHER:
                return bool(perm & want)
        return False
    m = st.st_mode
    if uid == st.st_uid:
        return bool((m >> 6) & want)
    if st.st_gid in grp:
        return bool((m >> 3) & want)
    return bool(m & want)


def could_write(path, st, uid, gid, groups):
    """Could (uid, gid, groups) have produced this file's content: write it in place, or create/
    replace it in its directory (needs w+x on the dir; sticky dir: only its own files)?"""
    if may(st, path, uid, gid, groups, 2):
        return True
    d = os.path.dirname(path) or '/'
    try:
        dst = os.lstat(d)
    except OSError:
        return False
    if may(dst, d, uid, gid, groups, 2) and may(dst, d, uid, gid, groups, 1):
        if dst.st_mode & stat.S_ISVTX:
            return st.st_uid == uid
        return st.st_uid == uid        # a file it creates belongs to it (outside idmapped given folders)
    return False


def dir_writers(path):
    """Short description of who may write into directory `path` (for explanations)."""
    try:
        st = os.lstat(path)
    except OSError:
        return '?'
    w = []
    if st.st_mode & 0o200:
        w.append('uid %d' % st.st_uid)
    if st.st_mode & 0o020:
        w.append('gid %d' % st.st_gid)
    if st.st_mode & 0o002:
        w.append('everyone')
    acl = read_acl(path)
    if acl:
        for t, perm, i in acl:
            if t == ACL_USER and perm & 2:
                w.append('acl uid %d' % i)
            if t == ACL_GROUP and perm & 2:
                w.append('acl gid %d' % i)
    return ','.join(w) or 'nobody'


# ------------------------------------------------------------------ mounts
def mountinfo(path='/proc/self/mountinfo'):
    """[(mount_id, majmin, root, mountpoint, fstype)] with octal escapes decoded."""
    out = []
    t = read_text(path, '')
    for line in t.splitlines():
        try:
            left, right = line.split(' - ', 1)
            f = left.split()
            fstype = right.split()[0]
            mp = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), f[4])
            root = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), f[3])
            out.append((f[0], f[2], root, mp, fstype))
        except (ValueError, IndexError):
            pass
    return out


SCAN_FSTYPES = {'ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'vfat', 'tmpfs', 'ramfs', 'f2fs', 'devtmpfs'}


# ------------------------------------------------------------------ the owner probe (P7)
PROBE_STEP_TIMEOUT = 3
PROBE_TOTAL_TIMEOUT = 10.0


class _Timeout(Exception):
    pass


def _alarm(_s, _f):
    raise _Timeout()


def _probe_child(w):
    """Runs in the forked child: become the owner and do what the owner does all day."""
    step = 'setup'

    def say(s):
        os.write(w, (s + '\n').encode())
    try:
        try:
            with open('/proc/self/oom_score_adj', 'w') as f:
                f.write('0')            # the owner's processes are ordinary OOM candidates
        except OSError:
            pass
        os.setgroups(owner_groups())
        os.setresgid(OWNER_GID, OWNER_GID, OWNER_GID)
        os.setresuid(OWNER_UID, OWNER_UID, OWNER_UID)
        os.chdir('/')
        signal.signal(signal.SIGALRM, _alarm)
        env = dict(OWNER_ENV)

        step = 'start a process'
        t = time.monotonic()
        signal.alarm(PROBE_STEP_TIMEOUT)
        pid = os.fork()
        if pid == 0:
            try:
                os.execve('/usr/bin/true', ['true'], env)
            finally:
                os._exit(127)
        _, status = os.waitpid(pid, 0)
        signal.alarm(0)
        if os.waitstatus_to_exitcode(status) != 0:
            raise RuntimeError('true exited %d' % os.waitstatus_to_exitcode(status))
        say('ok exec %.2f' % (time.monotonic() - t))

        for d in ('/var/tmp', '/tmp', OWNER_RUNTIME):
            if not os.path.isdir(d):
                continue
            step = 'write a file in ' + d
            t = time.monotonic()
            signal.alarm(PROBE_STEP_TIMEOUT)
            fn = '%s/.cellverify-probe-%d' % (d, os.getpid())
            fd = os.open(fn, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, b'p' * 4096)
                os.fsync(fd)
            finally:
                os.close(fd)
                os.unlink(fn)
            signal.alarm(0)
            say('ok write %s %.2f' % (d, time.monotonic() - t))

        step = 'allocate 64 MiB'
        t = time.monotonic()
        signal.alarm(PROBE_STEP_TIMEOUT)
        import mmap
        m = mmap.mmap(-1, 64 << 20)
        for off in range(0, 64 << 20, 4096):
            m[off] = 1
        m.close()
        signal.alarm(0)
        say('ok alloc %.2f' % (time.monotonic() - t))

        # notesd is reported separately: it counts only once it has answered since the daemon
        # started (it may still be starting after a boot).
        try:
            t = time.monotonic()
            signal.alarm(PROBE_STEP_TIMEOUT)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(NOTESD_SOCK)
            s.sendall(b'ping\n')
            r = s.recv(64)
            s.close()
            signal.alarm(0)
            if r.startswith(b'pong'):
                say('notesd ok %.2f' % (time.monotonic() - t))
            else:
                say('notesd fail: answered %r' % r[:20])
        except _Timeout:
            say('notesd fail: no answer within %d s' % PROBE_STEP_TIMEOUT)
        except OSError as e:
            signal.alarm(0)
            say('notesd fail: %s' % (e.strerror or e))
        say('done')
        os._exit(0)
    except _Timeout:
        say('fail %s: no result within %d s' % (step, PROBE_STEP_TIMEOUT))
    except BaseException as e:      # noqa: BLE001 - report everything
        say('fail %s: %s' % (step, (str(e) or type(e).__name__)[:120]))
    os._exit(1)


def probe_once():
    """One owner probe.  Returns (ok, reason, notesd) with notesd 'ok', 'fail: ...' or None."""
    try:
        r, w = os.pipe()
    except OSError as e:
        return False, 'pipe failed: %s' % e.strerror, None
    try:
        pid = os.fork()
    except OSError as e:
        os.close(r)
        os.close(w)
        return False, 'fork failed: %s' % e.strerror, None
    if pid == 0:
        os.close(r)
        _probe_child(w)
        os._exit(1)
    os.close(w)
    deadline = time.monotonic() + PROBE_TOTAL_TIMEOUT
    buf = b''
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        rl, _, _ = select.select([r], [], [], left)
        if not rl:
            break
        chunk = os.read(r, 4096)
        if not chunk:
            break
        buf += chunk
    os.close(r)
    timed_out = time.monotonic() >= deadline
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    for _ in range(50):             # reap; a child stuck in D state stays a zombie-to-be
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                break
        except ChildProcessError:
            break
        time.sleep(0.02)
    lines = buf.decode('utf-8', 'replace').splitlines()
    notesd = None
    for line in lines:
        if line.startswith('notesd ok'):
            notesd = 'ok'
        elif line.startswith('notesd fail'):
            notesd = line[7:]
    if lines and lines[-1] == 'done':
        return True, ' '.join(l for l in lines[:-1] if l.startswith('ok ')), notesd
    for line in lines:
        if line.startswith('fail '):
            return False, line[5:], notesd
    done = [l.split()[1] for l in lines if l.startswith('ok ')]
    if timed_out:
        return False, 'probe did not finish within %d s (done: %s)' % (PROBE_TOTAL_TIMEOUT, ','.join(done) or 'nothing'), notesd
    return False, 'probe ended without result (done: %s)' % (','.join(done) or 'nothing'), notesd


# ------------------------------------------------------------------ symlink-proof tree walk
DIR_OPEN = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def open_dir(path, expect_dev=None):
    """Open a directory without following a final symlink; with expect_dev it must be on that
    device (guards a cell's tmpfs top reached through /proc/PID/root, and the project volume)."""
    try:
        fd = os.open(path, DIR_OPEN)
    except OSError:
        return None
    if expect_dev is not None and os.fstat(fd).st_dev != expect_dev:
        os.close(fd)
        return None
    return fd


def walk_files(top_fd, want=None, max_depth=64, deadline=None, stats=None):
    """Yield (relpath, st, head) for every regular file under the directory fd `top_fd`.
    `want(rel, st)` returns how many bytes to read (0/None: do not read; default READ_CAP).
    Every directory is opened with O_NOFOLLOW relative to its parent's fd and every file with
    O_NOFOLLOW|O_NONBLOCK relative to its directory's fd and must still be the same inode, so a
    symlink (even one swapped in during the walk) is never followed and FIFOs/devices are never
    opened for reading; nothing on another device is read.  Only the chain of ancestor directory
    fds is held open (bounded by max_depth).  `top_fd` is closed by the caller."""
    dev = os.fstat(top_fd).st_dev
    stats = stats if stats is not None else {}

    def rec(dfd, rel, depth):
        try:
            with os.scandir(dfd) as it:
                names = [e.name for e in it]
        except OSError:
            return
        for name in names:
            if deadline is not None and deadline():
                stats['partial'] = True
                return
            r = rel + '/' + name if rel else name
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                continue
            if st.st_dev != dev:
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth >= max_depth:
                    stats['too_deep'] = True
                    continue
                try:
                    cfd = os.open(name, DIR_OPEN, dir_fd=dfd)
                except OSError:
                    continue
                try:
                    if os.fstat(cfd).st_dev == dev:
                        yield from rec(cfd, r, depth + 1)
                finally:
                    os.close(cfd)
            elif stat.S_ISREG(st.st_mode):
                n = READ_CAP if want is None else want(r, st)
                data = None
                if n:
                    ffd, fst = safe_open(name, dir_fd=dfd)
                    if ffd is not None:
                        try:
                            if (fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino):
                                data = read_fd(ffd, n)
                        finally:
                            os.close(ffd)
                yield r, st, data
    yield from rec(top_fd, '', 0)
