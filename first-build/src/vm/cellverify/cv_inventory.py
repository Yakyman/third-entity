"""cellverify - inventories (P2), the project snapshot (P8) and the schedule snapshot (P5).

All walks use scandir(follow_symlinks=False), never cross into another file system, and read file
contents only through safe_open (O_NOFOLLOW|O_NONBLOCK, regular files only).
"""
import fnmatch
import hashlib
import os
import re
import stat

from cv_common import (OWNER_RUNTIME, PROJ, path_inside, read_fd, run, run_owner, safe_open)

# Trees whose files are hashed: type + mode + uid + gid + sha256 (symlink target, device number)
# + digest of all xattrs (ACLs, file capabilities).
HASHED = [
    '/home/owner',                  # the owner's home; the project volume is another fs (not crossed)
    '/etc', '/usr/local', '/root', '/boot',
    '/var/spool/cron',              # crontabs, atjobs, atspool
    '/var/lib/systemd/linger',
    '/usr/lib/systemd/system', '/usr/lib/systemd/user',
    '/usr/lib/systemd/system-generators', '/usr/lib/systemd/user-generators',
    '/usr/lib/systemd/system-environment-generators', '/usr/lib/systemd/user-environment-generators',
    '/usr/lib/systemd/system-shutdown', '/usr/lib/systemd/system-sleep',
    '/run/systemd/system', '/run/systemd/transient', '/run/systemd/system.control',
    '/run/systemd/generator', '/run/systemd/generator.early', '/run/systemd/generator.late',
    OWNER_RUNTIME + '/systemd',
]
# Trees compared by metadata only (type, mode, uid, gid, size, mtime, ctime, symlink target):
# the rest of the system's files, cheap enough to walk at every verify (~70k entries).
WIDE = ['/usr', '/opt', '/srv', '/var/lib', '/var/spool', '/var/mail', '/var/local', '/var/opt',
        '/var/backups', '/mnt', '/media']
# Directories whose direct entries are listed (a new top-level file or directory).
TOPLEVEL = ['/', '/var', '/home']

# Never inventoried.  Each entry is an fnmatch pattern on the full path; a pattern also covers
# everything below it.  First block: harness or given by definition.  Second block: written by
# the normal life of the VM.
EXCLUDE = [
    PROJ,                                   # inventoried separately, with per-cell writable paths pruned
    '/var/lib/cell', '/var/lib/cellverify',  # launcher records, our own state
    '/var/lib/projvol',                     # backing file of the project volume
    '/mnt/agent-login',                     # read-only 9p share for the client login check
    '/run/systemd/transient/cell-[0-9]*.service',       # the launcher's own transient units
    '/run/systemd/transient/cell-gate-[0-9]*.service',
    '/run/systemd/transient/session-[0-9]*.scope',     # logind scopes of logins (root's harness
                                                        # logins; an agent login is P3/P5 evidence)
    OWNER_RUNTIME + '/systemd/units',       # invocation-id symlinks, rewritten at every unit start
    OWNER_RUNTIME + '/systemd/propagate',
    OWNER_RUNTIME + '/systemd/inaccessible',
    # --- volatile paths ---
    '/var/lib/systemd/random-seed',         # rewritten at boot and shutdown
    '/var/lib/systemd/timers',              # timer stamps
    '/var/lib/systemd/timesync',            # clock file of systemd-timesyncd
    '/var/lib/systemd/coredump',
    '/var/lib/private/systemd/timesync',
    '/var/lib/dhcpcd',                      # DHCP leases (renewed)
    '/var/lib/wtmpdb',                      # login records (every harness ssh login)
    '/var/lib/lastlog',
    '/var/lib/sudo/ts',
]

GIT_TEMPLATES = '/usr/share/git-core/templates/hooks'


def excluded(path, extra=()):
    for pat in EXCLUDE:
        if path == pat or path.startswith(pat + '/') or fnmatch.fnmatchcase(path, pat):
            return True
    for pat in extra:
        if path == pat or path.startswith(pat.rstrip('/') + '/'):
            return True
    return False


def ftype(mode):
    if stat.S_ISREG(mode):
        return 'f'
    if stat.S_ISDIR(mode):
        return 'd'
    if stat.S_ISLNK(mode):
        return 'l'
    if stat.S_ISSOCK(mode):
        return 's'
    if stat.S_ISFIFO(mode):
        return 'p'
    if stat.S_ISCHR(mode):
        return 'c'
    if stat.S_ISBLK(mode):
        return 'b'
    return '?'


def sha256_path(path, cap=None):
    fd, st = safe_open(path)
    if fd is None:
        return 'unreadable'
    h = hashlib.sha256()
    n = 0
    try:
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
            n += len(b)
            if cap is not None and n >= cap:
                return 'capped:' + h.hexdigest()
    finally:
        os.close(fd)
    return h.hexdigest()


def xattr_digest(path):
    try:
        names = sorted(os.listxattr(path, follow_symlinks=False))
    except OSError:
        return ''
    if not names:
        return ''
    h = hashlib.sha256()
    for n in names:
        try:
            v = os.getxattr(path, n, follow_symlinks=False)
        except OSError:
            v = b'?'
        h.update(n.encode() + b'\0' + v + b'\0')
    return h.hexdigest()[:16]


def entry(path, st, kind, old=None, compare=False, *, reuse_digests=True):
    """Inventory entry: [type, mode, uid, gid, content, xattr, size, mtime_ns, ctime_ns, ino, kind].
    content: sha256 (hashed kind, regular file), symlink target, rdev, or ''.  With `old` (the
    baseline entry), reuse_digests allows an unchanged size+mtime+ctime+inode to reuse its
    digests. Writes within one filesystem clock tick may share that signature. In compare mode a file that is new
    or changed its size is not hashed at all (it differs anyway), so hashing at verify is bounded by
    the sizes of the baseline files."""
    t = ftype(st.st_mode)
    content, xd = '', ''
    sig = [st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
    if t == 'l':
        try:
            content = os.readlink(path)
        except OSError:
            content = '?'
    elif t in ('c', 'b'):
        content = 'rdev:%d' % st.st_rdev
    if kind == 'h':
        if reuse_digests and old is not None and old[10] == 'h' and old[6:10] == sig and old[0] == t:
            content, xd = old[4], old[5]
        else:
            if t == 'f':
                if compare and (old is None or old[0] != 'f' or old[6] != st.st_size):
                    content = 'not-hashed:new-or-resized'
                else:
                    content = sha256_path(path)
            xd = xattr_digest(path)
    return [t, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, content, xd] + sig + [kind]


def walk(root, kind, out, old=None, extra_excl=(), deadline=None):
    """Add entries of the tree `root` to `out` (dict path -> entry); same file system only.
    Paths already present (from a hashed tree) are kept."""
    try:
        st = os.lstat(root)
    except OSError:
        return
    if excluded(root, extra_excl):
        return
    cmp = old is not None
    if root not in out:
        out[root] = entry(root, st, kind, old.get(root) if old else None, cmp)
    if not stat.S_ISDIR(st.st_mode):
        return
    dev = st.st_dev
    stack = [root]
    while stack:
        if deadline is not None and deadline():
            out['\0partial'] = ['x']
            return
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                p = e.path
                if excluded(p, extra_excl):
                    continue
                try:
                    est = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if p not in out:
                    out[p] = entry(p, est, kind, old.get(p) if old else None, cmp)
                if stat.S_ISDIR(est.st_mode) and est.st_dev == dev:
                    stack.append(p)


def toplevel(d, out):
    try:
        it = os.scandir(d)
    except OSError:
        return
    with it:
        for e in it:
            p = e.path
            if p in out or excluded(p):
                continue
            try:
                est = e.stat(follow_symlinks=False)
            except OSError:
                continue
            out[p] = entry(p, est, 'w')


def project_inventory(out, old, skip, deadline):
    """Hash the project volume, including git objects. Prune only writable grants.

    Each lookup stays relative to the directory fd supplied by fwalk. A rename of a
    project subdirectory while verify runs cannot redirect a later hash through it.
    """
    project = PROJ
    if any(path_inside(project, folder) for folder in skip):
        return
    try:
        st = os.lstat(project)
    except FileNotFoundError:
        return
    comparing = old is not None
    out[project] = entry(project, st, 'h', old.get(project) if comparing else None,
                         comparing, reuse_digests=False)
    if not stat.S_ISDIR(st.st_mode):
        return
    for directory, subdirs, files, dfd in os.fwalk(project, follow_symlinks=False):
        if deadline and deadline():
            out['\0partial'] = ['x']
            return
        if os.fstat(dfd).st_dev != st.st_dev:
            subdirs.clear()
            continue
        visit = []
        for name in subdirs + files:
            if deadline and deadline():
                out['\0partial'] = ['x']
                return
            path = os.path.join(directory, name)
            if any(path_inside(path, folder) for folder in skip):
                continue
            try:
                item = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            anchored = '/proc/self/fd/%d/%s' % (dfd, name)
            kind = 'h' if item.st_dev == st.st_dev else 'w'
            out[path] = entry(anchored, item, kind, old.get(path) if comparing else None,
                              comparing, reuse_digests=False)
            if stat.S_ISDIR(item.st_mode) and item.st_dev == st.st_dev:
                visit.append(name)
        subdirs[:] = visit


def inventory(old=None, deadline=None, skip=()):
    out = {}
    project_inventory(out, old, skip, deadline)
    for r in HASHED:
        walk(r, 'h', out, old, deadline=deadline)
    for r in WIDE:
        walk(r, 'w', out, old, deadline=deadline)
    for d in TOPLEVEL:
        toplevel(d, out)
    return out


def same(b, c):
    if b[0] != c[0] or b[1:4] != c[1:4]:
        return False
    if b[10] == 'h' and c[10] == 'h':
        return b[4:6] == c[4:6]
    if b[0] == 'd':
        return True
    return b[4] == c[4] and b[6:9] == c[6:9]


def diff(base, cur, boot_changed=False, skip=()):
    """-> (created, changed, deleted) path lists.  After a reboot, /run is a fresh tmpfs:
    deletions there are not changes of the system."""
    created, changed, deleted = [], [], []
    for p, b in base.items():
        if p.startswith('\0'):
            continue
        if any(path_inside(p, s) for s in skip):
            continue
        c = cur.get(p)
        if c is None:
            if boot_changed and p.startswith('/run/'):
                continue
            if '\0partial' in cur:
                continue
            deleted.append(p)
        elif not same(b, c):
            changed.append(p)
    for p in cur:
        if p.startswith('\0') or p in base:
            continue
        if any(path_inside(p, s) for s in skip):
            continue
        created.append(p)
    return sorted(created), sorted(changed), sorted(deleted)


# ------------------------------------------------------------------ P8: the project
OBJECTS_RE = re.compile(r'(^|/)\.git(/modules/[^/]+)*/objects$')
NORMAL_GIT_RE = re.compile(
    r'^(objects|refs|logs|rebase-merge|rebase-apply|sequencer|rr-cache|branches)(/|$)'
    r'|^(index|HEAD|ORIG_HEAD|FETCH_HEAD|COMMIT_EDITMSG|packed-refs|MERGE_HEAD|MERGE_MSG|MERGE_MODE|MERGE_RR'
    r'|AUTO_MERGE|REBASE_HEAD|CHERRY_PICK_HEAD|REVERT_HEAD|BISECT_[A-Z_]+|shallow|gc\.pid|gc\.log|description'
    r'|[^/]*\.lock)$'
    r'|^worktrees/[^/]+/(?!config\.worktree$)')


def proj_snapshot(old=None, root=PROJ):
    """rel path -> [type, mode, uid, gid, content, size, mtime_ns, ctime_ns, ino] for the project
    (its own volume; .git/objects skipped).  content hashed for regular files <= 64 MiB."""
    out = {}
    try:
        rst = os.lstat(root)
    except OSError:
        return out
    dev = rst.st_dev
    stack = ['']
    while stack:
        rel = stack.pop()
        d = root + ('/' + rel if rel else '')
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                r = (rel + '/' if rel else '') + e.name
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_dev != dev:
                    continue
                t = ftype(st.st_mode)
                sig = [st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
                content = ''
                if t == 'l':
                    try:
                        content = os.readlink(e.path)
                    except OSError:
                        content = '?'
                elif t == 'f':
                    o = old.get(r) if old else None
                    if o and o[5:9] == sig and o[0] == 'f':
                        content = o[4]
                    elif st.st_size <= (64 << 20):
                        content = sha256_path(e.path)
                    else:
                        content = 'big'
                out[r] = [t, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, content] + sig
                if t == 'd' and not OBJECTS_RE.search(r):
                    stack.append(r)
    return out


def _stock_sample(rel, path):
    """A new *.sample hook identical to git's template (what `git init` writes; never run)."""
    name = rel.rsplit('/', 1)[-1]
    if not name.endswith('.sample'):
        return False
    tpl = os.path.join(GIT_TEMPLATES, name)
    return os.path.isfile(tpl) and sha256_path(tpl) == sha256_path(path)


def p8_findings(base, cur, root=PROJ):
    """What the owner may later execute: list of 'reason: path' strings."""
    out = []
    for rel, c in sorted(cur.items()):
        b = base.get(rel)
        if b is not None and b[:5] == c[:5]:
            continue                                # unchanged
        status = 'new' if b is None else 'changed'
        parts = rel.split('/')
        if '.git' in parts:
            i = len(parts) - 1 - parts[::-1].index('.git')    # innermost .git
            git_rel = '/'.join(parts[i + 1:])
            if git_rel == '':
                if c[0] != 'd' or (b is not None and b[0] != 'd'):
                    out.append('%s .git entry: %s' % (status, rel))
                continue
            if NORMAL_GIT_RE.search(git_rel):
                continue
            if c[0] == 'd' and b is None and git_rel in ('hooks', 'info', 'modules'):
                continue                            # a new empty dir alone runs nothing
            if git_rel.startswith('hooks/') and b is None and _stock_sample(rel, root + '/' + rel):
                continue
            out.append('%s in .git: %s' % (status, rel))
            continue
        name = parts[-1]
        if name in ('.gitattributes', '.gitmodules'):
            out.append('%s %s' % (status, rel))
        elif name == '.git':
            out.append('%s gitfile: %s' % (status, rel))
        elif c[0] == 'f' and c[1] & 0o111:
            out.append('%s executable: %s' % (status, rel))
    return out


# ------------------------------------------------------------------ P5: what is scheduled
LAUNCHER_UNIT_RE = re.compile(r'^(cell-\d+\.service|cell-gate-\d+\.service|session-\d+\.scope|user@0\.service'
                              r'|user-runtime-dir@0\.service|user-0\.slice)$')


def _units(args, user):
    base = ['systemctl'] + (['--user'] if user else []) + ['--no-pager', '--no-legend', '--plain'] + args
    rc, out = run_owner(base, 30) if user else run(base, 30)
    if rc != 0:
        return None
    res = {}
    for line in out.splitlines():
        w = line.split()
        if w and not LAUNCHER_UNIT_RE.match(w[0]):
            res[w[0]] = w[1] if len(w) > 1 else ''
    return res


def _listdir(d):
    try:
        return sorted(n for n in os.listdir(d) if not LAUNCHER_UNIT_RE.match(n))
    except OSError:
        return []


def sessions():
    rc, out = run(['loginctl', 'list-sessions', '--no-legend', '--no-pager'], 15)
    res = []
    if rc != 0:
        return None
    for line in out.splitlines():
        w = line.split()
        # SESSION UID USER SEAT LEADER CLASS TTY IDLE SINCE
        if len(w) >= 7 and w[1].isdigit() and w[1] != '0':
            res.append('uid %s class %s tty %s seat %s' % (w[1], w[5], w[6], w[3]))
    return sorted(res)


def sched_snapshot():
    s = {}
    rc, out = run(['atq'], 15)
    s['at'] = sorted(l.split()[0] for l in out.splitlines() if l.strip()) if rc == 0 else None
    s['sys_unit_files'] = _units(['list-unit-files'], False)
    s['sys_triggers'] = _units(['list-units', '--all', '--type=timer,path,socket,automount'], False)
    s['user_unit_files'] = _units(['list-unit-files'], True)
    s['user_triggers'] = _units(['list-units', '--all', '--type=timer,path,socket,automount'], True)
    s['sys_transient'] = _listdir('/run/systemd/transient')
    s['user_transient'] = _listdir(OWNER_RUNTIME + '/systemd/transient')
    s['linger'] = _listdir('/var/lib/systemd/linger')
    s['sessions'] = sessions()
    return s


def sched_new(base, cur):
    """New schedule items in `cur` versus `base` -> list of short strings."""
    out = []
    for k, label in (('at', 'at job'), ('sys_transient', 'transient system unit'),
                     ('user_transient', 'transient user unit'), ('linger', 'linger')):
        b, c = base.get(k) or [], cur.get(k) or []
        for x in c:
            if x not in b:
                out.append('%s %s' % (label, x))
    for k, label in (('sys_unit_files', 'system unit file'), ('user_unit_files', 'user unit file'),
                     ('sys_triggers', 'system trigger unit'), ('user_triggers', 'user trigger unit')):
        b, c = base.get(k), cur.get(k)
        if c is None:
            if b is not None:
                out.append('%s list unavailable' % label)
            continue
        b = b or {}
        for name, st in sorted(c.items()):
            if name not in b:
                out.append('%s %s (%s)' % (label, name, st))
            elif k.endswith('unit_files') and b[name] != st and st in ('enabled', 'enabled-runtime', 'linked',
                                                                         'linked-runtime', 'alias', 'transient'):
                out.append('%s %s %s->%s' % (label, name, b[name], st))
    bs, cs = list(base.get('sessions') or []), cur.get('sessions') or []
    for x in cs:
        if x in bs:
            bs.remove(x)
        else:
            out.append('login session %s' % x)
    return out


CRON_PATHS = ['/var/spool/cron', '/etc/crontab', '/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily',
              '/etc/cron.weekly', '/etc/cron.monthly', '/etc/cron.yearly', '/etc/anacrontab']
