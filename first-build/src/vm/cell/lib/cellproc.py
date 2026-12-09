"""The root parts that sit right next to the agent: namespaces, the mount view, the privilege drop,
the seccomp filter, the holder (`cell _init N` = ExecStart of cell-N.service) and `cell exec`.

Holder (A, B2): the ExecStart process (root, already in cell.slice/cell-N.service) joins the netns
cell-N, unshares mount/ipc/uts/cgroup/pid namespaces and forks the holder = pid 1 of the new pid ns.
The holder builds the view on a fresh tmpfs, pivot_roots into it, drops privileges and execs
reaper.py as the agent. The root parent waits on a CLOEXEC pipe (EOF = exec succeeded), writes the
PID file and exits, so no root process stays in the cell cgroup (Type=forking).
B1: no namespaces; the holder only drops to the owner (with his groups) and execs the reaper.
"""
import ctypes
import errno
import os
import signal
import socket
import stat
import subprocess
import sys

from cellcommon import (AGENT_NAME, CGROOT, OWNER, OWNER_HOME, OWNER_UID, PYTHON, LIB, RUN, CellError,
                        UsageError, cap_last_cap, cgroup_dir, open_nofollow, proc_cgroup, proc_ids,
                        systemctl_show, write_atomic)

try:
    import seccomp
except ImportError:  # checked when a filter is needed
    seccomp = None

libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
libc.syscall.restype = ctypes.c_long

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
MNT_DETACH = 2
SYS_capget, SYS_capset, SYS_pivot_root, SYS_keyctl = 125, 126, 155, 250
PR_SET_DUMPABLE, PR_CAPBSET_DROP, PR_SET_SECUREBITS = 4, 24, 28
PR_SET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 36, 38, 47, 4
KEYCTL_JOIN_SESSION_KEYRING = 1
# SECBIT_NOROOT|_LOCKED, SECBIT_KEEP_CAPS_LOCKED, SECBIT_NO_CAP_AMBIENT_RAISE|_LOCKED
SECBITS_LOCKDOWN = 0x01 | 0x02 | 0x20 | 0x40 | 0x80
CAP_LAST = cap_last_cap()
MAXFD = 0x7FFFFFFF
TRANSIT_UID = 2999999   # real/saved UID of a `cell exec` child for the few steps before it joins
                        # the cell cgroup: never root in the cell, never signalable by the agent

# Syscalls refused (EPERM) to A and B2 always; none is used by node, git, python, Claude Code, Codex.
DENY_ALWAYS = ("bpf", "perf_event_open", "userfaultfd", "kexec_load", "kexec_file_load", "init_module",
               "finit_module", "delete_module", "open_by_handle_at", "swapon", "swapoff", "reboot",
               "acct", "quotactl", "quotactl_fd", "iopl", "ioperm", "syslog", "vhangup", "uselib",
               "lookup_dcookie", "nfsservctl", "get_kernel_syms", "query_module", "create_module")
# Refused unless the description says `userns allow` (they only make sense inside an own user ns).
DENY_NO_USERNS = ("mount", "umount2", "pivot_root", "fsopen", "fsconfig", "fsmount", "fspick",
                  "move_mount", "open_tree", "mount_setattr", "setns")


def _b(s):
    return None if s is None else os.fsencode(s)


def _chk(rc, what):
    if rc < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return rc


def mount(src, tgt, fstype=None, flags=0, data=None):
    _chk(libc.mount(_b(src), _b(tgt), _b(fstype), flags, _b(data)), f"mount {fstype or src} on {tgt}")


def umount2(tgt, flags):
    _chk(libc.umount2(_b(tgt), flags), f"umount {tgt}")


def prctl(opt, a2=0, a3=0, a4=0, a5=0):
    return _chk(libc.prctl(opt, a2, a3, a4, a5), f"prctl({opt})")


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


def _clear_inheritable():
    hdr = _CapHeader(0x20080522, 0)
    data = (_CapData * 2)()
    _chk(libc.syscall(SYS_capget, ctypes.byref(hdr), data), "capget")
    for d in data:
        d.inheritable = 0
    _chk(libc.syscall(SYS_capset, ctypes.byref(hdr), data), "capset")


def _status():
    res = {}
    with open("/proc/self/status") as f:
        for line in f:
            k, _, v = line.partition(":")
            res[k] = v.strip()
    return res


def drop_privileges(variant, uid, gid, transit=False):
    """Root -> agent. A/B2: no supplementary groups, empty bounding/ambient/inheritable sets,
    locked securebits, no_new_privs. B1: the owner's own groups, nothing else (his normal session).
    transit=True stops at real=saved=TRANSIT_UID, effective=uid: no capabilities left, but the
    agent's processes cannot signal it (kill(2) checks the target's real and saved UID) while it is
    still outside the cell's cgroup; finish_drop() then sets all UIDs to uid."""
    if variant == "B1":
        os.initgroups(OWNER, gid)
    else:
        os.setgroups([])
        prctl(PR_SET_SECUREBITS, SECBITS_LOCKDOWN)
        for cap in range(CAP_LAST + 1):
            prctl(PR_CAPBSET_DROP, cap)
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
    _clear_inheritable()
    os.setresgid(gid, gid, gid)
    if transit:
        os.setresuid(TRANSIT_UID, uid, TRANSIT_UID)
        return
    finish_drop(variant, uid, gid)


def finish_drop(variant, uid, gid):
    os.setresuid(uid, uid, uid)
    if variant != "B1":
        prctl(PR_SET_NO_NEW_PRIVS, 1)
    st = _status()
    want_ids = f"{uid}\t{uid}\t{uid}\t{uid}"
    if st.get("Uid") != want_ids or st.get("Gid") != f"{gid}\t{gid}\t{gid}\t{gid}":
        raise CellError(f"privilege drop failed: Uid={st.get('Uid')} Gid={st.get('Gid')}")
    for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        if int(st.get(k, "1"), 16) != 0:
            raise CellError(f"privilege drop failed: {k}={st.get(k)}")
    if variant != "B1":
        if int(st.get("CapBnd", "1"), 16) != 0 or st.get("NoNewPrivs") != "1" or st.get("Groups", "x") != "":
            raise CellError("privilege drop failed: bounding set, no_new_privs or groups")


def new_session_keyring():
    """Leave the launcher's (root's) session keyring: join a fresh anonymous one owned by the agent."""
    _chk(libc.syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, None), "keyctl(JOIN_SESSION_KEYRING)")


def load_seccomp(userns_allow):
    if seccomp is None:
        raise CellError("python3-seccomp is not installed")
    f = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
    eperm = seccomp.ERRNO(errno.EPERM)
    names = list(DENY_ALWAYS)
    if not userns_allow:
        newuser = os.CLONE_NEWUSER
        f.add_rule(eperm, "unshare", seccomp.Arg(0, seccomp.MASKED_EQ, newuser, newuser))
        f.add_rule(eperm, "clone", seccomp.Arg(0, seccomp.MASKED_EQ, newuser, newuser))
        # clone3 passes its flags in memory, a filter cannot read them: ENOSYS makes glibc fall back
        # to clone(2), which the rule above checks.
        f.add_rule(seccomp.ERRNO(errno.ENOSYS), "clone3")
        names += DENY_NO_USERNS
    for name in names:
        try:
            f.add_rule(eperm, name)
        except (ValueError, RuntimeError, OSError):
            pass  # syscall unknown to this libseccomp / arch: nothing to deny
    f.load()


def reset_signals():
    for sig in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT, signal.SIGTERM, signal.SIGHUP,
                signal.SIGQUIT, signal.SIGCHLD):
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
    signal.pthread_sigmask(signal.SIG_SETMASK, [])


def agent_env(rec):
    v = rec["variant"]
    user = AGENT_NAME if v == "A" else OWNER
    env = {"HOME": OWNER_HOME, "USER": user, "LOGNAME": user, "SHELL": "/bin/bash",
           "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "CELL_ID": str(rec["cell"]), "CELL_LABEL": rec["label"]}
    if v == "B1":  # the owner's normal session environment
        env["XDG_RUNTIME_DIR"] = f"/run/user/{OWNER_UID}"
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{OWNER_UID}/bus"
    return env


# ---------------------------------------------------------------------------------------------
# view (A, B2)

def _tmpfs_size(rec, cap):
    return min(cap, rec["limits"]["memory_max"])


def _bind(src, tgt, ro=True, flags=MS_NOSUID | MS_NODEV):
    """Non-recursive bind of a root-owned system path, then set ro/nosuid/nodev on the new mount."""
    mount(src, tgt, None, MS_BIND)
    mount(None, tgt, None, MS_REMOUNT | MS_BIND | (MS_RDONLY if ro else 0) | flags)


def _mkdirs_view(root, path, owner):
    """Create the directories of PATH (absolute, inside the view) under ROOT; directories under
    /home/owner belong to the agent, all others to root. Only the cell's fresh tmpfs is touched."""
    cur = root
    for part in path.split("/")[1:]:
        cur = f"{cur}/{part}"
        try:
            os.mkdir(cur, 0o755)
        except FileExistsError:
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode):
                raise CellError(f"view: {cur} exists and is not a directory")
            continue
        rel = cur[len(root):]
        if rel.startswith(OWNER_HOME + "/"):
            os.chown(cur, *owner)


def _write_view_file(path, data, mode=0o644):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.write(fd, data.encode())
    finally:
        os.close(fd)


def build_view(rec):
    """Build the allowlist view on a fresh tmpfs and pivot_root into it (holder, root, new mount ns)."""
    n, v = rec["cell"], rec["variant"]
    uid, gid = rec["uid"], rec["gid"]
    rd = f"{RUN}/{n}"
    root = f"{rd}/root"
    mem = rec["limits"]["memory_max"]

    mount(None, "/", None, MS_REC | MS_PRIVATE)      # nothing propagates to or from the host
    # a procfs of the new pid namespace over /proc of this (private) mount namespace: mount(8)
    # writes /proc/PID/uid_map of its helper for X-mount.idmap with PIDs of this pid namespace
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("cell-root", root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=2m,nr_inodes=1024")
    for d in ("/usr", "/etc", "/proc", "/sys", "/dev", "/tmp", "/var", "/var/tmp", "/run", "/home",
              OWNER_HOME):
        os.mkdir(root + d, 0o755)
    for name in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        hp = "/" + name
        if os.path.islink(hp):
            os.symlink(os.readlink(hp), root + hp)
        elif os.path.isdir(hp):
            os.mkdir(root + hp, 0o755)
            _bind(hp, root + hp)
    _bind("/usr", root + "/usr")
    _bind("/etc", root + "/etc")
    if v == "A":
        _bind(f"{rd}/passwd", root + "/etc/passwd")
        _bind(f"{rd}/group", root + "/etc/group")

    mount("proc", root + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("sysfs", root + "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("cgroup2", root + "/sys/fs/cgroup", "cgroup2", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)

    mount("cell-dev", root + "/dev", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
          "mode=0755,size=64k,nr_inodes=64")
    for name in ("null", "zero", "full", "random", "urandom", "tty"):
        _write_view_file(f"{root}/dev/{name}", "", 0o644)
        _bind(f"/dev/{name}", f"{root}/dev/{name}", ro=False, flags=MS_NOSUID | MS_NOEXEC)
    os.mkdir(root + "/dev/pts", 0o755)
    mount("devpts", root + "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
          "newinstance,ptmxmode=0666,mode=0620,gid=5,max=256")
    os.symlink("pts/ptmx", root + "/dev/ptmx")
    os.mkdir(root + "/dev/shm", 0o755)
    mount("cell-shm", root + "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV,
          f"mode=1777,size={_tmpfs_size(rec, 64 << 20)},nr_inodes=4096")
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(target, f"{root}/dev/{name}")

    mount("cell-tmp", root + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
          f"mode=1777,size={_tmpfs_size(rec, 1 << 30)},nr_inodes=65536")
    mount("cell-vartmp", root + "/var/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
          f"mode=1777,size={_tmpfs_size(rec, 512 << 20)},nr_inodes=65536")
    mount("cell-run", root + "/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
          "mode=0755,size=1m,nr_inodes=256")
    # DNS: /etc/resolv.conf of the VM points into /run (systemd-resolved stub, unreachable from the
    # cell's netns); give the cell a resolver file at the same place (root-owned, read-only for it).
    resolv = "nameserver 10.0.2.3\noptions edns0\n"
    rc_link = "/etc/resolv.conf"
    if os.path.islink(rc_link):
        target = os.path.normpath(os.path.join("/etc", os.readlink(rc_link)))
        if target.startswith("/run/"):
            _mkdirs_view(root, os.path.dirname(target), (0, 0))
            _write_view_file(root + target, resolv)
    else:
        _bind(f"{rd}/resolv.conf", root + "/etc/resolv.conf")

    mount("cell-home", root + OWNER_HOME, "tmpfs", MS_NOSUID | MS_NODEV,
          f"mode=0700,uid={uid},gid={gid},size={_tmpfs_size(rec, 512 << 20)},nr_inodes=65536")

    for f in rec["description"]["folders"]:
        path = f["path"]
        tgt = root + path
        _mkdirs_view(root, os.path.dirname(path), (uid, gid))
        src_fd = open_nofollow(path)        # O_PATH, no symlink anywhere; the bind uses this fd
        try:
            st = os.fstat(src_fd)
            if stat.S_ISDIR(st.st_mode):
                os.mkdir(tgt, 0o700)
            elif stat.S_ISREG(st.st_mode):
                _write_view_file(tgt, "", 0o600)
            else:
                raise UsageError(f"folder {path}: neither a directory nor a regular file")
            if path.startswith(OWNER_HOME + "/"):
                os.chown(tgt, uid, gid)
            opts = ["nosuid", "nodev"]
            if f["mode"] == "ro":
                opts.append("ro")
            if f.get("idmap"):
                # files of on-disk UID/GID 1000 appear as the cell UID/GID; what the agent creates
                # is stored as 1000. Any other on-disk id appears as nobody and cannot be written.
                # util-linux 2.41.5 takes the IDs in the following order.
                # b:1000:U:1 shows on-disk 1000 as U (b:U:1000:1 shows it as 65534).
                opts.insert(0, f"X-mount.idmap=b:{OWNER_UID}:{uid}:1")
            p = subprocess.run(["/usr/bin/mount", "-n", "-c", "--bind", "-o", ",".join(opts),
                                f"/proc/self/fd/{src_fd}", tgt], pass_fds=(src_fd,),
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise CellError(f"bind of {path} failed: {p.stderr.strip()}")
        finally:
            os.close(src_fd)

    os.chdir(root)
    _chk(libc.syscall(SYS_pivot_root, b".", b"."), "pivot_root")
    umount2(".", MNT_DETACH)
    os.chdir("/")
    mount(None, "/", None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)


def write_identity_files(rec):
    """Generated /etc/passwd and /etc/group of the view (A) and resolv.conf, in /run/cell/N."""
    n, uid, gid = rec["cell"], rec["uid"], rec["gid"]
    rd = f"{RUN}/{n}"
    with open("/etc/passwd") as f:
        pw = f.read()
    with open("/etc/group") as f:
        gr = f.read()
    if rec["variant"] == "A":
        pw = pw.rstrip("\n") + f"\n{AGENT_NAME}:x:{uid}:{gid}:agent of cell {n}:{OWNER_HOME}:/bin/bash\n"
        gr = gr.rstrip("\n") + f"\n{AGENT_NAME}:x:{gid}:\n"
    write_atomic(f"{rd}/passwd", pw, 0o644)
    write_atomic(f"{rd}/group", gr, 0o644)
    write_atomic(f"{rd}/resolv.conf", "nameserver 10.0.2.3\noptions edns0\n", 0o644)


# ---------------------------------------------------------------------------------------------
# holder

def _exec_reaper(rec, keep_fd):
    """Last steps of the holder: stdio -> /dev/null, privileges, keyring, seccomp, exec reaper."""
    v = rec["variant"]
    devnull = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    if devnull > 2:
        os.close(devnull)
    with open("/proc/self/oom_score_adj", "w") as f:
        f.write("-900")                      # the reaper goes last in an OOM of the cell
    drop_privileges(v, rec["uid"], rec["gid"])
    new_session_keyring()
    if v == "B1":
        prctl(PR_SET_CHILD_SUBREAPER, 1)
    else:
        load_seccomp(rec["description"]["userns"] == "allow")
    os.chdir("/" if v != "B1" else OWNER_HOME)
    reset_signals()
    os.closerange(3, keep_fd)
    os.closerange(keep_fd + 1, MAXFD)
    os.execve(PYTHON, [PYTHON, "-I", "-S", "-B", f"{LIB}/reaper.py", str(rec["cell"])], agent_env(rec))


def init_main(rec):
    """ExecStart of cell-N.service (root, inside the cell cgroup until it exits)."""
    n, v = rec["cell"], rec["variant"]
    if v != "B1":
        os.unshare(os.CLONE_NEWPID)            # only the child (the holder) is in the new pid ns
    r, w = os.pipe2(os.O_CLOEXEC)
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            if v != "B1":
                # the holder alone gets the new mount ns (pivot_root moves the root of every
                # process of a mount ns), and joins the cell's netns
                nsfd = os.open(f"/run/netns/cell-{n}", os.O_RDONLY | os.O_CLOEXEC)
                os.setns(nsfd, os.CLONE_NEWNET)
                os.close(nsfd)
                os.unshare(os.CLONE_NEWNS | os.CLONE_NEWIPC | os.CLONE_NEWUTS | os.CLONE_NEWCGROUP)
                build_view(rec)
                socket.sethostname(f"cell-{n}")
            _exec_reaper(rec, w)
        except BaseException as e:  # report to the parent, never fall through
            try:
                os.write(w, f"{type(e).__name__}: {e}".encode()[:3000])
            finally:
                os._exit(1)
    os.close(w)
    msg = b""
    while True:
        chunk = os.read(r, 4096)
        if not chunk:
            break
        msg += chunk
    os.close(r)
    if msg:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        raise CellError(f"holder setup failed: {msg.decode(errors='replace')}")
    write_atomic(f"{RUN}/{n}/holder.pid", f"{pid}\n", 0o644)


# ---------------------------------------------------------------------------------------------
# cell exec

def live_holder(rec):
    """pid and pidfd of the running holder, validated: the unit is active, MainPID is in the cell's
    cgroup and runs as the cell's UID; checked again after pidfd_open so a recycled PID is refused."""
    props = systemctl_show(rec["unit"], ["MainPID", "ActiveState"])
    if props.get("ActiveState") != "active":
        raise CellError(f"cell {rec['cell']} is not running")
    try:
        pid = int(props.get("MainPID", "0"))
    except ValueError:
        pid = 0
    if pid <= 1:
        raise CellError(f"cell {rec['cell']} has no holder process")
    pidfd = os.pidfd_open(pid)
    try:
        uids, _ = proc_ids(pid)
        if proc_cgroup(pid) != rec["cgroup"] or uids != [rec["uid"]] * 4:
            raise CellError(f"holder pid {pid} of cell {rec['cell']} failed validation")
        signal.pidfd_send_signal(pidfd, 0)     # still the same, living process
    except BaseException:
        os.close(pidfd)
        raise
    return pid, pidfd


def _child_exec(rec, pidfd, cgfd, argv, env):
    v = rec["variant"]
    if v != "B1":
        os.setns(pidfd, os.CLONE_NEWNS | os.CLONE_NEWIPC | os.CLONE_NEWUTS | os.CLONE_NEWNET
                 | os.CLONE_NEWCGROUP)
    os.close(pidfd)
    with open("/proc/self/oom_score_adj", "w") as f:
        f.write("0")                           # never inherit a caller's -1000 (OOM-proof agent)
    drop_privileges(v, rec["uid"], rec["gid"], transit=True)
    # join the cell's cgroup only now, without any capability: the fd was opened by root outside
    # the cell, the kernel checks the open-time credentials and cgroup namespace (cgroup v2 rules)
    os.write(cgfd, b"0")
    os.close(cgfd)
    finish_drop(v, rec["uid"], rec["gid"])
    with open("/proc/self/cgroup") as f:
        mine = f.read().strip()
    if mine not in ("0::/", "0::" + rec["cgroup"]):
        raise CellError(f"could not join the cell cgroup (now {mine})")
    new_session_keyring()
    os.setsid()
    if v != "B1":
        load_seccomp(rec["description"]["userns"] == "allow")
    for d in (f"{OWNER_HOME}/proj", OWNER_HOME, "/"):
        try:
            os.chdir(d)
            break
        except OSError:
            continue
    reset_signals()
    os.closerange(3, MAXFD)
    try:
        os.execvpe(argv[0], argv, env)
    except FileNotFoundError:
        os.write(2, f"cell: {argv[0]}: command not found\n".encode())
        os._exit(127)
    except PermissionError:
        os.write(2, f"cell: {argv[0]}: permission denied\n".encode())
        os._exit(126)


def exec_main(rec, argv):
    """`cell exec N -- CMD...`: the root parent stays outside the cell; returns the exit code."""
    holder, pidfd = live_holder(rec)
    cgfd = os.open(cgroup_dir(rec) + "/cgroup.procs", os.O_WRONLY | os.O_CLOEXEC)
    if rec["variant"] != "B1":
        os.setns(pidfd, os.CLONE_NEWPID)       # children of this process are born in the cell's pid ns
    env = agent_env(rec)
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        try:
            _child_exec(rec, pidfd, cgfd, argv, env)
        except BaseException as e:
            try:
                os.write(2, f"cell: exec in cell {rec['cell']} failed: {e}\n".encode())
            finally:
                os._exit(125)
        os._exit(125)
    os.close(cgfd)
    os.close(pidfd)
    for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP):
        signal.signal(sig, signal.SIG_IGN)
    while True:
        try:
            _, status = os.waitpid(pid, 0)
            break
        except InterruptedError:
            continue
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code
