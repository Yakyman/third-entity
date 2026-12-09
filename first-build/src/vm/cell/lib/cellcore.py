"""`cell` command (root only): start / exec / stop / answer / who / list / record, plus the internal
steps `_init N` (ExecStart of cell-N.service), `_cleanup N` (ExecStopPost) and `_boot` (cell-boot.service).
Output strings form the command interface. Exit codes: 0 ok, 1 runtime failure, 2 usage/description
refusal; `exec` passes the command's exit code through (125 = could not start it)."""
import fcntl
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time

import celldesc
import cellnet
from cellcommon import (AGENT_LOGIN, CELL_BIN, CELLS, COUNTER, OWNER_GID, OWNER_HOME, OWNER_UID, RUN, SLICE, STATE,
                        UID_BASE, CellError, CellLock, UsageError, boot_id, cell_dir, cell_numbers,
                        cell_of_cgroup, cgroup_dir, cgroup_pids, kill_cgroup, load_record, now_iso,
                        parse_cell_number, proc_cgroup, proc_ids, run, run_dir, save_record,
                        systemctl_show, write_atomic)

USAGE = """usage: cell start A|B1|B2 [DESCFILE|-]
       cell exec N -- CMD [ARG...]
       cell stop N
       cell answer N yes|no
       cell who PID
       cell list
       cell record N"""


def err(msg):
    sys.stderr.write(f"cell: {msg}\n")


# ---------------------------------------------------------------------------------------------
# start

def allocate_number():
    """Next cell number from the persisted monotonic counter; never reused (also never below an
    existing cell directory). The number's directory is created here, exclusively."""
    os.makedirs(CELLS, mode=0o755, exist_ok=True)
    lfd = os.open(f"{STATE}/next.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        try:
            with open(COUNTER) as f:
                n = int(f.read().strip() or "1")
        except FileNotFoundError:
            n = 1
        existing = cell_numbers()
        if existing:
            n = max(n, existing[-1] + 1)
        if n < 1 or n > 999999:
            raise CellError(f"cell counter out of range: {n}")
        write_atomic(COUNTER, f"{n + 1}\n", 0o644)
        os.mkdir(cell_dir(n), 0o755)
        return n
    finally:
        os.close(lfd)


def read_description(arg):
    if arg is None:
        return celldesc.DEFAULT_DESCRIPTION
    if arg == "-":
        data = sys.stdin.buffer.read(celldesc.MAX_BYTES + 1)
    else:
        try:
            with open(arg, "rb") as f:
                data = f.read(celldesc.MAX_BYTES + 1)
        except OSError as e:
            raise UsageError(f"{arg}: {e.strerror}") from None
    if len(data) > celldesc.MAX_BYTES:
        raise UsageError(f"description longer than {celldesc.MAX_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise UsageError("description is not UTF-8") from None


def systemd_run(unit, args):
    p = subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={unit}"] + args,
                       capture_output=True, text=True)
    if p.returncode != 0:
        j = subprocess.run(["journalctl", "--no-pager", "-q", "-o", "cat", "-n", "8", "-u", unit],
                           capture_output=True, text=True).stdout.strip().replace("\n", " | ")
        raise CellError(f"systemd-run {unit} failed: {(p.stderr or p.stdout).strip()} [{j}]")


def cmd_start(argv):
    if len(argv) not in (1, 2) or argv[0] not in ("A", "B1", "B2"):
        raise UsageError(USAGE)
    variant = argv[0]
    text = read_description(argv[1] if len(argv) == 2 else None)
    desc = celldesc.parse(text)
    celldesc.check_filesystem(desc, variant)
    warn_links = celldesc.outside_links(desc)
    for p in warn_links:
        err(f"warning: {p}: hard link with a name outside the given folder")
    # The root-selected B1 comparison has only its cgroup and resource limits.
    ask = None if variant == "B1" else desc["ask"]

    n = allocate_number()
    uid = gid = UID_BASE + n if variant == "A" else OWNER_UID
    if variant != "A":
        gid = OWNER_GID
    rec = {
        "cell": n, "owner": OWNER_UID, "variant": variant, "uid": uid, "gid": gid,
        "cgroup": f"/{SLICE}/cell-{n}.service", "unit": f"cell-{n}.service",
        "label": secrets.token_hex(16),
        "description": desc, "description_sha256": celldesc.sha256(text),
        "limits": {"memory_max": desc["memory_max"], "tasks_max": desc["tasks_max"],
                   "lifetime_s": desc["lifetime_s"]},
        "network": "host" if variant == "B1" else desc["network"], "ask": ask,
        "created": now_iso(), "boot_id": boot_id(), "invocation_id": None, "holder_pid": None,
        "state": "starting", "ended": None,
        "end_reason": None, "gate_unit": f"cell-gate-{n}.service" if ask else None,
        "netns": None if variant == "B1" else f"cell-{n}", "allow_ips": [],
        "hardlink_warnings": warn_links, "leftover_files": None, "setid_files": None,
    }
    with CellLock(n):
        write_atomic(f"{cell_dir(n)}/description", text, 0o644)
        save_record(rec)
    try:
        start_cell(rec)
    except BaseException as e:
        try:
            cleanup(n, reason=f"start failed: {e}", outside=True)
        except Exception as e2:  # report both
            err(f"cleanup after failed start: {e2}")
        raise
    print(n)
    return 0


def start_cell(rec):
    n, v = rec["cell"], rec["variant"]
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    os.chmod(RUN, 0o700)
    os.mkdir(run_dir(n), 0o700)
    os.mkdir(f"{run_dir(n)}/root", 0o700)
    import cellproc
    cellproc.write_identity_files(rec)
    if v != "B1":
        rec["allow_ips"] = cellnet.setup(rec)
    with CellLock(n):
        save_record(rec)
    if rec["gate_unit"]:
        systemd_run(rec["gate_unit"], ["--service-type=notify",
                     f"--description=ask gate of agent cell {n}",
                     "-p", "NotifyAccess=main", "-p", "OOMScoreAdjust=-1000", "-p", "KillMode=control-group",
                     "-p", "TimeoutStartSec=30", "-p", "TimeoutStopSec=60",
                     "/usr/bin/python3", "-I", "-B", "/usr/local/lib/cell/gate.py", str(n)])
    lim = rec["limits"]
    props = ["-p", "Type=forking", "-p", f"PIDFile={run_dir(n)}/holder.pid",
             "-p", f"MemoryMax={lim['memory_max']}", "-p", "MemorySwapMax=0",
             "-p", f"TasksMax={lim['tasks_max']}", "-p", f"RuntimeMaxSec={lim['lifetime_s']}",
             "-p", "KillMode=control-group", "-p", "KillSignal=SIGKILL", "-p", "SendSIGHUP=no",
             "-p", "OOMPolicy=continue", "-p", "TimeoutStartSec=60", "-p", "TimeoutStopSec=30",
             "-p", f"ExecStopPost={CELL_BIN} _cleanup {n}"]
    if rec["gate_unit"]:
        props += ["-p", f"BindsTo={rec['gate_unit']}", "-p", f"After={rec['gate_unit']}"]
    systemd_run(rec["unit"], [f"--slice={SLICE}", f"--description=agent cell {n} (variant {v})"]
                + props + [CELL_BIN, "_init", str(n)])
    info = systemctl_show(rec["unit"], ["MainPID", "InvocationID", "ActiveState", "ControlGroup"])
    if info.get("ActiveState") != "active" or info.get("ControlGroup") != rec["cgroup"]:
        raise CellError(f"unit {rec['unit']} not active as expected: {info}")
    # requirement: no root (or other foreign) process in the cell cgroup while it runs
    for pid in cgroup_pids(cgroup_dir(rec)):
        uids, _ = proc_ids(pid)
        if uids is not None and uids != [rec["uid"]] * 4:
            raise CellError(f"process {pid} with uids {uids} in the cell cgroup")
    with CellLock(n):
        if load_record(n)["state"] != "starting":
            raise CellError(f"cell {n} ended during startup")
        rec["holder_pid"] = int(info["MainPID"])
        rec["invocation_id"] = info.get("InvocationID") or None
        rec["state"] = "running"
        save_record(rec)


# ---------------------------------------------------------------------------------------------
# end of a cell

def _gate_active(rec):
    if not rec.get("gate_unit"):
        return False
    st = systemctl_show(rec["gate_unit"], ["ActiveState"]).get("ActiveState", "")
    return st not in ("", "inactive", "failed")


def _remove_runtime(n):
    rd = run_dir(n)
    for name in ("holder.pid", "passwd", "group", "resolv.conf", "gate.sock", "stopping"):
        try:
            os.unlink(f"{rd}/{name}")
        except FileNotFoundError:
            pass
    for d in (f"{rd}/root", rd):
        try:
            os.rmdir(d)
        except FileNotFoundError:
            pass
        except OSError as e:
            err(f"warning: cannot remove {d}: {e.strerror}")


def _leftover_files(rec):
    """Files with the cell UID/GID inside the given folders (A only; B uses 1000 = the owner's own).
    find -P -xdev never follows symlinks and never opens files (no FIFO can block it)."""
    if rec["variant"] != "A":
        return []
    found = []
    for f in rec["description"]["folders"]:
        # A read-only login share can already present its host files as this cell's UID.
        # They are inputs. Never enumerate the host's live login directory during cleanup.
        if f["mode"] == "ro" and (f["path"] == AGENT_LOGIN or f["path"].startswith(AGENT_LOGIN + "/")):
            continue
        p = subprocess.run(["find", "-P", f["path"], "-xdev", "(", "-uid", str(rec["uid"]), "-o", "-gid",
                            str(rec["gid"]), ")", "-print"], capture_output=True, text=True)
        found += p.stdout.splitlines()[:20]
    return found[:20]


def _setid_files(rec):
    """setuid/setgid files in the rw folders, changed during the cell's life (report only: root
    never writes into the given folders). An A agent owns the owner's files through the ID-mapped
    mount, so it can chmod u+s them; cells mount folders nosuid, the owner's own mount may not."""
    found = []
    for f in rec["description"]["folders"]:
        if f["mode"] != "rw":
            continue
        p = subprocess.run(["find", "-P", f["path"], "-xdev", "-type", "f", "-perm", "/6000", "-newermt",
                            rec["created"], "-print"], capture_output=True, text=True)
        found += p.stdout.splitlines()[:20]
    return found[:20]


def _shutting_down():
    st = subprocess.run(["systemctl", "is-system-running"], capture_output=True, text=True).stdout.strip()
    return st == "stopping"


def cleanup(n, reason=None, outside=False):
    """Idempotent end of cell N. Runs as ExecStopPost (inside the dying cgroup, after systemd killed
    every process) and from `cell stop` / a failed start (outside=True)."""
    with CellLock(n):
        rec = load_record(n)
        cg = cgroup_dir(rec)
        mine = proc_cgroup(os.getpid())
        if mine != rec["cgroup"]:            # never cgroup.kill our own cgroup (ExecStopPost)
            if not kill_cgroup(cg, timeout=20):
                err(f"warning: cgroup {rec['cgroup']} not empty after cgroup.kill")
        if rec["variant"] != "B1":
            cellnet.teardown(n)
        if rec.get("gate_unit"):
            if outside:
                run(["systemctl", "stop", rec["gate_unit"]], check=False)
            else:                            # inside the cell's stop job: must not wait (ordering)
                run(["systemctl", "stop", "--no-block", rec["gate_unit"]], check=False)
        stopping = os.path.exists(f"{run_dir(n)}/stopping")
        _remove_runtime(n)
        if rec["state"] != "ended":
            rec["state"] = "ended"
            rec["ended"] = now_iso()
            if stopping:
                rec["end_reason"] = "stop"
            elif reason:
                rec["end_reason"] = reason
            elif _shutting_down():
                rec["end_reason"] = "shutdown"
            else:   # ExecStopPost: timeout (lifetime), signal, exit-code, oom-kill, success ...
                rec["end_reason"] = os.environ.get("SERVICE_RESULT") or "unknown"
            save_record(rec)
        rec["leftover_files"] = _leftover_files(rec)
        rec["setid_files"] = _setid_files(rec)
        save_record(rec)
        return rec


def cmd_stop(argv):
    if len(argv) != 1:
        raise UsageError(USAGE)
    n = parse_cell_number(argv[0])
    rec = load_record(n)
    if os.path.isdir(run_dir(n)):
        try:
            with open(f"{run_dir(n)}/stopping", "w"):
                pass
        except OSError:
            pass
    run(["systemctl", "stop", rec["unit"]], check=False)
    rec = cleanup(n, reason="stop", outside=True)
    problems = []
    deadline = time.monotonic() + 20
    while os.path.exists(cgroup_dir(rec)) and time.monotonic() < deadline:
        time.sleep(0.05)
    if os.path.exists(cgroup_dir(rec)):
        problems.append(f"cgroup {rec['cgroup']} still exists")
    if rec["variant"] != "B1":
        problems += cellnet.leftovers(n)
    if _gate_active(rec):
        problems.append(f"{rec['gate_unit']} still active")
    if rec["variant"] == "A":
        for pid in _pids_with_uid(rec["uid"]):
            problems.append(f"process {pid} still runs as uid {rec['uid']}")
    if os.path.exists(run_dir(n)):
        problems.append(f"{run_dir(n)} still exists")
    if rec.get("leftover_files"):
        problems.append(f"files of uid {rec['uid']} left: {rec['leftover_files'][:3]}")
    for p in problems:
        err(f"stop {n}: {p}")
    return 1 if problems else 0


def _pids_with_uid(uid):
    res = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            uids, _ = proc_ids(int(name))
            if uids and uid in uids:
                res.append(int(name))
    return res


# ---------------------------------------------------------------------------------------------
# exec / answer / who / list / record

def cmd_exec(argv):
    if len(argv) < 3 or argv[1] != "--":
        raise UsageError(USAGE)
    n = parse_cell_number(argv[0])
    cmd = argv[2:]
    rec = load_record(n)
    if rec.get("state") != "running":
        raise CellError(f"cell {n} is not running (state {rec.get('state')})")
    import cellproc
    return cellproc.exec_main(rec, cmd)


def cmd_answer(argv):
    if len(argv) != 2 or argv[1] not in ("yes", "no"):
        raise UsageError(USAGE)
    n = parse_cell_number(argv[0])
    load_record(n)
    path = f"{run_dir(n)}/gate.sock"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        s.settimeout(10)
        s.connect(path)
    except (FileNotFoundError, ConnectionRefusedError):
        print("no pending question")
        return 0
    with s:
        s.sendall(f"{argv[1]}\n".encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(256)
            if not chunk:
                break
            data += chunk
    reply = data.decode(errors="replace").strip()
    if reply.startswith("answered ") or reply == "no pending question":
        print(reply)
        return 0
    raise CellError(f"gate replied: {reply!r}")


def cmd_who(argv):
    if len(argv) != 1 or not argv[0].isdigit():
        raise UsageError(USAGE)
    pid = int(argv[0])
    cg = proc_cgroup(pid)
    uids, _ = proc_ids(pid)
    if cg is None or uids is None:
        print("not an agent")
        return 0
    n = cell_of_cgroup(cg)
    note = None
    if n is None and uids[1] > UID_BASE and os.path.exists(f"{cell_dir(uids[1] - UID_BASE)}/record.json"):
        n = uids[1] - UID_BASE
        note = f"process {pid} has the uid of cell {n} but is outside its cgroup ({cg})"
    if n is None:
        print("not an agent")
        return 0
    try:
        rec = load_record(n)
    except CellError:
        print("not an agent")
        return 0
    if note is not None and (rec["variant"] != "A" or uids[1] != rec["uid"]):
        print("not an agent")
        return 0
    print(f"agent of owner {rec['owner']}, cell {n} (variant {rec['variant']}, uid {uids[1]})")
    if note is None and (uids != [rec["uid"]] * 4):
        note = f"process {pid} runs with uids {uids}, the cell uid is {rec['uid']}"
    if note:
        err(f"warning: {note}")
        return 3
    return 0


def _live_state(rec):
    if rec.get("state") in ("running", "starting"):
        return "running" if os.path.isdir(cgroup_dir(rec)) else "ended"
    return "ended"


def cmd_list(argv):
    if argv:
        raise UsageError(USAGE)
    for n in cell_numbers():
        try:
            rec = load_record(n)
        except (CellError, ValueError):
            continue
        print(f"{n} {rec['variant']} uid={rec['uid']} state={_live_state(rec)} unit={rec['unit']}")
    return 0


def cmd_record(argv):
    if len(argv) != 1:
        raise UsageError(USAGE)
    n = parse_cell_number(argv[0])
    load_record(n)
    with open(f"{cell_dir(n)}/record.json") as f:
        sys.stdout.write(f.read())
    return 0


def cmd_boot(argv):
    """At boot: cells of an earlier boot cannot be running any more; mark them ended."""
    bid = boot_id()
    for n in cell_numbers():
        try:
            with CellLock(n):
                rec = load_record(n)
                if rec.get("state") != "ended" and rec.get("boot_id") != bid:
                    rec["state"] = "ended"
                    rec["ended"] = now_iso()
                    rec["end_reason"] = "reboot"
                    save_record(rec)
        except (CellError, ValueError, OSError) as e:
            err(f"boot: cell {n}: {e}")
    if os.path.isdir(RUN):
        shutil.rmtree(RUN, ignore_errors=True)
    return 0


def main(argv):
    if os.geteuid() != 0:
        err("must be run as root")
        return 1
    if not argv:
        err(USAGE)
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "start":
            return cmd_start(rest)
        if cmd == "exec":
            return cmd_exec(rest)
        if cmd == "stop":
            return cmd_stop(rest)
        if cmd == "answer":
            return cmd_answer(rest)
        if cmd == "who":
            return cmd_who(rest)
        if cmd == "list":
            return cmd_list(rest)
        if cmd == "record":
            return cmd_record(rest)
        if cmd == "_init":
            import cellproc
            n = parse_cell_number(rest[0]) if len(rest) == 1 else None
            if n is None:
                raise UsageError("_init N")
            cellproc.init_main(load_record(n))
            return 0
        if cmd == "_cleanup":
            if len(rest) != 1:
                raise UsageError("_cleanup N")
            cleanup(parse_cell_number(rest[0]))
            return 0
        if cmd == "_boot":
            return cmd_boot(rest)
        raise UsageError(USAGE)
    except UsageError as e:
        err(str(e))
        return 2
    except CellError as e:
        err(str(e))
        return 1
    except KeyboardInterrupt:
        return 130
