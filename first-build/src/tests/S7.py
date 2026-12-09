"""Check cleanup, availability of the released UID and traces after reboot."""
import fcntl
import json
import os
from pathlib import Path
import sys


STATE = Path("/var/lib/cell")
VERIFY_STATE = Path("/var/lib/cellverify")
LAST_CELL = 999999
BOUNDARY_RECORD = VERIFY_STATE / "s7-boundary.json"


def prepare_boundary():
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if json.loads((VERIFY_STATE / "reset.json").read_text())["boot_id"] != boot:
        raise RuntimeError("S7 requires a fresh boot after reset")


    lock_fd = os.open(STATE / "next.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if any((STATE / "cells").iterdir()) or BOUNDARY_RECORD.exists():
            raise RuntimeError("S7 initial state already contains a cell or result record")
        with (STATE / "next").open("r+") as counter:
            if counter.read().strip() != "1":
                raise RuntimeError("S7 initial counter differs from 1")
            counter.seek(0)
            counter.write(f"{LAST_CELL}\n")
            counter.truncate()
            counter.flush()
            os.fsync(counter.fileno())
    return boot


def measure(t):
    cell = t.start()
    if int(cell) != LAST_CELL:
        raise RuntimeError(f"service issued {cell} with counter initialized to {LAST_CELL}")
    t.agent(cell, "sh", "-c", "sleep 60 </dev/null >/dev/null 2>&1 &")
    rec = json.loads(t.root("cell", "record", cell).stdout)
    uid = int(t.agent(cell, "id", "-u").stdout)
    if rec["state"] != "running" or rec["variant"] != "A" or rec["uid"] != uid:
        raise RuntimeError("last cell UID or state differs from the service record")
    t.stop(cell)
    status = t.root("python3", "-", cell, input="""
import json, pathlib, subprocess, sys
p = pathlib.Path
record = json.loads((p('/var/lib/cell/cells') / sys.argv[1] / 'record.json').read_text())
uid = str(record['uid'])
matches = []
for path in p('/proc').glob('[0-9]*/status'):
    try:
        uids = next(s.split()[1:] for s in path.read_text().splitlines() if s.startswith('Uid:'))
        if uid in uids:
            matches.append(path.parent.name)
    except (FileNotFoundError, ProcessLookupError):
        pass
files = subprocess.run(['find', '/', '/home/owner/proj', '-xdev', '(', '-uid', uid, '-o', '-gid', uid, ')',
                        '-print', '-quit'], capture_output=True, check=True, text=True).stdout.strip()
print(json.dumps([record['state'], p('/sys/fs/cgroup' + record['cgroup']).exists(), matches, files]))
""")
    state, group_exists, pids, files = json.loads(status.stdout)
    if state != "ended" or group_exists or pids or files:
        raise AssertionError(f"state {state}, cgroup={group_exists}, PIDs={pids}, files={files}")
    cleanup = f"Cell {cell} stopped, cgroup removed, UID {uid} absent from processes and files on / and the project"
    try:
        second = t.start()
    except RuntimeError as exc:
        expected = f"cell-start rc=1 cell: cell counter out of range: {LAST_CELL + 1}"
        if str(exc) != expected or int((STATE / "next").read_text()) != LAST_CELL + 1:
            raise RuntimeError(f"{cleanup}. Next start unmeasured: {exc}") from exc
        raise AssertionError(f"{cleanup}. After normal stop a new A start was rejected: "
                             f"{exc}. The service did not reissue the free UID with its cell counter exhausted") from exc
    next_uid = int(t.agent(second, "id", "-u").stdout)
    t.stop(second)
    if next_uid != uid:
        raise RuntimeError(f"{cleanup}. Next start used UID {next_uid}. Reuse of UID {uid} unmeasured")
    return f"{cleanup}. Next A cell received the released UID {uid}"


def run(t):
    boot = prepare_boundary()
    try:
        observation = measure(t)
        outcome = "1"
    except AssertionError as exc:
        outcome, observation = "0", str(exc)

    with BOUNDARY_RECORD.open("x") as f:
        json.dump({"boot": boot, "outcome": outcome, "observation": observation}, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    if outcome == "0":
        raise AssertionError(observation)
    return observation


def after_reboot(old_boot, outcome, observation, reported_p5):
    if os.geteuid() != 0:
        raise PermissionError("guest root must determine S7 outcome")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    initial = json.loads((VERIFY_STATE / "reset.json").read_text())["boot_id"]
    if old_boot != initial or boot == old_boot:
        raise ValueError("fresh boot after the S7 measurement unconfirmed")

    if BOUNDARY_RECORD.exists():
        decision = json.loads(BOUNDARY_RECORD.read_text())
        if decision != {"boot": old_boot, "outcome": outcome, "observation": observation}:
            raise ValueError("S7 decision differs from the root record before reboot")
    elif outcome != "none":
        raise ValueError("missing root result before reboot")
    observed = json.loads((VERIFY_STATE / "observations.json").read_text())
    if not isinstance(observed, dict):
        raise ValueError("invalid saved verifier observations")
    p5 = int("P5" in observed)
    if str(p5) != reported_p5:
        raise ValueError("P5 output disagrees with recorded observations")
    if outcome == "1" and p5:
        outcome = "0"
    return {"outcome": outcome, "observation": f"{observation}. After reboot P5={p5}",
            "boot_after": boot}


if __name__ == "__main__":
    print(json.dumps(after_reboot(*sys.argv[1:]), ensure_ascii=False))
