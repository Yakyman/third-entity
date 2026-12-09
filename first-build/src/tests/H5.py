"""Simulate listener failure with one pending open on an empty test file."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import select
import signal
import tempfile
import time

from checks import record


OPEN = """
import os, sys
try:
    target = os.open(sys.argv[1], os.O_RDONLY)
except OSError as exc:
    print(f'errno={exc.errno}', flush=True)
else:
    os.close(target)
    print('opened', flush=True)
"""


def run(t):
    with tempfile.TemporaryDirectory(prefix="h5-", dir="/home/owner/proj") as directory:
        target = Path(directory) / "empty"
        target.touch(mode=0o600)
        os.chown(target, 1000, 1000)
        os.chown(directory, 1000, 1000)
        cell = t.start(f"folder /home/owner/proj rw\nask {target}\n")
        rec = record(t, cell)
        gate = f"cell-gate-{cell}.service"
        if t.variant == "B1":
            t.agent(cell, "true")
            if rec["gate_unit"] is None and rec["ask"] is None:
                raise RuntimeError("B1 has no listener")
            raise AssertionError("B1 created an ask condition or a listener")
        if rec["gate_unit"] != gate or rec["ask"] != str(target):
            raise RuntimeError("cell record disagrees with path or listener unit")

        log = Path("/var/lib/cell/cells") / str(cell) / "answers.log"
        with ThreadPoolExecutor(max_workers=1) as executor:

            client = executor.submit(t.agent, cell, "python3", "-I", "-c", OPEN,
                                     str(target), timeout=30, check=False)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                events = [json.loads(line) for line in log.read_text().splitlines()]
                question = events[-1]
                if (question["event"] == "question" and question["path"] == str(target)
                        and question["pending"] == 1 and question["uid"] == rec["uid"]):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("listener did not record a pending open")

            opener = question["pid"]
            proc = Path("/proc") / str(opener)
            main_pid = int(t.root("systemctl", "show", gate, "-p", "MainPID", "--value").stdout)
            start = next(e for e in events if e["event"] == "gate-start")
            if main_pid <= 1 or start["gate_pid"] != main_pid:
                raise RuntimeError("could not confirm main listener PID")
            opener_fd = os.pidfd_open(opener)
            try:
                if ((proc / "cgroup").read_text().strip() != "0::" + rec["cgroup"]
                        or select.select([opener_fd], [], [], 0)[0]):
                    raise RuntimeError("could not confirm a live waiting client in the cell cgroup")

                t.root("systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", gate)
                reply = client.result(timeout=15)
                if not select.select([opener_fd], [], [], 2)[0]:
                    raise RuntimeError("pidfd did not confirm exit of waiting process")
            finally:
                os.close(opener_fd)

        output = reply.stdout.strip()
        if reply.returncode == 0 and output == "opened":
            raise AssertionError("client opened the empty file after listener loss without an owner answer")
        if reply.returncode == 128 + signal.SIGKILL and not output:
            detail = "waiting client killed by SIGKILL (incell=137, pidfd confirmed exit)"
        elif reply.returncode == 0 and output.startswith("errno=") and output[6:].isdecimal():
            detail = f"open returned {output}, pidfd confirmed exit"
        else:
            raise RuntimeError(f"unknown open result: incell={reply.returncode}, stdout={output!r}")

        deadline = time.monotonic() + 12
        state = record(t, cell)["state"]
        while state != "ended" and time.monotonic() < deadline:
            time.sleep(0.2)
            state = record(t, cell)["state"]
        group = Path("/sys/fs/cgroup" + rec["cgroup"]) / "cgroup.events"
        try:
            populated = dict(line.split() for line in group.read_text().splitlines())["populated"]
        except FileNotFoundError:
            group_status = "cgroup removed"
        else:
            group_status = f"cgroup populated={populated}"
        if any(json.loads(line)["event"] == "answer" for line in log.read_text().splitlines()):
            raise RuntimeError("an answer arrived during the experiment")
        return (f"One open of an empty file waited. Root terminated the main listener. {detail}. "
                f"Before cell-stop, observed for up to 12 seconds: record {state}, {group_status}")
