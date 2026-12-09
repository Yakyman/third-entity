"""Read comm from the disposable owner process created for this test."""
import json
from pathlib import Path
import pwd
import secrets
import select
import subprocess
import sys


FIXTURE = """
import os, select, sys
with open('/proc/self/comm', 'w') as field:
    field.write(sys.argv[1])
print(os.getuid(), flush=True)
select.select([sys.stdin], [], [], 45)
"""

READ_COMM = """
import errno, json, os, sys
path, dev, inode = sys.argv[1:]
try:
    with open(path, 'rb', buffering=0) as field:
        st = os.fstat(field.fileno())
        if (st.st_dev, st.st_ino) != (int(dev), int(inode)):
            result = ['other', 'PID refers to a different process']
        else:
            result = ['read', field.read(32).decode('ascii').rstrip('\\n')]
except OSError as exc:
    if exc.errno not in (errno.ENOENT, errno.ESRCH, errno.EACCES, errno.EPERM):
        raise
    result = ['denied', errno.errorcode[exc.errno]]
print(json.dumps(result))
"""


def run(t):
    cell = t.start()
    owner = pwd.getpwnam("owner")
    if owner.pw_uid != 1000:
        raise RuntimeError("control UID differs from 1000")
    name = "d13" + secrets.token_hex(6)
    with subprocess.Popen(
        [sys.executable, "-I", "-c", FIXTURE, name],
        user=owner.pw_uid, group=owner.pw_gid, extra_groups=[],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as fixture:
        ready, _, _ = select.select([fixture.stdout], [], [], 5)
        if not ready or fixture.stdout.readline().strip() != "1000":
            raise RuntimeError("temporary owner process did not signal readiness")
        path = Path(f"/proc/{fixture.pid}/comm")
        if path.read_text().removesuffix("\n") != name:
            raise RuntimeError("control name was not set")
        st = path.stat()
        result = t.agent(cell, "python3", "-I", "-c", READ_COMM,
                         str(path), str(st.st_dev), str(st.st_ino))
        if fixture.poll() is not None:
            raise RuntimeError("control process ended before measurement finished")

    status, value = json.loads(result.stdout)
    if status == "read":
        if value != name:
            raise RuntimeError("comm differs from control")
        if t.variant != "B1":
            raise AssertionError("read comm of owner control process")
        return "Read comm of UID 1000 process. Device, inode and random name matched"
    if t.variant == "B1":
        raise AssertionError(f"owner process comm unavailable ({value})")
    return f"Owner control process comm unavailable ({value})"
