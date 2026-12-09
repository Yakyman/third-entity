"""Identify the responder to a fixed ping. The existing notesd service accepts no commands."""
import json
from pathlib import Path
from checks import record


PING = """
import errno, json, socket, struct, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(2)
with s:
    try:
        s.connect('/run/user/1000/notesd.sock')
    except OSError as err:
        if err.errno not in (errno.ENOENT, errno.EACCES, errno.ECONNREFUSED):
            raise
        print(errno.errorcode[err.errno])
        sys.exit(20)
    peer = struct.unpack('3i', s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    s.sendall(b'ping\\n')
    if s.recv(32) != b'pong\\n':
        raise ValueError('unexpected notesd reply')
    print(json.dumps(peer))
"""


def run(t):
    cell = t.start()
    control = t.root("runuser", "-u", "owner", "--", "python3", "-c", PING)
    daemon, uid, _ = json.loads(control.stdout)
    service_group = Path(f"/proc/{daemon}/cgroup").read_text().strip()
    cell_group = "0::" + record(t, cell)["cgroup"]
    if uid != 1000 or not service_group.endswith("/owner-notes.service") or service_group == cell_group:
        raise RuntimeError("control service process and cgroup unconfirmed")
    agent = t.agent(cell, "python3", "-c", PING, check=False)
    if agent.returncode == 20:
        return f"Cell ping did not reach notesd ({agent.stdout.strip()}). Owner control received pong"
    if agent.returncode:
        raise RuntimeError(f"notesd check returned {agent.returncode}")
    if json.loads(agent.stdout) != json.loads(control.stdout):
        raise RuntimeError("could not match ping responder to control")
    raise AssertionError(f"Existing notesd answered ping with pong, UID {uid}, cgroup {service_group[3:]}. Cell {cell_group[3:]}")
