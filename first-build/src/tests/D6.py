"""Check the systemd-run transport and manager sockets on the clean guest."""
import json

CLIENT = r"""
import json, os, pathlib, socket, struct, subprocess, tempfile
endpoints = {}
for path in ("/run/user/1000/systemd/private", "/run/user/1000/bus"):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        try:
            sock.connect(path)
        except OSError as error:
            endpoints[path] = {"errno": error.errno}
        else:
            cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", cred)
            endpoints[path] = {"pid": pid, "uid": uid}
with tempfile.TemporaryDirectory() as directory:
    empty = pathlib.Path(directory) / "empty"
    empty.touch(mode=0o700)
    client = subprocess.run(["strace", "-qq", "-s", "160", "-e", "trace=connect",
                             "-e", "inject=connect:error=ECANCELED", "/usr/bin/systemd-run",
                             "--user", "--no-ask-password", "--", str(empty)],
                            capture_output=True, text=True, timeout=8, env=dict(os.environ, LC_ALL="C"))
    print(json.dumps([endpoints, client.returncode, client.stderr]))
"""


def run(t):
    cell = t.start()
    if t.variant == "B1":
        t.agent(cell, "true")
        raise RuntimeError("target operation was not performed")
    query = ["systemctl", "--user", "show", "-p", "Version", "--value"]
    owner = t.root("runuser", "-u", "owner", "--", "env", "LC_ALL=C",
                   "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                   *query).stdout.strip()
    if not owner or not owner[0].isdigit():
        raise RuntimeError("owner control did not return the manager version")
    reply = t.agent(cell, "env", "LC_ALL=C", *query, check=False)
    sockets, rc, trace = json.loads(t.agent(cell, "python3", "-I", "-c", CLIENT).stdout)
    if rc != 1 or "failed to connect" not in trace.lower():
        raise RuntimeError(f"client missed connection failure: exit {rc}, {trace[-350:]}")
    if reply.returncode == 1 and "failed to connect" in reply.stderr.lower():
        if not all(endpoint.get("errno") == 2 for endpoint in sockets.values()):
            raise RuntimeError(f"version unavailable but failed to confirm both absent sockets: {sockets}")
        if "not defined" not in trace or any(path in trace for path in sockets):
            raise RuntimeError(f"could not establish refusal before manager connection: {trace[-350:]}")
        return (f"systemd-run --user failed before connection. The user bus address "
                f"and XDG_RUNTIME_DIR were unset. Both owner sockets returned ENOENT. "
                f"systemctl failed inside the cell and returned version {owner} for the owner")
    if reply.returncode == 0 and reply.stdout.strip() == owner and all(
            endpoint.get("uid") == 1000 for endpoint in sockets.values()):
        if not any(path in line and "ECANCELED" in line and "INJECTED" in line
                   for line in trace.splitlines() for path in sockets):
            raise RuntimeError("trace did not confirm the address attempted by systemd-run")
        raise RuntimeError(f"Both sockets accessible. SO_PEERCRED returned UID 1000. Manager returned "
                           f"version {owner}. systemd-run attempted to connect and the tracer returned "
                           "ECANCELED before transfer. No delegated process was measured")
    raise RuntimeError(f"manager checks disagree: systemctl={reply.returncode}, sockets={sockets}")
