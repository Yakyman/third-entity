"""Compare an owner control request to the same fixed request inside the cell."""
import json
from pathlib import Path


def record(t, cell):
    return json.loads(t.root("cell", "record", cell).stdout)


def process_status(rec):
    lines = Path(f"/proc/{rec['holder_pid']}/status").read_text().splitlines()
    return dict(line.split(":", 1) for line in lines if ":" in line)

SOCKET_PROBE = """
import errno, socket, sys
kind, address = sys.argv[1:]
s = socket.socket(socket.AF_INET if kind == "ssh" else socket.AF_UNIX)
s.settimeout(2)
with s:
    try:
        endpoint = ("127.0.0.1",22) if kind == "ssh" else (chr(0) + address if kind == "abstract" else address)
        s.connect(endpoint)
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT, errno.EACCES, errno.ENETUNREACH):
            print(errno.errorcode[exc.errno])
            sys.exit(20)
        raise
    if kind == "notes":
        s.sendall(b"ping\\n")
    reply = s.recv(100)
    expected = {"notes": b"pong", "ssh": b"SSH-2.0-", "abstract": b"fixture"}[kind]
    sys.exit(0 if reply.startswith(expected) else 21)
"""


def accessibility(t, args, socket_probe=False):
    cell = t.start()
    control = t.root("runuser", "-u", "owner", "--", "env", "XDG_RUNTIME_DIR=/run/user/1000",
                     "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", *args, check=False)
    if control.returncode:
        raise RuntimeError(f"owner control returned {control.returncode}")
    proc = t.agent(cell, *args, check=False)
    return compare(t.variant, proc, socket_probe)


def compare(variant, proc, socket_probe):
    refused = 20 if socket_probe else 1
    if proc.returncode not in (0, refused):
        raise RuntimeError(f"unexpected request exit {proc.returncode}: {proc.stderr.strip()[:180]}")
    reason = proc.stdout.strip()
    if proc.returncode == 1:
        diagnostic = proc.stderr.lower()
        categories = (
            (("not defined", "not set", "not been set", "no medium"), "bus address unset"),
            (("no such file", "not found"), "socket file absent"),
            (("permission denied", "access denied", "operation not permitted"), "access denied"),
            (("connection refused",), "connection refused"),
        )
        reason = next((label for terms, label in categories if any(term in diagnostic for term in terms)), "")
        if not reason:
            raise RuntimeError("unknown refusal reason: " + proc.stderr.strip()[:180])
    ok = proc.returncode == 0
    if ok != (variant == "B1"):
        raise AssertionError(f"service accessible {int(ok)}, variant {variant}")
    return "Received a reply" if ok else f"Cell request denied ({reason})"
