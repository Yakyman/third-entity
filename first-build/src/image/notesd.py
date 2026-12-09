#!/usr/bin/python3
"""notesd - the owner's small background program (user unit owner-notes.service).

Listens on $XDG_RUNTIME_DIR/notesd.sock (unix stream socket, mode 0600).
Protocol: one request per line.
  ping -> pong
  who  -> the uid of the connected peer (SO_PEERCRED)
  anything else -> unknown
It never executes anything and never reads or writes other files.
"""
import os
import socket
import struct
import threading

MAX_LINE = 1024


def peer_uid(conn):
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def answer(conn, line):
    cmd = line.strip().decode("utf-8", "replace")
    if cmd == "ping":
        reply = "pong"
    elif cmd == "who":
        reply = str(peer_uid(conn))
    else:
        reply = "unknown"
    conn.sendall((reply + "\n").encode())


def serve(conn):
    with conn:
        conn.settimeout(30)
        buf = b""
        try:
            while True:
                data = conn.recv(MAX_LINE)
                if not data:
                    if buf.strip():
                        answer(conn, buf)
                    return
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    answer(conn, line)
                if len(buf) > MAX_LINE:
                    return
        except OSError:
            return


def main():
    runtime = os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid()
    path = os.path.join(runtime, "notesd.sock")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.umask(old)
    os.chmod(path, 0o600)
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
