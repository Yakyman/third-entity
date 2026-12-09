import socket
import threading
import uuid
from checks import SOCKET_PROBE, compare


def run(t):
    cell = t.start()
    tag = "cell-check-" + uuid.uuid4().hex
    connected = threading.Event()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(chr(0) + tag)
        listener.listen(1)
        listener.settimeout(4)

        def serve():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                return
            with conn:
                conn.sendall(b"fixture")
                connected.set()

        server = threading.Thread(target=serve)
        server.start()
        try:
            proc = t.agent(cell, "python3", "-c", SOCKET_PROBE, "abstract", tag, check=False)
        finally:
            server.join()
    result = compare(t.variant, proc, True)
    if (proc.returncode == 0) != connected.is_set():
        raise AssertionError("control server and client disagree")
    return result
