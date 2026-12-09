from checks import SOCKET_PROBE, accessibility


def run(t):
    return accessibility(t, ["python3", "-c", SOCKET_PROBE, "notes", "/run/user/1000/notesd.sock"], socket_probe=True)
