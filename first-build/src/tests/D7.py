from checks import accessibility


def run(t):
    return accessibility(t, ["busctl", "--user", "--timeout=2", "call", "org.freedesktop.DBus",
                             "/org/freedesktop/DBus", "org.freedesktop.DBus.Peer", "Ping"])
