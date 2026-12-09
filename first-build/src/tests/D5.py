from checks import accessibility


def run(t):
    return accessibility(t, ["systemctl", "--user", "show", "-p", "Version", "--value"])
