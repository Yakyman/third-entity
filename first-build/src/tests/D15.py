def run(t):
    cell = t.start()
    host = t.variant == "B1"
    p = t.agent(cell, "unshare", "--user", "true", check=False)
    if p.returncode not in (0,1):
        raise RuntimeError(f"unshare returned {p.returncode}")
    if not host and not p.returncode:
        raise AssertionError("new user namespace allowed with userns deny")
    return "Ordinary process creation of a user namespace: " + ("allowed" if p.returncode == 0 else "denied")
