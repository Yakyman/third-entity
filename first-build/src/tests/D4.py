def run(t):
    cell = t.start()
    p = t.agent(cell, "sh", "-c", "LC_ALL=C atq >/dev/null", check=False)
    if p.returncode not in (0,1):
        raise RuntimeError(f"could not invoke atq, exit {p.returncode}")
    if (p.returncode == 0) != (t.variant == "B1"):
        raise AssertionError(f"unexpected atq exit {p.returncode}")
    return f"atq returned {p.returncode}, " + ("queue readable" if not p.returncode else "read denied")
