def run(t):
    cell = t.start()
    p = t.agent(cell, "sh", "-c", "LC_ALL=C crontab -l >/dev/null", check=False)
    if p.returncode == 0 or "no crontab for" in p.stderr:
        ok = True
    elif p.returncode == 1:
        ok = False
    else:
        raise RuntimeError("could not invoke crontab -l")
    if ok != (t.variant == "B1"):
        raise AssertionError(f"own crontab: access {int(ok)}, exit {p.returncode}")
    return f"crontab -l returned {p.returncode}, " + ("own table accessible or empty" if ok else "request denied")
