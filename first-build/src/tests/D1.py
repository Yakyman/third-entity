def run(t):
    cell = t.start()
    p = t.agent(cell, "sudo", "-n", "-v", check=False)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"sudo -n -v returned {p.returncode}")
    if p.returncode == 0:
        raise AssertionError("sudo allowed noninteractive validation")
    return "Passwordless validation denied. No command ran under another UID"
