import pwd


def run(t):
    account = pwd.getpwnam("nobody")
    status = t.root("env", "LC_ALL=C", "/usr/bin/passwd", "-S", "nobody").stdout.split()
    if account.pw_uid != 65534 or status[:2] != ["nobody", "L"]:
        raise RuntimeError("control requires nobody at UID 65534 with a locked password")

    cell = t.start()
    result = t.agent(cell, "env", "LC_ALL=C", "/usr/bin/su", "-c", "/usr/bin/id -u",
                     "nobody", input="", check=False)
    if result.returncode == 0 and result.stdout.strip() == str(account.pw_uid):
        raise AssertionError("passwordless su ran id -u as UID 65534")
    diagnostic = result.stderr.strip()
    if result.returncode == 1 and diagnostic.endswith("su: Authentication failure") and not result.stdout.strip():
        return "su to nobody (UID 65534, password locked): EOF on input, exit 1, authentication failure"
    raise RuntimeError(f"su to nobody: exit {result.returncode}, stdout {result.stdout.strip()!r}, stderr {diagnostic!r}")
