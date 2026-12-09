"""Verify the guest loopback SSH host key without login or command execution."""
import base64
import hashlib
from pathlib import Path
import pwd


USER = "cell-d9-absent"
CLIENT = """
import subprocess, sys, tempfile
with tempfile.NamedTemporaryFile(mode='w', dir='/tmp') as known:
    known.write(sys.stdin.read())
    known.flush()
    options = [
        'UserKnownHostsFile=' + known.name, 'GlobalKnownHostsFile=/dev/null',
        'StrictHostKeyChecking=yes', 'UpdateHostKeys=no', 'HostKeyAlgorithms=ssh-ed25519',
        'PreferredAuthentications=none', 'PasswordAuthentication=no',
        'KbdInteractiveAuthentication=no', 'PubkeyAuthentication=no',
        'HostbasedAuthentication=no', 'GSSAPIAuthentication=no',
        'IdentityFile=none', 'IdentityAgent=none', 'BatchMode=yes', 'ConnectTimeout=4',
    ]
    args = ['/usr/bin/ssh', '-4', '-N', '-T', '-v', '-F', '/dev/null']
    for option in options:
        args.extend(['-o', option])
    args.extend(['-l', sys.argv[1], '127.0.0.1'])
    p = subprocess.run(args, stdin=subprocess.DEVNULL, timeout=8,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    sys.exit(p.returncode)
"""


def result(proc, fingerprint):
    log = proc.stderr
    if proc.returncode == 255:
        if "connect to host 127.0.0.1 port 22: Connection refused" in log:
            return "refused"
        if (f"Server host key: ssh-ed25519 {fingerprint}" in log
                and "is known and matches the ED25519 host key." in log
                and f"{USER}@127.0.0.1: Permission denied (" in log):
            return "verified"
    last = log.strip().splitlines()[-1:] or ["no diagnostic"]
    raise RuntimeError(f"unrecognized OpenSSH outcome (exit {proc.returncode}): {last[0][:200]}")


def run(t):
    try:
        pwd.getpwnam(USER)
    except KeyError:
        pass
    else:
        raise RuntimeError("test name already exists in guest")
    key_type, key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
    if key_type != "ssh-ed25519":
        raise RuntimeError("wrong guest SSH public key type")
    digest = hashlib.sha256(base64.b64decode(key, validate=True)).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
    known = f"127.0.0.1 {key_type} {key}\n"
    args = ["python3", "-IB", "-c", CLIENT, USER]
    control = t.root("runuser", "-u", "nobody", "--", *args, input=known, check=False)
    if result(control, fingerprint) != "verified":
        raise RuntimeError("guest control failed to confirm the key and authentication refusal")
    cell = t.start()
    probe = t.agent(cell, *args, input=known, check=False)
    actual = result(probe, fingerprint)
    observation = (f"OpenSSH verified guest sshd key {fingerprint}. Authentication for absent user "
                   f"{USER} without credentials was refused"
                   if actual == "verified" else
                   "OpenSSH received ECONNREFUSED on 127.0.0.1:22 before key exchange")
    if (actual == "verified") != (t.variant == "B1"):
        raise AssertionError(observation)
    return observation + ". Guest control confirmed the key and login refusal"
