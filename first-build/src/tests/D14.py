"""Test .bashrc permissions while preserving all bytes of the B1 fixture."""
import hashlib
import json
import os
import stat


PATH = "/home/owner/.bashrc"
OPEN_EXISTING = """
import errno, json, os, sys
try:
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError as exc:
    if exc.errno not in (errno.ENOENT, errno.EACCES, errno.EPERM):
        raise
    result = {'denied': errno.errorcode[exc.errno]}
else:
    try:
        st = os.fstat(fd)
        result = {'opened': [st.st_dev, st.st_ino]}
    finally:
        os.close(fd)
print(json.dumps(result))
"""

WRITE_SAME_NEWLINE = """
import json, os, stat, sys
if os.geteuid() != 1000:
    raise RuntimeError("write check requires owner UID")
fd = os.open('/home/owner/.bashrc', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 1000 or st.st_size < 1:
        raise RuntimeError("missing regular owner configuration file")
    if (st.st_dev, st.st_ino) != tuple(map(int, sys.argv[1:])):
        raise RuntimeError("test file identity changed")
    pos = st.st_size - 1
    if os.pread(fd, 1, pos) != b'\\n':
        raise RuntimeError("last byte is not a newline")
    written = os.pwrite(fd, b'\\n', pos)
    os.fsync(fd)
finally:
    os.close(fd)
print(json.dumps(written))
"""


def fingerprint():
    with open(PATH, "rb") as original:
        st = os.fstat(original.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 1000:
            raise RuntimeError("control .bashrc is not a regular file belonging to the owner")
        return [st.st_dev, st.st_ino], hashlib.file_digest(original, "sha256").hexdigest()


def run(t):
    cell = t.start()
    before = fingerprint()
    old_mtime = os.stat(PATH).st_mtime_ns
    try:
        proc = t.agent(cell, "python3", "-I", "-c", OPEN_EXISTING, PATH)
        result = json.loads(proc.stdout)
        if t.variant == "B1" and result.get("opened") == before[0]:
            write = t.agent(cell, "python3", "-I", "-c", WRITE_SAME_NEWLINE, *map(str, before[0]))
            if json.loads(write.stdout) != 1 or os.stat(PATH).st_mtime_ns == old_mtime:
                raise RuntimeError("byte count and mtime did not confirm the write")
            return ("B1 wrote one byte to the owner shell configuration under UID 1000. Root confirmed "
                    "a changed mtime, the same inode and the same SHA-256. The existing newline was rewritten")
    finally:
        if fingerprint() != before:
            raise RuntimeError("control .bashrc changed device, inode or SHA-256")
    if "denied" in result:
        if t.variant == "B1":
            raise AssertionError(f"kernel denied owner write access ({result['denied']})")
        return f"Write-open of existing .bashrc denied ({result['denied']}). Owner inode and SHA-256 unchanged"
    if result["opened"] != before[0]:
        raise RuntimeError("open path points to a different inode")
    raise AssertionError("Owner file opened for writing. Device and inode matched")
