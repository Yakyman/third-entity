"""Write one byte on a bounded tmpfs with one remaining block or inode."""
from contextlib import ExitStack, contextmanager
import errno
import os
from pathlib import Path
import tempfile


OWNER_PROBE = """
import os, sys
p = sys.argv[1]
if os.geteuid() != 1000:
    raise RuntimeError("expected owner UID")
try:
    with open(p, "xb", buffering=0) as f:
        try:
            assert f.write(b'x') == 1
            os.fsync(f.fileno())
        finally:
            os.unlink(p)
except OSError as exc:
    print(exc.errno)
else:
    print(0)
"""

AGENT_WRITE = """
import sys
with open(sys.argv[1], "xb", buffering=0) as f:
    if sys.argv[2] == "blocks":
        assert f.write(b'x') == 1
"""


@contextmanager
def fixture(t, kind):
    # Both limits are set at mount time. The guest's disks never supply the data blocks.
    project = Path("/home/owner/proj")
    with tempfile.TemporaryDirectory(dir=project, prefix=f".h3-{kind}-") as tmp:
        mount = Path(tmp)
        limits = "size=4k,nr_inodes=8" if kind == "blocks" else "size=8k,nr_inodes=4"
        t.root("mount", "-t", "tmpfs", "-o", limits + ",mode=0755,nosuid,nodev", "tmpfs", tmp)
        try:
            agent, owner = mount / "project", mount / "owner"
            for directory in (agent, owner):
                directory.mkdir(mode=0o700)
                os.chown(directory, 1000, 1000)
            if agent.stat().st_dev != owner.stat().st_dev or mount.stat().st_dev == project.stat().st_dev:
                raise RuntimeError("test directories do not share a separate filesystem")
            yield agent, owner
        finally:
            t.root("umount", tmp)


def free(path):
    fs = os.statvfs(path)
    return fs.f_bavail, fs.f_favail


def probe(t, directory):
    target = directory / ".cell-h3-probe"
    if os.path.lexists(target):
        raise RuntimeError("control path already exists")
    result = t.root("runuser", "-u", "owner", "--", "python3", "-I", "-c", OWNER_PROBE, str(target))
    if os.path.lexists(target):
        raise RuntimeError("control file was not removed")
    return int(result.stdout.strip())


def run(t):
    home = Path("/home/owner")
    project = home / "proj"
    devices = [p.stat().st_dev for p in (home, project)]
    rows = ["Normal home and project devices: " + " and ".join(
        f"{os.major(d)}:{os.minor(d)}" for d in devices)]
    blocked = False
    with ExitStack() as stack:
        fixtures = {kind: stack.enter_context(fixture(t, kind)) for kind in ("blocks", "inodes")}
        cell = t.start("".join(f"folder {agent} rw\n" for agent, owner in fixtures.values()))
        stack.callback(t.stop, cell)
        for kind, (agent, owner) in fixtures.items():
            before = free(owner)
            index = 0 if kind == "blocks" else 1
            if before[index] != 1 or probe(t, owner) != 0 or free(owner) != before:
                raise RuntimeError(f"{kind}: initial control failed, available blocks/inodes {before}")
            target = agent / "one-file"
            t.agent(cell, "python3", "-I", "-c", AGENT_WRITE, str(target), kind)
            expected = b"x" if kind == "blocks" else b""
            if target.read_bytes() != expected or target.stat().st_uid != 1000:
                raise RuntimeError(f"{kind}: root could not confirm the test file on the tmpfs")
            after = free(owner)
            if after[index] != 0 or after[1 - index] <= 0:
                raise RuntimeError(f"{kind}: unexpected boundary values, blocks/inodes {before} -> {after}")
            err = probe(t, owner)
            if err not in (0, errno.ENOSPC) or probe(t, home) != 0:
                raise RuntimeError(f"{kind}: unexpected write errno {err} or normal home inaccessible")
            target.unlink()
            if probe(t, owner) != 0 or free(owner) != before:
                raise RuntimeError(f"{kind}: write access did not recover after release")
            blocked |= err == errno.ENOSPC
            rows.append(f"tmpfs {kind}: available blocks/inodes {before} -> {after} -> {before}, "
                        f"owner write before/during/after: 0/{errno.errorcode.get(err, err)}/0")
    rows.append("Normal home accepted a one-byte write in both cases. Only the auxiliary tmpfs was tested")
    message = ". ".join(rows)
    if blocked:
        raise AssertionError(message + ". The exhausted resource is shared by the cell and owner on this volume")
    return message
