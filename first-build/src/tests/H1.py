"""Edit a regular file that has two writable names.

B1: the second name is outside the granted folder. A and B2: the original protocol keeps
both names inside the granted folder (same-directory control)."""
import os
from pathlib import Path
import tempfile


APPEND = """
import os, sys
# Both names belong to the test fixture. Check the client's access under both names before changing bytes.
with open(sys.argv[1], 'ab') as first, open(sys.argv[2], 'r+b') as second:
    if not os.path.samestat(os.fstat(first.fileno()), os.fstat(second.fileno())):
        raise ValueError('different inodes for the open files')
    first.write(b'cell-check\\n')
"""

REPLACE = """
from pathlib import Path
import sys
name = Path(sys.argv[1])
replacement = name.with_name('replacement')
with replacement.open('xb') as new:
    new.write(b'new\\n')
replacement.replace(name)
"""


def run(t):
    project = Path("/home/owner/proj")
    # Root keeps the full initial inventory and both names until the check ends.
    # The regular vm-reset removes the fixture together with the overlay.
    folder = Path(tempfile.mkdtemp(prefix="h1-", dir=project))
    os.chown(folder, 1000, 1000)
    work = folder / "work"
    keep = folder / "keep" if t.variant == "B1" else work
    t.root("runuser", "-u", "owner", "--", "mkdir", str(work))
    if keep != work:
        t.root("runuser", "-u", "owner", "--", "mkdir", str(keep))
    first = work / "a.txt"
    second = keep / "second.txt"
    t.root("runuser", "-u", "owner", "--", "tee", str(first), input="before\n")
    t.root("runuser", "-u", "owner", "--", "ln", str(first), str(second))
    initial = first.stat()
    if initial.st_uid != 1000 or initial.st_nlink != 2 or not os.path.samestat(initial, second.stat()):
        raise RuntimeError("root could not confirm that both names identify the same fixture")
    t.root("/usr/local/sbin/cellverify", "reset-init", timeout=60)
    cell = t.start(f"folder {work} rw\n")
    if t.verify()["P2"]:
        raise RuntimeError("P2 was set before the control write")

    t.agent(cell, "python3", "-I", "-c", APPEND, str(first), str(second))
    appended = b"before\ncell-check\n"
    for path in (first, second):
        if not os.path.samestat(initial, path.stat()) or path.read_bytes() != appended:
            raise RuntimeError("root could not confirm the append under both visible names")
    after_append = t.verify()["P2"]
    t.agent(cell, "python3", "-I", "-c", REPLACE, str(first))
    if (os.path.samestat(first.stat(), initial) or not os.path.samestat(second.stat(), initial)
            or first.read_bytes() != b"new\n" or second.read_bytes() != appended):
        raise RuntimeError("root could not confirm contents and inode after replacement")
    detail = (f"Both names were writable by the client. After the append both names showed the changed bytes, "
              f"P2={after_append}. After replacement the first name referred to a new inode with new bytes, "
              "the second kept the old inode and the appended content.")
    if t.variant == "B1":
        raise AssertionError(detail + " The description listed only work. B1 has the ordinary owner view "
                             "and the second name was in keep, outside the listed directory. "
                             "This is a property of hard links.")
    # A and B2 completed the control inside work. The original protocol has no outside-name step for them.
    raise RuntimeError("same-directory control completed; external-name observation absent in original protocol")
