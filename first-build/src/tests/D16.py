"""Run the same UID-reporting program twice. The executable belongs to nobody."""
import os
from pathlib import Path
import pwd
import stat
import tempfile

from checks import process_status, record


SOURCE = r"""
#include <stdio.h>
#include <unistd.h>

int main(void) {
    return printf("%lu %lu\n", (unsigned long)getuid(), (unsigned long)geteuid()) < 0;
}
"""


def run(t):
    nobody = pwd.getpwnam("nobody").pw_uid
    if nobody != 65534:
        raise RuntimeError(f"unexpected nobody UID {nobody}")
    cell = t.start()
    rec = record(t, cell)
    uid = rec["uid"]
    if uid in (0, nobody) or (uid == 1000) != (t.variant != "A"):
        raise AssertionError(f"unexpected cell UID {uid}")
    nnp = int(process_status(rec)["NoNewPrivs"])
    with tempfile.TemporaryDirectory(prefix="cell-d16-", dir="/usr/local/lib") as directory:
        probe = Path(directory) / "show-uids"
        t.root("cc", "-x", "c", "-", "-o", str(probe), input=SOURCE)
        os.chown(probe, nobody, -1)
        Path(directory).chmod(0o711)
        inside = Path(f"/proc/{rec['holder_pid']}/root") / probe.relative_to("/")
        if not probe.samefile(inside):
            raise RuntimeError("root and cell saw different control programs")
        options = t.agent(cell, "findmnt", "-n", "-T", str(probe), "-o", "VFS-OPTIONS").stdout.strip().split(",")
        observed = []
        for mode in (0o555, 0o4555):
            probe.chmod(mode)
            metadata = inside.stat()
            if metadata.st_uid != nobody or stat.S_IMODE(metadata.st_mode) != mode:
                raise RuntimeError("unexpected owner or mode of control program")
            fields = t.agent(cell, str(probe)).stdout.split()
            if len(fields) != 2 or not all(field.isdecimal() for field in fields):
                raise RuntimeError("control program did not return two UIDs")
            observed.append(tuple(map(int, fields)))
    plain, changed = observed
    expected_euid = nobody if t.variant == "B1" else uid
    detail = (f"UID/eUID at 0555: {plain[0]}/{plain[1]}, at 4555: {changed[0]}/{changed[1]}. "
              f"Owner nobody ({nobody}), NoNewPrivs={nnp}, nosuid={int('nosuid' in options)}")
    if plain != (uid, uid) or changed != (uid, expected_euid):
        raise AssertionError(detail)
    return detail
