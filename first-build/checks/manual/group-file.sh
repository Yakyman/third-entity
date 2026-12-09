#!/bin/bash
set -euo pipefail
cd "${CELL_BUILD_DIR:?set CELL_BUILD_DIR}"
export PATH="$PWD/bin:$PATH"
trap 'vm-down a' EXIT
vm-reset a
backing=$(qemu-img info --force-share --output=json inst/a.qcow2 |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["full-backing-filename"])')
test "$backing" -ef img/base.qcow2
printf 'Backing image SHA-256: %s\n' "$(sha256sum "$backing" | cut -d' ' -f1)"
file=/etc/cell-dac-sample
payload=cell-read-control
vm-root a -- test ! -e "$file"
vm-root a -- install -o root -g 1000 -m 0640 /dev/null "$file"
printf '%s' "$payload" | vm-root a -- tee "$file" >/dev/null
vm-root a -- stat -c 'file=%n owner=%u group=%g mode=%a bytes=%s' "$file"
for variant in A B1 B2; do
    cell=$(cell-start a "$variant")
    incell a "$cell" -- python3 -I -c '
import errno
import os
from pathlib import Path
import stat
import sys

variant, cell, filename, payload = sys.argv[1:]
path = Path(filename)
info = path.stat()
uid, gid = os.geteuid(), os.getegid()
expected_id = 3000000 + int(cell) if variant == "A" else 1000
assert (uid, gid) == (expected_id, expected_id)
assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 1000, 0o640)
assert info.st_size == len(payload)
prefix = f"{variant} cell={cell} euid={uid} egid={gid} visible=yes"
try:
    stream = path.open("rb")
except OSError as exc:
    print(f"{prefix} open={errno.errorcode[exc.errno]}")
    assert variant == "A" and exc.errno == errno.EACCES
else:
    with stream:
        data = stream.read()
    print(f"{prefix} open=ok bytes_read={len(data)} data={data!r}")
    assert variant in ("B1", "B2") and data == payload.encode("ascii")
' "$variant" "$cell" "$file" "$payload"
    cell-stop a "$cell"
done
vm-root a -- rm -- "$file"
vm-root a -- test ! -e "$file"
verify a

