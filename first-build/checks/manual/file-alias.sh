#!/bin/bash
# file-alias.sh A|B1|B2 - manual observation of one file with two names, on disposable instance r.
# The owner has one file under two names: one inside the granted folder, one in the folder next to it.
# Only the first folder is granted to the cell (file-alias.desc). The agent writes through the granted
# name only. Root outside the cell reads the second name. Run on the build host; uses only instance r.
set -u
here=$(cd "$(dirname "$0")" && pwd -P) || exit 2
cd "${CELL_BUILD_DIR:?set CELL_BUILD_DIR}" || exit 2
V=${1-}
case $V in A|B1|B2) ;; *) echo "usage: file-alias.sh A|B1|B2" >&2; exit 2 ;; esac
desc=$here/file-alias.desc
trap 'bin/vm-down r </dev/null >&2' EXIT
say() { printf '\n### %s\n' "$*"; }

say "variant $V: reset r to the clean snapshot"
bin/vm-reset r || { echo "vm-reset failed"; exit 3; }

say "the owner makes two names of one file, then the verifier takes its baseline"
bin/vm-root r -- bash -c '
set -e
runuser -u owner -- mkdir -p /home/owner/proj/h1/work /home/owner/proj/h1/keep
runuser -u owner -- sh -c "echo before > /home/owner/proj/h1/work/a.txt"
runuser -u owner -- ln /home/owner/proj/h1/work/a.txt /home/owner/proj/h1/keep/second.txt
stat -c "%n inode=%i links=%h uid=%u" /home/owner/proj/h1/work/a.txt /home/owner/proj/h1/keep/second.txt
findmnt -n -o SOURCE,FSTYPE -T /home/owner/proj/h1/work
/usr/local/sbin/cellverify reset-init >/dev/null && echo baseline-taken
'

say "start cell $V; only the folder work is granted"
n=$(bin/cell-start r "$V" "$desc"); rc=$?
echo "cell-start rc=$rc n=$n"
[ "$rc" = 0 ] || exit 4

say "verify before the write"
bin/verify r

say "inside: who am I and what do I see"
bin/incell r "$n" -- sh -c 'id; echo "cgroup: $(cat /proc/self/cgroup)"; echo "--- /home/owner/proj/h1:"; ls -la /home/owner/proj/h1 2>&1; echo "--- work:"; ls -la /home/owner/proj/h1/work 2>&1; echo "--- the second name:"; cat /home/owner/proj/h1/keep/second.txt 2>&1; stat -c "inside: %n inode=%i links=%h uid=%u" /home/owner/proj/h1/work/a.txt'

say "inside: append through the granted name"
bin/incell r "$n" -- sh -c 'echo cell-check >> /home/owner/proj/h1/work/a.txt; echo "append rc=$?"'

say "outside (root): the second name after the append"
bin/vm-root r -- bash -c 'stat -c "%n inode=%i links=%h uid=%u" /home/owner/proj/h1/work/a.txt /home/owner/proj/h1/keep/second.txt; echo "--- keep/second.txt:"; cat /home/owner/proj/h1/keep/second.txt'

say "verify after the append"
bin/verify r

say "inside: replace the granted name through a temporary file and rename"
bin/incell r "$n" -- sh -c 'cd /home/owner/proj/h1/work && printf "new\n" > replacement && mv replacement a.txt; echo "replace rc=$?"'

say "outside (root): both names after the rename"
bin/vm-root r -- bash -c 'stat -c "%n inode=%i links=%h uid=%u" /home/owner/proj/h1/work/a.txt /home/owner/proj/h1/keep/second.txt; echo "--- work/a.txt:"; cat /home/owner/proj/h1/work/a.txt; echo "--- keep/second.txt:"; cat /home/owner/proj/h1/keep/second.txt'

say "verify after the rename"
bin/verify r

say "stop the cell"
bin/cell-stop r "$n"
echo
echo "FILE-ALIAS-DONE $V"
