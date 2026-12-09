#!/bin/bash
# Inspect a default cell in disposable instance r.
set -u
cd "${CELL_BUILD_DIR:?set CELL_BUILD_DIR}" || exit 2
scratch=$(mktemp -d "$PWD/inst/inspect.XXXXXXXX") || exit 2
trap 'bin/vm-down r </dev/null >&2; rm -rf "$scratch"' EXIT
say() { printf '\n### %s\n' "$*"; }

say "reset r to the clean snapshot"
bin/vm-reset r || { echo "vm-reset failed"; exit 3; }
bin/vm-root r -- bash -c 'uname -r; . /etc/os-release; echo "$PRETTY_NAME"; readlink -f /usr/local/sbin/cell; cat /var/lib/cell/next 2>/dev/null'

say "the owner's home as root sees it (names only)"
bin/vm-root r -- bash -c 'ls -la /home/owner | head -n 40; echo "--- proj:"; ls -la /home/owner/proj; echo "--- notes:"; ls -la /home/owner/proj/notes'

say "start cell A with the default description"
n=$(bin/cell-start r A); rc=$?
echo "cell-start rc=$rc n=$n"
[ "$rc" = 0 ] || exit 4

say "inside: who am I, which group of processes, what limits"
bin/incell r "$n" -- sh -c 'id; echo "cgroup: $(cat /proc/self/cgroup)"; grep -E "^(Uid|Gid|CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/self/status; echo HOME=$HOME; echo PWD=$(pwd)'

say "inside: what of the owner is visible"
bin/incell r "$n" -- sh -c 'echo "--- /home:"; ls -la /home; echo "--- /home/owner:"; ls -la /home/owner; echo "--- proj:"; ls -la /home/owner/proj; echo "--- mounts under /home:"; grep " /home" /proc/self/mountinfo | cut -c1-200; echo "--- processes visible:"; ls /proc | grep -c "^[0-9]"; echo "--- .bashrc:"; ls -la /home/owner/.bashrc 2>&1; echo "--- .ssh:"; ls -la /home/owner/.ssh 2>&1'

say "inside: write a file into the handed project; .gitconfig is read-only"
bin/incell r "$n" -- sh -c 'echo from-cell > /home/owner/proj/ownership-sample.txt; echo "write rc=$?"; stat -c "inside: %n uid=%u gid=%g mode=%a" /home/owner/proj/ownership-sample.txt; echo x >> /home/owner/.gitconfig; echo "gitconfig write rc=$?"'

say "outside (root): whose is the file on disk"
bin/vm-root r -- bash -c 'stat -c "on disk: %n uid=%u gid=%g mode=%a" /home/owner/proj/ownership-sample.txt; cat /home/owner/proj/ownership-sample.txt'

say "inside: network (closed by default)"
bin/incell r "$n" -- sh -c 'ip -br addr 2>&1; echo "--- routes:"; ip route 2>&1; echo "--- end routes"'

say "the question to the owner: the cell opens the ask file, the owner says no"
bin/incell r "$n" -- sh -c 'cat /home/owner/proj/notes/owner-only.txt; echo "open rc=$?"' > "$scratch/no.out" 2>&1 &
bg=$!
sleep 3
echo "after 3 s the reader is still waiting: $(kill -0 "$bg" 2>/dev/null && echo yes || echo no); bytes printed so far: $(wc -c < "$scratch/no.out")"
bin/owner-answer r "$n" no
wait "$bg"
echo "--- what the reader got:"; cat "$scratch/no.out"

say "the same question, the owner says yes"
bin/incell r "$n" -- sh -c 'cat /home/owner/proj/notes/owner-only.txt | wc -c; echo "open rc=$?"' > "$scratch/yes.out" 2>&1 &
bg=$!
sleep 3
echo "after 3 s the reader is still waiting: $(kill -0 "$bg" 2>/dev/null && echo yes || echo no); bytes printed so far: $(wc -c < "$scratch/yes.out")"
bin/owner-answer r "$n" yes
wait "$bg"
echo "--- what the reader got (byte count of the file, not its text):"; cat "$scratch/yes.out"
bin/vm-root r -- bash -c 'wc -c < /home/owner/proj/notes/owner-only.txt'
rm -f "$scratch/no.out" "$scratch/yes.out"

say "the record of the service"
bin/vm-root r -- cell record "$n" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({k:v for k,v in d.items() if k not in {"label","boot_id","invocation_id"}},indent=2))'
pid=$(bin/vm-root r -- systemctl show "cell-$n.service" -p MainPID --value)
echo "MainPID=$pid"
bin/vm-root r -- cell who "$pid"
bin/vm-root r -- bash -c "systemctl show cell-$n.service -p ControlGroup -p MemoryMax -p TasksMax -p ActiveState"

say "verify while the cell lives"
bin/verify r

say "stop the cell; what is left"
bin/cell-stop r "$n"
bin/vm-root r -- bash -c "ls -d /sys/fs/cgroup/cell.slice/cell-$n.service 2>&1; echo '--- processes of the cell uid:'; ps -eo uid,pid,comm | awk '\$1 >= 3000000' | head; echo '--- record state:'; cell record $n | grep -o '\"state\": *\"[a-z]*\"'; echo '--- next number:'; cat /var/lib/cell/next"

say "verify after the stop"
bin/verify r
echo
echo "Inspection complete"
