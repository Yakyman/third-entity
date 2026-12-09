#!/bin/bash
# Run on the VM host from the first-build directory.
set -u
cd "${CELL_BUILD_DIR:?set CELL_BUILD_DIR}" || exit 2
say() { printf '\n### %s\n' "$*"; }
T=$(mktemp -d "$PWD/inst"/look-1208.XXXXXX)
trap 'bin/vm-down r </dev/null >&2; rm -rf "$T"' EXIT

say "reset r to the clean snapshot"
bin/vm-reset r || { echo "vm-reset failed"; exit 3; }
bin/vm-root r -- bash -c 'uname -r; systemctl --version | head -1; ls -A /home/owner | tr "\n" " "; echo'

say "1. cell A, default description; a long process inside to look at"
n=$(bin/cell-start r A); echo "cell-start rc=$? n=$n"
bin/incell r "$n" -- sh -c 'sleep 120' >/dev/null 2>&1 &
sleep 2

say "1a. SYSTEM SIDE (root, outside the cell): what the system knows about the agent's process"
bin/vm-root r -- bash -s "$n" <<'SH'
n=$1
cg=/sys/fs/cgroup/cell.slice/cell-$n.service
echo "processes of the cell group:"; for p in $(cat $cg/cgroup.procs); do ps -o pid=,user:12=,uid=,comm= -p $p; done
pid=$(pgrep -u 3000001 -x sleep | head -1); echo "agent process pid=$pid"
echo "--- name of the number 3000001 for the system: getent passwd"; getent passwd 3000001; echo "getent rc=$? (2 = no such user)"
echo "--- userdbctl:"; userdbctl user 3000001 2>&1 | head -3
echo "--- on whose behalf (kernel audit fields): loginuid=$(cat /proc/$pid/loginuid) sessionid=$(cat /proc/$pid/sessionid)   (4294967295 = not set)"
echo "--- owner's own shell for comparison:"; op=$(pgrep -u 1000 | head -1); echo "owner pid=$op loginuid=$(cat /proc/$op/loginuid) sessionid=$(cat /proc/$op/sessionid)"
echo "--- logind sessions:"; loginctl list-sessions --no-legend; echo "--- logind users:"; loginctl list-users --no-legend
echo "--- what kind of object the cell is for systemd:"; systemctl show cell-$n.service -p Id -p Slice -p Transient -p Description -p ActiveState
echo "--- user namespace of the agent vs of pid 1:"; readlink /proc/$pid/ns/user; readlink /proc/1/ns/user
echo "--- the only place that knows it is an agent: cell who"; cell who $pid
echo "--- cell who for an ordinary process of the owner:"; cell who $op
echo "--- journal fields of the cell unit (one record):"; journalctl -u cell-$n.service -n 1 -o json 2>/dev/null | tr ',' '\n' | grep -E '_UID|_SYSTEMD_UNIT|_SYSTEMD_CGROUP|_AUDIT' | head -8
SH

say "1b. INSIDE the default cell: ordinary things an agent would try"
bin/incell r "$n" -- sh -c '
echo "id: $(id)"
echo "--- install a package:"; apt-get install -y sl 2>&1 | tail -2
echo "--- sudo:"; sudo -n true 2>&1 | head -2; echo "rc=$?"
echo "--- user services of the owner:"; systemctl --user is-system-running 2>&1 | head -2
echo "--- crontab:"; crontab -l 2>&1 | head -2
echo "--- git in the project:"; git -C /home/owner/proj log --oneline -1 2>&1 | head -1
'
bin/cell-stop r "$n" >/dev/null 2>&1; echo "cell $n stopped rc=$?"

say "2. EMPTY description"
: > "$T/empty.desc"
n2=$(bin/cell-start r A "$T/empty.desc"); echo "cell-start rc=$? n=$n2"
bin/incell r "$n2" -- sh -c 'echo "id: $(id)"; echo "--- /home/owner:"; ls -la /home/owner 2>&1; echo "--- network:"; ip -br addr 2>&1 | head -3; echo "--- can it run programs:"; python3 -c "print(6*7)"; git --version'
bin/cell-stop r "$n2" >/dev/null 2>&1; echo "cell $n2 stopped rc=$?"

# The wider home comparison is preserved in the historical transcripts only.
