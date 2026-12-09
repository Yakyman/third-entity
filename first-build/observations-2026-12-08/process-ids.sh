#!/bin/bash
# Supply the PIDs of the agent-launched shell, the agent client and the desktop.
set -euo pipefail
(( $# >= 3 )) || { echo "usage: process-ids.sh SHELL_PID CLIENT_PID DESKTOP_PID [PID ...]" >&2; exit 2; }
for pid; do
    [[ $pid =~ ^[1-9][0-9]*$ ]] || exit 2
    dir=/proc/$pid
    printf 'pid %s: uid=%s loginuid=%s session=%s\n' "$pid" "$(stat -c %u "$dir")" \
        "$(cat "$dir/loginuid")" "$(cat "$dir/sessionid")"
done
