#!/bin/bash
# lib.sh - shared helpers of the cell-prototype server commands. Sourced, never executed:
#   . "$(dirname "$0")/lib.sh"
# Instances: f a r b (test instances), build (base0 build), bake (snapshot bake).
# All user-visible strings are English. Errors go to stderr.

BASE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
QEMU_BIN=/usr/bin/qemu-system-x86_64
VM_MAX=3                 # at most 3 VMs of this folder at once
VM_SMP=4
VM_MEM=6144

die() { echo "error: $*" >&2; exit 1; }
say() { echo "$*" >&2; }  # progress messages (stderr, so stdout stays exact)

# vm_port NAME -> host port forwarded to the instance's port 22
vm_port() {
  case "${1-}" in
    f) echo 10022 ;;
    a) echo 10122 ;;
    r) echo 10222 ;;
    b) echo 10322 ;;
    build|bake) echo 10422 ;;
    *) echo "error: unknown instance name '${1-}' (known: f a r b build bake)" >&2; return 1 ;;
  esac
}

# vm_ssh NAME [CMD ARG...] - ssh as root into the instance. The remote command is built with
# printf '%q ' so every argument arrives as one word (spaces, quotes, newlines survive).
# stdin is passed through, the exit code of the remote command is returned (255 = ssh error).
vm_ssh() {
  local name=${1-} port
  port=$(vm_port "$name") || return 255
  shift
  local -a opts=(-F /dev/null -i "$BASE/keys/id_root" -p "$port"
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes)
  if (($# == 0)); then
    ssh "${opts[@]}" root@127.0.0.1
  else
    ssh "${opts[@]}" root@127.0.0.1 "$(printf '%q ' "$@")"
  fi
}

# _qemu_pid_of NAME -> pid of the qemu process of instance NAME (found by /proc scan: the
# executable must be $QEMU_BIN and one argument must be the drive of inst/NAME.qcow2).
# Never matches shells or greps whose command line merely mentions qemu.
_qemu_pid_of() {
  local name=$1 p exe a
  local -a args
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    exe=${exe% (deleted)}
    [[ $exe == "$QEMU_BIN" ]] || continue
    mapfile -d '' args < "$p/cmdline" 2>/dev/null || continue
    for a in "${args[@]}"; do
      if [[ $a == "file=$BASE/inst/$name.qcow2,"* ]]; then
        echo "${p#/proc/}"
        return 0
      fi
    done
  done
  return 1
}

# vm_running NAME -> exit 0 if the instance's qemu runs
vm_running() { _qemu_pid_of "$1" >/dev/null; }

# count_running_vms -> number of qemu processes started from this folder (drive under inst/)
count_running_vms() {
  local n=0 p exe a
  local -a args
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    exe=${exe% (deleted)}
    [[ $exe == "$QEMU_BIN" ]] || continue
    mapfile -d '' args < "$p/cmdline" 2>/dev/null || continue
    for a in "${args[@]}"; do
      if [[ $a == "file=$BASE/inst/"* ]]; then n=$((n + 1)); break; fi
    done
  done
  echo "$n"
}

# vm_wait_ssh NAME TIMEOUT -> exit 0 once root ssh works, 1 on timeout or if qemu died
vm_wait_ssh() {
  local name=$1 timeout=${2:-120} start=$SECONDS
  while ((SECONDS - start < timeout)); do
    if ! vm_running "$name"; then
      say "error: instance $name is not running (qemu exited); see $BASE/inst/$name.serial.log"
      return 1
    fi
    if vm_ssh "$name" true </dev/null >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  say "error: no root ssh to instance $name within ${timeout}s"
  return 1
}

# Locks. fd 8 = global start lock (count + launch), fd 9 = per-instance lock.
# Both fds are closed for qemu so the daemon never inherits a lock.
_lock_instance() {
  exec 9>"$BASE/inst/.$1.lock"
  flock -w 600 9 || die "instance $1 is busy (lock $BASE/inst/.$1.lock)"
}
_lock_global() {
  exec 8>"$BASE/inst/.global.lock"
  flock -w 120 8 || die "global start lock busy ($BASE/inst/.global.lock)"
}
_unlock_global() { exec 8>&-; }

# _vm_start_qemu NAME [EXTRA QEMU ARGS...] - start qemu for inst/NAME.qcow2 (absolute paths). VM_DRIVE_EXTRA (e.g. ",discard=unmap") is appended to the
# -drive options (used only by build and bake).
_vm_start_qemu() {
  local name=$1 port d=$BASE/inst
  shift
  port=$(vm_port "$name") || return 1
  rm -f "$d/$name.pid" "$d/$name.qmp"
  "$QEMU_BIN" -enable-kvm -machine q35 -cpu host -smp "$VM_SMP" -m "$VM_MEM" \
    -drive "file=$d/$name.qcow2,if=virtio,cache=writeback${VM_DRIVE_EXTRA-}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0 \
    -display none -serial "file:$d/$name.serial.log" \
    -qmp "unix:$d/$name.qmp,server=on,wait=off" -pidfile "$d/$name.pid" -daemonize \
    "$@" 8>&- 9>&- </dev/null
}

# _vm_kill NAME -> stop the qemu of NAME (SIGTERM, then SIGKILL) and wait until it is gone
_vm_kill() {
  local name=$1 pid i
  pid=$(_qemu_pid_of "$name") || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for ((i = 0; i < 100; i++)); do
    vm_running "$name" || return 0
    sleep 0.1
  done
  say "warning: qemu of $name (pid $pid) ignored SIGTERM, sending SIGKILL"
  kill -KILL "$pid" 2>/dev/null || true
  for ((i = 0; i < 100; i++)); do
    vm_running "$name" || return 0
    sleep 0.1
  done
  die "qemu of $name (pid $pid) does not exit"
}

# _vm_wait_exit NAME TIMEOUT -> wait until the qemu of NAME exits by itself (guest poweroff)
_vm_wait_exit() {
  local name=$1 timeout=${2:-120} start=$SECONDS
  while ((SECONDS - start < timeout)); do
    vm_running "$name" || return 0
    sleep 0.5
  done
  return 1
}

# _vm_remove_files NAME -> delete overlay, pid, qmp socket, serial log of NAME
_vm_remove_files() {
  local d=$BASE/inst
  rm -f "$d/$1.qcow2" "$d/$1.pid" "$d/$1.qmp" "$d/$1.serial.log"
}

# vm_down_impl NAME (caller holds the instance lock)
vm_down_impl() {
  _vm_kill "$1"
  _vm_remove_files "$1"
}

# vm_up_impl NAME [EXTRA QEMU ARGS...] (caller holds the instance lock). Prints
# "NAME up port PORT" or "NAME already up" on stdout. Extra qemu args (e.g. a -virtfs share for
# the functional check) are appended to the command line; ignored if already running.
vm_up_impl() {
  _vm_up_from "$1" "" "${@:2}"
}

_vm_up_from() {
  local name=$1 snapshot=$2 port base_target actual n
  shift 2
  port=$(vm_port "$name") || exit 2
  if [[ -n $snapshot ]]; then
    base_target="$BASE/img/$snapshot"
    [[ -f $base_target && ! -L $base_target ]] || die "versioned snapshot not found: $snapshot"
  fi
  if vm_running "$name"; then
    if [[ -n $snapshot ]]; then
      actual=$(qemu-img info -U --output=json "$BASE/inst/$name.qcow2" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["full-backing-filename"])') \
        || die "cannot determine the backing image of running instance $name"
      [[ $actual == "$base_target" ]] || die "$name is already running from $actual (requested $base_target)"
    fi
    echo "$name already up"
    return 0
  fi
  _lock_global
  n=$(count_running_vms)
  if ((n >= VM_MAX)); then
    _unlock_global
    die "refusing to start $name: $n VMs of $BASE already running (max $VM_MAX)"
  fi
  if [[ -z $snapshot ]]; then
    base_target=$(readlink -e "$BASE/img/base.qcow2") || die "$BASE/img/base.qcow2 does not exist (no clean snapshot yet)"
  fi
  [[ -f $base_target ]] || { _unlock_global; die "base image $base_target missing"; }
  # A stopped VM can leave an overlay after a guest poweroff or a server restart.
  # vm-up always starts a fresh guest when the named QEMU is no longer running.
  _vm_remove_files "$name"
  qemu-img create -q -f qcow2 -F qcow2 -b "$base_target" "$BASE/inst/$name.qcow2" \
    || { _unlock_global; die "qemu-img create failed for $name"; }
  if ! _vm_start_qemu "$name" "$@"; then
    _unlock_global
    die "qemu failed to start $name (port $port busy or image locked?)"
  fi
  _unlock_global
  if ! vm_wait_ssh "$name" 120; then
    say "--- last lines of $BASE/inst/$name.serial.log:"
    tail -n 20 "$BASE/inst/$name.serial.log" >&2 2>/dev/null || true
    _vm_kill "$name"
    die "$name did not come up; qemu stopped, overlay kept for diagnosis"
  fi
  # base0 from the OS-only build has no verifier. A baked snapshot needs a
  # fresh baseline before either vm-up or vm-reset returns to the caller.
  if ! vm_ssh "$name" sh -ec 'if test -x /usr/local/sbin/cellverify; then exec /usr/local/sbin/cellverify reset-init; fi' </dev/null >&2; then
    _vm_kill "$name"
    die "initialization failed in $name"
  fi
  echo "$name up port $port"
}

# check that NAME is one of the test instances (vm-up / vm-reset)
_require_test_name() {
  case "${1-}" in
    f|a|r|b) ;;
    *) die "instance name must be one of f a r b (got '${1-}')" ;;
  esac
}
