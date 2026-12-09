#!/bin/bash
# build-base0.sh [FROM-STEP] - builds img/base0.qcow2 on the server.
# Steps: seed overlay boot copy provision reboot check finalize flatten cleanup
# FROM-STEP lets a failed build continue (the build instance is left running on failure).
# Instance name "build", port 10422, counts as one of the 3 VMs.
set -euo pipefail
. "$(dirname "$0")/../../bin/lib.sh"
SRC=$BASE/src/image
PRISTINE=$BASE/img/debian-13-generic-amd64.qcow2
OUT=$BASE/img/base0.qcow2
I=$BASE/inst
STEPS=(seed overlay boot copy provision reboot check finalize flatten cleanup)
from=${1:-seed}
run=0
step() {
  if [[ $1 == "$from" ]]; then run=1; fi
  if ((run)); then echo "=== $(date -u +%FT%TZ) step $1"; return 0; fi
  echo "=== skip $1"
  return 1
}
known=0
for s in "${STEPS[@]}"; do [[ $s == "$from" ]] && known=1; done
((known)) || die "unknown step $from (steps: ${STEPS[*]})"

[[ ! -e $OUT ]] || die "$OUT already exists (move it away to rebuild)"
[[ -f $PRISTINE ]] || die "missing $PRISTINE"
_lock_instance build
vm_running bake && die "bake is running (same port 10422)"

if step seed; then
  vm_running build && die "instance build already running (give a later FROM-STEP to continue)"
  _vm_remove_files build
  rm -f "$I/build-seed.iso" "$I/build-user-data"
  pub=$(<"$BASE/keys/id_root.pub")
  sed "s|@ROOT_PUBKEY@|$pub|" "$SRC/user-data.in" >"$I/build-user-data"
  cloud-localds "$I/build-seed.iso" "$I/build-user-data" "$SRC/meta-data"
fi

if step overlay; then
  qemu-img create -q -f qcow2 -F qcow2 -b "$PRISTINE" "$I/build.qcow2" 12G
  qemu-img info "$I/build.qcow2" | grep -E 'virtual size|backing file'
fi

if step boot; then
  _lock_global
  cnt=$(count_running_vms)
  ((cnt < VM_MAX)) || { _unlock_global; die "$cnt VMs of $BASE already running (max $VM_MAX)"; }
  VM_DRIVE_EXTRA=",discard=unmap" _vm_start_qemu build \
    -drive "file=$I/build-seed.iso,format=raw,media=cdrom,readonly=on" \
    || { _unlock_global; die "qemu failed to start build"; }
  _unlock_global
  SECONDS=0
  vm_wait_ssh build 300 || die "build instance: no root ssh"
  echo "first boot to root ssh: ${SECONDS}s"
fi

if step copy; then
  tar -C "$SRC" -cf - . \
    | vm_ssh build bash -c 'rm -rf /root/img-src && mkdir -m 0700 /root/img-src && tar -C /root/img-src --no-same-owner -xf -'
fi

if step provision; then
  vm_ssh build bash /root/img-src/provision.sh </dev/null
fi

if step reboot; then
  old=$(vm_ssh build cat /proc/sys/kernel/random/boot_id </dev/null)
  vm_ssh build systemctl reboot </dev/null >/dev/null 2>&1 || true
  SECONDS=0
  while :; do
    ((SECONDS < 240)) || die "build instance did not come back after reboot"
    vm_running build || die "qemu of build exited during reboot"
    new=$(vm_ssh build cat /proc/sys/kernel/random/boot_id </dev/null 2>/dev/null) || new=""
    [[ -n $new && $new != "$old" ]] && break
    sleep 1
  done
  echo "reboot to root ssh: ${SECONDS}s"
  # give the autologin session and the user manager a moment to settle
  sleep 5
fi

if step check; then
  vm_ssh build bash /root/img-src/check.sh --write-versions </dev/null
fi

if step finalize; then
  vm_ssh build bash /root/img-src/finalize.sh </dev/null
  vm_ssh build systemctl poweroff </dev/null >/dev/null 2>&1 || true
  _vm_wait_exit build 180 || die "build instance did not power off"
  echo "build instance powered off"
fi

if step flatten; then
  vm_running build && die "build instance still running"
  rm -f "$OUT.tmp"
  qemu-img convert -O qcow2 "$I/build.qcow2" "$OUT.tmp"
  chmod 0444 "$OUT.tmp"
  ln "$OUT.tmp" "$OUT"
  rm -f "$OUT.tmp"
  qemu-img info "$OUT"
  if [[ ! -e $BASE/img/base.qcow2 && ! -L $BASE/img/base.qcow2 ]]; then
    ln -s base0.qcow2 "$BASE/img/base.qcow2"
  fi
  ls -la "$BASE/img/"
fi

if step cleanup; then
  cp -f "$I/build.serial.log" "$BASE/log/build.serial.log" 2>/dev/null || true
  _vm_remove_files build
  rm -f "$I/build-seed.iso" "$I/build-user-data"
fi
echo "=== $(date -u +%FT%TZ) BUILD-BASE0-DONE"
