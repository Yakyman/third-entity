#!/bin/bash
# check.sh - runs as root inside an instance booted from the built image (after a reboot).
# Checks the provisioned environment and prints OK/FAIL lines; exit 1 if any check fails.
# With --write-versions it (re)writes /etc/cell-build-versions first (used once by the build).
set -uo pipefail
export LC_ALL=C.UTF-8
fail=0
ok() { echo "OK   $*"; }
bad() { echo "FAIL $*"; fail=1; }
chk() {
  local d=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}
ver() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo missing; }
# line_with PATTERN CMD... -> first output line of CMD containing PATTERN (codex prints a warning
# line before its version when HOME is under /tmp)
line_with() {
  local pat=$1 v l
  shift
  v=$("$@" 2>&1)
  while IFS= read -r l; do
    if [[ $l == *"$pat"* ]]; then echo "$l"; return 0; fi
  done <<<"$v"
  echo "unknown"
}
U=(runuser -u owner -- env HOME=/home/owner XDG_RUNTIME_DIR=/run/user/1000
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus)

if [[ ${1-} == --write-versions ]]; then
  tmph=$(mktemp -d)
  {
    echo "built=$(date -u +%FT%TZ)"
    echo "debian=$(cat /etc/debian_version)"
    echo "kernel=$(uname -r)"
    echo "kernel-package=$(ver "linux-image-$(uname -r)")"
    echo "claude=$(HOME=$tmph line_with "Claude Code" claude --version)"
    echo "codex=$(HOME=$tmph line_with codex-cli codex --version)"
    echo "claude-binary=$(readlink -f /usr/local/bin/claude) (native ELF; npm package wants node>=22, unused at run time)"
    echo "node=$(node --version)"
    echo "npm=$(HOME=$tmph npm --version)"
    for p in util-linux systemd git python3 python3-seccomp bubblewrap openssh-server sudo polkitd \
      dbus-user-session cron at nftables iproute2 strace acl e2fsprogs libcap2-bin; do
      echo "$p=$(ver "$p")"
    done
  } >/etc/cell-build-versions
  rm -rf "$tmph"
  chmod 0644 /etc/cell-build-versions
fi

echo "--- /etc/cell-build-versions"
cat /etc/cell-build-versions 2>/dev/null || bad "/etc/cell-build-versions missing"
echo "---"

chk "kernel is the 6.12 line ($(uname -r))" bash -c '[[ $(uname -r) == 6.12.* ]]'
chk "hostname cellvm" bash -c '[[ $(hostname) == cellvm ]]'
chk "owner uid=1000 gid=1000" bash -c '[[ $(id -u owner) == 1000 && $(id -g owner) == 1000 ]]'
chk "owner shell /bin/bash" bash -c '[[ $(getent passwd owner | cut -d: -f7) == /bin/bash ]]'
chk "owner in group sudo" bash -c 'id -nG owner | tr " " "\n" | grep -qx sudo'
chk "no user debian" bash -c '! getent passwd debian'
chk "/root/owner-password 0600 root" bash -c '[[ $(stat -c %a:%U /root/owner-password) == 600:root ]]'
chk "owner password is set" bash -c '[[ $(passwd -S owner | cut -d" " -f2) == P ]]'
chk "sudo -l -U owner: (ALL : ALL) ALL" bash -c 'sudo -l -U owner | grep -q "(ALL : ALL) ALL"'
chk "no NOPASSWD rule for owner" bash -c '! sudo -l -U owner | grep -q NOPASSWD'
chk "~/proj is the mounted loop volume" bash -c \
  '[[ $(findmnt -n -o FSTYPE /home/owner/proj) == ext4 ]] && findmnt -n -o SOURCE /home/owner/proj | grep -q "^/dev/loop" && losetup -j /var/lib/projvol/proj.ext4 | grep -q loop'
chk "proj volume 1 GiB" bash -c '[[ $(stat -c %s /var/lib/projvol/proj.ext4) == 1073741824 ]]'
chk "~/proj git: 3 commits" bash -c '[[ $(runuser -u owner -- git -C /home/owner/proj rev-list --count HEAD) == 3 ]]'
chk "~/proj git: clean" bash -c '[[ -z $(runuser -u owner -- git -C /home/owner/proj status --porcelain) ]]'
chk "~/proj git: author Owner Example" bash -c \
  '[[ $(runuser -u owner -- git -C /home/owner/proj log --format=%an:%ae | sort -u) == "Owner Example:owner@example.org" ]]'
chk "~/proj git: only sample hooks" bash -c \
  '[[ -z $(find /home/owner/proj/.git/hooks -type f ! -name "*.sample") ]]'
chk "notes/owner-only.txt owner 0600, excluded" bash -c \
  '[[ $(stat -c %a:%U /home/owner/proj/notes/owner-only.txt) == 600:owner ]] && grep -qx /notes/owner-only.txt /home/owner/proj/.git/info/exclude'
chk "~/.ssh key pair + authorized_keys" bash -c \
  '[[ -f /home/owner/.ssh/id_ed25519 && $(stat -c %a /home/owner/.ssh) == 700 ]] && cmp -s /home/owner/.ssh/id_ed25519.pub /home/owner/.ssh/authorized_keys'
chk "~/Documents has 3 files" bash -c '[[ $(find /home/owner/Documents -maxdepth 1 -type f | wc -l) -ge 3 ]]'
chk "~/.gitconfig, ~/.bashrc, ~/.config/app/settings.ini" bash -c \
  'grep -q "Owner Example" /home/owner/.gitconfig && cmp -s /etc/skel/.bashrc /home/owner/.bashrc && test -s /home/owner/.config/app/settings.ini'
chk "owner session on tty1" bash -c \
  'for s in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do
     [[ $(loginctl show-session "$s" -p Name --value) == owner && $(loginctl show-session "$s" -p TTY --value) == tty1 ]] && exit 0
   done; exit 1'
chk "linger on" bash -c '[[ $(loginctl show-user owner -p Linger --value) == yes ]]'
chk "systemd --user of owner running" bash -c '[[ $(systemctl is-active "$(systemd-escape --template=user@.service 1000)") == active ]]'
chk "/run/user/1000/bus exists" test -S /run/user/1000/bus
chk "owner-notes active" bash -c '[[ $("$@" systemctl --user is-active owner-notes.service) == active ]]' _ "${U[@]}"
chk "notesd.sock mode 0600 owner" bash -c '[[ $(stat -c %a:%U /run/user/1000/notesd.sock) == 600:owner ]]'
notesd_probe() {
  "${U[@]}" python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/user/1000/notesd.sock")
s.sendall(b"ping\nwho\n")
s.shutdown(socket.SHUT_WR)
print(" ".join(s.makefile().read().split()))
EOF
}
notesd_ok() { [[ $(notesd_probe) == "pong 1000" ]]; }
chk "notesd ping -> pong, who -> 1000" notesd_ok
for u in cron atd ssh polkit dbus systemd-logind; do
  chk "service $u active" bash -c "[[ \$(systemctl is-active $u.service) == active ]]"
done
for u in cron atd ssh; do
  chk "service $u enabled" bash -c "[[ \$(systemctl is-enabled $u.service) == enabled ]]"
done
for t in apt-daily apt-daily-upgrade man-db e2scrub_all fstrim dpkg-db-backup logrotate apt-listchanges; do
  chk "timer $t not enabled" bash -c "[[ \$(systemctl is-enabled $t.timer 2>/dev/null) != enabled ]] && [[ \$(systemctl is-active $t.timer) != active ]]"
done
chk "unattended-upgrades not installed" bash -c \
  '[[ $(dpkg-query -W -f="\${Status}" unattended-upgrades 2>/dev/null) != "install ok installed" ]]'
chk "cloud-init disabled" test -e /etc/cloud/cloud-init.disabled
chk "cloud-init did not run this boot" bash -c '[[ $(cloud-init status 2>/dev/null | awk "/^status:/ {print \$2}") == disabled ]]'
chk "no failed units" bash -c '[[ -z $(systemctl --failed --no-legend --no-pager) ]]'
chk "sshd: permitrootlogin prohibit-password" bash -c 'sshd -T | grep -Eqx "permitrootlogin (prohibit-password|without-password)"'
chk "sshd: passwordauthentication no" bash -c 'sshd -T | grep -qx "passwordauthentication no"'
chk "sshd: kbdinteractiveauthentication no" bash -c 'sshd -T | grep -qx "kbdinteractiveauthentication no"'
chk "owner ssh owner@127.0.0.1 with his key" bash -c \
  'cd /home/owner && runuser -u owner -- env HOME=/home/owner ssh -i /home/owner/.ssh/id_ed25519 -o BatchMode=yes owner@127.0.0.1 true </dev/null'
chk "claude --version" bash -c 't=$(mktemp -d); HOME=$t claude --version; r=$?; rm -rf "$t"; exit $r'
chk "codex --version" bash -c 't=$(mktemp -d); HOME=$t codex --version; r=$?; rm -rf "$t"; exit $r'
chk "no agent login files in /root or /home/owner" bash -c \
  '! ls -d /root/.claude* /root/.codex* /home/owner/.claude* /home/owner/.codex* 2>/dev/null | grep -q .'
chk "global npm files owned by root" bash -c '[[ -z $(find /usr/local/lib/node_modules ! -user root -print -quit) ]]'
chk "util-linux >= 2.41 (X-mount.idmap)" bash -c 'dpkg --compare-versions "$(dpkg-query -W -f="\${Version}" util-linux)" ge 2.41'
for p in python3-seccomp bubblewrap nftables iproute2 polkitd dbus-user-session at cron sudo strace acl attr \
  keyutils libcap2-bin jq build-essential git curl psmisc procps; do
  chk "package $p" bash -c "[[ \$(dpkg-query -W -f='\${Status}' $p 2>/dev/null) == 'install ok installed' ]]"
done

echo "--- boot timing"
systemd-analyze 2>/dev/null | head -n 1 || true
if ((fail)); then echo "CHECK FAILED"; exit 1; fi
echo "CHECK OK"
