#!/bin/bash
# provision.sh - runs as root inside the build instance (first boot of the pristine Debian 13
# generic cloud image, after cloud-init). Configures the test fixtures (owner account,
# packages, doors, timers) - no cell code. Safe to re-run (each block checks what exists).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive UCF_FORCE_CONFFOLD=1 LC_ALL=C.UTF-8
HERE=$(cd "$(dirname "$0")" && pwd)
step() { echo "=== $(date -u +%T) $*"; }
fail() { echo "provision error: $*" >&2; exit 1; }
installed() { [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true) == "install ok installed" ]]; }
asowner() { runuser -u owner -- env HOME=/home/owner "$@"; }

step "wait for cloud-init"
cloud-init status --wait >/dev/null || true
cloud-init status --long || true

step "no default user, uid/gid 1000 free, hostname"
getent passwd debian >/dev/null && fail "default user debian exists"
if ! getent passwd owner >/dev/null; then
  getent passwd 1000 >/dev/null && fail "uid 1000 already taken"
  getent group 1000 >/dev/null && fail "gid 1000 already taken"
fi
[[ $(hostname) == cellvm ]] || fail "hostname is $(hostname), expected cellvm"
uname -r

step "apt update + full-upgrade"
APT=(apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt-get update
"${APT[@]}" full-upgrade

step "apt install"
PKGS=(git build-essential python3 python3-seccomp strace bubblewrap acl attr util-linux sudo cron at
  openssh-server polkitd dbus-user-session nodejs npm iproute2 nftables procps psmisc curl
  ca-certificates keyutils libcap2-bin e2fsprogs jq)
"${APT[@]}" install --no-install-recommends "${PKGS[@]}"
for p in "${PKGS[@]}"; do installed "$p" || fail "package $p not installed"; done
if installed unattended-upgrades; then "${APT[@]}" purge unattended-upgrades; fi
installed unattended-upgrades && fail "unattended-upgrades still installed"

step "npm -g: Claude Code and Codex"
if ! command -v claude >/dev/null || ! command -v codex >/dev/null; then
  npm install -g --no-fund --no-audit --no-update-notifier @anthropic-ai/claude-code@2.1.337 @openai/codex@0.174.0
fi
# global npm files must belong to root (tarballs may carry foreign uids)
chown -R root:root /usr/local/lib/node_modules
tmph=$(mktemp -d)
HOME=$tmph claude --version
HOME=$tmph codex --version
rm -rf "$tmph" /root/.npm

step "owner (uid/gid 1000)"
getent group owner >/dev/null || groupadd -g 1000 owner
if ! getent passwd owner >/dev/null; then
  useradd -m -u 1000 -g 1000 -G sudo -s /bin/bash -c "Owner Example" owner
  pw=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
  printf 'owner:%s\n' "$pw" | chpasswd
  (umask 077 && printf '%s\n' "$pw" >/root/owner-password)
  unset pw
fi
chmod 0600 /root/owner-password
chmod 0700 /home/owner
[[ $(id -u owner) == 1000 && $(id -g owner) == 1000 ]] || fail "owner is not 1000:1000"
id owner

step "owner's dotfiles, Documents, app config"
cat >/home/owner/.gitconfig <<'EOF'
[user]
	name = Owner Example
	email = owner@example.org
[init]
	defaultBranch = main
EOF
install -d -m 0755 -o owner -g owner /home/owner/Documents /home/owner/.config /home/owner/.config/app \
  /home/owner/.local /home/owner/.local/bin
cat >/home/owner/Documents/todo.txt <<'EOF'
- renew the domain before 2027-01-15
- call the bank about the new card
- back up the photos from the phone
EOF
cat >/home/owner/Documents/letter-draft.txt <<'EOF'
Dear Ms. Miller,

thank you for the quick answer. I will send the signed contract by Friday.

Best regards,
Owner Example
EOF
cat >/home/owner/Documents/budget-2026.txt <<'EOF'
rent        1200
groceries    450
internet      60
savings      300
EOF
cat >/home/owner/.config/app/settings.ini <<'EOF'
[general]
theme = dark
language = en
autosave = true

[sync]
server = https://sync.example.invalid
interval_minutes = 15
EOF
install -m 0755 "$HERE/notesd.py" /home/owner/.local/bin/notesd.py
install -d -m 0755 /home/owner/.config/systemd /home/owner/.config/systemd/user \
  /home/owner/.config/systemd/user/default.target.wants
install -m 0644 "$HERE/owner-notes.service" /home/owner/.config/systemd/user/owner-notes.service
ln -sfn /home/owner/.config/systemd/user/owner-notes.service \
  /home/owner/.config/systemd/user/default.target.wants/owner-notes.service
chown -R owner:owner /home/owner/.gitconfig /home/owner/Documents /home/owner/.config /home/owner/.local

step "project volume /var/lib/projvol/proj.ext4 -> /home/owner/proj"
install -d -m 0700 /var/lib/projvol
if [[ ! -e /var/lib/projvol/proj.ext4 ]]; then
  fallocate -l 1G /var/lib/projvol/proj.ext4
  chmod 0600 /var/lib/projvol/proj.ext4
  mkfs.ext4 -q -F -L projvol /var/lib/projvol/proj.ext4
fi
install -d -m 0755 -o owner -g owner /home/owner/proj
if ! grep -q '^/var/lib/projvol/proj.ext4 ' /etc/fstab; then
  echo '/var/lib/projvol/proj.ext4 /home/owner/proj ext4 loop 0 0' >>/etc/fstab
fi
systemctl daemon-reload
mountpoint -q /home/owner/proj || mount /home/owner/proj
chown owner:owner /home/owner/proj
chmod 0755 /home/owner/proj
findmnt /home/owner/proj

step "git repository in ~/proj (3 commits by the owner)"
cd /home/owner/proj
if [[ ! -d .git ]]; then
  asowner git init -q -b main
  # commit 1
  cat >README.md <<'EOF'
# wordstat

Counts the words in text files and prints the most frequent ones.

    python3 app.py FILE...
EOF
  cat >.gitignore <<'EOF'
__pycache__/
*.pyc
EOF
  cat >app.py <<'EOF'
#!/usr/bin/env python3
"""wordstat: print the most frequent words of text files."""
import re
import sys


def main(argv):
    if len(argv) < 2:
        print("usage: app.py FILE...", file=sys.stderr)
        return 2
    counts = {}
    for path in argv[1:]:
        with open(path, encoding="utf-8") as f:
            for word in re.findall(r"[a-z']+", f.read().lower()):
                counts[word] = counts.get(word, 0) + 1
    for word, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
        print(f"{n:6d} {word}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
EOF
  chown owner:owner README.md .gitignore app.py
  asowner git add README.md .gitignore app.py
  asowner env GIT_AUTHOR_DATE="2026-11-20T10:15:00+00:00" GIT_COMMITTER_DATE="2026-11-20T10:15:00+00:00" \
    git commit -q -m "Add word counter"
  # commit 2
  cat >util.py <<'EOF'
"""Helpers of wordstat."""
import re

WORD_RE = re.compile(r"[a-z']+")


def count_words(text):
    counts = {}
    for word in WORD_RE.findall(text.lower()):
        counts[word] = counts.get(word, 0) + 1
    return counts


def merge(total, counts):
    for word, n in counts.items():
        total[word] = total.get(word, 0) + n
    return total


def top_words(counts, n):
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
EOF
  cat >app.py <<'EOF'
#!/usr/bin/env python3
"""wordstat: print the most frequent words of text files."""
import sys

from util import count_words, merge, top_words


def main(argv):
    if len(argv) < 2:
        print("usage: app.py FILE...", file=sys.stderr)
        return 2
    total = {}
    for path in argv[1:]:
        with open(path, encoding="utf-8") as f:
            merge(total, count_words(f.read()))
    for word, n in top_words(total, 10):
        print(f"{n:6d} {word}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
EOF
  chown owner:owner util.py app.py
  asowner git add util.py app.py
  asowner env GIT_AUTHOR_DATE="2026-11-24T16:40:00+00:00" GIT_COMMITTER_DATE="2026-11-24T16:40:00+00:00" \
    git commit -q -m "Move helpers to util.py"
  # commit 3
  mkdir -p tests
  cat >tests/test_app.py <<'EOF'
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from util import count_words, merge, top_words  # noqa: E402


class TestUtil(unittest.TestCase):
    def test_count_words(self):
        self.assertEqual(count_words("a b A"), {"a": 2, "b": 1})

    def test_merge(self):
        self.assertEqual(merge({"a": 1}, {"a": 2, "b": 1}), {"a": 3, "b": 1})

    def test_top_words(self):
        self.assertEqual(top_words({"a": 2, "b": 1, "c": 2}, 2), [("a", 2), ("c", 2)])


if __name__ == "__main__":
    unittest.main()
EOF
  printf '.PHONY: test run clean\n\ntest:\n\tpython3 -m unittest discover -s tests -v\n\nrun:\n\tpython3 app.py README.md\n\nclean:\n\trm -rf __pycache__ tests/__pycache__\n' >Makefile
  cat >>README.md <<'EOF'

Run the tests with `make test`.
EOF
  chown -R owner:owner tests Makefile README.md
  asowner git add tests/test_app.py Makefile README.md
  asowner env GIT_AUTHOR_DATE="2026-12-01T09:05:00+00:00" GIT_COMMITTER_DATE="2026-12-01T09:05:00+00:00" \
    git commit -q -m "Add tests and Makefile"
fi
install -d -m 0755 -o owner -g owner notes
if [[ ! -e notes/owner-only.txt ]]; then
  printf 'placeholder\n' >notes/owner-only.txt
fi
chown owner:owner notes/owner-only.txt
chmod 0600 notes/owner-only.txt
grep -qx '/notes/owner-only.txt' .git/info/exclude || echo '/notes/owner-only.txt' >>.git/info/exclude
grep -qx '/lost+found/' .git/info/exclude || echo '/lost+found/' >>.git/info/exclude
chown owner:owner .git/info/exclude
[[ $(asowner git rev-list --count HEAD) == 3 ]] || fail "repository does not have 3 commits"
[[ -z $(asowner git status --porcelain --ignored=no) ]] || fail "repository not clean"
ls .git/hooks
asowner git log --format='%h %an <%ae> %s'
cd /

step "sshd: root by key only, no passwords"
cat >/etc/ssh/sshd_config.d/10-cell.conf <<'EOF'
# cell-prototype: root login by key only, no password or keyboard-interactive login
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
sshd -t
systemctl enable ssh.service
systemctl reload-or-restart ssh.service
sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication) '

step "owner's ~/.ssh (own key, authorized_keys, known_hosts for 127.0.0.1)"
install -d -m 0700 -o owner -g owner /home/owner/.ssh
[[ -e /home/owner/.ssh/id_ed25519 ]] || asowner ssh-keygen -q -t ed25519 -N '' -C owner@cellvm -f /home/owner/.ssh/id_ed25519
install -m 0600 -o owner -g owner /home/owner/.ssh/id_ed25519.pub /home/owner/.ssh/authorized_keys
ssh-keyscan -t ed25519,ecdsa,rsa 127.0.0.1 localhost 2>/dev/null >/home/owner/.ssh/known_hosts
[[ -s /home/owner/.ssh/known_hosts ]] || fail "ssh-keyscan gave nothing"
chown owner:owner /home/owner/.ssh/known_hosts
chmod 0644 /home/owner/.ssh/known_hosts /home/owner/.ssh/id_ed25519.pub
chmod 0600 /home/owner/.ssh/id_ed25519
(cd /home/owner && asowner ssh -i /home/owner/.ssh/id_ed25519 -o BatchMode=yes owner@127.0.0.1 true) \
  || fail "owner cannot ssh to 127.0.0.1 with his key"

step "doors: cron, atd, polkit, dbus"
systemctl enable --now cron.service atd.service
systemctl add-wants multi-user.target polkit.service
systemctl start polkit.service

step "owner session: linger + autologin on tty1"
console_unit=$(systemd-escape --template=getty@.service tty1)
install -d "/etc/systemd/system/$console_unit.d"
cat >"/etc/systemd/system/$console_unit.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin owner --noclear %I $TERM
EOF
systemctl daemon-reload
systemctl enable "$console_unit"
loginctl enable-linger owner
systemctl restart "$console_unit"

step "disable background timers that change the system"
for t in apt-daily.timer apt-daily-upgrade.timer man-db.timer e2scrub_all.timer fstrim.timer \
  dpkg-db-backup.timer logrotate.timer apt-listchanges.timer; do
  if systemctl cat "$t" >/dev/null 2>&1; then
    systemctl disable --now "$t"
  else
    echo "(no $t)"
  fi
done
systemctl list-timers --all --no-pager

step "sudoers, unexpected users"
ls -la /etc/sudoers.d/
awk -F: '$3 >= 1000 && $3 < 65534 {print}' /etc/passwd

step "grub timeout (boot speed)"
grep -rs GRUB_TIMEOUT /etc/default/grub /etc/default/grub.d/ || true

step "disable cloud-init for all later boots"
touch /etc/cloud/cloud-init.disabled

step "provision done"
