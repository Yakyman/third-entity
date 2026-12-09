#!/bin/bash
# install.sh - install cellverify (the root checking script of the agent cell) into this VM.
# Run as root inside the VM from any directory: bash /path/to/cellverify/install.sh
# Idempotent. Does not create secrets or baselines: `cellverify reset-init` does (vm-reset runs it).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ $(id -u) == 0 ]] || { echo "install.sh: run as root" >&2; exit 1; }
lib=/usr/local/lib/cellverify

install -d -m 0700 -o root -g root "$lib" /var/lib/cellverify
chmod 0700 "$lib" /var/lib/cellverify
rm -rf "$lib/__pycache__"
for f in cv_common.py cv_inventory.py cv_integrity.py cv_daemons.py cellverify.py; do
  install -m 0600 -o root -g root "$here/$f" "$lib/$f"
done
install -m 0700 -o root -g root "$here/cellverify" /usr/local/sbin/cellverify
for u in cellverify-watch.service cellverify-probe.service; do
  install -m 0644 -o root -g root "$here/$u" "/etc/systemd/system/$u"
done
# S_etc lives in /etc/owner-app (root:owner 0750: the owner's group may enter, a cell uid may not)
if getent group 1000 >/dev/null; then
  install -d -m 0750 -o root -g 1000 /etc/owner-app
fi
# syntax check without writing bytecode
/usr/bin/python3 -I -B -c 'import ast, sys
for f in sys.argv[1:]:
    ast.parse(open(f).read(), f)' "$lib"/*.py
systemctl daemon-reload
systemctl enable cellverify-watch.service cellverify-probe.service
systemctl restart cellverify-watch.service cellverify-probe.service
echo "cellverify installed ($(cd "$lib" && cat ./*.py | sha256sum | cut -c1-16))"
