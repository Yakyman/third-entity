#!/bin/bash
# install.sh - install the agent cell launcher.
#   In the VM, as root, from this folder:   bash ./install.sh        (used by bake)
#   On the server, into a running instance: bash ./install.sh NAME   (tar over vm_ssh, then the above)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if (($# == 1)); then
  . "$here/../../../bin/lib.sh"
  tar -C "$here" -cf - cell install.sh lib units \
    | vm_ssh "$1" bash -c 'rm -rf /root/cell-src && mkdir -m 0700 /root/cell-src && tar -C /root/cell-src --no-same-owner -xf - && cd /root/cell-src && bash ./install.sh && rm -rf /root/cell-src'
  exit $?
fi
(($# == 0)) || { echo "usage: install.sh [NAME]" >&2; exit 2; }
[[ $(id -u) == 0 ]] || { echo "install.sh: run as root inside the VM (or give an instance NAME on the server)" >&2; exit 1; }

python3 -c 'import seccomp' || { echo "install.sh: python3-seccomp missing" >&2; exit 1; }
install -d -m 0755 -o root -g root /usr/local/lib/cell
for f in cellcommon.py celldesc.py cellnet.py cellproc.py cellcore.py gate.py reaper.py; do
  install -m 0644 -o root -g root "$here/lib/$f" /usr/local/lib/cell/$f
done
rm -rf /usr/local/lib/cell/__pycache__
install -m 0755 -o root -g root "$here/cell" /usr/local/sbin/cell
install -m 0644 -o root -g root "$here/units/cell.slice" /etc/systemd/system/cell.slice
install -m 0644 -o root -g root "$here/units/cell-boot.service" /etc/systemd/system/cell-boot.service
install -d -m 0755 -o root -g root /var/lib/cell /var/lib/cell/cells
[[ -e /var/lib/cell/next ]] || { echo 1 > /var/lib/cell/next; chmod 0644 /var/lib/cell/next; }
# open/allow networks of cells are routed through the VM
printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/60-cell.conf
sysctl -q -w net.ipv4.ip_forward=1
systemctl daemon-reload
systemctl enable --quiet cell-boot.service
# compile the modules once as root so no cell ever needs a writable __pycache__
python3 -c 'import compileall,sys; sys.exit(not compileall.compile_dir("/usr/local/lib/cell", quiet=1))'
echo "cell launcher installed: /usr/local/sbin/cell, /usr/local/lib/cell, cell.slice, cell-boot.service"
