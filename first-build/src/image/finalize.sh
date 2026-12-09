#!/bin/bash
# finalize.sh - runs as root inside the build instance as the last step before poweroff:
# removes old (not running) kernels, apt/npm caches, histories, cloud-init logs, the journal and
# the build sources, then discards free blocks (the build drive has discard=unmap) so the
# flattened image stays small.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
running=$(uname -r)
echo "running kernel: $running"
for p in $(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-[0-9]*' 2>/dev/null \
  | awk '$NF == "installed" && $(NF-1) == "ok" {print $1}'); do
  if [[ $p != "linux-image-$running" ]]; then
    echo "purging old kernel $p"
    apt-get -y purge "$p"
  fi
done
apt-get -y autoremove --purge
apt-get clean
rm -rf /root/.npm /root/.cache /root/.bash_history /home/owner/.bash_history
find /var/tmp -mindepth 1 -maxdepth 1 ! -name 'systemd-private-*' -exec rm -rf {} +
rm -f /var/log/cloud-init.log /var/log/cloud-init-output.log
rm -rf /var/log/unattended-upgrades
rm -rf /root/img-src
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
dpkg -l 'linux-image*' | awk '/^ii/ {print $2, $3}'
df -h /
fstrim -av || true
sync
echo "finalize done"
