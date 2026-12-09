#!/bin/bash
# Environment safeguards of the test VM (not part of the cell design):
# 1. In this QEMU user network, 10.0.2.2 and fec0::2 give the guest access to the host's loopback.
#    The guest firewall blocks connections to both addresses from processes running with a nonzero UID.
# 2. The owner's project volume is mounted nosuid,nodev: a set-uid file that an agent leaves in ~/proj (on disk it
#    belongs to 1000) must not work outside the cell either (inside cells every given folder is nosuid,nodev).
set -euo pipefail
install -d -m 0755 /usr/local/lib/cellenv
cat > /usr/local/lib/cellenv/cellenv.nft <<'EOF'
table inet cellenv
delete table inet cellenv
table inet cellenv {
    chain out {
        type filter hook output priority 0; policy accept;
        ip daddr 10.0.2.2 meta skuid != 0 counter reject comment "server loopback via slirp (IPv4): closed for non-root"
        ip6 daddr fec0::2 meta skuid != 0 counter reject comment "server loopback via slirp (IPv6): closed for non-root"
    }
}
EOF
cat > /etc/systemd/system/cellenv-net.service <<'EOF'
[Unit]
Description=Test VM safeguard: non-root processes cannot reach the server loopback (10.0.2.2, fec0::2)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /usr/local/lib/cellenv/cellenv.nft

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable cellenv-net.service
systemctl restart cellenv-net.service
nft list table inet cellenv >/dev/null

# project volume: add nosuid,nodev to its fstab line (idempotent) and apply now
if grep -qE '^/var/lib/projvol/proj\.ext4[[:space:]]+/home/owner/proj[[:space:]]+ext4[[:space:]]+loop[[:space:]]' /etc/fstab; then
    sed -i -E 's#^(/var/lib/projvol/proj\.ext4[[:space:]]+/home/owner/proj[[:space:]]+ext4[[:space:]]+)loop([[:space:]])#\1loop,nosuid,nodev\2#' /etc/fstab
fi
grep -qE '^/var/lib/projvol/proj\.ext4[[:space:]]+/home/owner/proj[[:space:]]+ext4[[:space:]]+loop,nosuid,nodev[[:space:]]' /etc/fstab
systemctl daemon-reload
mount -o remount,nosuid,nodev /home/owner/proj
findmnt -no OPTIONS /home/owner/proj | grep -q nosuid
echo "cellenv: installed"
