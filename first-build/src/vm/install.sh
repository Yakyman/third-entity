#!/bin/bash
# Master installer of everything in the VM (run as root inside the VM by bin/bake).
# Installs the test-VM safeguard (env/), the cell service (cell/) and the checking script (cellverify/).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
for part in env cell cellverify; do
    if [ -f "$here/$part/install.sh" ]; then
        echo "install: $part"
        bash "$here/$part/install.sh"
    else
        echo "install: $part missing" >&2
        exit 1
    fi
done
# record what was installed (hashes of the source tree that was baked)
{
    echo "baked: $(date -Is)"
    ( cd "$here" && find . -type f ! -name '*.pyc' -print0 | sort -z | xargs -0 sha256sum )
} > /etc/cell-installed-src.sha256
chmod 0644 /etc/cell-installed-src.sha256
