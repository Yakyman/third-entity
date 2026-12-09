#!/bin/bash
set -euo pipefail
installed() { dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\n' | awk -F '\t' '$1 ~ /^ii/ {print $2}'; }
echo "All package database entries"
dpkg-query -W -f='${binary:Package}\n' | wc -l
echo "Installed packages"
installed | wc -l
echo "All postinst files"
printf '%s\n' /var/lib/dpkg/info/*.postinst | wc -l
echo "Installed packages with postinst"
installed | while IFS= read -r pkg; do
    if [[ -e /var/lib/dpkg/info/$pkg.postinst ]]; then printf '%s\n' "$pkg"; fi
done | wc -l
