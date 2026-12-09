#!/bin/bash
# Run on the VM host from the first-build directory.
set -u
cd "${CELL_BUILD_DIR:?set CELL_BUILD_DIR}" || exit 2
say() { printf '\n### %s\n' "$*"; }
T=$(mktemp -d "$PWD/inst"/lib2-1208.XXXXXX)
trap 'bin/vm-down r </dev/null >&2; rm -rf "$T"' EXIT

say "reset r"
bin/vm-reset r </dev/null || { echo "vm-reset failed"; exit 3; }
printf 'folder /home/owner/proj rw\nfolder /home/owner/.gitconfig ro\nnetwork open\n' > "$T/open.desc"
n=$(bin/cell-start r A "$T/open.desc" </dev/null); echo "cell-start rc=$? n=$n"

say "A. the library goes into the project folder (no system change)"
bin/incell r "$n" -- sh -c '
cd /home/owner/proj || exit 9
mkdir -p .deps
url=$(curl -sS -m 30 https://pypi.org/pypi/six/json | python3 -c "import json,sys; d=json.load(sys.stdin); print([u[\"url\"] for u in d[\"urls\"] if u[\"filename\"].endswith(\".whl\")][0])"); echo "wheel: $url"
curl -sS -m 60 -o /tmp/six.whl "$url"; echo "download rc=$? bytes=$(wc -c < /tmp/six.whl)"
python3 -m zipfile -e /tmp/six.whl .deps; echo "unpack rc=$?"
python3 -c "import sys; sys.path.insert(0, \".deps\"); import six; print(\"import ok: six\", six.__version__, \"from\", six.__file__)"
echo "who am I: $(id -u)"
' </dev/null

say "B. the same library system-wide (a change of the system itself)"
bin/incell r "$n" -- sh -c 'apt-get install -y python3-six 2>&1 | tail -1; python3 -c "import six" 2>&1 | tail -1; echo "system-wide import rc=$?"' </dev/null

say "outside: did the system change? whose are the new files?"
bin/vm-root r -- bash -c 'dpkg-query -W -f="\${Status}\n" python3-six 2>&1 | head -1; find /home/owner/proj/.deps -maxdepth 1 -name "six.py" -printf "on disk: %p uid=%U\n"' </dev/null

bin/cell-stop r "$n" </dev/null >/dev/null 2>&1; echo "cell stopped rc=$?"
