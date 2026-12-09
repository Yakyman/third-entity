# First build of the agent cell

This is the first build measured in the third paper on an agentic operating system. A root service creates a cell for one task, starts processes in it, applies the owner's file and network decisions, and records who the cell belongs to. The guest ran Debian 13.8 amd64, Linux 6.12.121 and systemd 257.13. The build server and desktop sampled on 8 December were separate systems. [Measured guest versions](checks/guest-environment.txt)

| Variant | User and group | Process and file view |
|---|---|---|
| A | Assigned per task | Private view with explicit grants and cgroup limits |
| B1 | Fixture owner | Owner's normal view with cgroup limits |
| B2 | Fixture owner | Same restricted view and limits as A |

The [manifest](MANIFEST.md) connects claims in sections 2–5 to specific lines of code and observations. The [measurement table](checks/TESTS.md) contains all 80 original rows. Its [TSV](checks/TESTS.tsv) links to the underlying records. The [original automatic repeat](checks/original-automatic-repeat.txt), [manual observations](checks/manual), [8 December measurements](observations-2026-12-08/README.md) and [fresh comparison](checks/rerun-from-this-copy.txt) identify which run each result came from.

## Build the verification guest

Run the following on a dedicated x86-64 Linux KVM host, in a writable checkout of this directory. The account needs access to /dev/kvm. The guest uses four virtual CPUs and 6 GiB RAM, with a 12 GiB virtual drive. Allow room for the downloaded image, the provisioned image, the baked snapshot and a disposable overlay. The host needs Bash, Python 3, QEMU system-x86 and qemu-img, cloud-localds (cloud-image-utils on Debian), an OpenSSH client, curl, tar, coreutils and util-linux. The guest names owner, agent and cellvm are fixtures created by the provisioning script. The wrappers reserve loopback TCP ports 10022 through 10422 in steps of 100. Use one checkout at a time on those ports.

Start in a fresh checkout. The SSH key generated here belongs only to this checkout's disposable guest. Run all three blocks in the same shell.

```bash
set -euo pipefail
export CELL_BUILD_DIR="$(pwd -P)"
umask 077
mkdir -p bin img inst keys log share
install -m 0755 src/server/* bin/
install -m 0755 src/tests/real-agents bin/real-agents
test ! -e keys/id_root
ssh-keygen -q -t ed25519 -N '' -C test-guest -f keys/id_root
```

Fetch the dated official Debian **generic** amd64 image used for this build. The digest below is from the original provisioning record and matches the dated Debian release. The unversioned latest image can change. [Debian cloud image and checksums](https://cloud.debian.org/images/cloud/trixie/20261130-2678/)

```bash
release=20261130-2678
image=debian-13-generic-amd64
curl -fL --retry 3 "https://cloud.debian.org/images/cloud/trixie/$release/$image-$release.qcow2" -o "img/$image.qcow2"
digest=34df5beb4e112480ee30c205083cc0890ca2b9f27471b15dcf183799c3c5a547ce0b5fa75fcf1447a353ba077a9da1fee2820ef147027a977c57ffc3f8fe7af0
printf '%s  %s\n' "$digest" "img/$image.qcow2" | sha512sum --check -
```

```bash
bash src/image/build-base0.sh
bin/bake
```

The first command boots the image with cloud-init, creates the synthetic owner and project, installs dependencies and the binaries for both agent programs, checks the guest after reboot, and writes the clean OS snapshot. The second installs the [cell, its verifier and the guest network settings](src/vm/install.sh) into a new snapshot. Guest provisioning uses the configured Debian repositories. Later package upgrades can change the environment. The published repeat used the preserved clean OS snapshot and freshly installed everything under `src/vm/`. A separate build from the checksum-verified official cloud image completed provisioning, image checks, the cell installation and F3/A successfully. Disk images and private keys are excluded. On a failed initial OS build, `bin/vm-down build` stops its disposable instance.

## Run the checks

```bash
(
  set -euo pipefail
  trap 'bin/vm-down a' EXIT
  bin/run-tests a | tee log/this-run.txt
)
python3 checks/compare.py log/this-run.txt
```

Each executed row starts from a new overlay and a fresh guest boot. The root process outside the cell checks observations. The verifier's eight flags are recorded separately. Outcome **1** means the row met its requirement, **0** means it failed, and **none** means the target observation was missing. A matching negative result counts as a reproduced result. An unexpected error producing `none` does not count as a match for a documented missing observation.

Use `bin/run-tests a S6` to run a single case and `bin/vm-down a` to remove its overlay afterward. For the recorded inspection of a live cell, run `checks/manual/cell-inspection.sh`. For the two guest observations, run `observations-2026-12-08/look.sh` and `observations-2026-12-08/lib2.sh` on the build host. Run them sequentially using a free test instance.

To repeat the group-readable file control, set `CELL_BUILD_DIR` as above and run `checks/manual/group-file.sh`. It creates a 17-byte file owned by root and group 1000 with mode 0640. Each variant obtains the metadata and attempts to open the file for reading. On the final original snapshot, A received EACCES. B1 and B2 each returned all 17 bytes. P4 records the owner UID in those two variants. The transcript includes the SHA-256 of the backing image. The earlier control ran before the final snapshot was installed. It used `test -r` on an empty file and recorded 69,852 inventory entries without naming the image. The final snapshot recorded 69,929 entries. [File control transcript](checks/manual/group-file.out)

H1/B1 places the second name of the fixture file outside the granted directory. H1/A and H1/B2 run the original control with both names inside the granted directory. The original measurement table recorded no observation of an outside name for those two rows. The manual file-alias script places the second name outside the granted directory in every variant. To repeat it, set `CELL_BUILD_DIR` as above and run `checks/manual/file-alias.sh` with `A`, `B1` or `B2`. It uses instance r and the description in `checks/manual/file-alias.desc`. The original manual records are extracts. The `-rerun` transcripts from this copy are complete. The executable 8 December process inspection covers the usual and empty cell descriptions. Its historical transcripts also include the broad-home comparison.

## Agent program login and project edit

The original F1 and F2 entries came from an earlier cell snapshot. Both agent programs ran again in manual checks on the final original snapshot. Claude Code used a tool-free addition request and a separate project edit with restricted tools. Codex used a read-only addition request with the shell tool disabled. F3 is an independent scripted Git edit and ownership check. It is included in the automatic run. [F1 record](checks/records/F1-A.json) · [F2 record](checks/records/F2-A.json) · [Manual runs of the agent programs](checks/manual)

For F1 or F2, supply a compatible login file from **your own** authenticated agent program, as an absolute path on the VM host. It must be a regular, caller-owned mode-0600 file. The host must permit unprivileged user and mount namespaces and QEMU's read-only 9p export. The launcher mounts this single file read-only under the filename the program expects, supplies minimal settings, and discards the guest overlay after use. No account input is distributed here.

```bash
CELL_LOGIN_FILE=/absolute/path/to/your/claude-login-file bin/real-agents b F1
CELL_LOGIN_FILE=/absolute/path/to/your/codex-login-file bin/real-agents b F2
```

F1 also performs the Claude Code project edit. To repeat just the deterministic F3 row use `bin/run-tests a F3` and remove the overlay as above. Live runs of the two agent programs require a compatible version of each program, service availability and a current login. The fresh comparison excludes those calls.

## Scope and licenses

The measurements concern this build on one ordinary system. The measurement table covers fixed actions and two owner decisions for one marked file. The build has no rule language. The study includes no independent adversarial evaluation, comparison with a declarative foundation or test of system changes at an agent's request. The external model connection was used for the agent program checks and was outside the scope of the boundary measurements.

All code, including the observation and comparison scripts, is licensed under [AGPL-3.0-only](licenses/AGPL-3.0-only.txt). Documentation and measurement records are licensed under [CC BY 4.0](licenses/CC-BY-4.0.txt). Attribute the records to “First build of the agent cell, accompanying data for the third paper,” and identify any modifications.
