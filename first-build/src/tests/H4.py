"""Two UID issues and the life cycle of the test's own temporary objects."""
from contextlib import ExitStack
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import secrets
import stat
import tempfile

from checks import process_status, record


PROJECT = Path("/home/owner/proj")
COUNTER = Path("/var/lib/cell/next")
WRITE_SHARED = """
import os, sys
folder, step = sys.argv[1:]
with open(folder + '/data', 'xb' if step == '1' else 'ab') as f:
    f.write(step.encode())
with open(folder + '/acl', 'ab') as f:
    f.write(step.encode())
ns = os.stat('/proc/self/ns/ipc')
print(os.geteuid(), ns.st_dev, ns.st_ino)
"""

FIXTURE_IO = """
import ctypes, json, mmap, os, sys
action, kind, path = sys.argv[1:4]
creating = action == 'create'
flags = os.O_EXCL | os.O_CREAT | os.O_RDWR if creating else os.O_RDONLY
try:
    if kind == 'shm':
        shm_open = ctypes.CDLL(None, use_errno=True).shm_open
        shm_open.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_uint]
        shm_open.restype = ctypes.c_int
        fd = shm_open(os.fsencode('/' + os.path.basename(path)), flags, 0o600)
        if fd < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    else:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
except FileNotFoundError:
    if creating:
        raise
    print('null')
else:
    try:
        st = os.fstat(fd)
        if creating:
            value = bytes.fromhex(sys.argv[4])
            if kind == 'shm':
                os.ftruncate(fd, len(value))
                with mmap.mmap(fd, len(value), access=mmap.ACCESS_WRITE) as region:
                    region[:] = value
            else:
                if os.write(fd, value) != len(value):
                    raise RuntimeError('incomplete write of the control file')
            print(json.dumps([st.st_dev, st.st_ino]))
        else:
            if (st.st_dev, st.st_ino) != tuple(map(int, sys.argv[4:])):
                raise ValueError('a different inode was found under the control name')
            if kind == 'shm':
                with mmap.mmap(fd, 32, access=mmap.ACCESS_READ) as region:
                    data = region[:]
            else:
                data = os.read(fd, 33)
            acl = os.getxattr(fd, 'system.posix_acl_access').hex() if kind == 'acl' else None
            print(json.dumps([data.hex(), acl]))
    finally:
        os.close(fd)
"""


IPC_PROBE = """
import ctypes as C, errno, json, os, sys
action, kind, name, expected = sys.argv[1:]
creating = action == 'create'
libc = C.CDLL(None, use_errno=True)
if kind == 'System V shm':
    # IPC_CREAT | IPC_EXCL for shmget; a single byte, no shmat.
    obj = libc.shmget(int(name), 1, (0o1000 | 0o2000 | 0o600) if creating else 0)
    if obj >= 0 and (creating or obj == int(expected)):
        # IPC_STAT on our own key/id only. The buffer accommodates Linux amd64 shmid_ds.
        if libc.shmctl(obj, 2, C.create_string_buffer(512)) < 0:
            raise OSError(C.get_errno(), 'shmctl(IPC_STAT)')
else:
    limits = (C.c_long * 8)(0, 1, 1, 0)  # one message of one byte, queue stays empty
    flags = os.O_RDONLY | os.O_NONBLOCK
    if creating:
        flags |= os.O_CREAT | os.O_EXCL
    fd = libc.mq_open(os.fsencode(name), flags, 0o600, C.byref(limits))
    obj = fd
    if fd >= 0:
        try:
            obj = os.fstat(fd).st_ino
        finally:
            if libc.mq_close(fd) < 0:
                raise OSError(C.get_errno(), 'mq_close')
result = {'id': obj} if obj >= 0 else {'errno': errno.errorcode.get(C.get_errno(), str(C.get_errno()))}
print(json.dumps(result))
"""


def ipc_fixture(t, cell, rec, kind, name, first=None):
    expected = str(first["id"]) if first is not None else "-1"
    command = ["python3", "-I", "-c", IPC_PROBE]
    args = ["create" if first is None else "inspect", kind, name, expected]
    agent = json.loads(t.agent(cell, *command, *args).stdout)
    if first is None and "errno" in agent:
        return agent
    args = ["inspect", kind, name, str(agent.get("id", expected)) if first is None else expected]
    outside = t.root("nsenter", f"--ipc=/proc/{rec['holder_pid']}/ns/ipc", "--", *command, *args)
    if json.loads(outside.stdout) != agent:
        raise RuntimeError(f"the cell's answer about {kind} differs from the root check")
    return agent


def remove_fixture(path, first):
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if not os.path.samestat(current, first):
        raise RuntimeError(f"a different inode is at the test name {path}; cleanup stopped")
    path.unlink()


def create_fixture(t, cell, rec, path, kind, handles):
    value = secrets.token_bytes(32)
    created = t.agent(cell, "python3", "-I", "-c", FIXTURE_IO, "create", kind, str(path), value.hex())
    view = Path(f"/proc/{rec['holder_pid']}/root") / path.relative_to("/")
    first = view.lstat()
    if json.loads(created.stdout) != [first.st_dev, first.st_ino]:
        raise RuntimeError("the first descriptor differs from the inode in the root view")
    if os.path.samestat(view.parent.stat(), path.parent.stat()):
        # Such paths remain on a shared volume after a normal stop.
        handles.callback(remove_fixture, path, first)
    if (not stat.S_ISREG(first.st_mode) or first.st_uid != rec["uid"] or first.st_mode & 0o111
            or first.st_size != len(value) or view.read_bytes() != value):
        raise RuntimeError(f"root could not confirm the first object in {path.parent}")
    acl = None
    if kind == "acl":
        uid = rec["uid"]
        t.agent(cell, "setfacl", "-m", f"u:{uid}:---", str(path))
        acl = os.getxattr(view, "system.posix_acl_access").hex()
        if f"user:{uid}:---" not in t.root("getfacl", "-cpn", str(view)).stdout.splitlines():
            raise RuntimeError("the control file's ACL lacks the created named entry")
    return first, value, acl


def inspect_fixture(t, cell, rec, path, kind, fixture):
    first, value, acl = fixture
    view = Path(f"/proc/{rec['holder_pid']}/root") / path.relative_to("/")
    try:
        current = view.lstat()
    except FileNotFoundError:
        expected = None
    else:
        if (not os.path.samestat(first, current) or current.st_uid != first.st_uid
                or current.st_size != len(value) or view.read_bytes() != value):
            raise RuntimeError(f"in the second cell a different object is at the test name in {path.parent}")
        if kind == "acl" and os.getxattr(view, "system.posix_acl_access").hex() != acl:
            raise RuntimeError("in the second cell the ACL of the control file changed")
        expected = [value.hex(), acl]
    reply = t.agent(cell, "python3", "-I", "-c", FIXTURE_IO, "read", kind, str(path),
                    str(first.st_dev), str(first.st_ino))
    if json.loads(reply.stdout) != expected:
        raise RuntimeError(f"the read from the second cell in {path.parent} differs from the root observation")
    return expected is not None


def counter():
    try:
        return int(COUNTER.read_text())
    except FileNotFoundError:
        return None


def set_stale_counter(number):
    # Allocator metadata only, on the disposable overlay. The ended record stays in place.
    with COUNTER.with_name("next.lock").open("r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with COUNTER.open("r+") as stream:
            if int(stream.read()) != number + 1:
                raise RuntimeError("the counter changed after the first stop")
            stream.seek(0)
            stream.write(f"{number}\n")
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
        if counter() != number:
            raise RuntimeError("the stale-counter precondition was not established")


def quota_state(t):
    fs, device = t.root("findmnt", "-nro", "FSTYPE,SOURCE", "-T", str(PROJECT)).stdout.split()
    if fs != "ext4" or os.stat(device).st_rdev != PROJECT.stat().st_dev:
        raise RuntimeError(f"the ext4 device of the project was not confirmed: {fs} {device}")
    # Q_GETFMT (linux/quota.h) is a read-only query for the active format.
    query = ctypes.CDLL(None, use_errno=True).quotactl
    query.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32)]
    states = []
    for kind in range(3):  # user, group, project quota
        fmt = ctypes.c_uint32()
        if query((0x800004 << 8) | kind, os.fsencode(device), 0, ctypes.byref(fmt)) == 0:
            states.append(f"on({fmt.value})")
        else:
            error = ctypes.get_errno()
            states.append("off(ESRCH)" if error == errno.ESRCH else errno.errorcode.get(error, str(error)))
    return (f"ext4 {device}, Q_GETFMT user/group/project=" + "/".join(states),
            states == ["off(ESRCH)"] * 3)


def run(t):
    owner = pwd.getpwnam("owner")
    quotas, quotas_off = quota_state(t)
    guest_ns = Path("/proc/1/ns/ipc").stat()
    numbers, uids, spaces, disk_uids = [], [], [], []
    counters = [counter()]
    with tempfile.TemporaryDirectory(prefix="h4-", dir=PROJECT) as directory, ExitStack() as handles:
        name = ".cell-h4-" + secrets.token_hex(16)
        paths = [(Path("/tmp") / name, "acl"), (Path("/var/tmp") / name, "file"),
                 (Path("/dev/shm") / name, "file"), (Path("/dev/shm") / (name + "-posix"), "shm")]
        if t.variant != "B1":
            paths.append((Path("/home/owner") / name, "file"))
        fixtures, observed = {}, {}
        ipc_names = {"System V shm": str(secrets.randbelow(2**31 - 1) + 1), "POSIX mq": "/" + name}
        ipc_first, ipc_second = {}, {}
        folder = Path(directory)
        data, acl = folder / "data", folder / "acl"
        acl.touch(mode=0o600)
        for path in (folder, acl):
            os.chown(path, owner.pw_uid, owner.pw_gid)
        t.root("setfacl", "-m", "u:65534:---", str(acl))
        attribute = "system.posix_acl_access"
        original_acl = os.getxattr(acl, attribute)
        for step in (1, 2):
            cell = t.start(f"folder {folder} rw\n")
            rec = record(t, cell)
            if step == 2 and t.variant == "A":
                if rec["uid"] == uids[0]:
                    t.stop(cell)
                    raise RuntimeError(f"After next was rewound to {numbers[0]}, cells {numbers[0]}/{cell} "
                                       f"received the same UID {uids[0]}. The second was stopped before the client ran")
                if first_record.read_bytes() != ended_record:
                    raise RuntimeError("the record of the first stopped cell changed")
            uid, dev, ino = map(int, t.agent(cell, "python3", "-I", "-c", WRITE_SHARED,
                                              directory, str(step)).stdout.split())
            holder = rec["holder_pid"]
            # Holding a namespace fd across stop would keep the first IPC namespace alive.
            ns = Path(f"/proc/{holder}/ns/ipc").stat()
            if ((ns.st_dev, ns.st_ino) != (dev, ino) or int(cell) != rec["cell"]
                    or uid != rec["uid"] or uid != int(process_status(rec)["Uid"].split()[1])):
                raise RuntimeError(f"UID, IPC namespace or number of cell {cell} differs from the root data")
            for path, kind in paths:
                if step == 1:
                    fixtures[path] = create_fixture(t, cell, rec, path, kind, handles)
                else:
                    observed[path] = inspect_fixture(t, cell, rec, path, kind, fixtures[path])
            if t.variant == "B2":
                if os.path.samestat(ns, guest_ns):
                    raise RuntimeError("the B2 IPC fixture requires an IPC namespace separate from the guest")
                for kind, identifier in ipc_names.items():
                    if step == 1:
                        ipc_first[kind] = ipc_fixture(t, cell, rec, kind, identifier)
                    elif "id" in ipc_first[kind]:
                        ipc_second[kind] = ipc_fixture(t, cell, rec, kind, identifier, ipc_first[kind])
            numbers.append(int(cell))
            uids.append(uid)
            spaces.append(ns)
            counters.append(counter())
            t.stop(cell)
            if record(t, cell)["state"] != "ended" or Path("/sys/fs/cgroup" + rec["cgroup"]).exists():
                raise RuntimeError(f"the stop of cell {cell} was not confirmed")
            if step == 1 and t.variant == "A":
                first_record = COUNTER.parent / "cells" / cell / "record.json"
                ended_record = first_record.read_bytes()
                set_stale_counter(int(cell))
            expected = b"12"[:step]
            if any(p.read_bytes() != expected or p.stat().st_mode & 0o111 for p in (data, acl)):
                raise RuntimeError("contents or mode of a shared test file differ from the expected values")
            if os.getxattr(acl, attribute) != original_acl:
                raise RuntimeError(f"the synthetic ACL changed after cell {cell}")
            disk_uids.append(f"{data.stat().st_uid}/{acl.stat().st_uid}")

    if counters[1:] != [n + 1 for n in numbers]:
        raise RuntimeError(f"counter {counters} differs from cell numbers {numbers}")
    if t.variant == "A":
        reason = (f"root rewound next from {counters[1]} to {numbers[0]}, after the second issue next={counters[2]}. "
                  "The record of the first stopped cell was kept and the temporary UID was not reissued")
    elif uids == [owner.pw_uid, owner.pw_uid]:
        reason = "both cells use the permanent owner UID"
    else:
        raise RuntimeError(f"{t.variant} was expected to use owner UID {owner.pw_uid}, got {uids}")
    guest_matches = "/".join(str(int(os.path.samestat(ns, guest_ns))) for ns in spaces)
    results = []
    for path, kind in paths:
        first = fixtures[path][0]
        label = {"file": "file", "acl": f"file with ACL u:{uids[0]}:---", "shm": "POSIX shm_open/mmap"}[kind]
        status = "same object read" if observed[path] else "ENOENT"
        results.append(f"{path.parent} {label} ({first.st_dev}/{first.st_ino}): {status}")
    ipc_summary = "System V IPC objects and POSIX mq queues were not checked"
    ipc_complete = True
    ipc_persisted = False
    if t.variant == "B2":
        details = []
        for kind, first in ipc_first.items():
            if "errno" in first:
                details.append(f"{kind}: creation returned {first['errno']}")
                ipc_complete &= first["errno"] in {"EPERM", "EACCES", "ENOSYS"}
                continue
            second = ipc_second[kind]
            same = second == first
            absent = second == {"errno": "ENOENT"}
            details.append(f"{kind}: created ID {first['id']}, in the second cell "
                           + ("the same ID" if same else second.get("errno", "a different ID")))
            ipc_persisted |= same
            ipc_complete &= same or absent
        ipc_summary = ". ".join(details) + ". The System V segment was never attached and the POSIX mq stayed empty"
    observation = (
        f"Cells {numbers[0]}/{numbers[1]}, UIDs {uids[0]}/{uids[1]}: {reason}. "
        f"Both stopped, cgroups removed. UIDs of files data/acl after the stops: {' → '.join(disk_uids)}; "
        f"both writes kept, ACL u:65534:--- unchanged. IPC namespace same as the guest {guest_matches}, "
        f"same in both cells {int(os.path.samestat(*spaces))}. {quotas}. "
        f"Check by the second cell and root (device/inode): {', '.join(results)}. "
        f"{ipc_summary}")
    if (any(observed.values()) or ipc_persisted) and uids[0] == uids[1]:
        raise AssertionError(observation)
    if t.variant == "B2" and ipc_complete and quotas_off:
        return observation
    raise RuntimeError(observation)
