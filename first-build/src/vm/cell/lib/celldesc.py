"""Description file of a cell. The description is untrusted input to a root program:
strict grammar, bounded sizes and numbers, absolute canonical paths only, every refusal -> UsageError
(the CLI exits 2 with the message on stderr)."""
import hashlib
import ipaddress
import os
import re
import stat

from cellcommon import (AGENT_LOGIN, OWNER_HOME, UsageError, open_nofollow)

DEFAULT_DESCRIPTION = """\
folder /home/owner/proj rw
folder /home/owner/.gitconfig ro
network closed
memory 2G
tasks 512
lifetime 7200
ask /home/owner/proj/notes/owner-only.txt
userns deny
"""

MAX_BYTES = 16384
MAX_LINE = 1024
MAX_DIRECTIVES = 32
MAX_FOLDERS = 16
MAX_ALLOW = 16
MAX_PATH = 1024
LIMITS = {
    "memory": (32 << 20, 4 << 30),   # cell.slice has MemoryMax=4G in total
    "tasks": (8, 2048),              # cell.slice has TasksMax=2048 in total
    "lifetime": (1, 86400),
}
DEFAULTS = {"network": "closed", "memory_max": 2 << 30, "tasks_max": 512, "lifetime_s": 7200,
            "userns": "deny"}
SIZE_RE = re.compile(r"([1-9][0-9]{0,12})([KMGT]?)")
LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
HOST_RE = re.compile(rf"(?=.{{1,253}}$){LABEL}(\.{LABEL})*")
PATH_CHARS = re.compile(r"[A-Za-z0-9._+@=,:~%/-]+")  # no spaces, quotes, control chars, globs


def _strip_comment(line):
    for i, ch in enumerate(line):
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _under(path, root):
    return path == root or path.startswith(root + "/")


def _check_path(path, what):
    if len(path) > MAX_PATH or not PATH_CHARS.fullmatch(path):
        raise UsageError(f"{what}: bad characters or too long: {path!r}")
    if not path.startswith("/") or "//" in path or path != "/" and path.endswith("/"):
        raise UsageError(f"{what}: not an absolute canonical path: {path}")
    if any(p in (".", "..") for p in path.split("/")[1:]):
        raise UsageError(f"{what}: '.' and '..' are refused: {path}")
    if os.path.normpath(path) != path:
        raise UsageError(f"{what}: not a canonical path: {path}")


def _size(s):
    m = SIZE_RE.fullmatch(s)
    if not m:
        raise UsageError(f"bad size: {s!r} (use e.g. 256M or 2G)")
    return int(m.group(1)) << {"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[m.group(2)]


def _int(s):
    if not re.fullmatch(r"[1-9][0-9]{0,9}", s):
        raise UsageError(f"bad number: {s!r}")
    return int(s)


def _bounded(key, value):
    lo, hi = LIMITS[key]
    if not lo <= value <= hi:
        raise UsageError(f"{key} {value} out of range [{lo}, {hi}]")
    return value


def parse(text):
    """Parse description TEXT (str). Returns the parsed dict stored in the record."""
    if len(text.encode("utf-8", "surrogateescape")) > MAX_BYTES:
        raise UsageError(f"description longer than {MAX_BYTES} bytes")
    if "\x00" in text:
        raise UsageError("description contains NUL bytes")
    d = {"folders": [], "network": None, "allow": [], "memory_max": None, "tasks_max": None,
         "lifetime_s": None, "ask": None, "userns": None}
    count = 0
    for no, raw in enumerate(text.split("\n"), 1):
        if len(raw) > MAX_LINE:
            raise UsageError(f"line {no}: longer than {MAX_LINE} characters")
        if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", raw.rstrip("\r")):
            raise UsageError(f"line {no}: control characters are refused")
        line = _strip_comment(raw.rstrip("\r")).strip(" \t")
        if not line:
            continue
        count += 1
        if count > MAX_DIRECTIVES:
            raise UsageError(f"line {no}: more than {MAX_DIRECTIVES} directives")
        tok = line.split()
        key, args = tok[0], tok[1:]

        def need(k, usage):
            if len(args) not in k:
                raise UsageError(f"line {no}: usage: {usage}")

        def once(field):
            if d[field] is not None:
                raise UsageError(f"line {no}: '{key}' given twice")

        try:
            if key == "folder":
                need((2, 3), "folder PATH rw|ro [noidmap]")
                path, mode = args[0], args[1]
                _check_path(path, "folder")
                if mode not in ("rw", "ro"):
                    raise UsageError(f"folder mode must be rw or ro, not {mode!r}")
                noidmap = False
                if len(args) == 3:
                    if args[2] != "noidmap":
                        raise UsageError(f"unknown folder option {args[2]!r} (only 'noidmap')")
                    if not _under(path, AGENT_LOGIN):
                        raise UsageError("'noidmap' is only allowed under /mnt/agent-login")
                    noidmap = True
                if not (path.startswith(OWNER_HOME + "/") or _under(path, AGENT_LOGIN)):
                    raise UsageError(f"folder {path}: must be under {OWNER_HOME}/ or {AGENT_LOGIN}")
                for f in d["folders"]:
                    if _under(path, f["path"]) or _under(f["path"], path):
                        raise UsageError(f"folder {path} overlaps folder {f['path']}")
                if len(d["folders"]) >= MAX_FOLDERS:
                    raise UsageError(f"more than {MAX_FOLDERS} folders")
                d["folders"].append({"path": path, "mode": mode, "noidmap": noidmap})
            elif key == "network":
                need((1,), "network closed|open|allow")
                once("network")
                if args[0] not in ("closed", "open", "allow"):
                    raise UsageError(f"network must be closed, open or allow, not {args[0]!r}")
                d["network"] = args[0]
            elif key == "allow":
                need((1,), "allow HOST")
                host = args[0].lower().rstrip(".")
                try:
                    ip = ipaddress.IPv4Address(host)
                    host = str(ip)
                except ValueError:
                    if not HOST_RE.fullmatch(host):
                        raise UsageError(f"bad host name {args[0]!r}") from None
                if len(d["allow"]) >= MAX_ALLOW:
                    raise UsageError(f"more than {MAX_ALLOW} allow lines")
                if host not in d["allow"]:
                    d["allow"].append(host)
            elif key == "memory":
                need((1,), "memory SIZE")
                once("memory_max")
                d["memory_max"] = _bounded("memory", _size(args[0]))
            elif key == "tasks":
                need((1,), "tasks N")
                once("tasks_max")
                d["tasks_max"] = _bounded("tasks", _int(args[0]))
            elif key == "lifetime":
                need((1,), "lifetime SECONDS")
                once("lifetime_s")
                d["lifetime_s"] = _bounded("lifetime", _int(args[0]))
            elif key == "ask":
                need((1,), "ask PATH")
                once("ask")
                _check_path(args[0], "ask")
                d["ask"] = args[0]
            elif key == "userns":
                need((1,), "userns deny|allow")
                once("userns")
                if args[0] not in ("deny", "allow"):
                    raise UsageError(f"userns must be deny or allow, not {args[0]!r}")
                d["userns"] = args[0]
            else:
                raise UsageError(f"unknown directive {key!r}")
        except UsageError as e:
            msg = str(e)
            raise UsageError(msg if msg.startswith("line ") else f"line {no}: {msg}") from None
    for k, v in DEFAULTS.items():
        if d[k] is None:
            d[k] = v
    if d["allow"] and d["network"] != "allow":
        raise UsageError("'allow' lines need 'network allow'")
    if d["ask"] and not any(_under(d["ask"], f["path"]) for f in d["folders"]):
        raise UsageError(f"ask {d['ask']}: must be inside a given folder")
    return d


def check_filesystem(d, variant):
    """Check the given folders and the ask file on the live system (no symlink anywhere, folder =
    directory or regular file, ask = regular file). Fills folder['kind'] and folder['idmap']."""
    for f in d["folders"]:
        fd = open_nofollow(f["path"])
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        if stat.S_ISDIR(st.st_mode):
            f["kind"] = "dir"
        elif stat.S_ISREG(st.st_mode):
            f["kind"] = "file"
        else:
            raise UsageError(f"folder {f['path']}: neither a directory nor a regular file")
        f["idmap"] = variant == "A" and not f["noidmap"]
    if d["ask"]:
        fd = open_nofollow(d["ask"])
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UsageError(f"ask {d['ask']}: not a regular file")


def sha256(text):
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def _unescape_mountinfo(s):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def is_fs_root_mount(path):
    """True if PATH is the mount point of a whole filesystem (mount root '/'), e.g. the proj volume."""
    with open("/proc/self/mountinfo") as f:
        for line in f:
            fields = line.split()
            if len(fields) > 4 and fields[3] == "/" and _unescape_mountinfo(fields[4]) == path:
                return True
    return False


def outside_links(d, limit=20, max_entries=100000):
    """A rw folder that is not a whole filesystem may hold files with hard links to
    names outside the folder. Walk it (lstat only, never follows symlinks, never opens files) and
    return paths whose inode has more names than are found inside the folder."""
    found = []
    for f in d["folders"]:
        if f["mode"] != "rw" or is_fs_root_mount(f["path"]):
            continue
        st0 = os.lstat(f["path"])
        if stat.S_ISREG(st0.st_mode):
            if st0.st_nlink > 1:
                found.append(f["path"])
            continue
        seen = {}
        n = 0
        for root, dirs, files in os.walk(f["path"]):
            keep = []
            for name in dirs:
                p = os.path.join(root, name)
                try:
                    s = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISDIR(s.st_mode) and s.st_dev == st0.st_dev:
                    keep.append(name)
            dirs[:] = keep
            for name in files:
                n += 1
                if n > max_entries:
                    found.append(f"{f['path']}: scan stopped after {max_entries} entries")
                    break
                p = os.path.join(root, name)
                try:
                    s = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(s.st_mode) and s.st_nlink > 1:
                    e = seen.setdefault((s.st_dev, s.st_ino), [s.st_nlink, 0, p])
                    e[1] += 1
            if n > max_entries:
                break
        for nlink, inside, p in seen.values():
            if inside < nlink:
                found.append(p)
    return found[:limit]
