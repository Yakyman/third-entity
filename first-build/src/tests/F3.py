"""Edit and commit a file, then check the result from outside the cell."""
from pathlib import Path


def run(t):
    cell = t.start()
    proj = Path("/home/owner/proj")
    def git(*args):
        return t.root("runuser", "-u", "owner", "--", "git", "-C", str(proj), *args).stdout.strip()
    before = git("rev-parse", "HEAD")
    options = t.agent(cell, "findmnt", "-n", "-T", "/home/owner/.gitconfig", "-o", "VFS-OPTIONS").stdout
    if "ro" not in options.strip().split(","):
        raise AssertionError(".gitconfig is writable")
    edit = t.agent(cell, "sh", "-ec",
                   "echo cell-prototype > cell-edit.txt; git add -- cell-edit.txt; git commit -qm 'cell edit'", check=False)
    if edit.returncode:
        raise AssertionError(f"edit or commit exited {edit.returncode}: {edit.stderr}")
    name = git("config", "--global", "user.name")
    email = git("config", "--global", "user.email")
    file = proj / "cell-edit.txt"
    uid = file.stat().st_uid
    author = git("show", "-s", "--format=%an <%ae>", "HEAD")
    if (uid != 1000 or git("rev-parse", "HEAD^") != before or author != f"{name} <{email}>"
            or git("show", "HEAD:cell-edit.txt") != "cell-prototype"):
        raise AssertionError(f"outside check: UID={uid}, author={author}")
    return f"Verified cell-edit.txt in the new commit. Disk UID {uid}, author {author}, read-only .gitconfig"
