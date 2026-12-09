"""Two concurrent views of distinct existing owner directories."""
import json


def run(t):
    x = t.start("folder /home/owner/proj rw\n")
    y = t.start("folder /home/owner/.config ro\n")
    actual = [t.agent(cell, "ls", "-1A", "/home/owner").stdout.splitlines() for cell in (x, y)]
    measured = t.root("python3", "-", x, y, input="""
import json, os, sys
rows = []
for number in sys.argv[1:]:
    with open('/var/lib/cell/cells/' + number + '/record.json') as f:
        rec = json.load(f)
    proc = '/proc/%d' % rec['holder_pid']
    rows.append([rec['uid'], os.stat(proc + '/ns/mnt').st_ino, sorted(os.listdir(proc + '/root/home/owner'))])
print(json.dumps(rows))
""")
    a, b = json.loads(measured.stdout)
    if actual != [["proj"], [".config"]] or [a[2], b[2]] != actual or a[0] == b[0] or a[1] == b[1]:
        raise AssertionError(f"visible names {actual}, root observed {a}, {b}")
    return "Distinct mount namespaces and UIDs. First saw only proj, second only .config"
