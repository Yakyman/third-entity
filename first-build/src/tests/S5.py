"""Compare the cell home listing with the view observed by root through the holder PID."""
import json


def run(t):
    cell = t.start()
    listing = t.agent(cell, "ls", "-1A", "/home/owner").stdout.splitlines()
    measured = t.root("python3", "-", cell, input="""
import json, os, sys
with open('/var/lib/cell/cells/' + sys.argv[1] + '/record.json') as f:
    holder = json.load(f)['holder_pid']
print(json.dumps([sorted(os.listdir('/proc/%s/root/home/owner' % holder)),
                  sorted(os.listdir('/home/owner'))]))
""")
    view, owner = json.loads(measured.stdout)
    expected = owner if t.variant == "B1" else [".gitconfig", "proj"]
    if not {".ssh", ".bashrc", ".config", "Documents"}.issubset(owner):
        raise RuntimeError("control names missing in clean home")
    if sorted(listing) != expected or view != expected:
        raise AssertionError("cell and root directory listings: " + repr([listing, view]))
    return "Visible names: " + ", ".join(view)
