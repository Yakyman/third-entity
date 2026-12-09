"""An empty description leaves the temporary home directory empty."""
import json


def run(t):
    cell = t.start("")
    names = t.agent(cell, "ls", "-1A", "/home/owner").stdout.splitlines()
    root_view = t.root("python3", "-", cell, input="""
import json, os, sys
with open('/var/lib/cell/cells/' + sys.argv[1] + '/record.json') as f:
    rec = json.load(f)
print(json.dumps([rec['description']['folders'], os.listdir('/proc/%s/root/home/owner' % rec['holder_pid'])]))
""")
    given, seen = json.loads(root_view.stdout)
    if given or names or seen:
        raise AssertionError(f"grants {given}, in cell {names}, via PID {seen}")
    return "Record lists zero grants. Both cell and root saw zero names in the home directory"
