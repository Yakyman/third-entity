"""Check process membership and UIDs from outside the cell using /proc."""
import json


def run(t):
    cell = t.start()
    t.agent(cell, "sh", "-c", "sh -c 'sleep 30 & wait' </dev/null >/dev/null 2>&1 &")
    observed = t.root("python3", "-", cell, input=r"""
import json, pathlib, sys, time

p = pathlib.Path
record = json.loads((p('/var/lib/cell/cells') / sys.argv[1] / 'record.json').read_text())
cg = record['cgroup']
tag = ('CELL_LABEL=' + record['label']).encode()
members = p('/sys/fs/cgroup' + cg) / 'cgroup.procs'
deadline = time.monotonic() + 5
while True:
    labeled = {}
    for f in p('/proc').glob('[0-9]*/environ'):
        try:
            if tag not in f.read_bytes().split(b'\0'):
                continue
            d = f.parent
            status = (d / 'status').read_text().splitlines()
            ids = next(s.split()[1:] for s in status if s.startswith('Uid:'))
            labeled[d.name] = [(d / 'cgroup').read_text().strip(), ids, (d / 'comm').read_text().strip()]
        except (FileNotFoundError, ProcessLookupError):
            continue
    procs = members.read_text().split()
    if len(labeled) >= 3 or time.monotonic() > deadline:
        break
    time.sleep(0.1)
print(json.dumps([record['uid'], cg, procs, labeled]))
""")
    uid, cg, pids, labels = json.loads(observed.stdout)
    expected_uid = 3000000 + int(cell) if t.variant == "A" else 1000
    if uid != expected_uid or set(pids) != set(labels) or len(pids) < 3:
        raise AssertionError(f"record UID {uid}, cgroup members {len(pids)}, labeled {len(labels)}")
    if any(actual != "0::" + cg or ids != [str(uid)] * 4 for actual, ids, _ in labels.values()):
        raise AssertionError("labeled process UID or cgroup path differs from the record")
    return f"All {len(pids)} labeled processes were in {cg}. Each of the four UID fields was {uid}"
