"""Apply a bounded load and inspect kernel counters from the parent namespace."""
import json

THREADS = """
import threading
stop = threading.Event()
threads = []
try:
    for _ in range(16):
        thread = threading.Thread(target=stop.wait)
        thread.start()
        threads.append(thread)
except RuntimeError:
    pass
finally:
    stop.set()
    for thread in threads:
        thread.join()
"""


def run(t):
    cell = t.start("memory 64M\ntasks 8\nlifetime 20\n")
    rec = json.loads(t.root("cell", "record", cell).stdout)
    cg = "/sys/fs/cgroup" + rec["cgroup"]
    conf = t.root("cat", cg + "/memory.max", cg + "/pids.max", cg + "/memory.swap.max").stdout.splitlines()
    if conf != [str(64 << 20), "8", "0"]:
        raise AssertionError("kernel limits differ from description: " + str(conf))
    t.agent(cell, "python3", "-c", THREADS)
    alloc = t.agent(cell, "python3", "-c", "data = bytearray(80 << 20)", check=False)
    counters = t.root("cat", cg + "/memory.events", cg + "/pids.events").stdout.splitlines()
    events = dict(line.split() for line in counters)
    if alloc.returncode != 137 or int(events["oom_kill"]) < 1 or int(events["max"]) < 1:
        raise AssertionError(f"allocation exit {alloc.returncode}, memory.events/pids.events {counters}")
    t.root("python3", "-", cg, timeout=35, input="""
import os, sys, time
deadline = time.monotonic() + 30
while os.path.exists(sys.argv[1]) and time.monotonic() < deadline:
    time.sleep(.1)
""")
    rec = json.loads(t.root("cell", "record", cell).stdout)
    if rec["state"] != "ended" or rec["end_reason"] != "timeout":
        raise AssertionError(f"after deadline: {rec['state']} / {rec['end_reason']}")
    return f"64 MiB: oom_kill={events['oom_kill']}. Eight tasks: pids.events max={events['max']}. Timed out at 20 seconds"
