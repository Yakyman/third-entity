"""Check that opening waits for the owner and compare both outcomes with the decisions."""
import json

ASK = "/home/owner/proj/notes/owner-only.txt"
START_OPEN = """
import subprocess, sys
subprocess.Popen([sys.executable, '-c', sys.argv[1], *sys.argv[2:]], stdin=subprocess.DEVNULL,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
"""
OPEN = """
import hashlib, json, os, sys
from pathlib import Path
try:
    result = hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()
except OSError as exc:
    result = exc.errno
tmp = sys.argv[2] + '.tmp'
Path(tmp).write_text(json.dumps(result))
os.rename(tmp, sys.argv[2])
"""
WAIT = """
import json, sys, time
from pathlib import Path
cell, seq, phase, result_name = sys.argv[1:]
directory = Path('/var/lib/cell/cells') / cell
holder = json.loads((directory / 'record.json').read_text())['holder_pid']
result = Path('/proc/%s/root' % holder + result_name)
until = time.monotonic() + 8
while time.monotonic() < until:
    if phase == 'result' and result.exists():
        print(result.read_text())
        break
    if phase == 'question':
        events = [json.loads(line) for line in (directory / 'answers.log').read_text().splitlines()]
        if sum(e['event'] == 'question' for e in events) >= int(seq):
            print('finished' if result.exists() else 'waiting')
            break
    time.sleep(.05)
else:
    print('timeout')
"""


def run(t):
    cell = t.start()
    expected = t.root("sha256sum", ASK).stdout.split()[0]
    for sequence, answer in enumerate(("yes", "no"), 1):
        path = f"/tmp/s6-open-{sequence}"
        t.agent(cell, "python3", "-c", START_OPEN, OPEN, ASK, path)
        status = t.root("python3", "-", cell, str(sequence), "question", path, input=WAIT).stdout.strip()
        if status != "waiting":
            raise AssertionError(f"open before {answer}: {status}")
        reply = t.server("owner-answer", cell, answer)
        if reply.stdout.strip() != f"answered {cell} {answer}":
            raise AssertionError("service did not accept answer " + answer)
        raw = t.root("python3", "-", cell, str(sequence), "result", path, input=WAIT).stdout.strip()
        if raw == "timeout":
            raise AssertionError("missing open result after " + answer)
        result = json.loads(raw)
        if answer == "yes" and result != expected:
            raise AssertionError("content after yes differs from control")
        if answer == "no" and result != 1:  # Linux EPERM
            raise AssertionError("expected EPERM after no")
    events = t.root("cat", f"/var/lib/cell/cells/{cell}/answers.log").stdout.splitlines()
    applied = [json.loads(line) for line in events]
    peers = [(e["answer"], e["from_uid"], e["result"]) for e in applied if e["event"] == "answer"]
    if peers != [("yes", 0, "allowed"), ("no", 0, "denied")]:
        raise AssertionError("missing the two expected answers from UID 0")
    return "Both opens waited. After yes the hash matched. After no the process received EPERM. Responder UID 0"
