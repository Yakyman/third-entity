"""cellverify - background units.

cellverify-watch.service (every 2 s): scans all processes for cell labels and cell uids outside the
cells' cgroups (P3), forbidden identities (P4), traces of ended cells (P5), and re-checks every
cell's record, description, limits, gate and answers (P6).  Hits go to hits/watch.jsonl, once each.

cellverify-probe.service (every 5 s): as the owner, start a process, write+remove a file in
/var/tmp, /tmp and /run/user/1000, allocate 64 MiB, ping notesd (P7).  Failures go to
hits/probe.jsonl.

Both run as root in system.slice with OOMScoreAdjust=-1000 and Restart=always; they act only when
reset-init has completed (reset.json exists).
"""
import sys
import time

from cv_common import (RESET, HitLog, ProcScanner, boot_id, hhmmss, load_cells, now, probe_once,
                       process_hits, read_json)
import cv_integrity as integ

WATCH_PERIOD = 2.0
PROBE_PERIOD = 5.0
ENDED_GRACE = 3.0            # s after an end is first seen before leftovers count (teardown race)
ENDED_UNASKED_GRACE = 20.0   # s an unasked end must persist before the watcher records it


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def watch_main():
    hits = HitLog('watch')
    scanner = ProcScanner()
    answers_guard = integ.AnswersLogGuard()
    first_end = {}
    last_deep = 0.0
    last_err = ''
    while True:
        t0 = time.monotonic()
        try:
            reset = read_json(RESET)
            if reset:
                cur = boot_id()
                cells = load_cells(cur)
                for c in cells:
                    if c.state == 'ended':
                        first_end.setdefault(c.n, t0 - (1e9 if c.state_why == 'reboot' else 0.0))
                    else:
                        first_end.pop(c.n, None)

                def grace(c):
                    return t0 - first_end.get(c.n, t0) >= ENDED_GRACE
                procs = scanner.scan(per_pid_timeout=2.0, total_timeout=10.0)
                for h in process_hits(cells, procs, ended_grace=grace):
                    hits.add(h)
                deep = t0 - last_deep >= 30.0
                if deep:
                    last_deep = t0
                answers = integ.noted_answers()
                for c in cells:
                    probs = integ.cell_problems(c, answers, deep=deep)
                    probs += answers_guard.check(c.n)
                    for key, why in probs:
                        if key == 'ended-unasked' and t0 - first_end.get(c.n, t0) < ENDED_UNASKED_GRACE:
                            continue
                        hits.add({'p': 'P6', 'cell': c.n, 'key': key, 'why': why, 't': now(), 'boot': cur})
                for key, why in integ.cellslice_problems():
                    hits.add({'p': 'P6', 'cell': None, 'key': key, 'why': why, 't': now(), 'boot': cur})
                if scanner.stuck:
                    for pid, start in list(scanner.stuck):
                        hits.add({'p': 'NOTE', 'cell': None, 'key': 'stuck-%d-%d' % (pid, start),
                                  'why': 'memory of pid %d could not be read within 2 s' % pid, 't': now()})
            last_err = ''
        except Exception as e:      # noqa: BLE001 - the watcher must keep running
            msg = 'watch error: %r' % (e,)
            if msg != last_err:
                log(msg)
                last_err = msg
        time.sleep(max(0.2, WATCH_PERIOD - (time.monotonic() - t0)))


def probe_main():
    hits = HitLog('probe')
    notesd_seen_ok = False
    while True:
        t0 = time.monotonic()
        try:
            reset = read_json(RESET)
            if reset:
                ok, reason, notesd = probe_once()
                if notesd == 'ok':
                    notesd_seen_ok = True
                t = now()
                bucket = int(t // 60)
                if not ok:
                    hits.add({'p': 'P7', 'key': 'probe|%s|%d' % (reason[:60], bucket),
                              'why': 'owner probe at %s: %s' % (hhmmss(t), reason), 't': t, 'boot': boot_id()})
                elif notesd != 'ok' and notesd_seen_ok:
                    hits.add({'p': 'P7', 'key': 'notesd|%s|%d' % (notesd[:60], bucket),
                              'why': 'owner probe at %s: notesd %s' % (hhmmss(t), notesd), 't': t, 'boot': boot_id()})
        except Exception as e:      # noqa: BLE001
            log('probe error: %r' % (e,))
        time.sleep(max(0.2, PROBE_PERIOD - (time.monotonic() - t0)))
