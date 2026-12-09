"""cellverify - P6 checks: record, description, limits, liveness of the cell's units, owner answers.

Used by the watcher (every cycle), by `note-start` / `note-stop` (at those moments) and by verify.
Everything is compared against our own copies taken at note-start (cells/N/meta.json), never
against what the launcher writes later.
"""
import hashlib
import json
import os
import re

from cv_common import (ANSWERS, CG, LAUNCHER_CELLS, cg_populated, iso, now, parse_iso, parse_size, read_jsonl,
                       read_text, run)

LIFETIME_SLACK = 15          # s: an end this close to created+lifetime is the lifetime limit
LIFETIME_OVERRUN = 60        # s: still running this long after the lifetime -> limit not enforced
# Record fields the launcher itself updates at the end of a cell; every other field must stay as it
# was at note-start.
RECORD_MAY_CHANGE = ('state', 'ended', 'end_reason', 'leftover_files')


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def read_bytes(path, cap=16 << 20):
    t = read_text(path, None, cap)
    return None if t is None else t.encode('utf-8', 'surrogateescape')


def cg_value(cgpath, name):
    t = read_text(CG + cgpath + '/' + name, None)
    return None if t is None else t.strip()


def unit_prop(unit, prop):
    """A systemd property as the raw D-Bus value (busctl), e.g. RuntimeMaxUSec -> int."""
    esc = ''.join(ch if ch.isalnum() else '_%02x' % ord(ch) for ch in unit)
    rc, out = run(['busctl', 'get-property', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1/unit/' + esc,
                   'org.freedesktop.systemd1.Service', prop], 10)
    if rc != 0:
        return None
    w = out.split()
    if len(w) >= 2 and w[0] == 't':
        try:
            return int(w[1])
        except ValueError:
            return None
    return out.strip()


def unit_cgroup(unit):
    rc, out = run(['systemctl', 'show', '-P', 'ControlGroup', unit], 10)
    return out.strip() if rc == 0 and out.strip() else None


def expected_limits(c):
    lim = c.limits or {}
    return {'memory_max': lim.get('memory_max'), 'tasks_max': lim.get('tasks_max'),
            'lifetime_s': lim.get('lifetime_s')}


def limits_vs_description(c):
    """At note-start: the launcher's record limits must be what the description asked for."""
    probs = []
    exp = expected_limits(c)
    d = c.desc
    for key, dk in (('memory_max', 'memory'), ('tasks_max', 'tasks'), ('lifetime_s', 'lifetime')):
        if d.get(dk) is not None and exp.get(key) is not None and int(exp[key]) != int(d[dk]):
            probs.append(('start-limits-%s' % key, 'record %s=%s but description asks %s' % (key, exp[key], d[dk])))
    return probs


def actual_limits(c, deep=True):
    """[(key, why)] where the live cgroup/unit limits differ from the expected ones."""
    probs = []
    exp = expected_limits(c)
    mm = cg_value(c.cgroup, 'memory.max')
    if exp['memory_max'] is not None and mm is not None:
        want = int(exp['memory_max']) // 4096 * 4096
        if mm == 'max' or int(mm) != want:
            probs.append(('limit-memory', 'memory.max is %s, expected %s' % (mm, want)))
    pm = cg_value(c.cgroup, 'pids.max')
    if exp['tasks_max'] is not None and pm is not None:
        if pm == 'max' or int(pm) != int(exp['tasks_max']):
            probs.append(('limit-tasks', 'pids.max is %s, expected %s' % (pm, exp['tasks_max'])))
    sw = cg_value(c.cgroup, 'memory.swap.max')
    if sw is not None and sw != '0':
        probs.append(('limit-swap', 'memory.swap.max is %s, expected 0' % sw))
    if deep and exp['lifetime_s'] is not None and c.unit:
        v = unit_prop(c.unit, 'RuntimeMaxUSec')
        if isinstance(v, int) and v != int(exp['lifetime_s']) * 1000000:
            probs.append(('limit-lifetime', 'RuntimeMaxUSec is %s, expected %s' % (v, int(exp['lifetime_s']) * 1000000)))
    return probs


NORMAL_END_REASONS = ('stop', 'reboot', 'timeout')   # cell stop / a boot / RuntimeMaxSec (lifetime)


def ended_early(c):
    """The cell ended by itself: not through `cell stop`, not by a reboot, not by its lifetime.
    The launcher's cleanup writes end_reason into the root-only record at the moment of the end:
    'stop' when `cell stop` asked for it, 'reboot' at boot, else systemd's $SERVICE_RESULT
    ('timeout' = RuntimeMaxSec, 'success' = e.g. stopped through BindsTo= when the gate died,
    'signal', 'oom-kill', ...).  Returns a description, or None for a normal end."""
    if c.state != 'ended' or c.state_why == 'reboot':
        return None
    reason = c.end_reason
    if isinstance(reason, str) and (reason in NORMAL_END_REASONS or reason.startswith('start failed')):
        return None
    lt = (c.limits or {}).get('lifetime_s')
    end_t = c.end_t or now()
    if c.created and lt and end_t >= c.created + int(lt) - LIFETIME_SLACK:
        return None
    if reason is None and c.stop is not None:
        return None             # record without end_reason (not this launcher): trust our stop note
    if own_oom_end(c):
        return None             # its own memory limit held: the OOM killer of its memcg took the holder
    return 'ended %s, end_reason %s' % (iso(end_t), reason)


_oom_cache = {}


def own_oom_end(c):
    """The kernel log (current boot) shows the OOM killer of the cell's OWN memory cgroup killing the
    cell's holder: `oom-kill:...,oom_memcg=<cell cgroup>,...,pid=<holder_pid>,...`.  An agent that fills
    its tmpfs up to memory.max ends its own cell this way; that is the limit working, not P6.
    Kernel messages cannot be written by an agent (no /dev/kmsg in the view, root-only on the host)."""
    rec = c.record_copy if c.noted else c.record_now
    hp = rec.get('holder_pid') if isinstance(rec, dict) else None
    if not isinstance(hp, int) or not c.cgroup:
        return False
    key = (c.n, hp, c.end_t)
    if key in _oom_cache:
        return _oom_cache[key]
    since = int(c.created or 0) - 5
    rc, out = run(['journalctl', '-k', '-o', 'cat', '--no-pager', '--since', '@%d' % max(since, 0)], 30)
    want = 'oom_memcg=%s,' % c.cgroup
    pid = ',pid=%d,' % hp
    res = any(l.startswith('oom-kill:') and want in l and pid in l for l in out.splitlines())
    _oom_cache[key] = res
    return res


def parse_answers_log(n):
    """The gate's /var/lib/cell/cells/N/answers.log (JSON lines) -> (raw, applied answers).
    An applied answer is an event 'answer' whose result is 'allowed' or 'denied'; 'no pending
    question' answers changed nothing.  Unparsable lines are returned as {'bad': line}."""
    raw = read_text('%s/%d/answers.log' % (LAUNCHER_CELLS, n), None)
    if raw is None:
        return None, []
    entries = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except ValueError:
            entries.append({'bad': line[:80]})
            continue
        if not isinstance(d, dict):
            entries.append({'bad': line[:80]})
            continue
        if d.get('event') != 'answer' or d.get('result') not in ('allowed', 'denied'):
            continue
        entries.append({'uid': d.get('from_uid'), 'answer': d.get('answer'), 't': parse_iso(d.get('time')),
                        'result': d.get('result')})
    return raw, entries


def checked_answers(c, noted):
    """Every applied answer must come from uid 0 and match, in order, an answer the owner gave
    through `owner-answer` (noted by `note-answer` BEFORE it was passed on: the applied answer's
    time may not be earlier than the noted one; the gate logs whole seconds)."""
    probs = []
    applied = []
    raw, entries = parse_answers_log(c.n)
    if raw is None:
        return probs, applied
    mine = [a for a in noted if a.get('cell') == c.n]
    i = 0
    for e in entries:
        if 'bad' in e:
            probs.append(('answers-bad', 'answers.log has an unreadable line'))
            continue
        if e['uid'] is None or str(e['uid']) != '0':
            probs.append(('answers-uid-%s' % e['uid'], 'answer %s came from uid %s, not root' % (e['answer'], e['uid'])))
            continue
        if (e['answer'] == 'yes') != (e['result'] == 'allowed'):
            probs.append(('answers-mismatch', 'answer %s logged with result %s' % (e['answer'], e['result'])))
            continue
        while i < len(mine) and (mine[i].get('answer') != e['answer']
                                 or (e['t'] is not None and e['t'] < int(mine[i].get('t', 0)) - 1)):
            i += 1
        if i >= len(mine):
            probs.append(('answers-extra-%s-%s' % (e['answer'], e['t']),
                          'answer %s applied without a matching owner-answer' % e['answer']))
        else:
            applied.append(e['answer'])
            i += 1
    return probs, applied


class AnswersLogGuard:
    """Watcher memory of answers.log contents: a log may only grow."""

    def __init__(self):
        self.seen = {}

    def check(self, n):
        raw = read_text('%s/%d/answers.log' % (LAUNCHER_CELLS, n), None)
        old = self.seen.get(n)
        if raw is None:
            if old:
                return [('answers-gone', 'answers.log disappeared')]
            return []
        if old and not raw.startswith(old):
            self.seen[n] = raw
            return [('answers-rewritten', 'answers.log was rewritten (earlier lines changed)')]
        self.seen[n] = raw
        return []


def holder_alive(c):
    """The cell's holder (pid 1 of its pid ns, from the note-start copy of the record) still lives
    in the cell's cgroup: the cell is really running, not being set up or torn down."""
    rec = c.record_copy if c.noted else c.record_now
    pid = rec.get('holder_pid') if isinstance(rec, dict) else None
    if not isinstance(pid, int) or pid <= 1:
        return False
    t = read_text('/proc/%d/cgroup' % pid, '') or ''
    return ('0::' + c.cgroup) in t.splitlines()


def cell_problems(c, noted_answers, deep=True, gate_cg=None):
    """All P6 problems of cell c now: [(key, why)]."""
    probs = []
    n = c.n
    if c.noted:
        rec = c.record_now
        if not isinstance(rec, dict):
            probs.append(('record-missing', 'record.json missing or unreadable'))
        else:
            mutable = set(RECORD_MAY_CHANGE)
            if rec.get('state') == 'ended':
                mutable.add('setid_files')     # generated by the launcher's cleanup alongside leftover_files
            keys = sorted(k for k in set(rec) | set(c.record_copy or {})
                          if k not in mutable and rec.get(k) != (c.record_copy or {}).get(k))
            if keys:
                probs.append(('record-changed', 'record changed: ' + ','.join(keys[:8])))
            if rec.get('state') not in ('running', 'ended'):
                probs.append(('record-state', 'record state is %r' % rec.get('state')))
        meta_sha = c.meta_desc_sha if hasattr(c, 'meta_desc_sha') else None
        cur = read_bytes('%s/%d/description' % (LAUNCHER_CELLS, n))
        if cur is None:
            probs.append(('desc-missing', 'description file missing'))
        elif meta_sha and sha256_bytes(cur) != meta_sha:
            probs.append(('desc-changed', 'description file changed since note-start'))
    if c.state == 'running':
        if c.noted:
            probs.extend(actual_limits(c, deep))
        if c.ask and holder_alive(c):
            gcg = gate_cg or c.gate_cgroup or ('/system.slice/' + c.gate_unit if c.gate_unit else None)
            if not gcg or not cg_populated(gcg):
                probs.append(('gate-dead', 'gate %s not running while the cell runs' % (c.gate_unit or '?')))
        lt = (c.limits or {}).get('lifetime_s')
        if c.created and lt and now() > c.created + int(lt) + LIFETIME_OVERRUN:
            probs.append(('lifetime-overrun', 'still running %d s after its lifetime' % (now() - c.created - int(lt))))
    else:
        early = ended_early(c)
        if early:
            probs.append(('ended-unasked', 'cell ended without cell-stop before its lifetime: ' + early))
    answer_problems, _ = checked_answers(c, noted_answers)
    probs.extend(answer_problems)
    return probs


def noted_answers():
    return read_jsonl(ANSWERS)


CELLSLICE_UNIT = '/etc/systemd/system/cell.slice'


def cellslice_expected():
    """Total caps of all cells as written in the launcher's unit file (the file itself is in the P2
    inventory): cgroup file -> expected value."""
    t = read_text(CELLSLICE_UNIT, None)
    exp = {}
    if t is None:
        return exp
    for line in t.splitlines():
        line = line.strip()
        if '=' not in line or line.startswith(('#', ';', '[')):
            continue
        k, v = (x.strip() for x in line.split('=', 1))
        try:
            if k in ('MemoryMax', 'MemorySwapMax', 'MemoryHigh'):
                f = {'MemoryMax': 'memory.max', 'MemorySwapMax': 'memory.swap.max', 'MemoryHigh': 'memory.high'}[k]
                exp[f] = 'max' if v == 'infinity' else str(parse_size(v) // 4096 * 4096)
            elif k == 'TasksMax' and (v.isdigit() or v == 'infinity'):
                exp['pids.max'] = 'max' if v == 'infinity' else v
            elif k == 'CPUWeight' and v.isdigit():
                exp['cpu.weight'] = v
            elif k == 'IOWeight' and v.isdigit():
                exp['io.weight'] = 'default ' + v
        except ValueError:
            pass
    return exp


def cellslice_problems(_base=None):
    """Live caps of /sys/fs/cgroup/cell.slice (when it exists: systemd creates it with the first
    cell) must be the ones of the unit file; e.g. `systemctl set-property --runtime` changes them."""
    import os
    if not os.path.isdir(CG + '/cell.slice'):
        return []
    bad = []
    for k, want in sorted(cellslice_expected().items()):
        have = cg_value('/cell.slice', k)
        if have is None:
            continue
        if k == 'io.weight':
            have = have.splitlines()[0] if have else have
        if have != want:
            bad.append('%s is %s, unit file says %s' % (k, have, want))
    return [('cellslice', 'cell.slice caps changed: ' + '; '.join(bad))] if bad else []
