#!/usr/bin/env python3
"""Checks for the afternoon update, PR 1: safe writes, the run lock, the date flip and the
run records (the afternoon update's plan, section 10).

Written before the code as afternoon_pr1_checks.py, failing until PR 1 landed; PR 1
renamed it test_afternoon_pr1.py, so .github/run_tests.py runs it with the other suites.
The clock checks need the tzdata package (docs/how-it-works.md, Running it). Run it by
hand from this folder:

    python test_afternoon_pr1.py            # every check
    python test_afternoon_pr1.py "guard:"   # the checks whose name holds the text

Each check runs on its own temp state/ and digests/; nothing here touches the live
state, the pages, DIGEST_BACKUP_DIR or the network.
"""
import contextlib, io, json, os, subprocess, sys, time, zoneinfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import afternoon_harness as H  # noqa: E402
from afternoon_harness import (d, issue, need, pre, arrange, Sandbox, Suite, U, iso,  # noqa: E402
                               DAY, NEXT_DAY, T_FIRST, T_UPDATE, T_FLIP_RUN, T_NEXT, T_BEFORE)
from datetime import timedelta  # noqa: E402

S = Suite('Afternoon update, PR 1 (safe writes, the lock, the date flip, run records)')


def entries_with(sb, text):
    """Run log entries, in seen.json and the pending file, whose JSON holds text."""
    runs = (sb.state().get('runs', []) if os.path.exists(d.STATE) else []) + sb.pending()
    return [r for r in runs if text in H.text_of(r)]


def same(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def read_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def write_bytes(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)


def problem_note():
    """The Desktop problem note's text, or None; the sandbox points it into its own folder."""
    if not os.path.exists(d.PROBLEM_FILE):
        return None
    with io.open(d.PROBLEM_FILE, encoding='utf-8') as f:
        return f.read()


def take_lock_as_other(sb, started):
    """Another run takes the lock over, as a run that found it stale would."""
    with io.open(sb.lock_path(), 'w', encoding='utf-8') as f:
        json.dump({'pid': os.getpid(), 'started': iso(started), 'kind': 'update'}, f)


@S.case('clock: Eastern time across both 2026 clock changes', 'A6')
def _():
    # the analyst's choice of 2026-11-18: zoneinfo with America/New_York, tzdata installed in PR 1
    try:
        zoneinfo.ZoneInfo('America/New_York')
    except Exception as e:
        raise H.Missing('zoneinfo cannot load America/New_York: tzdata is not installed (%s)' % type(e).__name__)
    eastern, et_clock = issue.eastern, issue.et_clock
    for t, want in ((U(2026, 3, 8, 6, 59), '1:59 AM ET'), (U(2026, 3, 8, 7, 0), '3:00 AM ET'),
                    (U(2026, 11, 1, 5, 59), '1:59 AM ET'), (U(2026, 11, 1, 6, 0), '1:00 AM ET'),
                    (T_FIRST, '9:00 AM ET'), (T_UPDATE, '5:02 PM ET'), (U(2026, 7, 15, 21, 2), '5:02 PM ET')):
        got = et_clock(iso(t))
        need(got == want, '%s reads %s' % (iso(t), want), got)
    e = eastern(U(2026, 11, 18, 22, 2))
    need(getattr(e.tzinfo, 'key', None) == 'America/New_York', 'eastern() uses zoneinfo America/New_York', e.tzinfo)
    need(e.utcoffset() == timedelta(hours=-5) and eastern(U(2026, 7, 15, 22)).utcoffset() == timedelta(hours=-4),
         'UTC-5 in November, UTC-4 in July')


@S.case('clock: the date flip at 7 PM EST and 8 PM EDT', 'J4')
def _():
    after_flip = d.after_flip
    for t, want in ((U(2026, 11, 18, 23, 59), False), (U(2026, 11, 19, 0, 0), True),     # 6:59 and 7:00 PM EST
                    (U(2026, 7, 15, 23, 59), False), (U(2026, 7, 16, 0, 0), True),       # 7:59 and 8:00 PM EDT
                    (U(2026, 11, 19, 4, 59), True), (U(2026, 11, 19, 5, 0), False),      # 11:59 PM and midnight EST
                    (U(2026, 7, 16, 3, 59), True), (U(2026, 7, 16, 4, 0), False),        # 11:59 PM and midnight EDT
                    (T_FIRST, False), (U(2026, 11, 18, 13), False)):                     # the 9 AM runs
        need(bool(after_flip(t)) is want, 'after_flip(%s) is %s' % (iso(t), want))


@S.case('guard: a run after the date flip', 'J4, spec 5 note')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            before = sb.hashes()
            del sb.fetched[:], sb.x_reads[:]
        sb.run(when=T_FLIP_RUN, feeds=H.AFTERNOON)                    # 7:30 PM ET on Nov 18
        need(sb.fetched == [] and sb.x_reads == [], 'a run after the flip fetches nothing', sb.fetched[:3])
        need(sb.hashes() == before and not os.path.exists(sb.issue_path(NEXT_DAY)),
             'it writes nothing: no 2026-11-19 issue, no page, no state')
        hit = [r for r in sb.pending() if r.get('kind') == 'turned away']
        need(hit, 'its run log entry waits in state/runs-pending.jsonl, turned away', sb.pending())
        t = H.text_of(hit[-1])
        need('after the date flip' in t and '7:30 PM ET' in t and NEXT_DAY in t,
             "the entry says 'after the date flip', its start time 7:30 PM ET and the date it would have used, "
             "2026-11-19", hit[-1])


@S.case('guard: a second run during a run', 'J7')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            sb.write_lock(T_UPDATE - timedelta(minutes=5), T_UPDATE, kind='update')
            with open(sb.lock_path(), 'rb') as f:
                lock = f.read()
            before = sb.hashes()
            del sb.fetched[:], sb.x_reads[:]
        sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(sb.fetched == [] and sb.x_reads == [], 'while the lock is held, a second run fetches nothing',
             sb.fetched[:3])
        need(sb.hashes() == before, 'it writes nothing')
        with open(sb.lock_path(), 'rb') as f:
            need(f.read() == lock, "the other run's lock is left as it was")
        hit = [r for r in sb.pending() if r.get('kind') == 'turned away' and 'another run in progress' in H.text_of(r)]
        need(hit, "it is logged as turned away, 'another run in progress'", sb.pending())


@S.case('guard: a stale lock', 'J7, I3')
def _():
    with Sandbox() as sb:
        with arrange():
            # a run that started at 8:15 AM ET and never released its lock
            sb.write_lock(T_FIRST - timedelta(minutes=45), T_FIRST, pid=999999)
        sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
        need(os.path.exists(sb.issue_path()), 'a lock older than 30 minutes does not stop the run')
        need(not os.path.exists(sb.lock_path()), 'the run releases the lock it took over')
        t = H.text_of(H.latest_run(sb)) + sb.output()
        need('took over a lock' in t and '8:15 AM ET' in t,
             "the takeover is logged: 'took over a lock left at 8:15 AM ET'", H.latest_run(sb))


@S.case('write: a failure before the rename', 'I3')
def _():
    with Sandbox() as sb:
        with arrange():
            folder = sb.path('w')
            os.makedirs(folder)
            target = os.path.join(folder, 'stories.json')
            with open(target, 'wb') as f:
                f.write(b'{"old": true}\r\n')
        write_whole = d.write_whole
        sb.patch(os, 'fsync', H.raiser(H.ForcedIO('disk gone')))
        try:
            write_whole(target, 'new text')
        except Exception:
            pass
        with open(target, 'rb') as f:
            need(f.read() == b'{"old": true}\r\n', 'a write that fails before its rename leaves the old file byte for byte')
        need(os.listdir(folder) == ['stories.json'], 'and leaves no temp file behind', os.listdir(folder))
        # a file another program holds (a scanner, a sync tool): tried again, 0.2 s apart
        real, tries = os.replace, []

        def busy(src, dst):
            tries.append(dst)
            if len(tries) < 3:
                raise PermissionError(13, 'The process cannot access the file')
            return real(src, dst)
        sb.patch(os, 'fsync', lambda fd: None)
        sb.patch(os, 'replace', busy)
        write_whole(target, 'new text')
        with io.open(target, encoding='utf-8', newline='') as f:
            need(f.read() == 'new text' and len(tries) == 3, 'a held file is tried again and the write lands',
                 (len(tries),))
        need(os.listdir(folder) == ['stories.json'], 'no temp file is left after the retries', os.listdir(folder))


@S.case('write: a run stopped between renames', 'I3, I4')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            old_issue = sb.issue()
            page = sb.page()
            st = sb.state()
            new_issue = json.dumps(dict(old_issue, commit_check=1), indent=2, ensure_ascii=False)
            new_page = page + '<!-- committed -->'
            new_state = json.dumps(dict(st, commit_check=1), indent=2, ensure_ascii=False)
        commit = d.commit
        real, calls = os.replace, []

        def stop_on_page(src, dst):
            calls.append(dst)
            if os.path.normcase(os.path.abspath(dst)) == os.path.normcase(os.path.abspath(sb.page_path())):
                raise H.Stopped()
            return real(src, dst)
        sb.patch(os, 'replace', stop_on_page)
        try:
            # the plan's rename order: the issue JSON, the pages, stories.json, seen.json last
            commit([(sb.issue_path(), new_issue), (sb.page_path(), new_page), (d.STATE, new_state)])
        except H.Stopped:
            pass
        os.replace = real
        need(os.path.exists(sb.journal_path()), 'a stop between renames leaves state/commit.journal.json')
        seen_at_fetch = []
        plain_feed = sb.feed

        def feed_and_watch(feeds, when):
            plain_feed(feeds, when)
            inner = d.fetch

            def watch(url, timeout=25, **kw):
                if not seen_at_fetch:
                    seen_at_fetch.append((os.path.exists(sb.journal_path()), sb.page().endswith('<!-- committed -->'),
                                          sb.state().get('commit_check')))
                return inner(url, timeout, **kw)
            d.fetch = watch
        sb.feed = feed_and_watch
        sb.run(when=T_NEXT, feeds=H.FeedSet())
        need(seen_at_fetch and seen_at_fetch[0] == (False, True, 1),
             'the next run finishes the renames and removes the journal before it fetches anything', seen_at_fetch)
        t = H.text_of(sb.state().get('runs', [])) + sb.output()
        need('finished an interrupted write' in t, "and logs 'finished an interrupted write'")


@S.case('records: runs that write nothing', 'G7, J3')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            before = sb.hashes()
            sb.write_lock(T_UPDATE - timedelta(minutes=5), T_UPDATE)
        sb.run(when=T_UPDATE, feeds=H.AFTERNOON)                       # turned away by the lock
        os.remove(sb.lock_path())
        sb.run(when=T_FLIP_RUN, feeds=H.AFTERNOON)                     # turned away by the date flip
        need(sb.hashes() == before, 'two runs that write nothing change no file but the pending one')
        kinds = [(r.get('kind'), 'another run in progress' in H.text_of(r), 'after the date flip' in H.text_of(r))
                 for r in sb.pending()]
        need(kinds == [('turned away', True, False), ('turned away', False, True)],
             'both entries wait in state/runs-pending.jsonl, in order', kinds)
        sb.run(when=T_NEXT, feeds=H.FeedSet())                         # the next saving run
        runs = sb.state().get('runs', [])
        lock = [n for n, r in enumerate(runs) if 'another run in progress' in H.text_of(r)]
        flip = [n for n, r in enumerate(runs) if 'after the date flip' in H.text_of(r)]
        need(len(lock) == 1 and len(flip) == 1 and lock[0] < flip[0] < len(runs) - 1,
             "the next saving run moves both into seen.json's runs, once each, in time order, before its own",
             [r.get('kind') for r in runs])
        need(not os.path.exists(sb.pending_path()), 'and removes the pending file')


@S.case("records: the first run's log entry", 'G7, K2')
def _():
    with Sandbox() as sb:
        with arrange():
            sb.run(when=T_BEFORE, feeds=H.BEFORE)
            st = sb.state()
            st['runs'] = [{'at': iso(T_BEFORE - timedelta(hours=n)), 'items': 0, 'stories': 0, 'new': [], 'errors': {}}
                          for n in range(130, 0, -1)] + st['runs']
            sb.write_state(st)
        sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
        e = H.latest_run(sb)
        need(e.get('kind') == 'first', "the first run's entry says kind 'first'", e)
        need(e.get('kev_release') == H.KEV_RELEASE_MORNING,
             "and kev_release gives the catalog's dateReleased and catalogVersion as downloaded", e.get('kev_release'))
        need(len(sb.state()['runs']) == 120, 'runs keeps 120 entries, not 50', len(sb.state()['runs']))


@S.case("records: the first run's usage line", 'K1')
def _():
    with Sandbox() as sb:
        sb.run(when=T_FIRST, feeds=H.FIRST_RUN, model=H.Model())
        lines = sb.ledger()
        pre(len(lines) == 1, 'a first run with model calls writes one usage line (today\'s code)', len(lines))
        need(lines[0].get('run') == 'daily' and lines[0].get('edition') == 'first',
             "the line keeps run 'daily' and adds edition 'first'", {k: lines[0].get(k) for k in ('run', 'edition')})


@S.case("guard: the first run's saved issue", 'J1')
def _():
    with Sandbox() as sb:
        with arrange():
            with open(os.path.join(H.FIXTURES, 'issue.json'), 'rb') as f:
                baseline = f.read()
        wrote = []
        real = sb.patch(d, 'write_whole', None)

        def spy(path, text, *a, **k):
            wrote.append(os.path.normcase(os.path.abspath(path)))
            return real(path, text, *a, **k)
        d.write_whole = spy
        H.first_run(sb)
        with open(sb.issue_path(), 'rb') as f:
            need(f.read() == baseline, 'the saved issue is byte for byte the baseline in fixtures/first-run/issue.json')
        need(os.path.normcase(os.path.abspath(sb.issue_path())) in wrote,
             'and it was written through write_whole (a temp file and a rename)', wrote[:4])


@S.case('layer: a run without DIGEST_ANALYSIS_DIR', 'F5')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            st = sb.state()
            st['layer'] = {'on': True, 'at': iso(T_FIRST)}    # the last saving run had the private layer
            sb.write_state(st)
            with io.open(sb.path('digests', 'weekly.html'), 'w', encoding='utf-8') as f:
                f.write('stale')
            before = sb.hashes()
            del sb.fetched[:]
        sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(sb.fetched == [] and sb.hashes() == before, 'a saving run on a day with an issue is refused: no fetch, '
             'no write', sb.fetched[:3])
        hit = [r for r in sb.pending() if r.get('kind') == 'turned away'
               and 'private research layer is off' in H.text_of(r)]
        need(hit, "it is logged as turned away, 'the private research layer is off in this shell'", sb.pending())
        need('seen.json' in H.text_of(hit[-1]) + sb.output(), "the refusal says how to turn it off: the layer record "
             "in seen.json")
        sb.run(['--rerender'], when=T_UPDATE)
        need(sb.read('digests', 'weekly.html') == 'stale' and sb.hashes() == before, '--rerender is refused and '
             'writes nothing')
        sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE)
        need(sb.backups() == [] and sb.hashes() == before, '--replay is refused and writes nothing, not even a backup',
             sb.backups())
        sb.run(when=T_NEXT, feeds=H.FeedSet())
        need(os.path.exists(sb.issue_path(NEXT_DAY)), "the next day's first run goes ahead without the layer")
        need('private research layer off' in sb.out[-1] + H.text_of(H.latest_run(sb)),
             "with the warning 'private research layer off'", sb.out[-1][-300:])


@S.case('layer: a state folder that never had the layer', 'F7')
def _():
    with Sandbox() as sb:
        H.first_run(sb)
        page = sb.page()
        need('desk-link' not in page and 'LOCAL ONLY' not in page, 'the pages render without the private layer')
        need('layer' not in sb.state(), 'no layer record is written while the layer is off')
        need(not d.layer_guard(sb.state()), 'and the layer check never refuses a state folder that never had it')


# --- the code review of PR 1 (2026-11-18): one check per finding

@S.case("write: a takeover leaves a live run's temp files alone", 'review 1a')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            fresh = sb.issue_path() + '.tmp-4242'      # a run still writing, whose lock was taken over
            old = sb.page_path() + '.tmp-4141'         # a run stopped before its journal, 31 minutes ago
            for p in (fresh, old):
                write_bytes(p, b'partial')
            ts = time.time() - 31 * 60
            os.utime(old, (ts, ts))
        sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(os.path.exists(fresh), "a temp file under 30 minutes old is left alone: it may be a live run's")
        need(not os.path.exists(old), 'one older than 30 minutes, left by a stopped run, is deleted')


@S.case('write: a temp file gone before its rename stops the commit', 'review 1c')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            old_issue, old_state = read_bytes(sb.issue_path()), read_bytes(d.STATE)
            new_issue = json.dumps(dict(sb.issue(), commit_check=1), indent=1)
            new_state = json.dumps(dict(sb.state(), commit_check=1), indent=2)
        real_finish = sb.patch(d, 'finish_commit', None)

        def racing(journal, *a, **k):
            os.remove(journal['renames'][0][0])     # another run's recovery deleted this run's temp file
            return real_finish(journal, *a, **k)
        d.finish_commit = racing
        try:
            d.commit([(sb.issue_path(), new_issue), (sb.page_path(), sb.page() + '<!-- c -->', ''),
                      (d.STATE, new_state)])
            raised = None
        except OSError as e:
            raised = e
        d.finish_commit = real_finish
        need(raised is not None, 'the commit raises instead of passing off the old issue as renamed')
        need(read_bytes(sb.issue_path()) == old_issue and read_bytes(d.STATE) == old_state,
             'neither the issue nor seen.json is replaced, so no item is marked used without its issue')
        need(os.path.exists(sb.journal_path()), 'the journal stays')
        del sb.fetched[:]
        rc = sb.run(when=T_NEXT, feeds=H.FeedSet())
        need(rc == 1 and sb.fetched == [] and not os.path.exists(sb.issue_path(NEXT_DAY)),
             'the next run cannot finish it either: it writes nothing and exits 1', (rc, sb.fetched[:2]))
        need(entries_with(sb, 'could not finish an interrupted write'), 'and logs why', sb.pending())
        need('could not finish an interrupted write' in (problem_note() or ''),
             'and leaves the problem note', problem_note())


@S.case('guard: a run that lost its lock writes nothing', 'review 1b')
def _():
    with Sandbox() as sb:
        real_render = sb.patch(d, 'render_pages', None)

        def render_then_takeover(*a, **k):
            out = real_render(*a, **k)
            take_lock_as_other(sb, T_FIRST + timedelta(minutes=31))
            return out
        d.render_pages = render_then_takeover
        rc = sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
        d.render_pages = real_render
        need(rc == 1, 'a saving run whose lock was taken over before its write exits 1', rc)
        need(sb.hashes(protected_only=True) == {} and not os.path.exists(d.STATE),
             'and writes nothing: no issue, no page, no stories.json, no seen.json', sorted(sb.hashes(True))[:4])
        need(entries_with(sb, 'lost the lock') and sb.pending()[-1].get('kind') == 'failed',
             "it is logged as failed, 'lost the lock'", sb.pending())
        need(json.loads(sb.read('state', 'run.lock')).get('started') == iso(T_FIRST + timedelta(minutes=31)),
             "the other run's lock is left as it was")
        need('lost the lock' in (problem_note() or ''), 'and it leaves the problem note', problem_note())
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            before = sb.hashes(protected_only=True)
        real_build = sb.patch(d, 'build_issue', None)

        def build_then_takeover(*a, **k):
            take_lock_as_other(sb, T_UPDATE + timedelta(minutes=1))
            return real_build(*a, **k)
        d.build_issue = build_then_takeover
        rc = sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE)
        d.build_issue = real_build
        need(rc == 1 and sb.hashes(protected_only=True) == before,
             'a replay that lost its lock writes no issue, page, stories.json or seen.json', rc)
        hit = entries_with(sb, 'lost the lock')
        need(hit and hit[-1].get('mode') == '--replay', "and is logged, 'lost the lock', with its mode", sb.pending())


@S.case('write: a report page that cannot be removed does not block later runs', 'review 2')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            stale = sb.path('digests', 'reports', 'CVE-2026-0001.html')   # a report no longer published
            write_bytes(stale, b'stale')
            new_page = sb.page() + '<!-- committed -->'
        real_remove = os.remove

        def held(p, *a, **k):
            if same(p, stale):
                raise PermissionError(13, 'The process cannot access the file')
            return real_remove(p, *a, **k)
        sb.patch(os, 'remove', held)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            failed = d.commit([(sb.page_path(), new_page, '')], removals=[stale])
        os.remove = real_remove
        need(sb.page() == new_page and not os.path.exists(sb.journal_path()),
             'the commit still lands and removes its journal', os.path.exists(sb.journal_path()))
        need(os.path.exists(stale) and failed == [stale] and 'not removed' in out.getvalue(),
             'the page held open stays, and that is logged', out.getvalue()[-200:])
        rc = sb.run(when=T_NEXT, feeds=H.FeedSet())
        need(rc == 0 and os.path.exists(sb.issue_path(NEXT_DAY)), 'the next run goes ahead', rc)
        need(not os.path.exists(stale), 'and removes the page this time')


@S.case('guard: a lock left by a run that is no longer running', 'review 3')
def _():
    with arrange():
        gone = subprocess.Popen([sys.executable, '-c', 'pass'])
        gone.wait()
        live = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
    try:
        need(d.pid_alive(live.pid) is True and d.pid_alive(gone.pid) is False,
             'pid_alive tells a running process from one that has ended',
             (d.pid_alive(live.pid), d.pid_alive(gone.pid)))
        with Sandbox() as sb:
            with arrange():
                # a hand run that started at 8:55 AM ET and was closed before it released its lock
                sb.write_lock(T_FIRST - timedelta(minutes=5), T_FIRST, pid=gone.pid, kind='update')
            sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
            need(os.path.exists(sb.issue_path()), "a dead process's lock, 5 minutes old, does not cost the 9 AM issue")
            t = H.text_of(H.latest_run(sb)) + sb.output()
            need('took over a lock' in t and 'no longer running' in t and '8:55 AM ET' in t,
                 'and the takeover says why', H.latest_run(sb).get('lock'))
            sb.write_lock(T_NEXT - timedelta(minutes=5), T_NEXT, pid=live.pid, kind='update')
            del sb.fetched[:]
            sb.run(when=T_NEXT, feeds=H.FeedSet())
            need(sb.fetched == [] and not os.path.exists(sb.issue_path(NEXT_DAY)),
                 "a running process's lock under 30 minutes old still turns the run away", sb.fetched[:2])
            # a lock dated 20 minutes ahead of the next run's clock
            later = T_NEXT + timedelta(minutes=1)
            sb.write_lock(later + timedelta(minutes=20), later, pid=live.pid, kind='update')
            sb.run(when=later, feeds=H.FeedSet())
            need(os.path.exists(sb.issue_path(NEXT_DAY)), 'a lock dated more than 5 minutes ahead is taken over')
            need('took over a lock dated' in H.text_of(H.latest_run(sb)), 'and that is logged',
                 H.latest_run(sb).get('lock'))
    finally:
        live.kill()
        live.wait()


@S.case('clock: without tzdata, the date-flip check fails closed', 'review 4')
def _():
    def no_zone():
        raise zoneinfo.ZoneInfoNotFoundError('No time zone found with key America/New_York')
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            before = sb.hashes()
        sb.patch(issue, '_eastern_zone', no_zone)
        sb.run(when=T_FLIP_RUN, feeds=H.AFTERNOON)                    # 00:30 UTC
        need(sb.hashes() == before and not os.path.exists(sb.issue_path(NEXT_DAY)),
             'with no Eastern time, a run at 00:30 UTC counts as after the flip and writes nothing')
        hit = entries_with(sb, 'after the date flip')
        need(hit and 'Eastern time unavailable' in H.text_of(hit[-1]), 'and the entry carries the warning',
             sb.pending())
        sb.run(when=T_NEXT, feeds=H.FeedSet())                        # 14:00 UTC
        need(os.path.exists(sb.issue_path(NEXT_DAY)), 'a run at 14:00 UTC still goes ahead')


@S.case('records: a damaged byte in the pending run log', 'review 5')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            good = {'at': iso(T_UPDATE), 'kind': 'turned away', 'reason': 'another run in progress (a check)'}
            write_bytes(sb.pending_path(), b'{"at": "2026-11-18T21:00:00+00:00", "reason": "\xff\xfe\n'
                        + json.dumps(good).encode('ascii') + b'\n')
        rc = sb.run(when=T_NEXT, feeds=H.FeedSet())
        need(rc == 0 and os.path.exists(sb.issue_path(NEXT_DAY)),
             'a damaged line in runs-pending.jsonl does not stop the next saving run', rc)
        need([r for r in sb.state()['runs'] if 'another run in progress (a check)' in H.text_of(r)],
             'its good line still reaches seen.json')
        need(not os.path.exists(sb.pending_path()), 'and the file is removed')
        d.log_pending({'at': iso(T_NEXT), 'kind': 'turned away', 'reason': 'café, 8–9 AM'})
        raw = read_bytes(sb.pending_path())
        need(all(b < 128 for b in raw) and d.read_pending()[-1]['reason'] == 'café, 8–9 AM',
             'the pending log is written as ASCII and reads back the same text', raw[-60:])


@S.case('write: a commit stopped by a refused rename leaves its reason', 'review 6')
def _():
    pause, tries_n = d.REPLACE_PAUSE, d.REPLACE_TRIES
    pauses = [pause * (n + 1) for n in range(tries_n - 1)]
    need(tries_n >= 10 and 4 <= sum(pauses) <= 6 and pauses == sorted(pauses) and pauses[0] < pauses[-1],
         'a held file is tried about 10 times, with a growing pause, about 5 seconds in all', (tries_n, sum(pauses)))
    with Sandbox() as sb:
        sb.patch(d, 'REPLACE_PAUSE', 0)
        real, tries = os.replace, []

        def refuse_page(src, dst):
            if same(dst, sb.page_path()):
                tries.append(dst)
                raise PermissionError(13, 'held by another program')
            return real(src, dst)
        sb.patch(os, 'replace', refuse_page)
        try:
            sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
            raised = None
        except PermissionError as e:
            raised = e
        os.replace = real
        need(raised is not None and len(tries) == tries_n, 'the run fails after trying the rename %d times'
             % tries_n, len(tries))
        hit = [r for r in sb.pending() if r.get('kind') == 'failed']
        t = H.text_of(hit[-1]) if hit else ''
        need('PermissionError' in t and 'held by another program' in t and 'stopped partway' in t,
             'its run log entry gives the reason, and says the write stopped partway', sb.pending())
        need(os.path.exists(sb.journal_path()), 'the journal stays for the next run')
        need('PermissionError' in (problem_note() or ''), 'and it leaves the problem note', problem_note())
        sb.run(when=T_FIRST + timedelta(minutes=10), feeds=H.FIRST_RUN)
        need(os.path.exists(sb.page_path()) and not os.path.exists(sb.journal_path()),
             'once the file is free, the next run finishes the write')


@S.case('records: a KEV file that fails to parse records no release', 'review nit 3')
def _():
    release = {}
    body = json.dumps({'catalogVersion': '2026.11.18', 'dateReleased': '2026-11-18T13:05:12.345Z',
                       'vulnerabilities': [{'cveID': 'CVE-2026-7001', 'dateAdded': '2026-11-18'}, 'not an entry']})
    try:
        d.parse_kev(body, 'cisa-kev', 'CISA KEV', now=T_FIRST, catalog={}, release=release)
    except Exception:
        pass
    need(release == {}, 'a catalog whose entries fail to parse leaves the release empty', release)
    d.parse_kev(H.KEV_MORNING, 'cisa-kev', 'CISA KEV', now=T_FIRST, catalog={}, release=release)
    need(release == H.KEV_RELEASE_MORNING, 'and one that parses fills it', release)


@S.case("write: a replay's stopped write names its backup folder", 'review nit 4')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
        real = os.replace

        def stop_on_page(src, dst):
            if same(dst, sb.page_path()):
                raise H.Stopped()
            return real(src, dst)
        sb.patch(os, 'replace', stop_on_page)
        try:
            sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE)
        except H.Stopped:
            pass
        os.replace = real
        need(os.path.exists(sb.journal_path()), 'a replay stopped between renames leaves its journal')
        with io.open(sb.journal_path(), encoding='utf-8') as f:
            backup = json.load(f).get('backup') or ''
        need(os.path.basename(backup) in sb.backups(), "the journal names the replay's backup folder", backup)
        sb.run(when=T_UPDATE + timedelta(minutes=5), feeds=H.AFTERNOON)
        t = sb.out[-1]
        need('finished an interrupted write' in t and os.path.basename(backup) in t,
             'and the run that finishes the write says where the files as they were are', t[-300:])


@S.case('write: a journal naming a path outside state/ and digests/ is refused', 'review, security')
def _():
    with Sandbox() as sb:
        with arrange():
            H.first_run(sb)
            outside = sb.path('outside', 'notes.txt')
            write_bytes(outside, b'mine')
            write_bytes(outside + '.tmp-77', b'planted')
            with io.open(sb.journal_path(), 'w', encoding='utf-8') as f:
                json.dump({'at': iso(T_FIRST), 'backup': None, 'renames': [[outside + '.tmp-77', outside, None]],
                           'removals': []}, f)
            before = sb.hashes()
        rc = sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(rc == 1 and read_bytes(outside) == b'mine' and os.path.exists(outside + '.tmp-77'),
             'a rename outside state/ and digests/ is refused: the outside file is left as it was', rc)
        need(sb.hashes() == before and os.path.exists(sb.journal_path()), 'the run writes nothing and the journal stays')
        need(entries_with(sb, 'refused an interrupted write'), 'and the refusal is logged', sb.pending())
        with arrange():
            planted = sb.path('state', 'seen.json.tmp-77')
            write_bytes(planted, b'planted')
            with io.open(sb.journal_path(), 'w', encoding='utf-8') as f:
                json.dump({'at': iso(T_FIRST), 'backup': None, 'renames': [[planted, d.stories_path(), None]],
                           'removals': [outside]}, f)
            before = sb.hashes()
        rc = sb.run(when=T_UPDATE + timedelta(minutes=1), feeds=H.AFTERNOON)
        need(rc == 1 and sb.hashes() == before and os.path.exists(outside),
             "a temp file that is not its target's, and a removal outside, are refused too", rc)


@S.case('records: a problem run leaves a note on the Desktop, and the next saving run removes it', 'review, visibility')
def _():
    with Sandbox() as sb:
        need(d.PROBLEM_FILE.startswith(sb.root), 'in the checks the note goes into the sandbox, never the real '
             'Desktop', d.PROBLEM_FILE)
        with arrange():
            sb.write_lock(T_FIRST - timedelta(minutes=5), T_FIRST, kind='update')   # a hand run holds the lock
        sb.run(when=T_FIRST, feeds=H.FIRST_RUN)
        pre(not os.path.exists(sb.issue_path()), 'the 9 AM run is turned away by the lock')
        t = problem_note() or ''
        need('9:00 AM ET' in t and 'another run in progress' in t and 'runs-pending.jsonl' in t,
             'a 9 AM run turned away by the lock leaves the note: when in ET, what happened, where the details are',
             t)
        os.remove(sb.lock_path())
        sb.run(when=T_FIRST + timedelta(minutes=10), feeds=H.FIRST_RUN)
        need(os.path.exists(sb.issue_path()) and problem_note() is None, 'the next run that saves an issue deletes it')
        sb.write_lock(T_FIRST + timedelta(minutes=15), T_FIRST + timedelta(minutes=20), kind='daily')
        sb.run(when=T_FIRST + timedelta(minutes=20), feeds=H.AFTERNOON)
        need(problem_note() is None, 'a morning run turned away by the lock once the day has its issue leaves none: '
             'the day was not left without an issue', problem_note())
        os.remove(sb.lock_path())
        sb.write_lock(T_UPDATE - timedelta(minutes=5), T_UPDATE, kind='update')
        sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(problem_note() is None, 'a run at 5:02 PM ET turned away by the lock leaves none: a hand run has a '
             'console')
        os.remove(sb.lock_path())
        st = sb.state()
        st['layer'] = {'on': True, 'at': iso(T_FIRST)}
        sb.write_state(st)
        rc = sb.run(when=T_UPDATE, feeds=H.AFTERNOON)
        need(rc == 1 and 'private research layer is off' in (problem_note() or ''),
             'a saving run that exits 1 leaves one at any hour', (rc, problem_note()))


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
