#!/usr/bin/env python3
"""Checks for the names build, P3: the register file, state/names.json (spec build step 3,
the recording half: S3.1 to S3.4 and S3.9 to S3.14; plan P3).

Written before the code as names_p3_checks.py (P0), every check failing on master, and
renamed with the code. Run it from this folder:

    python test_names_p3.py              # every check
    python test_names_p3.py "register:"  # the checks whose name holds the text

P3 changes nothing a reader sees, so one check also holds the first run's page byte for
byte to fixtures/names/first-run-daily.html, which P0 captured from master on 2026-11-25
(recaptured 2026-12-01 for the Sources panel's no-break spaces, its only change; its
light theme token block swapped the same day for the toned-down light theme, CSS only;
recaptured 2026-12-02 with issue.json for the feed changes, Dark Web Informer read from
its website and watchTowr's X feed added, its only change the Sources rows and counts;
recaptured again 2026-12-02 for the Sources rows' wrap rule and its review round: CSS,
a 'long' class on the four X rows and 'checked against' joined to its host),
and its saved issue to fixtures/first-run/issue.json less what P3 adds on purpose
(inputs.names and register ids in the KEV catalog). fixtures/first-run/daily.html is not
used: it is the page from before the afternoon build, which test_afternoon_pr3 diffs the
9 AM page against, so it must stay as it is. P3's additions flip test_afternoon_pr1.py's
J1 (the issue byte for byte), so P3 recaptures issue.json alone, copying it by hand from
a run of its code, and never either page, or the page check would compare P3's page with
itself. A keys.json change in P1 or P2 that moves the first run recaptures
first-run-daily.html and issue.json in the same PR, from a run with its new keys.json,
with the reason. Recapture with afternoon_harness.capture_first_run(dest=<a scratch
folder>) and copy only the files needed into place: its default dest writes
fixtures/first-run/daily.html too, which test_afternoon_pr3 would then fail on.

The register shape these checks read is plan P3's: {"version": 1, "learned": {name:
{kind, ids, story, first_seen, first_seen_at, taught_by: {source, date, link, title,
how}, last_seen, kev}}, "sightings": {name: [...]}}.

Measured at PR time, not checked here: the P3 replay measure (identical pages before and
after on a copy of the live state) and R8 on the newest live day.

Plan P3 items with no check of their own, for the PR's review to cover: register ids go
into the saved KEV catalog subset only, never the scorecard's lookup list (the run's
15-minute cap); and the undo message's advice to delete a names.json newer than a
restored backup. load_names falling back to stories.json when no names.json exists is
what the S3.10 check runs (no register file, PHP2Shell rebuilt from the saved stories).
"""
import io, json, os, shutil, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names_harness as N  # noqa: E402
from names_harness import (d, H, need, pre, arrange, Suite, U, item, names_keys, NamesSandbox,  # noqa: E402
                           names_morning, names_update, learned, DAY, T_FIRST, T_UPDATE, T_NEXT, T_FLIP_RUN)

S = Suite('Names build, P3 (the register file)')

# a quiet day five weeks on: the Grafana story has been idle for more than STORY_IDLE_DAYS
T_LATER = U(2026, 12, 23, 14)
LATER = N.FeedSet({'The Register': [('Openfire CVE-2026-7015 patch released', 'https://reg.test/openfire-later',
                                     'Openfire fixed the flaw.', U(2026, 12, 23, 10))]}, N.H.KEV_MORNING)
# the next day: GrafanaGhost again, with a second Grafana id printed beside the first, so
# the story gains CVE-2026-7009 by a key join (P5's guard never holds that back)
NEXT = N.FeedSet({'BleepingComputer': [('GrafanaGhost: Grafana CVE-2026-7008 and CVE-2026-7009 both exploited',
                                        'https://bc.test/grafanaghost-7009', 'A second GrafanaGhost id.',
                                        U(2026, 11, 19, 10))]}, N.H.KEV_MORNING)
EMPTY_REGISTER = {'version': 1, 'learned': {}, 'sightings': {}}
# the first run's page as master drew it on 2026-11-25 (see the module docstring)
FIRST_RUN_PAGE = os.path.join(N.HERE, 'fixtures', 'names', 'first-run-daily.html')


def without_names(issue):
    """A copy of a saved issue less inputs.names (S3.10) and inputs.names_catalog (names
    P4, where the register's KEV records moved out of the catalog). Applied to both the
    fresh issue and the baseline, since P3 recaptures the baseline's issue.json with the
    field in it. Catalog entries P3 adds are handled in the check."""
    issue = json.loads(json.dumps(issue))
    inp = issue.get('inputs') or {}
    inp.pop('names', None)
    inp.pop('names_catalog', None)
    return issue


@S.case('register: the first run writes names.json; its issue and page stay the baseline', 'S3.1, plan P3')
def _():
    with H.Sandbox() as sb:
        with arrange():
            with open(os.path.join(H.FIXTURES, 'issue.json'), encoding='utf-8') as f:
                base_issue = without_names(json.load(f))
            with open(FIRST_RUN_PAGE, 'rb') as f:
                base_page = f.read()
        H.first_run(sb)
        need(os.path.exists(sb.path('state', 'names.json')), 'the first run writes state/names.json')
        got = without_names(sb.issue())
        base_cat = base_issue['inputs'].get('catalog') or {}
        got_cat = got['inputs'].get('catalog') or {}
        need(all(got_cat.get(k) == v for k, v in base_cat.items()),
             'every catalog entry the baseline saved is saved the same', sorted(set(base_cat) - set(got_cat))[:5])
        got['inputs']['catalog'] = base_cat
        need(got == base_issue, 'the saved issue, less inputs.names and added catalog entries, is '
             'fixtures/first-run/issue.json')
        with open(sb.page_path(), 'rb') as f:
            need(f.read() == base_page, 'the daily page is byte for byte fixtures/names/first-run-daily.html')


@S.case('register: written in the run\'s one commit, after stories.json and before seen.json', 'S3.1')
def _():
    with NamesSandbox() as sb:
        order = []
        real = sb.patch(d, 'commit', None)

        def spy(files, removals=(), at=None, backup=None):
            order.append([os.path.basename(f[0]) for f in files])
            return real(files, removals, at=at, backup=backup)
        d.commit = spy
        names_morning(sb)
        pre(order, 'the run commits its files')
        files = order[-1]
        need('names.json' in files, 'names.json is in the run\'s commit', files)
        need(files.index('stories.json') < files.index('names.json') < files.index('seen.json'),
             'issue, pages, stories.json, names.json, then seen.json last', files)


@S.case('register: runs that write nothing leave names.json byte for byte', 'S3.1')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        before = sb.names_bytes()
        need(before is not None, 'the 9 AM run wrote state/names.json')
        sb.run(when=T_FLIP_RUN, feeds=N.NAMES_AFTERNOON)
        need(sb.names_bytes() == before, 'a run turned away after the date flip leaves it as it was')
        for argv in (['--no-save'], ['--triage-list'], ['--watchlist'], ['--no-save', '--no-summary']):
            sb.run(argv, when=T_UPDATE, feeds=N.NAMES_AFTERNOON)
            need(sb.names_bytes() == before, '%s never writes it' % ' '.join(argv))


@S.case('register: a learned name\'s entry', 'S3.2')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        saved = sb.stories()
        sid = next((s for s, r in saved.items() if 'GrafanaGhost' in r.get('keys', [])), None)
        pre(sid, 'today\'s code teaches GrafanaGhost to the Grafana story', sorted(saved))
        reg = sb.names()
        need(reg.get('version') == 1 and isinstance(reg.get('sightings'), dict), 'version 1, with a sightings map',
             sorted(reg))
        e = learned(reg, 'GrafanaGhost')
        need(e, 'GrafanaGhost is a learned entry', sorted((reg.get('learned') or {})))
        need(e.get('kind') == 'flaw', 'a coined shape is a flaw (plan call 2)', e.get('kind'))
        need(e.get('ids') == ['CVE-2026-7008'], 'its ids are the story\'s ids when it learned the name', e.get('ids'))
        need(e.get('story') == sid, 'it names its story', e.get('story'))
        need(e.get('first_seen') == DAY and e.get('first_seen_at') is None,
             'first seen 2026-11-18, no time (a first edition)', (e.get('first_seen'), e.get('first_seen_at')))
        t = e.get('taught_by') or {}
        need(t.get('source') == 'BleepingComputer' and t.get('date') == DAY
             and t.get('link') == 'https://bc.test/grafanaghost'
             and t.get('title') == 'GrafanaGhost: Grafana CVE-2026-7008 flaw exploited in attacks',
             'taught_by gives the source, date, link and title', t)
        need(t.get('how') == 'named it beside CVE-2026-7008', "how: 'named it beside CVE-2026-7008'", t.get('how'))
        need(e.get('last_seen') == DAY, 'last seen 2026-11-18', e.get('last_seen'))


@S.case('register: entries never expire', 'S3.3')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        rc = sb.run(when=T_LATER, feeds=LATER)
        pre(rc == 0, 'the Dec 23 run saves', rc)
        pre(not any('GrafanaGhost' in r.get('keys', []) for r in sb.stories().values()),
            'the Grafana story dropped out of stories.json after 30 idle days')
        need(learned(sb.names(), 'GrafanaGhost'), 'names.json still holds GrafanaGhost')


@S.case('register: a name\'s ids are frozen when it is bound', 'S3.4')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        rc = sb.run(when=T_NEXT, feeds=NEXT)
        pre(rc == 0, 'the Nov 19 run saves', rc)
        pre(any({'GrafanaGhost', 'CVE-2026-7009'} <= set(r.get('keys', [])) for r in sb.stories().values()),
            'the Grafana story gains CVE-2026-7009 by a key join', [r.get('keys') for r in sb.stories().values()])
        e = learned(sb.names(), 'GrafanaGhost') or {}
        need(e.get('ids') == ['CVE-2026-7008'], 'a later id the story gains is not added to the name\'s ids',
             e.get('ids'))
    reg = N.starting_register(None, N.LIVE_PRIOR)
    e = learned(reg, 'PHP2Shell') or {}
    need(e.get('ids') == N.PHP_IDS, 'rebuilt from a saved story, PHP2Shell keeps only the ids listed before the name, '
         'not CVE-2026-115560', e.get('ids'))


@S.case('register: the update reads the register the day started with, never the live file', 'S3.9')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        reg = sb.names()
        morning_inputs = sb.issue()['inputs'].get('names')
        reg.setdefault('learned', {})['Bogus2Shell'] = {'kind': 'flaw', 'ids': ['CVE-2026-7999'], 'story': 'x',
                                                       'first_seen': DAY, 'first_seen_at': None,
                                                       'taught_by': {}, 'last_seen': DAY}
        sb.write_names(reg)
        names_update(sb)
        after = sb.names()
        need('Bogus2Shell' not in (after.get('learned') or {}), 'an entry only the live file held does not survive '
             'the update', sorted(after.get('learned') or {}))
        need(sb.issue()['inputs'].get('names') == morning_inputs, 'the update keeps the inputs\' starting register')
        need(len([k for k in after.get('learned') or {} if k.lower() == 'grafanaghost']) == 1
             and learned(after, 'GrafanaGhost').get('first_seen_at') is None,
             'the morning\'s name is held once, still stamped as a first-edition name', after.get('learned'))
        ups = [b for b in sb.backups() if b.startswith('update-')]
        need(ups and os.path.exists(sb.path('state', 'backups', ups[-1], 'names.json')),
             'backup_first_edition copies names.json into the update\'s backup folder', ups)


@S.case('register: the inputs save the starting register; old issues rebuild it from prior', 'S3.10')
def _():
    with NamesSandbox(prior=N.LIVE_PRIOR) as sb:
        names_morning(sb)
        inp = sb.issue()['inputs']
        need(d.INPUTS_VERSION == 1 and inp.get('version') == 1, 'INPUTS_VERSION stays 1', inp.get('version'))
        need(isinstance(inp.get('names'), dict) and learned(inp['names'], 'PHP2Shell'),
             'the inputs save the register the run started from, PHP2Shell rebuilt from prior', inp.get('names'))
        # an issue saved before this build: no register in its inputs
        data = sb.issue()
        data['inputs'].pop('names', None)
        with io.open(sb.issue_path(), 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        sb.write_names(EMPTY_REGISTER)  # so only the replay can put PHP2Shell back (code review, H5)
        rc = sb.run(['--replay', DAY, '--no-summary'], when=U(2026, 11, 18, 15))
        need(rc == 0, 'a replay of an issue with no saved register refuses nothing', sb.out[-1][-300:])
        need(learned(sb.names(), 'PHP2Shell'), 'and saves names.json with the name rebuilt from prior')
    reg = N.starting_register(None, N.LIVE_PRIOR)
    e = learned(reg, 'PHP2Shell') or {}
    need(e.get('story') == 'cve-2026-109618', 'starting_register names the story it rebuilt the name from', e)


@S.case('register: a replay backs it up, saves it from its last day and names it in the undo message', 'S3.11')
def _():
    ext = None
    with NamesSandbox() as sb:
        ext = sb.path('outside')
        os.environ[d.BACKUP_ENV] = ext
        names_morning(sb)
        sb.run(when=T_NEXT, feeds=NEXT)
        pre(os.path.exists(sb.issue_path(N.NEXT_DAY)), 'the Nov 19 run saved its issue')
        last = sb.names_bytes()
        need(last is not None, 'the Nov 19 run wrote names.json')
        sb.write_names(EMPTY_REGISTER)  # so only the replay can put GrafanaGhost back (H5)
        rc = sb.run(['--replay', DAY, '--no-summary'], when=U(2026, 11, 19, 15))
        pre(rc == 0, 'the replay runs', sb.out[-1][-300:])
        folder = [b for b in sb.backups() if b.startswith('replay-')]
        need(folder and os.path.exists(sb.path('state', 'backups', folder[-1], 'names.json')),
             'the replay\'s backup folder holds names.json', folder)
        need(os.path.exists(os.path.join(ext, 'backups', folder[-1], 'names.json')),
             'its copy in DIGEST_BACKUP_DIR holds names.json')
        need(learned(sb.names(), 'GrafanaGhost'), 'the replay saves names.json from its last day')
        # a replay that stops while writing: the undo message names names.json. Found by the
        # backup folder it names, not by its wording, which P3 edits (code review, L5)
        sb.patch(d, 'write_issue', N.H.raiser(N.H.Forced('disk full')))
        try:
            sb.run(['--replay', DAY, '--no-summary'], when=U(2026, 11, 19, 16))
        except N.H.Forced:
            pass
        out = sb.output()
        newest = sorted(b for b in sb.backups() if b.startswith('replay-'))
        lines = [ln for ln in out.split('\n') if newest and newest[-1] in ln and 'stories.json' in ln]
        pre(lines, 'the replay prints an undo message naming its backup folder', out[-300:])
        need('names.json' in lines[-1], 'the undo message names names.json beside the issues, stories.json '
             'and seen.json', lines[-1])


@S.case('register: backup_state copies names.json, and a failed copy never fails the run', 'S3.12')
def _():
    with NamesSandbox() as sb:
        with arrange():
            sb.write_names(EMPTY_REGISTER)
            dest = sb.path('backup-a')
        err = d.backup_state(dest)
        need(err is None and os.path.exists(os.path.join(dest, 'names.json')), 'backup_state copies names.json', err)
        real = shutil.copy2

        def fail_names(src, dst, *a, **k):
            if os.path.basename(src) == 'names.json':
                raise N.H.ForcedIO('names.json is held by another program')
            return real(src, dst, *a, **k)
        sb.patch(shutil, 'copy2', fail_names)
        err = d.backup_state(sb.path('backup-b'))
        need(isinstance(err, str) and 'names.json' in err, 'a failed copy comes back as the error text, not raised',
             err)


@S.case('register: a two-run day replayed gives back the same names.json', 'S3.13, R8')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        names_update(sb)
        first = sb.names_bytes()
        need(first is not None, 'the update wrote names.json')
        sb.write_names(EMPTY_REGISTER)  # so a replay that leaves the file alone cannot pass (H5)
        rc = sb.run(['--replay', DAY, '--no-summary'], when=U(2026, 11, 18, 23, 30))
        pre(rc == 0, 'the replay runs', sb.out[-1][-300:])
        need(sb.names_bytes() == first, 'the replay of the two-run day gives back the same names.json')


@S.case('register: showcase.py filters names.json like stories.json', 'S3.14')
def _():
    # a made-up private feed, never a real one (security review, L1)
    priv = {'id': 'x_privatetest', 'name': 'PrivateTest, X', 'kind': 'social', 'platform': 'X',
            'handle': 'PrivateTest', 'showcase': False}
    bleep = {'id': 'bleepingcomputer', 'name': 'BleepingComputer', 'kind': 'news',
             'url': 'https://www.bleepingcomputer.com/feed/'}
    flt = N.showcase.Filter({'feeds': [bleep, priv], 'nitter_instances': ['nitter.private.test']})
    reg = {'version': 1, 'learned': {'GrafanaGhost': {
        'kind': 'flaw', 'ids': ['CVE-2026-7008'], 'story': 'cve-2026-7008', 'first_seen': DAY, 'first_seen_at': None,
        'taught_by': {'source': 'BleepingComputer', 'date': DAY, 'link': 'https://bc.test/grafanaghost',
                      'title': 'GrafanaGhost: Grafana CVE-2026-7008 flaw exploited in attacks',
                      'how': 'named it beside CVE-2026-7008'}, 'last_seen': DAY}}, 'sightings': {}}
    need(N.filter_names(flt, reg) == reg, 'a register taught by outlets passes unchanged (posts never teach names)')
    leak = json.loads(json.dumps(reg))
    leak['sightings']['PolyShell'] = [{'source': 'PrivateTest, X', 'date': DAY,
                                       'link': 'https://x.com/PrivateTest/status/1', 'title': 'PolyShell', 'stories': []}]
    try:
        out = N.filter_names(flt, leak)
    except N.showcase.ShowcaseLeak:
        out = None
    need(out is None or 'privatetest' not in json.dumps(out).lower(),
         'a private feed in the register is stripped or stops the build', out)


# ------------------------------------------------- the self-review's checks (P3 /ship-merge)

@S.case('register: a broken or wrong-version names.json stops the run before it writes', 'P3 self-review')
def _():
    for text in ('{"version": 1, "learned": [', json.dumps({'version': 2, 'learned': {}, 'sightings': {}})):
        with NamesSandbox() as sb:
            os.makedirs(sb.state_dir, exist_ok=True)
            with io.open(sb.names_file(), 'w', encoding='utf-8') as f:
                f.write(text)
            before = sb.names_bytes()
            try:
                rc = sb.run(when=T_FIRST, feeds=N.NAMES_MORNING)
            except Exception as e:  # locked() raises a daily run's failure after logging it
                rc = type(e).__name__
            need(rc != 0 and not os.path.exists(sb.issue_path()) and sb.names_bytes() == before,
                 'no issue, and names.json is left for a person to look at, never rebuilt over (%s)' % text[:20], rc)


@S.case('register: an update over a morning saved before the register rebuilds it from prior', 'P3 self-review')
def _():
    with NamesSandbox(prior=N.LIVE_PRIOR) as sb:
        names_morning(sb)
        data = sb.issue()
        data['inputs'].pop('names')
        with io.open(sb.issue_path(), 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        os.remove(sb.names_file())
        names_update(sb)
        reg = sb.names()
        need(learned(reg, 'PHP2Shell') and (learned(reg, 'GrafanaGhost') or {}).get('first_seen_at') is None
             and (learned(reg, 'ZyxelBleed') or {}).get('first_seen_at'),
             'PHP2Shell rebuilt, GrafanaGhost a first-edition name, ZyxelBleed stamped with the update time',
             reg.get('learned'))


@S.case('register: a name held in another case is updated, never doubled', 'P3 self-review')
def _():
    with NamesSandbox() as sb:
        sb.write_names({'version': 1, 'sightings': {}, 'learned': {'grafanaghost': N.grafana_learned()}})
        names_morning(sb)
        got = [k for k in sb.names()['learned'] if k.lower() == 'grafanaghost']
        need(got == ['grafanaghost'] and sb.names()['learned']['grafanaghost']['last_seen'] == DAY,
             'one entry, its last seen day moved on', got)


# ------------------------------------------------- quoted phrases (plan P3, added 2026-11-25)
# The P1 security recheck left three routes by which a quoted phrase still puts unrelated
# flaws on one story; the user chose to close them in P3. The inputs are the recheck's
# (the P1 security review's recheck section, in the ship run record), in Title
# Case as well as lower case, since outlets such as The Hacker News title-case every
# headline. 'Zero Day' is listed nowhere and is no coined shape: a quoted phrase.

def _apart(stories, a, b, what):
    need(not set(N.homes(stories, a['link'])) & set(N.homes(stories, b['link'])), what,
         [(s['id'], s['keys']) for s in stories])


X_QUOTE = item('Weekly musings: "Zero Day" season is here', source='Risky Business News', published=N.at(8))


@S.case('quoted: a phrase in a summary only never keys an item (route 1)', 'P1 security recheck T2')
def _():
    for zd in ('zero day', 'Zero Day'):
        c = item('Fortinet FortiWeb %s CVE-2026-11111 exploited in attacks' % zd, source='SecurityWeek',
                 published=N.at(9))
        e = item('Ivanti EPMM flaw CVE-2026-22222 under attack', source='BleepingComputer', published=N.at(10),
                 summary='Another %s hits edge devices this week' % zd)
        (stories, _, _), _l = N.link([X_QUOTE, c, e], names_keys())
        _apart(stories, c, e, 'Fortinet and Ivanti stay apart when only the summary names %r' % zd)


@S.case('quoted: a headline about another product never takes the phrase (route 2)', 'P1 security recheck T7')
def _():
    for zd in ('zero day', 'Zero Day'):
        c = item('Fortinet FortiWeb %s CVE-2026-11111 exploited in attacks' % zd, source='SecurityWeek',
                 published=N.at(9))
        e = item('Ivanti EPMM %s under attack' % zd, source='BleepingComputer', published=N.at(10))
        f = item('SonicWall SMA %s exploited' % zd, source='The Register', published=N.at(11))
        (stories, _, _), _l = N.link([X_QUOTE, c, e, f], names_keys())
        _apart(stories, c, e, 'the id-less Ivanti item stays off the Fortinet story (%r)' % zd)
        _apart(stories, c, f, 'the id-less SonicWall item stays off the Fortinet story (%r)' % zd)
        _apart(stories, e, f, 'Ivanti and SonicWall stay apart (%r)' % zd)


@S.case('quoted: a phrase a saved story holds is checked like a new one (route 3)', 'P1 security recheck T8')
def _():
    for zd in ('zero day', 'Zero Day'):
        for held in (['Zero Day'], ['CVE-2026-11111', 'Zero Day', 'vendor:Fortinet FortiWeb']):
            prior = {'zero-day': {'title': 'Zero Day', 'keys': list(held), 'terms': [], 'kev': [],
                                  'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                                  'seen': {}, 'learned': []}}
            c = item('Ivanti EPMM %s CVE-2026-22222 exploited' % zd, source='BleepingComputer', published=N.at(10))
            e = item('SonicWall SMA %s CVE-2026-33333 exploited' % zd, source='SecurityWeek', published=N.at(11))
            (stories, _, _), _l = N.link([c, e], names_keys(), prior=prior)
            _apart(stories, c, e, 'two CVEs naming the saved phrase stay apart (%r, saved %s)' % (zd, held))
            saved = next((s for s in stories if s['id'] == 'zero-day'), None)
            need(saved is None or not ({'CVE-2026-22222', 'CVE-2026-33333'} & {k.upper() for k in saved['keys']}),
                 'the saved phrase story learns neither CVE (%r, saved %s)' % (zd, held),
                 saved and saved['keys'])


@S.case('quoted: a phrase still keys what it names as written beside its own id', 'P1 behavior kept')
def _():
    prior = {'cve-2026-123158': {'title': 'OpenSSH', 'keys': ['CVE-2026-123158', 'SSHole'], 'terms': [], 'kev': [],
                                 'first_seen': '2026-11-08T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                                 'seen': {}, 'learned': []}}
    a = item('SSHole PoC released for OpenSSH CVE-2026-123158', source='SecurityWeek', published=N.at(10))
    b = item('SSHole exploitation spreads', source='BleepingComputer', published=N.at(11))
    (stories, _, _), _l = N.link([a, b], names_keys(), prior=prior)
    need(N.homes(stories, a['link']) == ['cve-2026-123158'] and N.homes(stories, b['link']) == ['cve-2026-123158'],
         'items naming SSHole as written in the headline join its saved story',
         [(s['id'], s['keys'], N.homes(stories, a['link']), N.homes(stories, b['link'])) for s in stories])
    # the live Nov 9 pair: ISC spelled it 'Sshole' beside its CVE, SecurityWeek quoted
    # 'SSHole' with no id. A rule that wanted the phrase as written lost the name (P3-B
    # replay measure), so the case stays free
    isc = item('Scans for Sshole Vulnerability (CVE-2026-123158), (Sun, Nov 8th)',
               source='SANS Internet Storm Center', published=N.at(9))
    sw = item('Hackers Exploiting ‘SSHole’ Authentication Bypass in OpenSSH', source='SecurityWeek',
              published=N.at(10))
    (stories, _, _), _l = N.link([isc, sw], names_keys())
    need(N.homes(stories, isc['link']) and N.homes(stories, isc['link']) == N.homes(stories, sw['link']),
         "a quoted 'SSHole' and an 'Sshole' headline beside its CVE share one story",
         [(s['id'], s['keys']) for s in stories])


# ------------------------------------------------- the P3 code review's cases

@S.case('register: an update item published before the morning teacher leaves first_seen_at None',
        'P3 code review M2')
def _():
    morning = item('GrafanaGhost: CVE-2026-7008 exploited', source='BleepingComputer', published=N.at(9))
    late = item('GrafanaGhost hits Grafana servers, CVE-2026-7008', source='SecurityWeek', published=N.at(8),
                added_at='2026-11-18T22:00:00+00:00')
    rec = {'key': 'GrafanaGhost', 'source': 'SecurityWeek', 'date': DAY, 'title': late['title'], 'via': 'key',
           'match': 'CVE-2026-7008'}
    s = {'id': 'cve-2026-7008', 'keys': ['CVE-2026-7008', 'GrafanaGhost'], 'bound': [], 'learned': [rec],
         'learned_before': [], 'kev': [], 'entries': [{'item': morning}, {'item': late}]}
    with N.offline_paths():
        reg = d.names_state([s], None, T_FIRST, names_keys())
    e = learned(reg, 'GrafanaGhost') or {}
    need(e and e.get('first_seen_at') is None, 'the morning edition showed it, so no update time', e)


@S.case('register: the rebuild from stories.json leaves out what the load step drops', 'P3 code review M3')
def _():
    prior = {'php2shell': {
        'title': 'PHP2Shell', 'keys': N.PHP_IDS + ['PHP2Shell', 'BarBleed', 'CVE-2026-777777'], 'terms': ['PHP'],
        'kev': [], 'first_seen': '2026-10-22T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00', 'seen': {},
        'learned': [{'key': 'BarBleed', 'source': 'SecurityWeek', 'date': '2026-11-10', 'title': 'PHP BarBleed',
                     'via': 'product', 'match': 'PHP'},
                    {'key': 'CVE-2026-777777', 'source': 'SecurityWeek', 'date': '2026-11-11',
                     'title': 'BarBleed CVE-2026-777777', 'via': 'key', 'match': 'BarBleed'}]}}
    with N.offline_paths():
        reg = d.starting_register(None, prior, names_keys())
    need(not learned(reg, 'BarBleed'), 'BarBleed, learned by product on a listed-name story, is not registered',
         sorted(reg['learned']))
    need((learned(reg, 'PHP2Shell') or {}).get('ids') in (None, [], N.PHP_IDS) and
         'CVE-2026-777777' not in d.register_ids(reg), 'the CVE learned through BarBleed is in no name',
         reg['learned'])


@S.case('register: a curated flaw a story opened with holds its entry\'s ids', 'P3 code review M1, user call')
def _():
    k = names_keys()
    php = next(e for e in d.name_entries(k) if e['name'] == 'PHP2Shell')
    s = {'id': 'php2shell', 'keys': ['PHP2Shell', 'vendor:VMware vCenter'], 'bound': [], 'learned': [],
         'learned_before': [], 'kev': [],
         'entries': [{'item': item('PHP2Shell flaws hit VMware vCenter', source='SecurityWeek', published=N.at(9))}]}
    with N.offline_paths():
        reg = d.names_state([s], None, T_FIRST, k)
        rebuilt = d.starting_register(None, {'php2shell': dict(s, first_seen='2026-11-17T12:00:00+00:00',
                                                                last_seen='2026-11-17T12:00:00+00:00')}, k)
    want = sorted(i.upper() for i in php['ids'])
    need((learned(reg, 'PHP2Shell') or {}).get('ids') == want, 'a live run records the entry\'s ids', reg['learned'])
    need((learned(rebuilt, 'PHP2Shell') or {}).get('ids') == want, 'the rebuild records them too', rebuilt['learned'])


@S.case('quoted: a phrase story opened with no id does not take one from a single headline (pinned for P4)',
        'P3 code review M4, user call')
def _():
    prior = _zero_day_prior(['Silent Gate'])
    prior['zero-day']['title'] = 'Silent Gate'
    c = item('Silent Gate router vulnerability now tracked as CVE-2026-55555', source='BleepingComputer',
             published=N.at(10))
    (stories, _, _), _l = N.link([c], names_keys(), prior=prior)
    saved = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(saved is None or 'CVE-2026-55555' not in saved['keys'],
         'the CVE opens its own story; P4 settles the hand-off with the phrase\'s context in the register',
         saved and saved['keys'])


# ------------------------------------------------- the P3 security review's cases

def _zero_day_prior(held):
    return {'zero-day': {'title': 'Zero Day', 'keys': list(held), 'terms': [], 'kev': [],
                         'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                         'seen': {}, 'learned': []}}


@S.case('quoted: a fresh quote of a saved phrase is checked against the saved story', 'P3 security review H1')
def _():
    for held in (['CVE-2026-11111', 'Zero Day', 'vendor:Fortinet FortiWeb'], ['Zero Day']):
        c = item('Ivanti EPMM zero day CVE-2026-22222 exploited', source='BleepingComputer', published=N.at(10))
        (stories, _, _), _l = N.link([X_QUOTE, c], names_keys(), prior=_zero_day_prior(held))
        saved = next((s for s in stories if s['id'] == 'zero-day'), None)
        need(saved is None or 'CVE-2026-22222' not in saved['keys'],
             'the saved phrase story does not take the Ivanti CVE (saved %s)' % held, saved and saved['keys'])


@S.case('quoted: a quoted word the coined pattern excludes gets the quoted-phrase rules', 'P3 security review H2')
def _():
    k = names_keys()
    pre(any(e.lower() == 'powershell' for e in k.get('coined_name_exclusions', [])),
        "the fixture keys exclude 'PowerShell' from the coined pattern")
    need(d.name_caught('PowerShell', k) == 'quoted', "'PowerShell' is caught as a quoted phrase",
         d.name_caught('PowerShell', k))
    x = item('Attackers lean on "PowerShell" after exploiting flaws', source='Risky Business News', published=N.at(8))
    c = item('Fortinet FortiWeb CVE-2026-11111 exploited to drop PowerShell backdoor', source='SecurityWeek',
             published=N.at(9))
    e = item('Ivanti EPMM flaw CVE-2026-22222 under attack', source='BleepingComputer', published=N.at(10),
             summary='Attackers then run a PowerShell loader.')
    f = item('SonicWall SMA zero day exploited', source='The Register', published=N.at(11),
             summary='The intruders used PowerShell.')
    (stories, _, _), _l = N.link([x, c, e, f], k)
    _apart(stories, c, e, 'a PowerShell mention in a summary joins nothing')
    _apart(stories, c, f, 'the SonicWall item stays off the Fortinet story')
    prior = _zero_day_prior(['CVE-2026-11111', 'PowerShell'])
    g = item('Cisco ISE CVE-2026-44444 exploited', source='SecurityWeek', published=N.at(10),
             summary='A PowerShell stager follows.')
    (stories, _, _), _l = N.link([g], k, prior=prior)
    saved = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(saved is None or 'CVE-2026-44444' not in saved['keys'], 'a saved PowerShell key teaches no Cisco CVE',
         saved and saved['keys'])


@S.case('quoted: a phrase join teaches the story nothing, and one vendor\'s products stay apart',
        'P3 security review M3')
def _():
    prior = _zero_day_prior(['CVE-2026-11111', 'Zero Day', 'vendor:Fortinet FortiWeb'])
    a = item('Zero Day in Acme routers exploited, dubbed AcmeBleed', source='BleepingComputer', published=N.at(10))
    (stories, _, _), _l = N.link([a], names_keys(), prior=prior)
    saved = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(saved is None or 'AcmeBleed' not in saved['keys'], 'the saved phrase story does not learn AcmeBleed',
         saved and saved['keys'])
    prior = _zero_day_prior(['CVE-2026-11111', 'Zero Day', 'vendor:Cisco ISE'])
    b = item('Cisco IOS XE Zero Day exploited, dubbed ExpertBleed', source='BleepingComputer', published=N.at(10))
    (stories, _, _), _l = N.link([b], names_keys(), prior=prior)
    saved = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(saved is None or not ({'ExpertBleed'} & set(saved['keys'])) and b['link'] not in
         [e['item']['link'] for e in saved['entries']],
         'a Cisco IOS XE headline stays off a Cisco ISE phrase story', saved and saved['keys'])


@S.case('register: one item teaches at most NAMES_PER_ITEM new names; a non-web link is not kept',
        'P3 security review M4, L5')
def _():
    now = T_FIRST
    names = ['Alpha2Shell', 'Bravo2Shell', 'Charlie2Shell', 'Delta2Shell', 'Echo2Shell']
    it = item(' '.join(names) + ' all exploited', source='The Register', published=N.at(9),
              link='javascript:alert(1)')
    stories = [{'id': n.lower(), 'keys': [n], 'bound': [], 'learned': [], 'learned_before': [], 'kev': [],
                'entries': [{'item': it, 'how': 'key', 'match': n, 'where': 'title'}]} for n in names]
    with N.offline_paths():
        reg = d.names_state(stories, None, now, names_keys())
    need(len(reg['learned']) == d.NAMES_PER_ITEM, 'only %d of the five names are registered' % d.NAMES_PER_ITEM,
         sorted(reg['learned']))
    need(all(e['taught_by']['link'] is None for e in reg['learned'].values()), 'the javascript: link is dropped',
         [e['taught_by'] for e in reg['learned'].values()])
    many = ['Name%02dShell' % n for n in range(30)]
    stories = [{'id': n.lower(), 'keys': [n], 'bound': [], 'learned': [], 'learned_before': [], 'kev': [],
                'entries': [{'item': item(n + ' exploited', source='Hostile Feed', published=N.at(9)),
                             'how': 'key', 'match': n, 'where': 'title'}]} for n in many]
    with N.offline_paths():
        reg = d.names_state(stories, None, now, names_keys())
    need(len(reg['learned']) == d.NAMES_PER_SOURCE, 'one outlet adds at most %d a run' % d.NAMES_PER_SOURCE,
         len(reg['learned']))


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
