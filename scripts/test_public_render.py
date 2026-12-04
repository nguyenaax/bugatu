# -*- coding: utf-8 -*-
"""Offline checks for the public showcase render, its two gates and the export:
public_render.py, public_checks.py, public_export.py and public_manifest.json. Spec: the Bugatu public showcase spec,
sections 3.1 to 3.3, 3.7 and 3.8; plan PR 2.

public_render.build renders a chosen range of saved issues into a folder of pages
anyone may see:
- from a copied tree (git archive of threat-media-digest at a named commit, refusing a
  dirty tree) that starts with an empty digests/, never the live checkout (R1, LOW C of
  PR 1's security recheck);
- with the private layer off: the copy's seen.json loses its layer record, the live one
  is never edited, and every DIGEST_ setting is dropped from the render's environment
  except the two it sets (R2);
- reading reports from a clone of the public cve-reports repo (R3), recording both
  commits and the render date in snapshot.json (R4);
- after showcase.Filter returns each issue and feeds.json unchanged (L4) and the review
  removals apply (A2, A3);
- copying out only the expected pages (P1, P2), and leaving the live state/ and
  digests/ byte for byte as they were.

public_checks.leak_check and link_check are the gates (L1 to L3, C1 to C4, K1, K2, P2);
the ship list marks every tracked file as ship or private (F2, F3).

Strings the leak check must catch are built when the tests run, by joining halves, so
this file passes its own scan and can ship (plan PR 2, 'No self-flagging').

    python test_public_render.py
"""
import copy, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMD = os.path.dirname(HERE)            # threat-media-digest/
REPO = os.path.dirname(TMD)            # the skills repo, when this runs from it
sys.path.insert(0, HERE)
import issue  # noqa: E402
import published  # noqa: E402

FIRST_RUN = os.path.join(HERE, 'fixtures', 'first-run', 'issue.json')
failures = []


def check(name, ok, detail=''):
    print('%s  %s' % ('ok  ' if ok else 'FAIL', name))
    if not ok:
        failures.append(name)
        if detail != '':
            print('      %s' % (detail,))


def attempt(name, fn):
    """Runs one group of checks; an error (such as public_render not existing yet) fails
    that group by name instead of stopping the file."""
    try:
        fn()
    except Exception as err:  # noqa: BLE001  (a test file reports every error by name)
        check(name, False, '%s: %s' % (type(err).__name__, err))


def mod(name):
    __import__(name)
    return sys.modules[name]


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def read(path):
    with io.open(path, encoding='utf-8') as f:
        return f.read()


def rules(findings):
    return sorted(set(f.rule for f in findings))


# --- hermetic git for the fixture repos (user or CI settings cannot change a commit) ----

TMP = tempfile.mkdtemp(prefix='bugatu-public-test-')
EMPTY_GITCONFIG = os.path.join(TMP, 'empty-gitconfig')
write(EMPTY_GITCONFIG, '')
GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM='1')


def git(cwd, *args):
    out = subprocess.run(['git', '-c', 'user.name=test', '-c', 'user.email=test@example.com',
                          '-c', 'core.autocrlf=false'] + list(args),
                         cwd=cwd, capture_output=True, text=True, env=GIT_ENV)
    if out.returncode:
        raise RuntimeError('git %s: %s' % (' '.join(args), out.stderr.strip()))
    return out.stdout.strip()


# --- fixtures ----------------------------------------------------------------------------

FIRST, LAST = '2026-11-21', '2026-11-22'   # a Saturday and a Sunday: two weeks, one day each
BEFORE, AFTER = '2026-11-17', '2026-11-23'  # saved in the live state, outside the range
DAYS = [BEFORE, FIRST, LAST, AFTER]
REPORTED = 'CVE-2026-7003'                  # on a first-run card, and in the fake clone's README
PLAIN = ['CVE-2026-7011', 'CVE-2026-7001']  # on first-run cards, with no public report
KEEP_SENTENCE = 'The vendor shipped a fix on Nov 20.'
# an apostrophe, so the page carries it escaped and the render's own check must see that form
DROP_SENTENCE = "Attackers sold access to every router on earth, the vendor's note says."
DROP_POST = 'https://bsky.app/profile/doublepulsar.com/post/removedpost1'
KEEP_POST = 'https://bsky.app/profile/doublepulsar.com/post/keptpost1'
DESK_TEXT = 'Your' + ' desk'
LOCAL_TEXT = 'LOCAL' + ' ONLY'
# the export's three README placeholders, the counts one wrapped as the real README wraps it
FIXTURE_README = ('# Test README\n\nThe pages were rendered on (render date added at export) from the commit\n'
                  'named in `snapshot.json`. Taken off the pages: (counts added at\nexport).\n')


def base_issue():
    with io.open(FIRST_RUN, encoding='utf-8') as f:
        return json.load(f)


def redated(day):
    d = base_issue()
    d['date'] = day
    d['generated'] = '%s 14:00 UTC' % day
    d['kicker'] = 'TEST ISSUE %s' % day
    return d


def post(link, text, where='card'):
    return {'source': 'Kevin Beaumont, Bluesky', 'date': 'Nov 21', 'text': text, 'link': link,
            'notes': ['Read as a report of attacks: test fixture (%s)' % where]}


def card_with(d, cve):
    for ln in d['lanes']:
        for c in ln['cards']:
            if cve in c.get('ids') or []:
                return c
    raise KeyError(cve)


def first_issue():
    """The Saturday issue: the first-run fixture with a two-sentence summary and a folded
    note on the reported CVE's card, one post on that card and one in the panel."""
    d = redated(FIRST)
    c = card_with(d, REPORTED)
    c['learned'] = ['Linked: a sorting note that folds behind the toggle']
    c['summary'] = {'sentences': [
        {'text': KEEP_SENTENCE, 'source': 'SecurityWeek', 'date': 'Nov 20', 'link': 'https://example.com/sw-1'},
        {'text': DROP_SENTENCE, 'source': 'SecurityWeek', 'date': 'Nov 20', 'link': 'https://example.com/sw-1'}]}
    c['social'] = [post(DROP_POST, 'A post the review removes.')]
    d['social'] = [post(KEEP_POST, 'A post in the panel that stays.', 'panel')]
    d['counts']['social'] = {'posts': 2, 'on_cards': 1, 'panel': 1, 'left_out': 0}
    return d


REMOVALS = {FIRST: [
    {'card': card_with(first_issue(), REPORTED)['id'], 'sentence': DROP_SENTENCE,
     'reason': 'unsupported by its cited item'},
    {'post': DROP_POST, 'reason': 'the text does not fit the account'}]}


def tracked_copy(dst):
    """threat-media-digest as this checkout has it, scripts and all, without the live
    state/, the pages or caches: the source tree the fake repo commits. In a clone of the
    public repo this tree is the repo root, so its own .git, .gitignore, LICENSE, the snapshot
    under site/ and the workflow folder stay out too: a nested .git would make the fake repo's
    commit an embedded repo with nothing to commit, a .gitignore could keep the planted
    pages out of it, and the export writes LICENSE itself and refuses a commit tracking it on
    no list. The source tree has none of these, so both layouts copy the same."""
    runtime = ('state', 'digests', '__pycache__', '.r5', '*.pyc')
    public_root_only = ('.git', '.gitignore', 'LICENSE', 'site', '.github')
    shutil.copytree(TMD, dst, ignore=shutil.ignore_patterns(*(runtime + public_root_only)))


def set_x_showcase(feeds_path, value):
    feeds = json.loads(read(feeds_path))
    for f in feeds['feeds']:
        if f.get('platform') == 'X':
            f['showcase'] = value
    write(feeds_path, json.dumps(feeds, indent=2, ensure_ascii=False) + '\n')


def make_source_repo():
    """A git repo holding threat-media-digest/ (commit 1, with the X feeds marked for the
    showcase as the plan's PR 3 marks them, so the filter finds nothing to remove), with a
    planted page and a preview.html committed under digests/ that must never reach the
    output (LOW C), then commit 2, which marks the X feeds private, for the filter
    refusal, and changes the workflow page, so a copy from the wrong commit shows; and
    commit 3, off commit 1, with no workflow page, for its refusal."""
    root = os.path.join(TMP, 'source')
    tmd = os.path.join(root, 'threat-media-digest')
    tracked_copy(tmd)
    feeds_path = os.path.join(tmd, 'scripts', 'feeds.json')
    set_x_showcase(feeds_path, True)
    # the export fills the README's placeholders; a clone of the public repo has them filled
    # already, so the fake commit carries a README of its own that still has them
    write(os.path.join(tmd, 'README.md'), FIXTURE_README)
    write(os.path.join(tmd, 'digests', '2026-09-21.md'), '# an old digest\n')
    write(os.path.join(tmd, 'digests', 'planted.html'), '<p>%s planted page</p>' % LOCAL_TEXT)
    write(os.path.join(tmd, 'digests', 'preview.html'), '<p>preview</p>')
    git(root, 'init', '-q', '-b', 'master')
    git(root, 'add', '-A')
    git(root, 'commit', '-qm', 'source')
    first = git(root, 'rev-parse', 'HEAD')
    planted = git(root, 'ls-files', 'threat-media-digest/digests').split('\n')
    if not {'threat-media-digest/digests/planted.html', 'threat-media-digest/digests/preview.html'} <= set(planted):
        raise RuntimeError('the planted pages are not committed in the fake source repo: %s' % planted)
    set_x_showcase(feeds_path, False)
    flow = os.path.join(tmd, 'docs', 'bugatu-workflow.html')
    with open(flow, 'a', encoding='utf-8', newline='') as f:
        f.write('<!-- commit 2 -->\n')
    git(root, 'commit', '-qam', 'X feeds private')
    second = git(root, 'rev-parse', 'HEAD')
    if second == first:
        raise RuntimeError('the fake source repo has no second commit')
    git(root, 'checkout', '-q', first)
    git(root, 'rm', '-q', 'threat-media-digest/docs/bugatu-workflow.html')
    git(root, 'commit', '-qm', 'no workflow page')
    third = git(root, 'rev-parse', 'HEAD')
    git(root, 'checkout', '-q', first)   # a clean tree at commit 1
    return root, first, second, third


def make_reports_clone(name='cve-reports', url=published.REPO_URL):
    """A clone whose origin is the public cve-reports repo and whose origin/main README
    lists one report, REPORTED."""
    clone = os.path.join(TMP, name)
    report = 'reports/%s_Example-Router_assisted-report.md' % REPORTED
    write(os.path.join(clone, report),
          '# %s: Example Router Flaw\n\n## Executive Summary\n\n- **Exploitation Status:** Confirmed, by the '
          'vendor\n- **Zero-Day:** No\n\n## Root Cause\n\nA test report.\n' % REPORTED)
    write(os.path.join(clone, 'README.md'),
          '| CVE | Report | Exploitation Status | Zero-Day | Report date | Last updated |\n'
          '|:---|:---|:---|:---|:---|:---|\n| %s | [Example Router Flaw](%s) | Confirmed | No | 2026-11-20 '
          '| 2026-11-20 |\n' % (REPORTED, report))
    git(clone, 'init', '-q', '-b', 'main')
    git(clone, 'add', '-A')
    git(clone, 'commit', '-qm', 'one report')
    git(clone, 'remote', 'add', 'origin', url)
    git(clone, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    return clone


def make_live_state():
    """A live state/ with four saved issues (two in range), a seen.json that records the
    private layer, a stories.json, and a live digests/ with one page."""
    live = os.path.join(TMP, 'live')
    state, digests = os.path.join(live, 'state'), os.path.join(live, 'digests')
    for day in DAYS:
        d = first_issue() if day == FIRST else redated(day)
        write(os.path.join(state, 'issues', '%s.json' % day), json.dumps(d, indent=1, ensure_ascii=False))
    write(os.path.join(state, 'seen.json'), json.dumps({'layer': {'since': '2026-11-04'}, 'runs': []}))
    write(os.path.join(state, 'stories.json'), json.dumps({'stories': {}}))
    write(os.path.join(digests, '%s.html' % FIRST), '<p>the private page</p>')
    return state, digests


def tree_hash(folder):
    h = hashlib.sha256()
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            h.update(os.path.relpath(p, folder).replace(os.sep, '/').encode('utf-8'))
            with open(p, 'rb') as f:
                h.update(f.read())
    return h.hexdigest()


def listing(folder):
    out = set()
    for root, _, files in os.walk(folder):
        for name in files:
            out.add(os.path.relpath(os.path.join(root, name), folder).replace(os.sep, '/'))
    return out


SOURCE = CLONE = STATE = DIGESTS = COMMIT1 = COMMIT2 = COMMIT3 = REMOVALS_FILE = None


def setup():
    global SOURCE, CLONE, STATE, DIGESTS, COMMIT1, COMMIT2, COMMIT3, REMOVALS_FILE
    SOURCE, COMMIT1, COMMIT2, COMMIT3 = make_source_repo()
    CLONE = make_reports_clone()
    STATE, DIGESTS = make_live_state()
    REMOVALS_FILE = os.path.join(TMP, 'removals.json')
    write(REMOVALS_FILE, json.dumps(REMOVALS, indent=1))
    check('fixtures: a source repo with two commits, a reports clone and a live state with four issues',
          COMMIT1 != COMMIT2 and len(os.listdir(os.path.join(STATE, 'issues'))) == 4)


def build(out, **kw):
    pr = mod('public_render')
    args = dict(source=SOURCE, commit=COMMIT1, live_state=STATE, live_digests=DIGESTS, first=FIRST, last=LAST,
                reports_clone=CLONE, removals=REMOVALS_FILE, out=out, log=lambda *a: None)
    args.update(kw)
    return pr.build(**args)


def refused(name, out_name, why, **kw):
    """build must raise public_render.RenderRefused for the reason why (a phrase its
    message must hold) and leave no output folder behind, or an empty one."""
    pr = mod('public_render')
    out = kw.pop('out_path', None) or os.path.join(TMP, out_name)
    try:
        build(out, **kw)
    except pr.RenderRefused as err:
        check(name, why in str(err) and (not listing(out) if os.path.isdir(out) else True),
              '%s; wrote %s' % (err, sorted(listing(out)) if os.path.isdir(out) else []))
        return str(err)
    check(name, False, 'no refusal')
    return ''


# --- the render (R1 to R4, P1, P2, LOW C, L4, A2, A3, C1, C2) -----------------------------

RENDERED = {}


def the_render():
    out = os.path.join(TMP, 'out')
    analysis, backup = os.path.join(TMP, 'analysis'), os.path.join(TMP, 'backup')
    write(os.path.join(analysis, 'research', 'placeholder.md'), 'research')
    os.makedirs(backup)
    # a live run holds its lock while the render runs: the render must neither wait on it,
    # take it nor touch it
    lock = os.path.join(STATE, 'run.lock')
    write(lock, 'held by the live run')
    before = (tree_hash(STATE), tree_hash(DIGESTS), read(os.path.join(STATE, 'seen.json')))
    saved = {k: os.environ.get(k) for k in ('DIGEST_ANALYSIS_DIR', 'DIGEST_BACKUP_DIR', 'DIGEST_PUBLIC')}
    os.environ['DIGEST_ANALYSIS_DIR'], os.environ['DIGEST_BACKUP_DIR'] = analysis, backup
    try:
        summary = build(out)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    RENDERED['out'], RENDERED['summary'] = out, summary
    after = (tree_hash(STATE), tree_hash(DIGESTS), read(os.path.join(STATE, 'seen.json')))
    check('R1: the live state/ and digests/ are byte for byte as before', before[:2] == after[:2])
    check('R1: the live run lock is left exactly as it was', read(lock) == 'held by the live run')
    os.remove(lock)
    check('R2: the live seen.json still records the layer, unedited', before[2] == after[2])
    check('R2: a DIGEST_BACKUP_DIR set in the caller never reaches the render', not listing(backup),
          sorted(listing(backup)))

    pr = mod('public_render')
    want = pr.expected_pages([FIRST, LAST], {REPORTED})
    got = listing(out)
    extra = {'snapshot.json', pr.WORKFLOW_PAGE}
    check('P1: the output holds the expected pages, snapshot.json and the workflow page, nothing else',
          got == set(want) | extra, sorted(got ^ (set(want) | extra)))
    def committed(commit):
        return subprocess.run(['git', 'show', '%s:threat-media-digest/docs/%s' % (commit, pr.WORKFLOW_PAGE)],
                              cwd=SOURCE, capture_output=True, check=True).stdout
    shipped = b''
    if os.path.isfile(os.path.join(out, pr.WORKFLOW_PAGE)):
        with open(os.path.join(out, pr.WORKFLOW_PAGE), 'rb') as f:
            shipped = f.read()
    check('P1, R4: the workflow page is the docs page of the rendered commit, byte for byte, not another '
          "commit's", shipped == committed(COMMIT1) and shipped != committed(COMMIT2))
    check('P2: no page for a day outside the range', not any(d in n for n in got for d in (BEFORE, AFTER)),
          sorted(got))
    check('LOW C: a page committed under digests/ never reaches the output',
          'planted.html' not in got and 'preview.html' not in got and '2026-09-21.md' not in got, sorted(got))

    pages = {n: read(os.path.join(out, n)) for n in got if n.endswith('.html')}
    day = pages.get('%s.html' % FIRST, '')
    check('R2: with the private research folder set in the caller, no page carries the layer',
          not any(LOCAL_TEXT in t or DESK_TEXT in t for t in pages.values()))
    check('public mode: the daily card folds its notes behind the toggle',
          '<details class="sorted">' in day and 'a sorting note that folds' in day)
    check('C1: the reported CVE is a teal chip linking its report page',
          'class="chip mono rep-id" href="reports/%s.html"' % REPORTED in day
          and 'reports/%s.html' % REPORTED in got)
    check('C2: CVEs with no public report are plain chips',
          all('<span class="chip mono">%s</span>' % cve in day and 'reports/%s.html' % cve not in day
              for cve in PLAIN))
    check('A2: the removed sentence is gone and the card says a review removed it',
          DROP_SENTENCE not in day and issue.e(DROP_SENTENCE) not in day and KEEP_SENTENCE in day
          and '1 drafted sentence was removed after an AI review against its source.' in day)
    # the export UI review, 2026-12-01: a past week's dailies kept the dead arrow they were
    # first rendered with, so a Saturday issue led nowhere
    check('nav: the Saturday issue\'s next-week arrow links the next week, which has an issue',
          '<a class="wk" href="week-%s.html" aria-label="Next week"' % LAST in day, re.findall(r'<[^>]*class="wk[^>]*>', day))
    check('nav: the Sunday issue\'s previous-week arrow links back',
          '<a class="wk" href="week-2026-11-15.html" aria-label="Previous week"' in pages.get('%s.html' % LAST, ''))
    check('A3: the removed post is gone from every page, the kept one stays',
          not any(DROP_POST in t for t in pages.values()) and KEEP_POST in day)
    check('R5 guard: the private pages in the live digests/ were not rewritten',
          read(os.path.join(DIGESTS, '%s.html' % FIRST)) == '<p>the private page</p>')

    snap = json.loads(read(os.path.join(out, 'snapshot.json')))
    clone_commit = git(CLONE, 'rev-parse', 'origin/main')
    check('R4: snapshot.json records both full commits, the range and the issues',
          snap.get('skills_commit') == COMMIT1 and snap.get('reports_commit') == clone_commit
          and snap.get('reports_repo') == published.REPO_URL and snap.get('from') == FIRST
          and snap.get('to') == LAST and snap.get('issues') == [FIRST, LAST]
          and len(snap.get('rendered') or '') == 10 and 'gate_commit' in snap, snap)
    raw = read(os.path.join(out, 'snapshot.json'))
    check('R4: snapshot.json names no local path', TMP not in raw and TMP.replace(os.sep, '/') not in raw
          and os.path.expanduser('~') not in raw, raw)
    check('build returns the snapshot it wrote', summary == snap, summary)


def gates_pass_on_render():
    pc = mod('public_checks')
    out = RENDERED['out']
    leaks = pc.leak_check(out, private_values=['zebulon-quux-private'], published={REPORTED})
    check('L3: the leak check finds nothing in the render', leaks == [], [tuple(f) for f in leaks][:5])
    links = pc.link_check(out, first=FIRST, last=LAST)
    check('K1, K2: the link check finds nothing in the render', links == [], [tuple(f) for f in links][:5])
    other = [n for n in listing(out) if n.endswith('.html')]
    week = read(os.path.join(out, issue.week_page(FIRST)))
    check('K2: a day box for a day with no shipped issue is plain',
          'href="%s.html"' % BEFORE not in read(os.path.join(out, '%s.html' % FIRST)), other)
    check('K2: the week arrow back past the snapshot has no link',
          'href="week-2026-11-08.html"' not in week)


# --- the export (F1 to F3, D1, A4): the public repo's files from the render and its commit --

def png(*extra_chunks):
    """A whole 1x1 PNG, with any extra (type, data) chunks before its image data."""
    import struct, zlib

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    body = chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 0, 0, 0, 0))
    body += b''.join(chunk(k, d) for k, d in extra_chunks)
    return b'\x89PNG\r\n\x1a\n' + body + chunk(b'IDAT', zlib.compress(b'\x00\x00')) + chunk(b'IEND', b'')


CARD_BYTES = png((b'pHYs', b'\x00' * 9))


def export_inputs():
    """The card and a counts file that matches the render's removed counts."""
    card = os.path.join(TMP, 'card.png')
    with open(card, 'wb') as f:
        f.write(CARD_BYTES)
    removed = RENDERED['summary']['removed']
    counts = os.path.join(TMP, 'counts.json')
    write(counts, json.dumps({'text': '%d of the 9 AI-drafted sentences and %d of the 4 posts were removed'
                              % (removed['sentences'], removed['posts'])}))
    return card, counts


# the export's own base: commit 1 with its two planted digests/ pages put on the private
# list (commit 1 leaves them on no list, which the export refuses), and a render naming it
EXPORT = {}


def run_export(out, **kw):
    pe = mod('public_export')
    card, counts = export_inputs()
    args = dict(source=SOURCE, commit=EXPORT['commit'], render=EXPORT['render'], card=card, counts=counts,
                out=out, log=lambda *a: None)
    args.update(kw)
    return pe.export(**args)


def export_refused(name, out_name, why, **kw):
    """export must raise ExportRefused for the reason why and write nothing, both into a
    folder that does not exist (left absent) and into an empty one (left empty)."""
    pe = mod('public_export')
    for made in (False, True):
        out = os.path.join(TMP, out_name + ('-made' if made else ''))
        if made:
            os.makedirs(out)
        try:
            run_export(out, **kw)
            check('%s%s' % (name, ' (empty folder)' if made else ''), False, 'no refusal')
        except pe.ExportRefused as err:
            left = (os.path.isdir(out) and not os.listdir(out)) if made else not os.path.exists(out)
            check('%s%s' % (name, ' (empty folder)' if made else ''), why in str(err) and left,
                  '%s; left %s' % (err, sorted(listing(out)) if os.path.isdir(out) else 'nothing'))


def variant(name, edit, stage=True):
    """A commit off the export's base (COMMIT1 until the base exists) with edit(threat-media-
    digest folder) applied, and a copy of the render whose snapshot.json names it. SOURCE
    is back, clean, at COMMIT1 afterwards, as the render's refusal checks expect."""
    tmd = os.path.join(SOURCE, 'threat-media-digest')
    try:
        git(SOURCE, 'checkout', '-q', EXPORT.get('commit', COMMIT1))
        edit(tmd)
        if stage:
            git(SOURCE, 'add', '-A')
        git(SOURCE, 'commit', '-qm', name)
        sha = git(SOURCE, 'rev-parse', 'HEAD')
    finally:
        git(SOURCE, 'checkout', '-q', '-f', COMMIT1)
        # on a folder that ignores case, leaving a commit with two case twins removes the
        # one file both names share; the reset puts it back
        git(SOURCE, 'reset', '-q', '--hard', COMMIT1)
        git(SOURCE, 'clean', '-qfd', '--', 'threat-media-digest')
    render = os.path.join(TMP, 'render-' + name)
    shutil.copytree(EXPORT.get('render', RENDERED['out']), render)
    snap = json.loads(read(os.path.join(render, 'snapshot.json')))
    snap['skills_commit'] = sha
    write(os.path.join(render, 'snapshot.json'), json.dumps(snap, indent=1))
    return sha, render


def ship_list_add(tmd, path):
    p = os.path.join(tmd, 'scripts', 'public_manifest.json')
    man = json.loads(read(p))
    man['ship'].append(path)
    write(p, json.dumps(man, indent=2) + '\n')


def the_export():
    pe = mod('public_export')

    def plants_private(tmd):
        p = os.path.join(tmd, 'scripts', 'public_manifest.json')
        man = json.loads(read(p))
        man['private'] += ['digests/planted.html', 'digests/preview.html']
        write(p, json.dumps(man, indent=2) + '\n')
    EXPORT['commit'], EXPORT['render'] = variant('base', plants_private)
    base = EXPORT['commit']
    out = os.path.join(TMP, 'export')
    summary = run_export(out)
    got = listing(out)
    man = json.loads(git(SOURCE, 'show', '%s:threat-media-digest/scripts/public_manifest.json' % base))
    tracked = [p[len('threat-media-digest/'):] for p in
               git(SOURCE, 'ls-tree', '-r', '--name-only', base, '--', 'threat-media-digest/').split('\n') if p]
    # matched here on its own, not with the export's own on(), so a bug there shows
    def listed(p, entries):
        return any((p + '/').startswith(e) if e.endswith('/') else p == e for e in entries)
    ship = {p for p in tracked if listed(p, man['ship']) and not listed(p, man['private'])}
    check('F2: the expected set is sane: it holds the README, digest.py and the export, not a private file',
          {'README.md', 'scripts/digest.py', 'scripts/public_export.py'} <= ship
          and 'digests/planted.html' not in ship and 'digests/2026-09-21.md' not in ship)
    written = {'LICENSE', '.gitignore', '.github/workflows/pages.yml'}
    outside_site = {p for p in got if not p.startswith('site/')}
    check('F2: the export holds the ship files of the rendered commit, LICENSE, the Pages workflow and .gitignore, '
          'nothing else outside site/', outside_site == ship | written, sorted(outside_site ^ (ship | written))[:10])
    check('F2: no private or never-tracked file is exported', not any(
        listed(p, man['private']) or p.startswith(('digests/', 'state/', 'triage/')) for p in outside_site),
        sorted(p for p in outside_site if p.startswith(('digests/', 'state/', 'triage/'))))
    check('the export ships itself', 'scripts/public_export.py' in got)
    site = os.path.join(out, 'site')
    check('site/ is the render folder, byte for byte', tree_hash(site) == tree_hash(EXPORT['render']))
    blob = subprocess.run(['git', 'show', '%s:threat-media-digest/scripts/digest.py' % base], cwd=SOURCE,
                          capture_output=True, check=True).stdout
    with open(os.path.join(out, 'scripts', 'digest.py'), 'rb') as f:
        check('a shipped file is the committed blob, byte for byte, line endings and all', f.read() == blob)
    with open(os.path.join(out, *pe.CARD.split('/')), 'rb') as f:
        check('the sample card is the one given, not the committed one', f.read() == CARD_BYTES)
    readme = read(os.path.join(out, 'README.md'))
    y, m, d = (int(x) for x in RENDERED['summary']['rendered'].split('-'))
    check('D1: the README gives the render date in words', '%s %d, %d' % (pe.MONTHS[m - 1], d, y) in readme, readme)
    check('D1: the README points at site/snapshot.json', 'named in `site/snapshot.json`' in readme, readme)
    check('A4: the README gives the removal counts, the wrapped placeholder included',
          'Taken off the pages: %d of the 9 AI-drafted sentences' % RENDERED['summary']['removed']['sentences']
          in readme and 'added at' not in readme, readme)
    flow = read(os.path.join(out, '.github', 'workflows', 'pages.yml'))
    uses = re.findall(r'uses:\s*(\S+)', flow)
    check('LICENSE is MIT and the workflow serves site/ with every action pinned to a full commit',
          read(os.path.join(out, 'LICENSE')).startswith('MIT License') and 'path: site' in flow
          and len(uses) == 4 and all(re.fullmatch(r'actions/[\w-]+@[0-9a-f]{40}', u) for u in uses), uses)
    check('.gitignore keeps a clone run\'s state/ and digests/ and key files out',
          all(x in read(os.path.join(out, '.gitignore')).split('\n') for x in ('state/', 'digests/', '.env')))
    check('export returns the commit and its file list', summary['commit'] == base
          and summary['files'] == sorted(outside_site), summary['commit'])
    pc = mod('public_checks')
    found = pc.leak_check(out, private_values=[PRIVATE_NAME], published={REPORTED})
    check('L3: the leak check finds nothing in the export', found == [], [tuple(f) for f in found][:5])

    # refusals: each writes nothing
    full = os.path.join(TMP, 'x-full')
    write(os.path.join(full, 'old.txt'), 'an older export')
    try:
        run_export(full)
        check('an output folder that is not empty is refused', False, 'no refusal')
    except pe.ExportRefused:
        check('an output folder that is not empty is refused, and left as it was',
              listing(full) == {'old.txt'} and read(os.path.join(full, 'old.txt')) == 'an older export')
    export_refused('a render from another commit is refused', 'x-commit', 'the render came from', commit=COMMIT2)
    norender = os.path.join(TMP, 'x-norender-in')
    os.makedirs(norender)
    export_refused('a render folder with no snapshot.json is refused', 'x-norender', 'snapshot.json',
                   render=norender)
    notpng = os.path.join(TMP, 'card.txt')
    write(notpng, 'not an image')
    export_refused('a card that is not a PNG is refused', 'x-card', 'not a PNG', card=notpng)
    removed = RENDERED['summary']['removed']
    wrong = os.path.join(TMP, 'counts-wrong.json')
    write(wrong, json.dumps({'text': '%d of the 9 AI-drafted sentences and %d of the 4 posts were removed'
                             % (removed['sentences'] + 1, removed['posts'])}))
    export_refused('counts that disagree with snapshot.json are refused', 'x-counts', 'snapshot.json says',
                   counts=wrong)
    odd = os.path.join(TMP, 'counts-odd.json')
    write(odd, json.dumps({'text': 'some sentences were removed'}))
    export_refused('counts text in another form is refused', 'x-form', 'not in the form', counts=odd)
    write(os.path.join(TMP, 'counts-none.json'), '[]')
    export_refused('a counts file that is not an object is refused', 'x-none', 'counts file',
                   counts=os.path.join(TMP, 'counts-none.json'))
    big = os.path.join(TMP, 'counts-big.json')
    write(big, json.dumps({'text': '12 of the 9 AI-drafted sentences and 1 of the 4 posts were removed'}))
    export_refused('counts that remove more than there were are refused', 'x-big', 'more than there were',
                   counts=big)
    bom = os.path.join(TMP, 'counts-bom.json')
    with open(bom, 'wb') as f:
        f.write(b'\xef\xbb\xbf' + read(export_inputs()[1]).encode('utf-8'))
    bom_out = os.path.join(TMP, 'x-bom')
    run_export(bom_out, counts=bom)
    check('a counts file saved with a byte-order mark, as PowerShell saves it, is read',
          'scripts/public_export.py' in listing(bom_out))
    texty = os.path.join(TMP, 'card-text.png')
    with open(texty, 'wb') as f:
        f.write(png((b'tEXt', b'Author\x00someone')))
    export_refused('a card with a text chunk is refused', 'x-text', "'tEXt' chunk", card=texty)
    cut = os.path.join(TMP, 'card-cut.png')
    with open(cut, 'wb') as f:
        f.write(CARD_BYTES[:-2])
    export_refused('a card cut short is refused', 'x-cut', 'cut short', card=cut)
    export_refused('a --commit that reads as an option is refused', 'x-opt', 'must name a commit',
                   commit='--all')

    # the render folder holds exactly what a render writes, and is copied file by file
    before = tree_hash(EXPORT['render'])
    try:
        run_export(os.path.join(EXPORT['render'], 'export'))
        check('an output folder inside the render folder is refused', False, 'no refusal')
    except pe.ExportRefused as err:
        check('an output folder inside the render folder is refused, and the render is left as it was',
              'inside the render folder' in str(err) and tree_hash(EXPORT['render']) == before, str(err))
    export_refused('commit 1, which leaves two committed digests/ pages on no list, is refused', 'x-plants',
                   'digests/planted.html', commit=COMMIT1, render=RENDERED['out'])
    try:
        run_export(os.path.join(SOURCE, 'threat-media-digest', 'export-here'))
        check('an output folder inside the source checkout is refused', False, 'no refusal')
    except pe.ExportRefused as err:
        check('an output folder inside the source checkout is refused', 'inside the source checkout' in str(err)
              and not os.path.exists(os.path.join(SOURCE, 'threat-media-digest', 'export-here')), str(err))
    stray = os.path.join(TMP, 'render-stray')
    shutil.copytree(EXPORT['render'], stray)
    write(os.path.join(stray, 'removals.json'), json.dumps(REMOVALS))
    export_refused('a render folder holding a file a render does not write (a removals file) is refused',
                   'x-stray', 'removals.json', render=stray)
    short = os.path.join(TMP, 'render-short')
    shutil.copytree(EXPORT['render'], short)
    os.remove(os.path.join(short, 'index.html'))
    export_refused('a render folder missing a page is refused', 'x-short', 'missing index.html', render=short)
    linked = os.path.join(TMP, 'render-link')
    shutil.copytree(EXPORT['render'], linked)
    try:
        os.symlink(os.path.join(TMP, 'removals.json'), os.path.join(linked, 'extra.html'))
    except (OSError, NotImplementedError):
        # Windows makes a symbolic link only with rights; a junction needs none
        res = subprocess.run(['cmd', '/c', 'mklink', '/J', os.path.join(linked, 'reports', 'live'),
                              os.path.join(TMP, 'live', 'digests')], capture_output=True) if os.name == 'nt' else None
        if res is None or res.returncode:
            print('skip  a render folder holding a link is refused: this machine cannot make a link')
        else:
            export_refused('a render folder holding a junction to the live pages is refused', 'x-junction', 'link',
                           render=linked)
    else:
        export_refused('a render folder holding a link is refused', 'x-link', 'link', render=linked)

    # a failure after writing starts leaves the output folder as it was found
    real_copy = pe.shutil.copyfile

    def failing_copy(src, dst, *a, **k):
        raise OSError('disk full (test)')
    for made in (False, True):
        fail_out = os.path.join(TMP, 'x-fail' + ('-made' if made else ''))
        if made:
            os.makedirs(fail_out)
        pe.shutil.copyfile = failing_copy
        try:
            run_export(fail_out)
            check('a failure while copying the pages is raised', False, 'no error')
        except OSError:
            left = (os.path.isdir(fail_out) and not os.listdir(fail_out)) if made else not os.path.exists(fail_out)
            check('a failure while copying the pages empties what was written%s' % (' (empty folder kept)' if made
                                                                                    else ' (folder removed)'),
                  left, sorted(listing(fail_out)) if os.path.isdir(fail_out) else '')
        finally:
            pe.shutil.copyfile = real_copy

    # commits whose ship list or files the export must refuse
    def unlisted(tmd):
        write(os.path.join(tmd, 'scripts', 'unlisted.py'), '# on no list\n')
    sha, render = variant('unlisted', unlisted)
    export_refused('a commit with a tracked file on neither list is refused', 'x-unlisted', 'scripts/unlisted.py',
                   commit=sha, render=render)

    def clash(tmd):
        write(os.path.join(tmd, 'LICENSE'), 'a license of its own\n')
        ship_list_add(tmd, 'LICENSE')
    sha, render = variant('clash', clash)
    export_refused('a ship list that ships a file the export writes is refused', 'x-clash', 'writes itself',
                   commit=sha, render=render)

    def no_counts(tmd):
        write(os.path.join(tmd, 'README.md'), FIXTURE_README.replace('(counts added at\nexport)', 'none'))
    sha, render = variant('readme', no_counts)
    export_refused('a commit whose README lacks a placeholder is refused', 'x-readme', 'README has no',
                   commit=sha, render=render)

    def link_entry(tmd):
        target = os.path.join(tmd, 'scripts', 'profiles', 'target.txt')
        write(target, 'a link target\n')
        blob = git(SOURCE, 'hash-object', '-w', target)
        os.remove(target)
        git(SOURCE, 'update-index', '--add', '--cacheinfo', '120000,%s,threat-media-digest/scripts/profiles/link'
            % blob)
    sha, render = variant('link-entry', link_entry, stage=False)
    export_refused('a commit with a link entry on the ship list is refused', 'x-linkentry', 'not a plain file',
                   commit=sha, render=render)
    unsafe = ('scripts/../x', 'scripts//x', 'scripts/a\\b', 'scripts/c:x', 'LICENSE.', 'scripts/x ', 'GITHUB~1/w.yml',
              'scripts/CON', 'scripts/nul.txt', 'scripts/com1.json', 'scripts/a?b', 'scripts/a|b', 'scripts/a\x01b')
    check('unsafe ship paths are caught: .., empty part, \\ : ? | and control characters, trailing dot or space, '
          'short names, reserved device names', [p for p in unsafe if pe.safe_path(p)] == []
          and pe.safe_path('scripts/profiles/a.json') and pe.safe_path('scripts/null.json'),
          [p for p in unsafe if pe.safe_path(p)])
    real_ship = [p for p in git(REPO, 'ls-files', '--', 'threat-media-digest').split('\n')
                 if p] if os.path.exists(os.path.join(REPO, '.git')) else []
    check('every path the source tracks is safe to write', [p for p in real_ship if not pe.safe_path(p)] == [],
          [p for p in real_ship if not pe.safe_path(p)][:5])

    def card_private(tmd):
        p = os.path.join(tmd, 'scripts', 'public_manifest.json')
        man = json.loads(read(p))
        man['ship'].remove(pe.CARD)
        man['private'].append(pe.CARD)
        write(p, json.dumps(man, indent=2) + '\n')
    sha, render = variant('no-card', card_private)
    export_refused('a ship list that does not ship the sample card is refused', 'x-nocard',
                   'does not ship %s' % pe.CARD, commit=sha, render=render)

    def github_folder(tmd):
        write(os.path.join(tmd, '.GitHub', 'workflows', 'extra.yml'), 'name: extra\n')
        ship_list_add(tmd, '.GitHub/workflows/extra.yml')
    sha, render = variant('github', github_folder)
    export_refused('a ship list that ships a workflow under .GitHub/ (any case) is refused', 'x-github',
                   'writes itself', commit=sha, render=render)

    def case_twin(tmd):
        ship_list_add(tmd, 'scripts/Digest.py')
        git(SOURCE, 'add', '--', 'threat-media-digest/scripts/public_manifest.json')
        blob = git(SOURCE, 'rev-parse', 'HEAD:threat-media-digest/scripts/digest.py')
        git(SOURCE, 'update-index', '--add', '--cacheinfo', '100644,%s,threat-media-digest/scripts/Digest.py' % blob)
    sha, render = variant('case-twin', case_twin, stage=False)
    export_refused('a ship list with two paths that differ only in case is refused', 'x-case',
                   'differ only in case', commit=sha, render=render)

    # --source may be the threat-media-digest folder itself
    sub_out = os.path.join(TMP, 'x-sub')
    run_export(sub_out, source=os.path.join(SOURCE, 'threat-media-digest'))
    check('an export with --source the threat-media-digest folder finds the same files',
          listing(sub_out) == listing(out))

    # the README fill on its own
    try:
        pe.fill_readme('no placeholders here', '2026-12-02', 'x')
        check('a README missing a placeholder is refused', False, 'no refusal')
    except pe.ExportRefused as err:
        check('a README missing a placeholder is refused', 'render date' in str(err), str(err))
    for bad in ('2026-13-02', '2026-00-05', '2026-02-30', '2026-1-2', ''):
        try:
            pe.fill_readme(FIXTURE_README, bad, 'x')
            check('a render date that is not a date is refused: %r' % bad, False, 'no refusal')
        except pe.ExportRefused as err:
            check('a render date that is not a date is refused: %r' % bad, 'render date' in str(err), str(err))
    one_line = FIXTURE_README.replace('(counts added at\nexport)', '(counts added at export)')
    check('the counts placeholder on one line fills too', 'NNN' in pe.fill_readme(one_line, '2026-12-02', 'NNN'))

    # the CLI: a refusal exits 2 and says why on stderr, and never writes
    res = subprocess.run([sys.executable, os.path.join(HERE, 'public_export.py'), '--source', SOURCE,
                          '--commit', COMMIT2, '--render', RENDERED['out'], '--card', export_inputs()[0],
                          '--counts', export_inputs()[1], '--out', os.path.join(TMP, 'x-cli')],
                         capture_output=True, text=True)
    check('CLI: a refused export exits 2 with the reason and writes nothing',
          res.returncode == 2 and 'refused: the render came from' in res.stderr
          and not os.path.exists(os.path.join(TMP, 'x-cli')), (res.returncode, res.stderr[-300:]))

    # the source README must keep its placeholders, or the next export refuses
    if os.path.exists(os.path.join(REPO, '.git')):
        text = read(os.path.join(TMD, 'README.md'))
        check('the source README keeps the three export placeholders', pe.DATE_PLACE in text
              and pe.SNAPSHOT_PLACE[0] in text and any(p in text for p in pe.COUNTS_PLACES))
    else:
        print('skip  the source README keeps the three export placeholders: not in the source checkout (the '
              'public README has them filled)')


# --- refusals: the render fails closed --------------------------------------------------

def refusals():
    refused('a range with no saved issue is refused', 'r-empty', 'no saved issue', first='2026-12-01',
            last='2026-12-05')
    refused('a range that ends before it starts is refused', 'r-backwards', 'ends before it starts', first=LAST,
            last=FIRST)
    refused('a commit the source repo does not have is refused', 'r-commit', 'rev-parse', commit='0' * 40)
    other = make_reports_clone('not-cve-reports', url='https://github.com/someone/cve-reports-staging')
    refused('R3: a reports clone whose origin is not the public cve-reports repo is refused', 'r-clone',
            'is not a clone of', reports_clone=other)
    refused('a missing removals file is refused', 'r-removals', 'does not exist',
            removals=os.path.join(TMP, 'no-such.json'))
    stale = os.path.join(TMP, 'stale-removals.json')
    write(stale, json.dumps({FIRST: [{'post': 'https://bsky.app/profile/x/post/matches-nothing',
                                      'reason': 'stale'}]}))
    msg = refused('a removal that matches nothing is refused', 'r-stale', 'removal 1 for %s' % FIRST,
                  removals=stale)
    check('a refusal names the removal by its place, never its text', 'matches-nothing' not in msg, msg)
    # self-review: a removal for a day in the range that has no saved issue
    nodate = os.path.join(TMP, 'nodate-removals.json')
    write(nodate, json.dumps({'2026-11-20': [{'post': DROP_POST, 'reason': 'r'}]}))
    refused('a removal for a day in the range with no saved issue is refused', 'r-nodate', 'no saved issue',
            first='2026-11-20', removals=nodate)
    # code review 1 and 4: a date written short, or written twice, would go unapplied unseen
    short = os.path.join(TMP, 'short-removals.json')
    write(short, '{"2026-11-5": [{"post": "%s", "reason": "r"}]}' % DROP_POST)
    refused('a removals date not written YYYY-MM-DD is refused', 'r-short', 'write it as 2026-11-05',
            removals=short)
    twice = os.path.join(TMP, 'twice-removals.json')
    write(twice, '{"%s": [{"post": "%s", "reason": "r"}], "%s": []}' % (FIRST, DROP_POST, FIRST))
    refused('a removals file naming a date twice is refused', 'r-twice', 'more than once', removals=twice)
    bom = os.path.join(TMP, 'bom-removals.json')
    with io.open(bom, 'w', encoding='utf-8-sig') as f:
        f.write(json.dumps(REMOVALS))
    pr = mod('public_render')
    check('a removals file saved with a byte order mark loads', pr.load_removals(bom) == REMOVALS)
    # the output may not sit in the live state, the live pages or the source checkout
    refused('an output folder inside the live state is refused', 'r-inside', 'inside the live state',
            out_path=os.path.join(STATE, 'public'))
    refused('an output folder inside the live pages is refused', 'r-inside2', 'inside the live pages',
            out_path=os.path.join(DIGESTS, 'public'))
    # an empty output folder that existed before a late refusal is left empty, not removed
    empty = os.path.join(TMP, 'r-late')
    os.makedirs(empty)
    refused('a late refusal leaves an existing empty output folder', 'r-late', 'removal 1 for', removals=stale)
    check('... and the folder is still there, empty', os.path.isdir(empty) and not os.listdir(empty))
    full = os.path.join(TMP, 'r-full')
    write(os.path.join(full, 'old.html'), 'an older render')
    pr = mod('public_render')
    try:
        build(full)
        check('an output folder that is not empty is refused', False, 'no refusal')
    except pr.RenderRefused:
        check('an output folder that is not empty is refused, and left as it was',
              listing(full) == {'old.html'} and read(os.path.join(full, 'old.html')) == 'an older render')

    # a dirty source tree: the render would not match the commit it names
    target = os.path.join(SOURCE, 'threat-media-digest', 'README.md')
    with open(target, 'rb') as f:
        was = f.read()  # bytes, so the line endings come back exactly as committed
    with open(target, 'ab') as f:
        f.write(b'\nan uncommitted line\n')
    try:
        refused('a source tree with uncommitted changes is refused', 'r-dirty', 'uncommitted changes',
                commit='HEAD')
    finally:
        with open(target, 'wb') as f:
            f.write(was)

    # L4, feeds.json: a commit whose feeds.json marks a feed private stops the build
    refused('L4: a feeds.json the showcase filter would change is refused', 'r-feeds', 'feeds.json',
            commit=COMMIT2)

    # a commit with no workflow page: the README would link a page that is not there
    refused('a commit with no docs/bugatu-workflow.html is refused, and nothing is written', 'r-noflow',
            'bugatu-workflow.html', commit=COMMIT3)

    # L4, each issue: feeds.json passes at COMMIT1, and the issue itself is what the filter
    # stops on, since it names a feed no feeds.json knows (a private feed deleted instead of
    # retired). An issue the filter would quietly change cannot get past the feeds.json
    # check, which refuses any private feed, live or retired.
    def live_with(name, posts):
        state = os.path.join(TMP, name, 'state')
        shutil.copytree(STATE, state)
        d = json.loads(read(os.path.join(state, 'issues', '%s.json' % LAST)))
        d['social'] = posts
        d['counts']['social'] = {'posts': len(posts), 'on_cards': 0, 'panel': len(posts), 'left_out': 0}
        write(os.path.join(state, 'issues', '%s.json' % LAST), json.dumps(d, ensure_ascii=False))
        return state
    unknown = live_with('live-unknown', [{'source': 'Nobody Known, Bluesky', 'date': 'Nov 22', 'text': 'a post',
                                         'link': 'https://bsky.app/profile/nobody/post/1', 'notes': []}])
    before = tree_hash(unknown)
    refused('L4: an issue naming a feed no feeds.json knows is refused', 'r-unknown', 'showcase.Filter stopped',
            live_state=unknown)
    check('L4: the refused build left that live state as it was', tree_hash(unknown) == before)


def cli():
    script = os.path.join(HERE, 'public_render.py')
    res = subprocess.run([sys.executable, script, '--from', LAST, '--to', FIRST, '--reports-clone', CLONE,
                          '--out', os.path.join(TMP, 'cli-out'), '--source', SOURCE, '--state', STATE,
                          '--digests', DIGESTS], capture_output=True, text=True)
    check('CLI: a refusal exits 2 with a reason naming the dates, and no traceback',
          os.path.exists(script) and res.returncode == 2 and 'Traceback' not in res.stderr
          and FIRST in res.stderr and LAST in res.stderr, (res.returncode, res.stderr[-300:]))


# --- removals, as a data step (A2, A3) -----------------------------------------------------

def removals_unit():
    pr = mod('public_render')
    d = first_issue()
    keep = copy.deepcopy(d)
    out = pr.apply_removals(d, REMOVALS[FIRST])
    check('apply_removals leaves its input unchanged', d == keep)
    c = card_with(out, REPORTED)
    texts = [s['text'] for s in c['summary']['sentences']]
    check('A2: the sentence is removed, never reworded, and counted',
          texts == [KEEP_SENTENCE] and c['summary'].get('review_removed') == 1, c['summary'])
    check('A3: the post leaves the card', [p['link'] for p in c.get('social') or []] == [], c.get('social'))
    sc = out['counts']['social']
    check('A3: the issue\'s post counts come down by one, on the card bucket',
          sc['posts'] == 1 and sc['on_cards'] == 0 and sc['panel'] == 1, sc)

    # the week in brief is removed from the same way, under the card name week_brief
    w = first_issue()
    w['week_brief'] = {'sentences': [
        {'text': 'Brief one.', 'source': 'SecurityWeek', 'date': 'Nov 20', 'link': 'https://example.com/a',
         'story': 'Example Router'},
        {'text': 'Brief two.', 'source': 'SecurityWeek', 'date': 'Nov 20', 'link': 'https://example.com/b',
         'story': 'Example Router'}]}
    out = pr.apply_removals(w, [{'card': 'week_brief', 'sentence': 'Brief two.', 'reason': 'unsupported'}])
    check('A2: a week in brief sentence is removed and counted',
          [s['text'] for s in out['week_brief']['sentences']] == ['Brief one.']
          and out['week_brief'].get('review_removed') == 1, out['week_brief'])

    # a panel post and a Left out post leave their lists and their counts
    p = first_issue()
    p['social_left_out'] = [post('https://bsky.app/profile/x/post/leftout1', 'off topic', 'left out')]
    p['counts']['social'] = {'posts': 3, 'on_cards': 1, 'panel': 1, 'left_out': 1}
    out = pr.apply_removals(p, [{'post': KEEP_POST, 'reason': 'r'},
                                {'post': 'https://bsky.app/profile/x/post/leftout1', 'reason': 'r'}])
    sc = out['counts']['social']
    check('A3: panel and Left out posts leave their lists and counts',
          out['social'] == [] and out['social_left_out'] == [] and sc == {'posts': 1, 'on_cards': 1, 'panel': 0,
                                                                         'left_out': 0}, sc)

    for bad, why in (([{'card': 'no-such-card', 'sentence': KEEP_SENTENCE, 'reason': 'r'}], 'an unknown card'),
                     ([{'card': c['id'], 'sentence': 'Not on the card.', 'reason': 'r'}], 'a sentence not there'),
                     ([{'post': DROP_POST}], 'an entry with no reason'),
                     ([{'reason': 'r'}], 'an entry naming nothing'),
                     ([{'card': c['id'], 'sentence': KEEP_SENTENCE, 'post': DROP_POST, 'reason': 'r'}],
                      'an entry naming both a sentence and a post')):
        try:
            pr.apply_removals(first_issue(), bad)
            check('apply_removals refuses %s' % why, False, 'no refusal')
        except pr.RenderRefused:
            check('apply_removals refuses %s' % why, True)

    # code review 10: a post shown only as a card's first-post line can be removed
    f = first_issue()
    card_with(f, REPORTED)['first_post'] = {'text': 'First posted here.', 'link': 'https://bsky.app/x/post/first'}
    out = pr.apply_removals(f, [{'post': 'https://bsky.app/x/post/first', 'reason': 'r'}])
    check('A3: a card\'s first-post line is removed', 'first_post' not in card_with(out, REPORTED))
    check('the leftover check looks for a removed post\'s link and the start of its text',
          pr.removed_forms(first_issue(), REMOVALS[FIRST][1]) == [DROP_POST, 'A post the review removes.'])


def render_env_unit():
    pr = mod('public_render')
    planted = {'DIGEST_ANALYSIS_DIR': 'x', 'DIGEST_BACKUP_DIR': 'x', 'digest_other': 'x', 'GEMINI_API_KEY': 'x',
               'PYTHONPATH': 'x', 'GIT_DIR': 'x'}
    saved = {k: os.environ.get(k) for k in planted}
    os.environ.update(planted)
    try:
        env = pr.render_env('the-clone')
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    digest_keys = sorted(k for k in env if k.upper().startswith('DIGEST_'))
    check('R2: the render sees only DIGEST_PUBLIC and DIGEST_REPORTS_REPO of the DIGEST_ settings',
          digest_keys == ['DIGEST_PUBLIC', 'DIGEST_REPORTS_REPO'] and env['DIGEST_REPORTS_REPO'] == 'the-clone',
          digest_keys)
    check('the render sees no model key, PYTHONPATH or GIT_DIR',
          not any(k.upper() in ('GEMINI_API_KEY', 'PYTHONPATH', 'GIT_DIR') for k in env))
    check('the render keeps PATH so git and Python still run', any(k.upper() == 'PATH' for k in env))

    # recheck N5: messages write the home folder as ~ in every form and case
    home = os.path.expanduser('~')
    drive, rest = os.path.splitdrive(home)
    leaf = [p for p in rest.replace('\\', '/').split('/') if p][-1]
    forms = [home, home.replace('\\', '/'), home.upper(), home.lower()]
    if drive:
        forms.append('/' + drive[0].lower() + rest.replace('\\', '/'))
    msg = pr.home_free(' | '.join(f + '/x' for f in forms))
    check('home_free hides the home folder in every form and case', leaf.lower() not in msg.lower(), msg)


def expected_pages_unit():
    pr = mod('public_render')
    want = {'%s.html' % FIRST, '%s-left-out.html' % FIRST, '%s.html' % LAST, '%s-left-out.html' % LAST,
            'week-2026-11-15.html', 'week-2026-11-22.html', 'weekly.html', 'index.html',
            'reports/index.html', 'reports/%s.html' % REPORTED}
    got = set(pr.expected_pages([FIRST, LAST], {REPORTED}))
    check('P1: the expected pages for two days across a week boundary', got == want, sorted(got ^ want))
    got = set(pr.expected_pages(['2026-10-31'], set()))
    check('P1: an Oct 31 issue gets the Oct 25 week page; no reports means no reports folder',
          got == {'2026-10-31.html', '2026-10-31-left-out.html', 'week-2026-10-25.html', 'weekly.html',
                  'index.html'}, sorted(got))


# --- the leak check (L1, L2, C1 to C4) ------------------------------------------------------

PRIVATE_NAME = 'Zebulon' + ' Quux'
APOSTROPHE_NAME = "Zeb O'" + 'Quux'


def seeded_pages():
    """{file name: (text, rule it must raise)} for pages that each carry one leak."""
    home = 'C' + ':' + '\\' + 'Users' + '\\' + 'someone'
    return {
        'local.html': ('<p><span class="lock">%s</span></p>' % LOCAL_TEXT, 'local-only'),
        'desk-link.html': ('<a href="desk/index.html">open</a>', 'desk-link'),
        'desk-text.html': ('<h1>%s</h1>' % DESK_TEXT, 'desk-text'),
        'unpub-desk.html': ('<a href="#">Unpublished ones on your' + ' desk</a>', 'desk-text'),
        'file-link.html': ('<a href="fi' + 'le:///tmp/x.html">x</a>', 'file-link'),
        'captured.html': ('<p>3 items dated after the research was' + ' captured (Nov 2).</p>', 'research-capture'),
        'chip.html': ('<a class="chip mono rep-id" href="reports/CVE-2026-9999.html"><span class="rid">'
                      'CVE-2026-9999</span><span class="rtag">Report</span></a>', 'unpublished-report'),
        'panel.html': ('<li class="kev-row rep-row"><a href="reports/CVE-2026-9998.html"><span class="top mono">'
                       '<span>Nov 1 · CVE-2026-9998</span></span></a></li>', 'unpublished-report'),
        'count.html': ('<a href="reports/index.html">All published reports (8)</a>', 'unpublished-report'),
        'status.html': ('<p class="rep-status multi"><span class="rs-lbl rs-all">Exploitation Status</span>'
                        '<span class="mono">CVE-2026-9997</span><span class="rs-val">Confirmed</span></p>',
                        'unpublished-report'),
        'home.html': ('<img alt="saved from %s" src="a.png">' % home, 'home-path'),
        'name.html': ('<p>by %s</p>' % PRIVATE_NAME, 'private-value'),
        # self-review: a value the page carries escaped
        'escaped.html': ('<p>by %s</p>' % issue.e(APOSTROPHE_NAME), 'private-value'),
        # security review F5: split by a no-break space or a tag
        'nbsp.html': ('<p>by %s</p>' % PRIVATE_NAME.replace(' ', '&nbsp;'), 'private-value'),
        'tag-split.html': ('<p>by %s</p>' % PRIVATE_NAME.replace(' ', ' <b>') + '</b>', 'private-value'),
        # recheck F5: a tag inside a word, a soft hyphen, a zero-width space
        'tag-in-word.html': ('<p>by Ze<b>bulon</b> Quux</p>', 'private-value'),
        'soft-hyphen.html': ('<p>by Zebu&shy;lon Quux</p>', 'private-value'),
        'zero-width.html': ('<p>by Zebulon\u200b Quux</p>', 'private-value'),
        'local-nbsp.html': ('<span>%s</span>' % LOCAL_TEXT.replace(' ', '&nbsp;'), 'local-only'),
        'unquoted.html': ('<a href=reports/CVE-2026-9994.html>x</a>', 'unpublished-report'),
    }


def leak_pages():
    pc = mod('public_checks')
    for name, (text, rule) in seeded_pages().items():
        folder = os.path.join(TMP, 'leaks', name.replace('.html', ''))
        write(os.path.join(folder, name), '<html><body>%s</body></html>' % text)
        got = rules(pc.leak_check(folder, private_values=[PRIVATE_NAME, APOSTROPHE_NAME], published={REPORTED}))
        check('L1/L2: %s raises %s' % (name, rule), rule in got, got)

    # C4: a report page for a CVE missing from the clone's README
    folder = os.path.join(TMP, 'leaks', 'c4')
    write(os.path.join(folder, 'reports', 'CVE-2026-9996.html'), '<p>a report</p>')
    write(os.path.join(folder, 'reports', '%s.html' % REPORTED), '<p>a report</p>')
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published={REPORTED})
    check('C4: a report page for an unpublished CVE is one finding, the published one none',
          [f.rule for f in found] == ['unpublished-report'], [tuple(f) for f in found])
    # recheck N3: the output never names a CVE whose report or research is not public
    pages = seeded_pages()
    folder = os.path.join(TMP, 'leaks', 'all-ids')
    for name in ('chip.html', 'panel.html', 'status.html', 'unquoted.html'):
        write(os.path.join(folder, name), pages[name][0])
    write(os.path.join(folder, 'reports', 'CVE-2026-9996.html'), '<p>a report</p>')
    found += pc.leak_check(folder, private_values=[PRIVATE_NAME], published={REPORTED})
    shown = ' '.join('%s %s' % (f.path, f.text) for f in found)
    check('findings never print an unpublished CVE id, in text or file name',
          'CVE-2026-99' not in shown and shown.count('unpublished') == 0
          and sum(f.rule == 'unpublished-report' for f in found) >= 5, shown)

    clean = os.path.join(TMP, 'leaks', 'clean')
    write(os.path.join(clean, 'ok.html'),
          '<p>Reports are <a href="reports/%s.html">here</a>; All published reports (1). Report dated 2026-10-30.'
          ' See https://example.com/a and the replay-&lt;time&gt; backup. An outlet page named for a CVE: '
          '<a href="https://example.com/posts/CVE-2026-9995.html">x</a></p>' % REPORTED)
    write(os.path.join(clean, 'code.py'), "# a page rule string in code is not a page: '%s'\n" % LOCAL_TEXT)
    found = pc.leak_check(clean, private_values=[PRIVATE_NAME], published={REPORTED})
    check('a clean page and a page-rule string in code raise nothing', found == [], [tuple(f) for f in found])

    # code review 3, security review F2: one bad byte or a NUL never switches the rules off
    for label, tail in (('an invalid byte', b'\xe9'), ('a NUL', b'\x00')):
        folder = os.path.join(TMP, 'leaks', 'bad-%s' % label.split()[-1].lower())
        os.makedirs(folder)
        with open(os.path.join(folder, 'page.html'), 'wb') as f:
            f.write(('<p>%s</p><a href="reports/CVE-2026-9993.html">x</a>' % LOCAL_TEXT).encode('utf-8') + tail)
        got = rules(pc.leak_check(folder, private_values=[PRIVATE_NAME], published={REPORTED}))
        check('a page with %s is a finding and still gets every rule' % label,
              {'undecodable', 'local-only', 'unpublished-report'} <= set(got), got)

    # security review F4: a folder with nothing in it is no pass
    empty = os.path.join(TMP, 'leaks', 'empty')
    os.makedirs(empty)
    for gate, call in (('leak', lambda: pc.leak_check(empty, [PRIVATE_NAME], {REPORTED})),
                       ('link', lambda: pc.link_check(empty, FIRST, LAST))):
        try:
            call()
            check('the %s check refuses an empty folder' % gate, False, 'passed')
        except pc.CheckError:
            check('the %s check refuses an empty folder' % gate, True)


def leak_files():
    pc = mod('public_checks')
    key_body = 'Sy' + 'A' * 33
    cases = {
        'home-win.md': ('saved to %s' % ('C' + ':/' + 'Users/someone/x'), 'home-path'),
        'home-bash.sh': ('cd %s' % ('/c/' + 'Users/someone'), 'home-path'),
        'home-posix.txt': ('in %s' % ('/home/' + 'someone/projects'), 'home-path'),
        # recheck N1: a drive path inside parentheses, prose or a Markdown link
        'home-paren.md': ('Saved (%s)' % ('C' + ':\\' + 'Users\\someone\\x'), 'home-path'),
        'home-mdlink.md': ('[backup](%s)' % ('E' + ':/' + 'archive/someone/x.zip'), 'home-path'),
        'backup.md': ('copied to state/backups/%s' % ('replay-' + '2026-01-01-000000'), 'backup-name'),
        'backup2.md': ('kept in %s' % ('before-test-group-' + '2026-01-01'), 'backup-name'),
        'env.md': ('%s=%s' % ('DIGEST_' + 'BACKUP_DIR', 'D' + ':\\Bugatu'), 'env-value'),
        'env2.yml': ('%s: %s' % ('DIGEST_' + 'REPORTS_REPO', '/srv/cve-reports'), 'env-value'),
        'item.md': ('closes portfolio item %s' % ('I9' + '999'), 'portfolio-id'),
        'gemini.py': ("KEY = '%s'" % ('AI' + 'za' + key_body), 'key-shape'),
        'gh.txt': ('token %s' % ('gh' + 'p_' + 'b' * 36), 'key-shape'),
        'ghpat.txt': ('token %s' % ('github' + '_pat_' + 'c' * 40), 'key-shape'),
        'pem.txt': ('-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----\nabc\n', 'key-shape'),
        'person.json': ('{"author": "%s"}' % PRIVATE_NAME.lower(), 'private-value'),
    }
    for name, (text, rule) in cases.items():
        folder = os.path.join(TMP, 'leakfiles', name.replace('.', '-'))
        write(os.path.join(folder, name), text)
        got = rules(pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set()))
        check('L2: %s raises %s' % (name, rule), rule in got, got)
    folder = os.path.join(TMP, 'leakfiles', 'dotenv')
    write(os.path.join(folder, '.env'), 'NOTHING=1\n')
    check('L2: a .env file is a finding by its name',
          'env-file' in rules(pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())))

    folder = os.path.join(TMP, 'leakfiles', 'fine')
    write(os.path.join(folder, 'docs.md'),
          'Set %s to your research folder, or %s=<folder>. Backups go to state/backups/replay-<time>/. '
          'See https://github.com/nguyenaax/cve-reports and https://example.com/a:b. Item 1 of 3.\n'
          % ('DIGEST_' + 'ANALYSIS_DIR', 'DIGEST_' + 'BACKUP_DIR'))
    write(os.path.join(folder, 'code.py'), "FLAGS = r'(?i:\\bexample\\b)'\n")
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())
    check('L2: naming a variable, a placeholder, the general backup pattern, URLs and a (?i: regex flag '
          'raise nothing', found == [], [tuple(f) for f in found])

    # security review F3: findings never print a key, a backup folder name or a private value
    folder = os.path.join(TMP, 'leakfiles', 'redact')
    key = 'AI' + 'za' + key_body
    backup_name = 'before-reset-' + '2026-11-02-101500'
    write(os.path.join(folder, 'a.txt'), '%s\n%s\n%s\n' % (key, backup_name, PRIVATE_NAME))
    write(os.path.join(folder, '%s notes.txt' % PRIVATE_NAME), 'x')
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())
    shown = ' '.join('%s %s' % (f.path, f.text) for f in found)
    check('findings print no key, backup folder name or private value, in text or file name',
          {'key-shape', 'backup-name', 'private-value'} <= set(rules(found)) and key not in shown
          and backup_name not in shown and PRIVATE_NAME.lower() not in shown.lower(), shown)

    # security review F1: a CVE with unpublished research, named near research wording outside a page
    folder = os.path.join(TMP, 'leakfiles', 'research')
    write(os.path.join(folder, 'docs.md'), 'Example: --leads CVE-2026-9992 lists items since its research.\n'
                                           + 'A line of filler words to keep the next id well away. ' * 2 + '\n\n'
                                           # its own paragraph: prose is read paragraph by paragraph
                                           'CVE-2026-9991 appears in a KEV list with no such wording.\n')
    write(os.path.join(folder, 'site', 'page.html'), '<span class="chip mono">CVE-2026-9992</span> research')
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set(),
                          research_cves={'CVE-2026-9992', 'CVE-2026-9991'})
    check('F1: a research CVE near research wording in a doc is a finding; a bare mention and a page chip '
          'are not', [(f.path, f.rule) for f in found] == [('docs.md', 'research-cve')], [tuple(f) for f in found])


def private_values_file():
    pc = mod('public_checks')
    for label, text in (('missing', None), ('empty', ''), ('blank lines only', '\n  \n# a comment\n')):
        path = os.path.join(TMP, 'pv-%s.txt' % label.replace(' ', '-'))
        if text is not None:
            write(path, text)
        try:
            pc.load_private_values(path)
            check('L3: a %s private-values file fails closed' % label, False, 'loaded')
        except pc.CheckError:
            check('L3: a %s private-values file fails closed' % label, True)
    path = os.path.join(TMP, 'pv-good.txt')
    write(path, '# private values, one a line\n%s\nanother-value\nresearch-cve: CVE-2026-9992 CVE-2026-9991\n'
          % PRIVATE_NAME)
    check('load_private_values reads one value a line, skipping comments, blanks and research-cve lines',
          pc.load_private_values(path) == [PRIVATE_NAME, 'another-value'])
    check('load_research_cves reads the research-cve lines',
          pc.load_research_cves(path) == {'CVE-2026-9992', 'CVE-2026-9991'})
    # code review 2: PowerShell 5.1 writes a byte order mark, or UTF-16
    bom = os.path.join(TMP, 'pv-bom.txt')
    with io.open(bom, 'w', encoding='utf-8-sig') as f:
        f.write(PRIVATE_NAME + '\n')
    check('a private-values file with a byte order mark still matches its first value',
          pc.load_private_values(bom) == [PRIVATE_NAME])
    u16 = os.path.join(TMP, 'pv-utf16.txt')
    with io.open(u16, 'w', encoding='utf-16') as f:
        f.write(PRIVATE_NAME + '\n')
    try:
        pc.load_private_values(u16)
        check('a UTF-16 private-values file fails closed with a reason', False, 'loaded')
    except pc.CheckError as err:
        check('a UTF-16 private-values file fails closed with a reason', 'UTF-8' in str(err), str(err))


def cli_checks():
    script = os.path.join(HERE, 'public_checks.py')
    pv = os.path.join(TMP, 'pv-cli.txt')
    write(pv, PRIVATE_NAME + '\nresearch-cve: CVE-2026-9992\nresearch-name: Acme Widget\n')
    bad = os.path.join(TMP, 'leaks', 'local')
    res = subprocess.run([sys.executable, script, 'leaks', bad, '--private-values', pv, '--reports-clone', CLONE],
                         capture_output=True, text=True)
    check('CLI leaks: findings exit 1 and print the rule', res.returncode == 1 and 'local-only' in res.stdout,
          (res.returncode, res.stdout[-300:], res.stderr[-300:]))
    if RENDERED.get('out'):
        res = subprocess.run([sys.executable, script, 'leaks', RENDERED['out'], '--private-values', pv,
                              '--reports-clone', CLONE], capture_output=True, text=True)
        check('CLI leaks: a clean folder exits 0 and says 0 findings',
              res.returncode == 0 and '0 findings' in res.stdout, (res.returncode, res.stdout[-300:]))
        res = subprocess.run([sys.executable, script, 'links', RENDERED['out'], '--from', FIRST, '--to', LAST],
                             capture_output=True, text=True)
        check('CLI links: a clean folder exits 0 and says 0 findings',
              res.returncode == 0 and '0 findings' in res.stdout, (res.returncode, res.stdout[-300:]))
        res = subprocess.run([sys.executable, script, 'links', RENDERED['out']], capture_output=True, text=True)
        check('CLI links: with no range given, it reads the range from snapshot.json',
              res.returncode == 0 and '0 findings' in res.stdout, (res.returncode, res.stdout[-300:]))
        res = subprocess.run([sys.executable, script, 'links', RENDERED['out'], '--from', FIRST],
                             capture_output=True, text=True)
        check('CLI links: half a range is refused, not filled in from snapshot.json',
              res.returncode == 2 and 'both --from and --to' in res.stderr, (res.returncode, res.stderr[-300:]))
    res = subprocess.run([sys.executable, script, 'leaks', bad, '--reports-clone', CLONE],
                         capture_output=True, text=True)
    check('CLI leaks: no --private-values fails closed (exit 2, naming the option)',
          os.path.exists(script) and res.returncode == 2 and '--private-values' in res.stderr,
          (res.returncode, res.stderr[-300:]))


# --- the link check (K1, K2, P2) -------------------------------------------------------------

def link_cases():
    pc = mod('public_checks')
    first, last = '2026-10-31', '2026-11-28'
    folder = os.path.join(TMP, 'links')
    write(os.path.join(folder, '2026-11-01.html'),
          '<div id="top"></div><a href="#top">top</a><a href="2026-11-02.html#card-a">a</a>'
          '<a href="2026-11-02.html?x=1&amp;y=2">q</a><a href="week-2026-10-25.html">week</a>'
          '<a href="https://example.com/2026-10-30.html">outside</a><p>Reported 2026-10-30.</p>'
          '<a href="reports/index.html">reports</a><img src="assets/card%20one.png">')
    write(os.path.join(folder, '2026-11-02.html'), '<section id="card-a"></section>')
    write(os.path.join(folder, 'week-2026-10-25.html'), '<a href="2026-11-01.html">day</a>')
    write(os.path.join(folder, 'reports', 'index.html'), '<a href="../2026-11-01.html#top">back</a>')
    write(os.path.join(folder, 'assets', 'card one.png'), 'png')
    found = pc.link_check(folder, first=first, last=last)
    check('K1: good links, anchors, queries, ../ paths, encoded spaces and an in-range week raise nothing',
          found == [], [tuple(f) for f in found])

    cases = {
        'dead-link': '<a href="2026-11-03.html">gone</a><a href="\\\\srv\\share\\x.html">share</a>'
                     '<a href="%s">drive</a>' % ('D' + ':/elsewhere/x.html'),
        'dead-anchor': '<a href="#nowhere">x</a><a href="2026-11-02.html#nope">y</a>',
        'out-of-range': '<a href="2026-10-30.html">backfill</a>',
    }
    for rule, html in cases.items():
        sub = os.path.join(TMP, 'links-%s' % rule)
        shutil.copytree(folder, sub)
        write(os.path.join(sub, 'bad.html'), html)
        got = pc.link_check(sub, first=first, last=last)
        check('K1/P2: %s is found' % rule, rule in rules(got), [tuple(f) for f in got])
    sub = os.path.join(TMP, 'links-dead-anchor')
    got = [f for f in pc.link_check(sub, first=first, last=last) if f.rule == 'dead-anchor']
    check('K1: a dead anchor on another page is found as well as one on its own page', len(got) == 2,
          [tuple(f) for f in got])

    # recheck N2: a drive path, a share or a link leaving the folder is never printed
    sub = os.path.join(TMP, 'links-redact')
    shutil.copytree(folder, sub)
    drive = 'C' + ':' + '\\' + 'Users\\someone\\desk\\index.html'
    write(os.path.join(sub, 'bad.html'), '<a href="%s">a</a><a href="\\\\srv\\private\\x.html">b</a>'
          '<a href="../../private-folder/desk/x.html">c</a>'
          '<a href="../../private-folder/digests/2026-09-21.html">d</a>' % drive)
    got = [f for f in pc.link_check(sub, first=first, last=last) if f.path == 'bad.html']
    shown = ' '.join(f.text for f in got)
    check('the link check prints no drive path, share or outside link, out-of-range ones included',
          len(got) == 5 and 'out-of-range' in rules(got) and 'someone' not in shown and 'private' not in shown,
          shown)

    for name in ('2026-10-30.html', '2026-11-29-left-out.html', 'week-2026-11-29.html', 'preview.html'):
        sub = os.path.join(TMP, 'links-file-%s' % name.replace('.', '-'))
        shutil.copytree(folder, sub)
        write(os.path.join(sub, name), '<p>unlinked</p>')
        got = pc.link_check(sub, first=first, last=last)
        check('P2: a file named %s is found even when nothing links it' % name, 'out-of-range' in rules(got),
              [tuple(f) for f in got])
    sub = os.path.join(TMP, 'links-week-out')
    shutil.copytree(folder, sub)
    write(os.path.join(sub, 'week-2026-10-18.html'), '<p>a week with no shipped day</p>')
    write(os.path.join(sub, 'x.html'), '<a href="week-2026-10-18.html">old week</a>')
    check('P2: a week page whose week holds no shipped day is out of range',
          'out-of-range' in rules(pc.link_check(sub, first=first, last=last)))


# --- the ship list (F2, F3) ------------------------------------------------------------------

MUST_BE_PRIVATE = ['digests/2026-09-21.md', 'triage/', 'scripts/test_change_check_live.py'] + [
    'scripts/names_p%d_checks.py' % n for n in range(5, 9)]  # P3's and P4's ship as test_names_pN.py
MUST_SHIP = ['README.md', 'scripts/digest.py', 'scripts/issue.py', 'scripts/public_render.py',
             'scripts/public_checks.py', 'scripts/public_export.py', 'scripts/public_manifest.json',
             'scripts/test_public_render.py',
             'scripts/names_harness.py', 'scripts/afternoon_harness.py']


def manifest():
    with io.open(os.path.join(HERE, 'public_manifest.json'), encoding='utf-8') as f:
        man = json.load(f)
    entries = [(p, 'ship') for p in man['ship']] + [(p, 'private') for p in man['private']]

    def matches(entry, path):
        return path.startswith(entry) if entry.endswith('/') else path == entry

    def where(path):
        return [kind for entry, kind in entries if matches(entry, path)]
    check('F2: the must-stay-private files are private', all(where(p.rstrip('/') + ('/x' if p.endswith('/') else ''))
                                                             == ['private'] for p in MUST_BE_PRIVATE),
          [p for p in MUST_BE_PRIVATE if where(p.rstrip('/') + ('/x' if p.endswith('/') else '')) != ['private']])
    check('F1: the render, its gates and the pipeline ship', all(where(p) == ['ship'] for p in MUST_SHIP),
          [p for p in MUST_SHIP if where(p) != ['ship']])
    check('the ship list names no path twice', len(entries) == len(set(e for e, _ in entries)))

    if not os.path.exists(os.path.join(REPO, '.git')):
        print('skip  F3: every tracked file is on the ship list: not in the source checkout, so there is no '
              'git ls-files to compare (the public repo ships the list it was built from)')
        return
    out = subprocess.run(['git', 'ls-files', '--', 'threat-media-digest'], cwd=REPO, capture_output=True,
                         text=True)
    tracked = [p[len('threat-media-digest/'):] for p in out.stdout.splitlines() if p]
    unmarked = [p for p in tracked if len(where(p)) != 1]
    check('F3: every tracked file matches exactly one ship list entry', tracked != [] and unmarked == [],
          unmarked[:10])
    stale = [e for e, _ in entries if not any(matches(e, p) for p in tracked)]
    check('F3: every ship list entry matches a tracked file', stale == [], stale)

    # the ship set under the leak check's file and page rules (the private values themselves
    # stay off this machine's tests): the plan's PR 3 scrubs the files, then sets
    # SHIP_TREE_SCRUBBED and this becomes a check
    pc = mod('public_checks')
    tree = os.path.join(TMP, 'ship-tree')
    for p in tracked:
        if where(p) == ['ship']:
            dest = os.path.join(tree, *p.split('/'))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copyfile(os.path.join(TMD, *p.split('/')), dest)
    found = pc.leak_check(tree, private_values=[PRIVATE_NAME], published=set())
    if SHIP_TREE_SCRUBBED:
        check('L3: the ship set passes the leak check', found == [], [tuple(f) for f in found][:10])
    else:
        print('skip  L3: the ship set passes the leak check: %d findings wait on the source scrub (plan PR 3)'
              % len(found))


SHIP_TREE_SCRUBBED = True


def self_scan():
    """The new files pass the leak check's file rules on their own text (no
    self-flagging), so they can ship."""
    pc = mod('public_checks')
    folder = os.path.join(TMP, 'self')
    for name in ('public_render.py', 'public_checks.py', 'public_export.py', 'public_manifest.json',
                 'test_public_render.py'):
        write(os.path.join(folder, name), read(os.path.join(HERE, name)))
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())
    check('L3: the render, the gates, the export, the ship list and these tests pass their own scan', found == [],
          [tuple(f) for f in found][:8])


def main():
    try:
        attempt('fixtures build', setup)
        attempt('expected pages', expected_pages_unit)
        attempt('removals', removals_unit)
        attempt('render environment', render_env_unit)
        attempt('the render', the_render)
        attempt('the gates on the render', gates_pass_on_render)
        attempt('the export', the_export)
        attempt('refusals', refusals)
        attempt('render CLI', cli)
        attempt('leak check: pages', leak_pages)
        attempt('leak check: files', leak_files)
        attempt('private values file', private_values_file)
        attempt('checks CLI', cli_checks)
        attempt('link check', link_cases)
        attempt('ship list', manifest)
        attempt('self scan', self_scan)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print('\n%d failure(s)' % len(failures) if failures else '\nall passed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
