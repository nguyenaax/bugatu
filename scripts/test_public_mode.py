# -*- coding: utf-8 -*-
"""Offline checks for the public mode of issue.py (issue.PUBLIC), which the public
showcase render turns on. Spec: the Bugatu public showcase spec, sections 3.5 (T1 to T5)
and 3.6 (A2); plan PR 1.

With the public mode on:
- each daily card folds its sorting notes behind one 'How this was sorted' toggle,
  while the lane attribution lines, the AI summary, the headlines and the posts stay in
  view (T1, T2);
- each single item or roll-up row with notes gets its own toggle (T1);
- an AI-grouped card shows a 'Grouped by AI' chip, and a link card its link chip, as the
  weekly row does (T3);
- a summary whose sentences a review removed says so in its own line (A2).

With it off, the private pages print exactly what they printed before
(fixtures/public/private_golden.html, from master 314b373 plus the deliberate changes
make_private_golden.py lists), so the private run is
untouched (R5).

    python test_public_mode.py
"""
import copy, io, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import issue  # noqa: E402

FIX = os.path.join(HERE, 'fixtures', 'public')
failures = []


def check(name, ok, detail=''):
    print('%s  %s' % ('ok  ' if ok else 'FAIL', name))
    if not ok:
        failures.append(name)
        if detail != '':
            print('      %s' % (detail,))


def lane():
    with io.open(os.path.join(FIX, 'lane.json'), encoding='utf-8') as f:
        return json.load(f)


def public(on):
    issue.PUBLIC = on


def attempt(name, fn):
    """Runs one group of checks; an error (such as the public mode not existing yet)
    fails that group by name instead of stopping the file."""
    try:
        fn()
    except Exception as err:  # noqa: BLE001  (a test file reports every error by name)
        check(name, False, '%s: %s' % (type(err).__name__, err))
    finally:
        issue.PUBLIC = False


SORTED_OPEN = '<details class="sorted">'


def parts(html):
    """(before, inside, after) of a card's or row's 'How this was sorted' toggle; inside
    is None when there is no toggle."""
    at = html.find(SORTED_OPEN)
    if at < 0:
        return html, None, ''
    end = html.find('</details>', at)
    return html[:at], html[at:end + len('</details>')], html[end + len('</details>'):]


def esc(text):
    return issue.e(text)


# --- R5: the private render is unchanged --------------------------------------------

def private_unchanged():
    check('PUBLIC exists and is off by default', getattr(issue, 'PUBLIC', None) is False,
          getattr(issue, 'PUBLIC', 'missing'))
    public(False)
    with io.open(os.path.join(FIX, 'private_golden.html'), encoding='utf-8') as f:
        golden = f.read()
    now = issue.page('golden', '\n'.join(issue.lane_body(lane())))
    check('private render prints exactly what master printed (R5)', now == golden,
          'first difference at character %d' % next((i for i, (a, b) in enumerate(zip(now, golden)) if a != b),
                                                    min(len(now), len(golden))))
    check('private render has no toggle', SORTED_OPEN not in now)


attempt('private render unchanged', private_unchanged)


# --- split_notes: which card lines stay in view --------------------------------------

def split():
    c = lane()['cards']
    lines = c[0]['evidence'] + c[0]['learned'] + c[1]['evidence']
    visible, folded = issue.split_notes(lines)
    want_visible = ['Reported as exploited by The Hacker News and BleepingComputer.',
                    "Listed in CISA's KEV catalog on Nov 20.",
                    'Covered as research by Example Labs and SecurityWeek.']
    check('split_notes keeps the lane attribution lines in view (T2)', visible == want_visible, visible)
    want_folded = ['Grouped by AI on shared terms: Example Router. Read the headlines.',
                   'RouterRot linked to this story by The Hacker News on Nov 20, naming CVE-2026-900001.',
                   "Linked: SecurityWeek's article links to this report."]
    check('split_notes folds the linking and grouping lines (T1)', folded == want_folded, folded)
    more = ['Reported as exploited earlier by SecurityWeek.', 'Supply chain attack reported by The Register.',
            'Scanning or probing reported by GreyNoise.', 'Grouped by vendor and product: Example.',
            'A line no rule knows yet.']
    v2, f2 = issue.split_notes(more)
    check('split_notes: the other attribution openings stay in view', v2 == more[:3], v2)
    check('split_notes: vendor grouping and unknown lines fold', f2 == more[3:], f2)
    check('split_notes of nothing is nothing', issue.split_notes([]) == ([], []))


attempt('split_notes', split)


# --- the public card -------------------------------------------------------------------

def public_card():
    public(True)
    ln = lane()
    ai, linkc = ln['cards']
    html = issue.card(ai)
    check('public card has exactly one toggle (T1)', html.count(SORTED_OPEN) == 1, html.count(SORTED_OPEN))
    check("the toggle's words are 'How this was sorted'",
          '<summary>%s</summary>' % issue.SORTED_LABEL in html and issue.SORTED_LABEL == 'How this was sorted')
    before, inside, after = parts(html)
    inside = inside or ''
    for line in ('Reported as exploited by The Hacker News and BleepingComputer.',
                 "Listed in CISA's KEV catalog on Nov 20."):
        check('in view, outside the toggle: %s' % line[:40], esc(line) in before + after and esc(line) not in inside)
    for line in ('Grouped by AI on shared terms: Example Router. Read the headlines.',
                 'RouterRot linked to this story by The Hacker News on Nov 20'):
        check('folded: %s' % line[:40], esc(line) in inside and esc(line) not in before + after)
    heads = re.findall(r'<ol class="heads">.*?</ol>', html, re.S)
    check('headline rows carry no inline notes (T1)', heads and all('class="note"' not in h for h in heads), heads)
    for note in ("Read as a report of attacks: 'exploited' in the headline", 'Matched on the product name Example Router',
                 'AI second read: kept in the lane', 'Loosely matched on Example'):
        check('headline note folded: %s' % note[:40], esc(note) in inside)
    check("the folded headlines' notes are there too (6th headline)", 'Also in ' in inside)
    check('each folded headline note names its headline', esc('Example Router patch out') in inside)
    # what stays in view (T2)
    check('AI summary label in view', esc(issue.AI_LABEL) in before and esc(issue.AI_LABEL) not in inside)
    check('summary sentence in view', esc('Attackers are exploiting a flaw') in before)
    check('the check\'s own dropped line in view', 'class="ai-drop"' in before)
    check('headlines in view', esc('Example Router flaw exploited') in before + after)
    check('posts in view', 'Seeing Example Router exploitation' in after and 'Seeing Example Router' not in inside)
    check("a post's own notes stay with the post",
          esc("Read as a report of attacks: 'exploitation' in the post") in after)
    # T3: the daily AI chip
    chips = re.search(r'<div class="chips">(.*?)</div>', html, re.S)
    chips = chips.group(1) if chips else ''
    check("AI card shows a 'Grouped by AI' chip (T3)", '>Grouped by AI</span>' in chips, chips)
    check('the chip names the terms on hover', 'title="Grouped by AI on shared terms: Example Router"' in chips)
    lhtml = issue.card(linkc)
    lchips = re.search(r'<div class="chips">(.*?)</div>', lhtml, re.S)
    lchips = lchips.group(1) if lchips else ''
    check("link card shows its 'Linked to source' chip (T3)", '>Linked to source</span>' in lchips, lchips)
    check('link card has no AI chip', 'Grouped by AI' not in lchips)
    lb, li, la = parts(lhtml)
    check("link card folds its 'Linked:' line", li is not None and esc("Linked: SecurityWeek's") in li)
    check("link card's 'Also called' stays in view", 'Also called' in lb)
    # a card with nothing to fold gets no toggle
    bare = copy.deepcopy(ai)
    bare['evidence'], bare['learned'] = bare['evidence'][:1], []
    for r in bare['items']:
        r['notes'] = []
    check('a card with nothing to fold has no toggle', SORTED_OPEN not in issue.card(bare))


attempt('public card', public_card)


def public_escaping():
    """Feed text in the toggle and the chips is escaped like everywhere else."""
    public(True)
    ln = lane()
    c = ln['cards'][0]
    c['items'][0]['title'] = '<script>x</script> & "q"'
    c['items'][0]['source'] = 'A<b>'
    c['evidence'].append('Linked: <img src=x onerror=1>')
    c['ai_terms'], c['link_how'] = ['<i>t</i>'], 'name'
    html = issue.card(c)
    check('no raw tag from feed text reaches the public card',
          not any(t in html for t in ('<script>', '<img', '<b>', '<i>t')))
    check('an AI-grouped link card shows both chips',
          '>Grouped by AI</span>' in html and '>Matched on names</span>' in html)
    r = dict(ln['compact'][0], stories=['cve-2026-900004', 'cve-2026-900005'])
    check("a merged single row keeps every story's anchor with its toggle",
          'id="cve-2026-900005"' in issue.row(r, story_anchor=True, fold_notes=True))


attempt('public escaping', public_escaping)


def private_card():
    public(False)
    html = issue.card(lane()['cards'][0])
    chips = re.search(r'<div class="chips">(.*?)</div>', html, re.S).group(1)
    check('private card has no AI chip (T3 is public only)', 'Grouped by AI' not in chips)
    check('private card keeps its notes inline', 'class="note"' in html and SORTED_OPEN not in html)


attempt('private card', private_card)


# --- single items and roll-ups ------------------------------------------------------------

def public_rows():
    public(True)
    ln = lane()
    body = '\n'.join(issue.lane_body(ln))
    boxes = re.findall(r'<div class="box">.*?</ul></div>', body, re.S)
    check('two row boxes (single items, roll-ups)', len(boxes) == 2, len(boxes))
    singles = boxes[0] if boxes else ''
    lis = re.findall(r'<li[ >].*?</li>', singles, re.S)
    with_notes = [x for x in lis if 'Example Camera' in x]
    no_notes = [x for x in lis if 'No-id incident' in x]
    check('a single item with notes has its own toggle', with_notes and with_notes[0].count(SORTED_OPEN) == 1,
          with_notes)
    check("the single item's notes sit inside it",
          with_notes and esc("Read as a report of attacks: 'targeted' in the headline") in (parts(with_notes[0])[1] or ''))
    check('the story anchor stays on the row', 'id="cve-2026-900004"' in singles)
    check('a single item with no notes has no toggle', no_notes and SORTED_OPEN not in no_notes[0], no_notes)
    rollups = boxes[1] if len(boxes) > 1 else ''
    check('a roll-up row with notes has its own toggle', rollups.count(SORTED_OPEN) == 1)
    # the Left out page and other pages call row() without the fold: notes stay open (T5)
    plain = issue.row(ln['compact'][0])
    check('row() on its own keeps notes open in public mode (Left out, T5)',
          'class="note"' in plain and SORTED_OPEN not in plain)


attempt('public rows', public_rows)


# --- A2: sentences a review removed ------------------------------------------------------

def review_line():
    sm = copy.deepcopy(lane()['cards'][0]['summary'])
    sm['review_removed'] = 1
    public(True)
    one = issue.ai_summary(sm)
    check('public summary says a review removed 1 sentence (A2)',
          '1 drafted sentence was removed after an AI review against its source.' in one, one)
    check("the review line is its own, apart from the check's line",
          'class="ai-review"' in one and 'class="ai-drop"' in one)
    sm['review_removed'] = 2
    check('plural', '2 drafted sentences were removed after an AI review against their sources.' in issue.ai_summary(sm))
    sm['sentences'], sm['dropped'] = [], 0
    check('a summary with every sentence removed still says so', 'removed after an AI review' in issue.ai_summary(sm))
    public(False)
    sm['review_removed'] = 1
    check('private pages never print the review line', 'removed after an AI review' not in issue.ai_summary(sm))


attempt('review line', review_line)


# --- T4: the toggle's style --------------------------------------------------------------

def toggle_css():
    public(True)
    on = issue.page('t', '')
    public(False)
    off = issue.page('t', '')
    check('public pages carry the toggle style', 'details.sorted' in on)
    check('the open state is marked by shape, not hue (T4)',
          re.search(r'details\.sorted\[open\]\s*>\s*summary::before\{[^}]*content:', on) is not None)
    check('private pages carry no toggle style', 'details.sorted' not in off)


attempt('toggle style', toggle_css)


# --- the switch in digest.py ---------------------------------------------------------------

ENV_KEYS = ('DIGEST_PUBLIC', 'DIGEST_ANALYSIS_DIR', 'DIGEST_REPORTS_REPO')


def with_env(values, fn):
    """Runs fn with exactly these of ENV_KEYS set, then puts the environment back."""
    saved = {k: os.environ.get(k) for k in ENV_KEYS}
    try:
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        os.environ.update(values)
        return fn()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def switch():
    import digest
    for v in ({'DIGEST_PUBLIC': '1'}, {'DIGEST_PUBLIC': 'yes'}, {'DIGEST_PUBLIC': 'true'}):
        check('public mode on for %r (any value but empty or 0)' % (v,), digest.public_env(v) is True)
    for v in ({}, {'DIGEST_PUBLIC': ''}, {'DIGEST_PUBLIC': '0'}, {'DIGEST_PUBLIC': ' '}):
        check('public mode off for %r' % (v,), digest.public_env(v) is False)

    calls = []
    saved = (digest.research_layer, digest.research.analysis_dir, digest.load_issues, digest.in_checkout,
             digest.published.is_public_clone)
    digest.research_layer = lambda *a, **k: calls.append('layer') or {'on': True}
    digest.published.is_public_clone = lambda repo: True

    def render():
        try:
            digest.render_pages({'date': '2026-11-21'}, stories=[], log=lambda *a: None)
            return None
        except RuntimeError as err:
            return str(err)
    try:
        # R1: never inside a git checkout. The detector sees .git in the tree itself (the
        # public repo, scripts/ at its root) or the folder above it (the source repo), and
        # neither in a copy made with git archive
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            tree = os.path.join(tmp, 'repo')
            os.makedirs(os.path.join(tree, 'scripts'))
            check('in_checkout: a tree with neither .git is not a checkout', not digest.in_checkout(tree))
            os.makedirs(os.path.join(tree, '.git'))
            check('in_checkout: .git in the tree itself (the public layout) is a checkout', digest.in_checkout(tree))
            sub = os.path.join(tmp, 'outer', 'threat-media-digest')
            os.makedirs(sub)
            with io.open(os.path.join(tmp, 'outer', '.git'), 'w') as f:
                f.write('gitdir: elsewhere\n')
            check('in_checkout: a .git file above the tree (a worktree) is a checkout', digest.in_checkout(sub))
        # this test's own tree: git itself says whether it sits in a checkout
        try:
            inside = subprocess.run(['git', 'rev-parse', '--is-inside-work-tree'], cwd=HERE, capture_output=True,
                                    text=True, timeout=30).stdout.strip() == 'true'
        except (OSError, subprocess.SubprocessError):
            inside = False
        if inside:
            check('in_checkout agrees with git: this test runs inside a checkout', digest.in_checkout())
        else:
            print('skip  in_checkout agrees with git: this copy is not a git checkout; the refusal is checked '
                  'with a stand-in checkout')
            digest.in_checkout = lambda root=None: True
        err = with_env({'DIGEST_PUBLIC': '1', 'DIGEST_REPORTS_REPO': 'clone-folder'}, render)
        check('a public render inside a git checkout is refused', err and 'copied tree' in err, err)
        digest.in_checkout = lambda root=None: False
        # R2: the folder setting alone stops a public render, before the layer is read
        digest.research.analysis_dir = lambda: None
        err = with_env({'DIGEST_PUBLIC': 'true', 'DIGEST_ANALYSIS_DIR': 'research-folder',
                        'DIGEST_REPORTS_REPO': 'clone-folder'}, render)
        check('public render with the research folder set is refused', err and 'private research folder' in err, err)
        check('... before the research layer is read', calls == [], calls)
        # a folder found another way (research.analysis_dir) stops it too
        digest.research.analysis_dir = lambda: 'research-folder'
        err = with_env({'DIGEST_PUBLIC': '1', 'DIGEST_REPORTS_REPO': 'clone-folder'}, render)
        check('public render with a research folder found is refused', err and 'private research folder' in err, err)
        # R3: a public render names its cve-reports clone
        digest.research.analysis_dir = lambda: None
        err = with_env({'DIGEST_PUBLIC': '1'}, render)
        check('public render with no named cve-reports clone is refused', err and 'DIGEST_REPORTS_REPO' in err, err)
        check('issue.PUBLIC stays off after a refused render', issue.PUBLIC is False)
        # C3, C4: the named clone must be the public cve-reports repo
        digest.published.is_public_clone = lambda repo: False
        err = with_env({'DIGEST_PUBLIC': '1', 'DIGEST_REPORTS_REPO': 'not-a-clone'}, render)
        check('public render with a clone of another repo, or none, is refused', err and 'is not a clone of' in err, err)
        digest.published.is_public_clone = lambda repo: True
        # PUBLIC is reset however the render ends
        def boom(data):
            check('issue.PUBLIC is on while a public render runs', issue.PUBLIC is True)
            raise ValueError('stop here')
        digest.load_issues = boom
        try:
            with_env({'DIGEST_PUBLIC': '1', 'DIGEST_REPORTS_REPO': 'no-such-clone'}, render)
        except ValueError:
            pass
        check('issue.PUBLIC is off again after the render ends', issue.PUBLIC is False)
        check('the public render never read the research layer', calls == [], calls)
    finally:
        (digest.research_layer, digest.research.analysis_dir, digest.load_issues, digest.in_checkout,
         digest.published.is_public_clone) = saved
        issue.LOCAL = None

    # finding 4: a scheduled run that inherits the setting stops before anything, and
    # leaves a problem note, since a scheduled run prints nowhere
    saved_argv, saved_report = sys.argv, digest.report_problem
    notes = []
    digest.report_problem = lambda now, what, more='', logged=True: notes.append(what)
    try:
        for argv in (['digest.py'], ['digest.py', '--replay', 'first'], ['digest.py', '--refresh-pages'],
                     ['digest.py', '--no-save']):
            sys.argv = argv
            del notes[:]
            code = with_env({'DIGEST_PUBLIC': '1'}, digest.main)
            name = ' '.join(argv[1:] or ['the daily run'])
            check('%s refuses to run with DIGEST_PUBLIC set' % name, code == 2, code)
            check('%s leaves a problem note saying why' % name, len(notes) == 1 and 'DIGEST_PUBLIC' in notes[0], notes)
    finally:
        sys.argv, digest.report_problem = saved_argv, saved_report


attempt('digest switch', switch)


def public_clone():
    """published.is_public_clone over real throwaway git repos."""
    import published, shutil, subprocess, tempfile
    tmp = tempfile.mkdtemp(prefix='bugatu-clone-')
    try:
        subprocess.run(['git', 'init', '-q', tmp], check=True)

        def origin(url):
            subprocess.run(['git', '-C', tmp, 'remote', 'remove', 'origin'], capture_output=True)
            if url:
                subprocess.run(['git', '-C', tmp, 'remote', 'add', 'origin', url], check=True)
            return published.is_public_clone(tmp)
        for url in ('https://github.com/nguyenaax/cve-reports', 'https://github.com/nguyenaax/cve-reports.git',
                    'git@github.com:nguyenaax/cve-reports.git', 'https://github.com/nguyenaax/cve-reports/'):
            check('a clone of the public repo counts: %s' % url, origin(url) is True)
        for url in ('https://github.com/nguyenaax/cve-reports-staging', 'https://github.com/someone/cve-reports',
                    'https://example.com/nguyenaax/cve-reports', ''):
            check('any other origin does not: %r' % url, origin(url) is False)
        check('no folder is not a clone', published.is_public_clone(None) is False)
        check('a folder that is not a repo is not a clone', published.is_public_clone(os.path.join(tmp, 'nope')) is False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


attempt('public clone', public_clone)


attempt('digest switch', switch)


# --- lane attribution, from every branch of digest.lane_evidence ----------------------------

def attribution_lines():
    import digest
    d = '2026-11-25T09:00:00Z'  # saved as an ISO time, as in a story's exploited_by
    bys = [('exploited', {'exploited': ['SecurityWeek']}),
           ('exploited', {'exploited_before': [('SecurityWeek', d)]}),
           ('probing', {'probing': ['GreyNoise', 'The Record'], 'sensor': ['GreyNoise']}),
           ('probing', {'sensor': ['GreyNoise', 'Shadowserver']}),
           ('supply', {'supply': ['The Register']}),
           ('supply', {'supply_before': [('The Register', d)], 'exploited_before': [('SecurityWeek', d)]}),
           ('supply', {'supply': ['The Register'], 'exploited': ['SecurityWeek']}),
           ('research', {'research': ['Example Labs']}),
           ('exploited', {'exploited': ['SecurityWeek'], 'correction': ['SecurityWeek']})]
    lines = [x for lane, by in bys for x in digest.lane_evidence(lane, by)]
    check('lane_evidence wrote a line for every branch', len(lines) >= len(bys), lines)
    visible, folded = issue.split_notes(lines)
    check('every lane_evidence line stays in view (T2)', folded == [], folded)
    fp = digest.first_post_line({'source': 'Jane Researcher, Bluesky', 'date': '2026-11-20T10:00:00Z'})
    check("the first-post line stays in view", issue.split_notes([fp])[1] == [], fp)
    check("a merged row's named attribution stays in view",
          issue.is_attribution('PHP Core: Reported as exploited earlier by SecurityWeek (Nov 25).'))


attempt('attribution lines', attribution_lines)


def row_attribution():
    public(True)
    r = dict(lane()['compact'][0])
    r['notes'] = ['CVE-2026-900004 in the summary', 'Reported as exploited earlier by SecurityWeek (Nov 25).']
    html = issue.row(r, story_anchor=True, fold_notes=True)
    before, inside, _ = parts(html)
    check("a single row's attribution stays in view (UI finding 1)",
          'class="row-why">Reported as exploited earlier by SecurityWeek (Nov 25).' in before, html)
    check("... and its other notes fold", inside is not None and 'in the summary' in inside)
    r['notes'] = ['Reported as exploited earlier by SecurityWeek (Nov 25).']
    only = issue.row(r, story_anchor=True, fold_notes=True)
    check('a row whose only note is attribution gets no toggle', SORTED_OPEN not in only and 'row-why' in only)
    # notes in the toggles keep a space between them (UI finding 2)
    card = issue.card(lane()['cards'][0])
    check("folded headline notes are spaced apart", '</span> <span class="note">' in card)


attempt('row attribution', row_attribution)


def export_review_fixes():
    """The page bugs the export UI review found, 2026-12-01 (the analyst picked these four)."""
    public(False)
    rep = {'href': 'reports/CVE-2026-1.html', 'title': 'A report', 'status': 'Confirmed, by the vendor',
           'date': '2026-11-29', 'zero_day': None}
    issue.PUBLISHED = {'CVE-2026-1': rep}
    try:
        older = issue.report_panel(on='2026-11-23')
        same = issue.report_panel(on='2026-11-29')
        bare = issue.report_panel()
        issue.PUBLISHED = {'CVE-2026-1': dict(rep, date='undated text')}
        odd = issue.report_panel(on='2026-11-23')
        issue.PUBLISHED = {'CVE-2026-1': rep, 'CVE-2026-2': dict(rep, date='undated text')}
        mixed = issue.report_panel(on='2026-11-23')
    finally:
        issue.PUBLISHED = {}
    check('reports panel: on an issue older than the newest report, the intro says it is listed as of that date',
          'Listed as of Nov 29, after this issue.' in older, older)
    check('reports panel: an undated report beside a dated one does not hide the line (code review)',
          'Listed as of Nov 29, after this issue.' in mixed, mixed)
    check('reports panel: no such line on the report\'s own day, with no page date, or with an undated report',
          all('after this issue' not in h for h in (same, bare, odd)), (same, bare, odd))
    index = issue.render_index([('2026-11-22', 1), ('2026-11-21', 3), ('2026-11-15', 0)])
    check('index: one story is "1 story", others "stories"',
          '>1 story<' in index and '>3 stories<' in index and '>0 stories<' in index and '1 stories' not in index)
    name, state = issue.keep_together('MSNightmare2000, X', 'quiet since Nov 25, via nitter.example, read leniently')
    check('sources: a one-word handle keeps its platform, the short first clause stays on one line, escaped first',
          name == 'MSNightmare2000,&nbsp;X'
          and state == '<span class="nw">quiet since Nov 25</span>, via&nbsp;nitter.example, read leniently', (name, state))
    name, _ = issue.keep_together('Kevin Beaumont, Bluesky', '3 new')
    check('sources: a person\'s name keeps its normal space after the comma, so it never splits between first and '
          'last name (UI recheck)', name == 'Kevin Beaumont, Bluesky', name)
    # social feeds UI review, 2026-12-02: 'MSNightmare2000, X' and its long state
    # ran past the panel's edge; a state too long to sit beside its name drops below it
    check('sources: a row wraps, the name taking at least 8em, so a long state drops below its name',
          '.feeds li{display:flex;flex-wrap:wrap;' in issue.CSS
          and '.feeds li>span:first-child{flex:1 1 8em}' in issue.CSS
          and '.feeds li>span:last-child{margin-left:auto}' in issue.CSS, issue.CSS[issue.CSS.find('.feeds li'):][:300])
    # the UI review of that fix: a dropped state sat as close to the next name as to its
    # own, and 'checked' split from 'against'
    _, state = issue.keep_together('MSNightmare2000, X', '4 new, via nitter.netbub.com, checked against nitter.a.uk')
    check('sources: "checked against" stays with its host', 'checked&nbsp;against&nbsp;nitter.a.uk' in state, state)
    panel = issue.sources_section({'sources': [{'kind': 'Social', 'feeds': [
        {'name': 'MSNightmare2000, X', 'state': '4 new, via nitter.netbub.com, checked against nitter.a.uk',
         'error': None},
        {'name': 'Kevin Beaumont, Bluesky', 'state': 'quiet since Nov 17', 'error': None}]}]})
    check('sources: a state longer than the short first clause marks its row long; a short one does not',
          panel.count('<li class="long">') == 1 and '<li class="long"><span>MSNightmare2000' in panel
          and '<li><span>Kevin Beaumont' in panel, panel)
    check('sources: a long row has room under it and its state is indented',
          '.feeds li.long{padding-bottom:6px}' in issue.CSS
          and '.feeds li.long>span:last-child{padding-left:1.5em}' in issue.CSS)
    name, state = issue.keep_together('A & B', 'did not load: a very long reason, Nov 3')
    check('sources: a long first clause is only escaped, with its dates joined',
          name == 'A &amp; B' and state == 'did not load: a very long reason, Nov&nbsp;3', (name, state))


attempt('export review fixes', export_review_fixes)

print()
print('%d failed' % len(failures) if failures else 'all checks passed')
sys.exit(1 if failures else 0)
