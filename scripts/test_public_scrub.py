# -*- coding: utf-8 -*-
"""Offline checks for PR 3 of the Bugatu public showcase: the leak check's additions of
2026-11-30, the snapshot gate, the public test runner and the scrubbed docs. Spec: the
Bugatu public showcase spec, sections 3.3 (L2, L6), 3.8 (F4, F5) and 3.9 (D1 to D5); plan
PR 3.

What it covers:
- L2 additions: more key and token shapes (Google OAuth secrets, Slack webhook URLs,
  JSON web tokens, with the shapes already caught kept as regression cases), files that
  never ship, matched by name (key files, credentials, .claude settings, source maps,
  virtual environments, caches, archives the check cannot open), and a private value
  written URL-encoded or as JSON escapes;
- the research rules: a research CVE, product or flaw nickname beside words about the
  analyst's research or reports is a finding, news wording beside one is not, and a
  private values file without its research lines cannot run;
- the hand-review list, which never counts as findings: personal webmail addresses
  (a feed item can quote a public one) and, for L6, every file that is not plain text,
  decided by its content, with 'unknown' (never zero) when the list cannot be finished;
- the snapshot gate: snapshot.json must exist, name the same commit for the render and
  the gates (with no uncommitted changes), and every issue it lists must have its pages;
- the public test runner runs only the shipped suites, and the public requirements file;
- the docs: X posts ship, Known gaps, How this was sorted, no 'What the run showed'
  section or measured-run wording (dropped 2026-12-01: the snapshot is of a tool still
  being built), and the license section.

Strings the checks must catch are built when the tests run, by joining halves, so this
file passes its own scan and can ship.

    python test_public_scrub.py
"""
import io, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMD = os.path.dirname(HERE)
sys.path.insert(0, HERE)

failures = []
TMP = tempfile.mkdtemp(prefix='bugatu-scrub-test-')
PRIVATE_NAME = 'Zebulon' + ' Quux'


def check(name, ok, detail=''):
    print('%s  %s' % ('ok  ' if ok else 'FAIL', name))
    if not ok:
        failures.append(name)
        if detail != '':
            print('      %s' % (detail,))


def attempt(name, fn):
    try:
        fn()
    except Exception as err:  # noqa: BLE001  (a test file reports every error by name)
        check(name, False, '%s: %s' % (type(err).__name__, err))


def mod(name):
    __import__(name)
    return sys.modules[name]


def write(path, text, mode='w'):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if mode == 'wb':
        with open(path, 'wb') as f:
            f.write(text)
    else:
        with io.open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)


def read(path):
    with io.open(path, encoding='utf-8') as f:
        return f.read()


def rules(findings):
    return sorted(set(f.rule for f in findings))


def scan(name, files):
    """leak_check over a fresh folder holding files ({relative path: text or bytes})."""
    pc = mod('public_checks')
    folder = os.path.join(TMP, name)
    for rel, text in files.items():
        write(os.path.join(folder, *rel.split('/')), text, 'wb' if isinstance(text, bytes) else 'w')
    return pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())


# --- L2: key and token shapes ----------------------------------------------------------------

def key_shapes():
    b64 = 'abcDEF123_-' * 3
    cases = {
        'oauth.json': '{"client_secret": "%s"}' % ('GOC' + 'SPX-' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4'),
        'slack.md': 'post to %s' % ('https://hooks.' + 'slack.com/services/' + 'T0123ABCD/B0456EFGH/'
                                    + 'x' * 24),
        'jwt.txt': 'Authorization: Bearer %s' % ('ey' + 'J' + b64 + '.' + 'ey' + 'J' + b64 + '.' + b64),
        # already caught before PR 3: kept as regression cases
        'anthropic.env.txt': 'KEY=%s' % ('sk-' + 'ant-' + 'api03-' + 'q' * 40),
        'aws.ini': 'aws_access_key_id = %s' % ('AK' + 'IA' + 'ABCDEFGHIJKLMNOP'),
        'gho.txt': 'token %s' % ('gh' + 'o_' + 'd' * 36),
        'ghu.txt': 'token %s' % ('gh' + 'u_' + 'e' * 36),
        'ghs.txt': 'token %s' % ('gh' + 's_' + 'f' * 36),
        'ghr.txt': 'token %s' % ('gh' + 'r_' + 'g' * 36),
    }
    for rel, text in cases.items():
        got = rules(scan('keys-' + rel.replace('.', '-'), {rel: text}))
        check('L2: %s raises key-shape' % rel, 'key-shape' in got, got)
    found = scan('keys-redact', {'a.txt': cases['jwt.txt'] + '\n' + cases['slack.md'] + '\n'})
    shown = ' '.join(f.text for f in found)
    check('L2: a token and a webhook are never printed in a finding',
          'key-shape' in rules(found) and 'slack.com/services' not in shown and 'eyJ' not in shown, shown)
    fine = scan('keys-fine', {'docs.md': 'Slack is at https://slack.com/help. A JWT starts with eyJ. '
                                         'The page says ' + 'GOC' + 'SPX is a prefix.\n'})
    check('L2: naming Slack, the start of a JWT or a key prefix in prose raises nothing', fine == [],
          [tuple(f) for f in fine])
    hook = 'hooks.' + 'slack.com/services/'
    fine = scan('keys-slack-placeholder', {'setup.md': 'Paste https://%syour/webhook here, or %sT000/B000/xyz.\n'
                                           % (hook, hook)})
    check('L2: a placeholder Slack webhook in setup prose raises nothing', fine == [], [tuple(f) for f in fine])


# --- L2: files that never ship, by name -------------------------------------------------------

NEVER = ['certs/server.pem', 'deploy/id.key', 'store.p12', 'store.pfx', 'credentials.json',
         'service-account-prod.json', '.claude/settings.json', '.claude/settings.local.json',
         'site/app.js.map', 'venv/lib/x.py', 'scripts/__pycache__/digest.cpython-312.pyc',
         '.pytest_cache/v/cache/lastfailed', 'bundle.zip', 'logs.tar.gz', 'old.7z',
         # code and security review of PR 3
         'client_secret_123.apps.googleusercontent.com.json', 'token.json', '.mcp.json', 'CLAUDE.md',
         'ssh/id_rsa', 'ssh/id_ed25519.pub', '.pem', 'a.p8', 'a.jks', 'x.crt', 'stray.pyc', 'cache.sqlite',
         '.netrc', '.git-credentials', 'env/lib/x.py', 'node_modules/x/index.js', '.mypy_cache/x',
         '.ruff_cache/x', 'state/stories.json', 'desk/index.html', 'digests/2026-11-01.md', 'triage/a.md']
FINE_NAMES = ['scripts/keys.json', 'docs/key-points.md', 'scripts/heatmap.py', 'docs/sitemap.html',
              'scripts/credentials_help.md', 'docs/venv-setup.md', 'docs/statement.md', 'scripts/desk.py',
              'docs/environment.md', 'scripts/token_help.md', 'docs/claude-notes.md']


def never_ship():
    for rel in NEVER:
        got = rules(scan('never-' + rel.replace('/', '-').replace('.', '-'), {rel: 'x\n'}))
        check('L2: %s never ships' % rel, 'never-ship' in got, got)
    found = scan('never-fine', {rel: 'x\n' for rel in FINE_NAMES})
    check('L2: keys.json, key-points.md, heatmap.py, sitemap.html, desk.py and similar names raise nothing',
          found == [], [tuple(f) for f in found])
    found = scan('never-git', {'.git/objects/pack/a.zip': 'x\n'})
    check('L2: git storage under .git/ is not a never-ship finding', 'never-ship' not in rules(found), rules(found))


# --- L2: a private value in encoded forms -----------------------------------------------------

def encoded_values():
    first, last = PRIVATE_NAME.split()
    for label, text in (('URL-encoded', 'https://example.com/?q=%s%%20%s' % (first, last)),
                        ('JSON-escaped', '{"by": "%s\\u0020%s"}' % (first, last)),
                        ('plus for space', 'https://example.com/?q=%s+%s' % (first, last))):
        got = rules(scan('enc-' + label.split()[0].lower(), {'a.txt': text + '\n'}))
        check('L2: a private value written %s is found' % label, 'private-value' in got, got)
    pc = mod('public_checks')
    folder = os.path.join(TMP, 'enc-slash')
    write(os.path.join(folder, 'a.json'), '{"repo": "github.com\\/zeb\\/secret-repo"}\n')
    got = rules(pc.leak_check(folder, private_values=['github.com/zeb/secret-repo'], published=set()))
    check('L2: a private value written with JSON-escaped slashes is found', 'private-value' in got, got)


# --- L2: research CVEs, products and nicknames near research wording --------------------------

RESEARCH_CVE = 'CVE-2026-' + '9991'


def research_rules():
    pc = mod('public_checks')

    def run(name, text):
        folder = os.path.join(TMP, 'res-' + name)
        write(os.path.join(folder, 'a.py'), text + '\n')
        return [f.rule for f in pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set(),
                                              research_cves={RESEARCH_CVE}, research_names=['Acme Widget',
                                                                                            'Acme2Shell'])]
    flagged = {
        'report noun': '# the report on %s' % RESEARCH_CVE,
        'report compound': 'path = cve_report(%r)' % RESEARCH_CVE,
        'reportpages': '# reportpages shows %s' % RESEARCH_CVE,
        'JSON-escaped id': '{"id": "CVE\\u002d2026\\u002d9991", "note": "research"}',
        'sidecar': '# the sidecar for %s' % RESEARCH_CVE,
    }
    for label, text in flagged.items():
        got = run(label.replace(' ', '-'), text)
        check('research rule: %s beside a research CVE is a finding' % label, 'research-cve' in got, got)
    passed = {
        'reported': '# %s Reported* by three outlets' % RESEARCH_CVE,
        'reporting': '# outlets reporting attacks on %s' % RESEARCH_CVE,
        'zero-day': '# the eighth zero-day of the year, %s' % RESEARCH_CVE,
    }
    for label, text in passed.items():
        got = run(label, text)
        check('research rule: %s (news wording) beside a research CVE passes' % label, got == [], got)
    names_flagged = {
        'report possessive': "# so Acme Widget's report's open gap counts",
        'the research': '# the research on Acme2Shell was captured on Nov 3',
        'Report chip': '# the card read Report CVE-... for Acme Widget',
        'desk': '# the desk lists Acme Widget',
        'research on': '# research on Acme Widget found two gaps',
        'unpublished': '# Acme Widget: Confirmed, Zero-Day No (unpublished)',
        'analysis of': '# our analysis of Acme2Shell',
        # the export security review, 2026-12-02, LOW 2: Bugatu's outlet-kind wording
        'research item': "# read as the Acme Widget story's first research item",
        'research team': "# the Acme Widget story's 'First item from an agency or a research team'",
        'Research teams': '# Research teams wrote on Acme2Shell',
        # code review, 2026-12-02: code files are read raw, so a comment can wrap the two words
        'research team wrapped over a comment line': "# Acme Widget's 'First item from an agency or a research\n"
                                                     "# team' and sent it on",
        'research file wrapped over a comment line': '# Acme Widget is in the research\n# file now',
        'hyphenated research-team item': "# Acme Widget's first research-team item",
    }
    for label, text in names_flagged.items():
        got = run('n-' + label.replace(' ', '-'), text)
        check('research rule: a research product with %s is a finding' % label, 'research-name' in got, got)
    names_passed = {
        'news': '# two new attack reports on Acme2Shell, from Security Research labs',
        'story': '# the Acme Widget story took three items',
        'longer word': '# Acme Widgetry desk',
        'teamwork, a longer word': '# the Acme Widget story; research teamwork is a different word',
    }
    for label, text in names_passed.items():
        got = run('np-' + label.replace(' ', '-'), text)
        check('research rule: a research product in %s passes' % label, got == [], got)
    # the export security review, 2026-12-01, HIGH 1: a docs sentence wrapped over lines put
    # 'the research' 88 characters after the name, past the 80-character window
    wrapped = ('It replaced the old wording, which read literally blocked the update queue and the\n'
               'Acme2Shell case itself, where the vendor page the digest lists was already source 12 of\n'
               'the research.\n\nThe next paragraph.\n')
    for label, body in (('LF', wrapped), ('CRLF', wrapped.replace('\n', '\r\n'))):
        folder = os.path.join(TMP, 'res-wrapped-' + label)
        write(os.path.join(folder, 'how.md'), body.encode('utf-8'), mode='wb')
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: in prose (%s line endings), research wording later in the same paragraph, past '
              '80 characters, is a finding' % label, got == ['research-name'], got)
    # code review, 2026-12-01: a bullet list has no blank lines, so a long one read as one
    # paragraph past the cap and the rule fell back to 80 characters
    filler = ''.join('- a list item about the digest that says nothing of note, item %d\n' % n for n in range(30))
    items = filler + '- ' + wrapped.split('\n\n')[0].replace('\n', '\n  ') + '\n' + filler
    long_run = ('word ' * 400) + '\n' + wrapped.split('\n\n')[0] + '\n' + ('word ' * 400) + '\n'
    for label, body in (('long list', items), ('long paragraph', long_run)):
        folder = os.path.join(TMP, 'res-' + label.replace(' ', '-'))
        write(os.path.join(folder, 'how.md'), body)
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: in a %s over 1200 characters, research wording 88 characters on is still a finding'
              % label, got == ['research-name'], got)
    # the export security review, 2026-12-01, LOW 4 and 5
    one_line = wrapped.split('\n\n')[0]
    cases = {
        '.markdown file': ('how.markdown', one_line, 'research-name'),
        'file with no extension': ('NOTES', one_line, 'research-name'),
        'docs page': (os.path.join('docs', 'flow.html'), '<p>%s</p>' % one_line, 'research-name'),
        'no-break space entity': ('n.md', '# Acme2Shell, from the&nbsp;research', 'research-name'),
        'soft hyphen in the name': ('s.md', '# Acme' + chr(0xad) + '2Shell, from the research', 'research-name'),
        'lower-case id': ('c.py', '# the report on %s' % RESEARCH_CVE.lower(), 'research-cve'),
        'non-breaking hyphen in the id': ('h.py', '# the report on %s' % RESEARCH_CVE.replace('-', chr(0x2011)),
                                          'research-cve'),
    }
    for label, (fname, body, rule) in cases.items():
        folder = os.path.join(TMP, 'res-low-' + label.replace(' ', '-').replace('.', ''))
        write(os.path.join(folder, fname), body + '\n')
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: a %s is read too' % label, rule in got, got)
    folder = os.path.join(TMP, 'res-snapshot-page')
    write(os.path.join(folder, 'site', '2026-11-28.html'), '<p>%s</p>' % one_line)
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: a snapshot page in site/ is still held to the page rules only',
          'research-name' not in got, got)
    # the workflow page copied into site/ is read as prose there too (security review, 2026-12-02)
    folder = os.path.join(TMP, 'res-site-flow')
    write(os.path.join(folder, 'site', 'snapshot.json'), '{}')
    write(os.path.join(folder, 'site', pc.WORKFLOW_PAGE), '<p>%s</p>' % one_line)
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: the workflow page under site/ beside snapshot.json gets the research rules',
          'research-name' in got, got)
    # a render's output folder: pages at its root and in reports/, beside snapshot.json
    folder = os.path.join(TMP, 'res-render-out')
    write(os.path.join(folder, 'snapshot.json'), '{}')
    write(os.path.join(folder, '2026-11-28.html'), '<p>%s</p>' % one_line)
    write(os.path.join(folder, 'reports', 'r.html'), '<p>%s</p>' % one_line)
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: pages beside or under snapshot.json are held to the page rules only',
          'research-name' not in got, got)
    write(os.path.join(folder, 'docs', 'flow.html'), '<p>Acme2Shell is in the research file.</p>'
          '<style>.x{}</style><script>var a = 1;</script>')
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: a docs page is read even under a scan root that holds snapshot.json (code recheck)',
          got.count('research-name') == 1, got)
    check('flat_blocks: script and style text is not read as prose',
          pc.flat_blocks('<p>a</p><style>.x{}</style><script>var b;</script><p>c</p>') == 'a\n\nc',
          repr(pc.flat_blocks('<p>a</p><style>.x{}</style><script>var b;</script><p>c</p>')))
    # a docs page's parts no reader sees as prose still ship: comments in its style and
    # script code, HTML comments, the code itself and the attributes of its tags (found
    # in the workflow page light theme session, 2026-12-01)
    hidden = {
        'a comment in style code': '<style>.x{color:red}\n/* Acme2Shell is in the research file */\n</style>',
        'a long comment in style code, the wording past 80 characters': (
            '<style>\n/* Acme2Shell is the sample card the page shows first, with its lane and its chips, '
            'and the colors here\n   follow it; the research file holds it too. */\n.x{color:red}</style>'),
        'an HTML comment': '<!-- Acme2Shell, from the research file -->',
        'an HTML comment holding a ">"': '<!-- the card -> Acme2Shell, from the research file -->',
        'a line comment in script code': '<script>\n// Acme2Shell is in the research file\nvar a = 1;\n</script>',
        'a block comment in script code': '<script>/* Acme2Shell: the research run */ var a = 1;</script>',
        'a string in style code': '<style>.x::after{content:"Acme2Shell, from the research file"}</style>',
        'a tag attribute': '<span title="Acme2Shell, from the research file">a card</span>',
    }
    for label, extra in hidden.items():
        for where in (os.path.join('docs', 'flow.html'), os.path.join('site', pc.WORKFLOW_PAGE)):
            folder = os.path.join(TMP, 'res-hidden-' + re.sub(r'\W+', '-', label) + '-' + where.split(os.sep)[0])
            if where.startswith('site'):
                write(os.path.join(folder, 'site', 'snapshot.json'), '{}')
            write(os.path.join(folder, where), '<p>The flow of a run.</p>\n%s\n<p>The end.</p>\n' % extra)
            found = pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])
            got = [f.rule for f in found]
            check('research rule: %s on a docs page (%s) is a finding' % (label, where.split(os.sep)[0]),
                  got.count('research-name') == 1, [tuple(f) for f in found])
    folder = os.path.join(TMP, 'res-hidden-line')
    write(os.path.join(folder, 'docs', 'flow.html'), '<p>a</p>\n<style>\n.x{}\n/* Acme2Shell, the research file */\n'
                                                      '</style>\n')
    found = [f for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])
             if f.rule == 'research-name']
    check('research rule: a hit in a docs page\'s style code names its line in the page',
          [f.line for f in found] == [4], [tuple(f) for f in found])
    write(os.path.join(TMP, 'res-hidden-cve', 'docs', 'flow.html'),
          '<p>a</p><style>/* the report on %s */</style>\n' % RESEARCH_CVE)
    got = [f.rule for f in pc.leak_check(os.path.join(TMP, 'res-hidden-cve'), [PRIVATE_NAME], set(), {RESEARCH_CVE},
                                         ['Acme2Shell'])]
    check('research rule: a research CVE in a docs page\'s style comment is a finding', 'research-cve' in got, got)
    hidden_apart = {
        'style code, name and wording far apart': (
            '<style>/* Acme2Shell, the sample card */\n' + '.a{color:red}\n' * 40 +
            '/* the research layer is off */</style>'),
        'two HTML comments, one with the name, one with the wording': (
            '<!-- Acme2Shell, the sample card --><p>The digest.</p><!-- the research layer is off -->'),
        'a style comment naming the product beside a paragraph with the wording': (
            '<style>/* Acme2Shell, the sample card */</style><p>The research layer is off.</p>'),
    }
    for label, extra in hidden_apart.items():
        folder = os.path.join(TMP, 'res-hidden-apart-' + re.sub(r'\W+', '-', label))
        write(os.path.join(folder, 'docs', 'flow.html'), '<p>The flow.</p>\n%s\n' % extra)
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: %s on a docs page passes' % label, got == [], got)
    # the review round, 2026-12-02: code review F1, F2, F5 and security review M1, L1, L2, L3
    review = {
        'an attribute on a style start tag': '<style title="Acme2Shell, from the research file">.x{}</style>',
        'an attribute on a script start tag': '<script data-note="Acme2Shell, the research file">var a=1;</script>',
        'a ">" inside a quoted attribute': '<span title="Acme2Shell > the research file">x</span>',
        'a name in a title beside research wording in the text':
            '<p><abbr title="Acme2Shell">AS</abbr> is in the research file.</p>',
        'a name in an image\'s alt beside a paragraph with the wording':
            '<img alt="Acme2Shell dashboard"><p>Our research run.</p>',
        'a name in an HTML comment beside a paragraph with the wording':
            '<!-- Acme2Shell --><p>The research file below.</p>',
        'a name split by an inline tag': '<p>Acme<wbr>2Shell is in the research file.</p>',
        'a name split by a bold tag': '<p>Acme<b>2Sh</b>ell is in the research file.</p>',
        'CDATA': '<svg><text><![CDATA[the research file on Acme2Shell]]></text></svg>',
        'a bogus comment': '<!Acme2Shell, from the research file>',
        'an attribute on a closing tag': '<p>a</p title="Acme2Shell, from the research file">',
        'a script ended by "</script x>"': '<script>var a=1;</script x><p>Acme2Shell. %s The research file.</p>'
                                         '<script>var b;</script>'
                                         % ('A long sentence of plain prose about the digest. ' * 3),
    }
    for label, extra in review.items():
        folder = os.path.join(TMP, 'res-review-' + re.sub(r'\W+', '-', label))
        write(os.path.join(folder, 'docs', 'flow.html'), '<p>The flow of a run.</p>\n%s\n<p>The end.</p>\n' % extra)
        found = pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])
        got = [f.rule for f in found]
        check('research rule: %s on a docs page is a finding' % label, 'research-name' in got,
              [tuple(f) for f in found])
    # code review F3: the dedupe of hidden parts is a docs page's; an ordinary file keeps a
    # finding per name matched, as before
    folder = os.path.join(TMP, 'res-review-two-names')
    write(os.path.join(folder, 'notes.md'), 'Acme2Shell, from the research file.\n')
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell', 'acme2shell'])]
    check('research rule: two listed spellings matching one name in an ordinary file give two findings, as before',
          got.count('research-name') == 2, got)
    import time
    t0 = time.monotonic()
    pc.page_hidden('<a title="x' * 4000)
    pc.page_hidden('<a=' * 4000)
    took = time.monotonic() - t0
    check('page_hidden: 12,000 characters of unclosed tags holding "=" read in well under a second (a first '
          'tag pattern took 17 s)', took < 1.0, took)
    check('flat_blocks: an HTML comment holding a ">" is not read as prose',
          pc.flat_blocks('<p>a</p><!-- x -> y --><p>c</p>') == 'a\n\nc',
          repr(pc.flat_blocks('<p>a</p><!-- x -> y --><p>c</p>')))
    # the rechecks of the fix round, 2026-12-01
    gap = 'the digest keeps its own record of every feed it reads and every story it lists'
    more = {
        'a bullet and its child bullet (NEW-1)': (
            'how.md', '- Acme2Shell, the sample card the page shows first, with its lane and chips\n'
                      '  - which %s, %s\n' % (gap, 'as the research file already holds it as a source'),
            'research-name'),
        'a sentence wrapped at a line starting "- "': (
            'how.md', 'Acme2Shell is the card whose vendor page the digest lists was, by then,\n'
                      '- as the vendor said in its own notice - %s, in the research.\n' % gap, 'research-name'),
        'an id written with an em dash': ('e.py', '# the report on %s' % RESEARCH_CVE.replace('-', chr(0x2014)),
                                       'research-cve'),
        'an id written with spaces': ('sp.py', '# the report on %s' % RESEARCH_CVE.replace('-', ' '), 'research-cve'),
        'a name with an invisible separator': ('i.md', '# Acme' + chr(0x2063) + '2Shell, from the research',
                                             'research-name'),
        'a page in a Docs folder': (os.path.join('Docs', 'x.html'), '<p>Acme2Shell, from the research</p>',
                                  'research-name'),
        'a page at the root': ('about.html', '<p>Acme2Shell, from the research</p>', 'research-name'),
    }
    # the closure rechecks of d52815e: a research file's name pasted in, and a docs page
    # under a scan root that holds snapshot.json
    more['a research file name with the id glued to "_"'] = (
        'f.md', '# %s_Acme_assisted-research.md is the research file' % RESEARCH_CVE, 'research-cve')
    more['an id followed by a letter'] = ('g.py', '# %sx, in the research file' % RESEARCH_CVE, 'research-cve')
    for label, (fname, body, rule) in more.items():
        folder = os.path.join(TMP, 'res-re-' + re.sub(r'\W+', '-', label))
        write(os.path.join(folder, fname), body + '\n')
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: %s is a finding' % label, rule in got, got)
    apart = {
        'docs page, name and wording in blocks 1200 characters apart': (
            os.path.join('docs', 'flow.html'),
            '<p>Acme2Shell is the sample card.</p>' + '<p>%s.</p>' % gap * 20 + '<p>The research layer is off.</p>'),
        'one-line file, name and wording 4000 characters apart': (
            'notes.md', 'Acme2Shell is the sample card. ' + ('%s. ' % gap) * 50 + 'The research layer is off.'),
    }
    for label, (fname, body) in apart.items():
        folder = os.path.join(TMP, 'res-apart-' + re.sub(r'\W+', '-', label))
        write(os.path.join(folder, fname), body + '\n')
        got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
        check('research rule: a %s passes (the read stays bounded)' % label, got == [], got)
    split = ('Acme2Shell is the sample card.\n\n' + 'A long middle paragraph of news text. ' * 4 +
             '\n\nThe research layer is described below.\n')
    folder = os.path.join(TMP, 'res-next-para')
    write(os.path.join(folder, 'how.md'), split)
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: research wording in another paragraph of prose passes', got == [], got)
    folder = os.path.join(TMP, 'res-wrapped-py')
    write(os.path.join(folder, 'a.py'), '# ' + wrapped.replace('\n', '\n# '))
    got = [f.rule for f in pc.leak_check(folder, [PRIVATE_NAME], set(), {RESEARCH_CVE}, ['Acme2Shell'])]
    check('research rule: code keeps the 80-character window (a fixture paragraph names a product beside its '
          'test words)', got == [], got)
    shown = ' '.join(f.text for f in pc.leak_check(os.path.join(TMP, 'res-report-noun'), [PRIVATE_NAME], set(),
                                                   {RESEARCH_CVE}, ['Acme Widget']))
    check('research rule: the finding never prints the id or the name', RESEARCH_CVE not in shown
          and 'Acme' not in shown, shown)
    for label, body in (('research-cve', PRIVATE_NAME + '\nresearch-name: Acme Widget\n'),
                        ('research-name', PRIVATE_NAME + '\nresearch-cve: %s\n' % RESEARCH_CVE)):
        pv = os.path.join(TMP, 'pv-no-%s.txt' % label)
        write(pv, body)
        try:
            (pc.load_research_cves if label == 'research-cve' else pc.load_research_names)(pv)
            check('research rule: a private values file with no %s: lines cannot run' % label, False, 'loaded')
        except pc.CheckError:
            check('research rule: a private values file with no %s: lines cannot run' % label, True)
    pv = os.path.join(TMP, 'pv-full.txt')
    write(pv, PV_LINES)
    check('research rule: research lines are not private values themselves',
          pc.load_private_values(pv) == [PRIVATE_NAME], pc.load_private_values(pv))


# --- the hand-review list: webmail and L6 -----------------------------------------------------

PNG = b'\x89PNG\r\n\x1a\n' + b'\0' * 32


def hand_review():
    pc = mod('public_checks')
    folder = os.path.join(TMP, 'review')
    addr = 'someone' + '@' + 'gmail.com'
    write(os.path.join(folder, 'docs.md'), 'Write to %s or %s, not %s.\n' % (
        addr, 'other' + '@' + 'proton' + 'mail.com', 'bot' + '@' + 'users.noreply.github.com'))
    write(os.path.join(folder, 'assets', 'card.png'), PNG, 'wb')
    write(os.path.join(folder, 'assets', 'renamed.txt'), PNG, 'wb')
    write(os.path.join(folder, 'plain.json'), '{"a": "café"}\n')
    rev = pc.hand_review(folder)
    check('webmail: personal webmail addresses are listed for review, the no-reply address is not',
          [w.line for w in rev.webmail] == [1, 1], [tuple(w) for w in rev.webmail])
    shown = ' '.join(w.text for w in rev.webmail)
    check('webmail: the list names the provider, not the address', addr not in shown and 'gmail' in shown, shown)
    check('L6: files that are not plain text are listed by content, not extension',
          rev.complete and sorted(rev.not_text) == ['assets/card.png', 'assets/renamed.txt'],
          (rev.complete, rev.not_text))
    found = pc.leak_check(folder, private_values=[PRIVATE_NAME], published=set())
    # the only finding is the image saved as .txt, which the leak check reports as undecodable
    check('webmail and L6 never count as leak findings',
          [(f.path, f.rule) for f in found] == [('assets/renamed.txt', 'undecodable')], [tuple(f) for f in found])
    lines = []
    pc.report_review(rev, out=lines.append)
    text = '\n'.join(lines)
    check('the review print gives the L6 count and each path',
          'L6, files that are not plain text: 2 to open by eye' in lines and 'assets/card.png' in text
          and 'assets/renamed.txt' in text, text)

    # an address written as an entity or URL-encoded is still listed
    enc = os.path.join(TMP, 'review-encoded')
    write(os.path.join(enc, 'a.html'), '<p>x&#64;%s and y%%40%s</p>\n' % ('gm' + 'ail.com', 'ya' + 'hoo.com'))
    rev = pc.hand_review(enc)
    check('webmail: addresses written as &#64; or %40 are listed too', rev.complete and rev.webmail
          and '2 address(es) written encoded' in ' '.join(w.text for w in rev.webmail),
          [tuple(w) for w in rev.webmail])

    # a list the check cannot finish is unknown, never zero
    rev = pc.hand_review(os.path.join(TMP, 'no-such-folder'))
    lines = []
    pc.report_review(rev, out=lines.append)
    text = '\n'.join(lines)
    check('L6: a list that cannot be finished is reported as unknown, never as zero',
          not rev.complete and 'unknown' in text.lower() and ': 0 ' not in text, text)

    empty = os.path.join(TMP, 'review-clean')
    write(os.path.join(empty, 'a.md'), 'plain\n')
    rev = pc.hand_review(empty)
    lines = []
    pc.report_review(rev, out=lines.append)
    check('L6: a clean folder reports a count of zero, finished', rev.complete and rev.not_text == []
          and 'L6, files that are not plain text: 0 to open by eye' in lines, lines)


PV_LINES = PRIVATE_NAME + '\nresearch-cve: CVE-2026-9991\nresearch-name: Acme Widget\n'


def cli_review():
    """The leaks command prints the hand-review list after the findings; the list never
    adds to the exit code, but a list it could not finish exits 2."""
    script = os.path.join(HERE, 'public_checks.py')
    pv = os.path.join(TMP, 'pv.txt')
    write(pv, PV_LINES)
    folder = os.path.join(TMP, 'cli-review')
    write(os.path.join(folder, 'a.md'), 'Mail %s.\n' % ('x' + '@' + 'yahoo.com'))
    write(os.path.join(folder, 'b.png'), PNG, 'wb')
    clone = make_reports_clone()

    def run(f, values=pv):
        return subprocess.run([sys.executable, script, 'leaks', f, '--private-values', values,
                               '--reports-clone', clone], capture_output=True, text=True)
    res = run(folder)
    check('CLI leaks: the hand-review list prints and the exit stays 0 with no findings',
          res.returncode == 0 and '0 findings' in res.stdout and 'b.png' in res.stdout and 'yahoo' in res.stdout,
          (res.returncode, res.stdout[-400:], res.stderr[-300:]))
    write(os.path.join(folder, 'c.md'), 'Written by %s.\n' % PRIVATE_NAME)
    res = run(folder)
    out = res.stdout
    check('CLI leaks: with findings it exits 1 and prints the review list after the count',
          res.returncode == 1 and '1 findings' in out and out.index('1 findings') < out.index('For review by hand'),
          (res.returncode, out[-400:]))
    os.remove(os.path.join(folder, 'c.md'))
    # private values with no research lines: the research rules never switch off silently
    bare = os.path.join(TMP, 'pv-bare.txt')
    write(bare, PRIVATE_NAME + '\n')
    res = run(folder, bare)
    check('CLI leaks: a private values file with no research-cve or research-name lines cannot run (exit 2)',
          res.returncode == 2 and 'research-' in (res.stdout + res.stderr), (res.returncode, res.stdout[-300:]))
    pc = mod('public_checks')
    real_review = pc.hand_review
    try:
        pc.hand_review = lambda f: pc.Review([], [], False, 'a folder could not be read')
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = pc.main(['leaks', folder, '--private-values', pv, '--reports-clone', clone])
        check('CLI leaks: a hand-review list that cannot be finished exits 2, never 0',
              code == 2 and 'unknown' in buf.getvalue(), (code, buf.getvalue()[-300:]))
    finally:
        pc.hand_review = real_review


def make_reports_clone():
    """A clone whose origin is the public cve-reports repo and whose origin/main README
    lists one report (as in test_public_render.py), with git settings of its own."""
    import published
    cfg = os.path.join(TMP, 'empty-gitconfig')
    write(cfg, '')
    env = dict(os.environ, GIT_CONFIG_GLOBAL=cfg, GIT_CONFIG_NOSYSTEM='1')

    def git(cwd, *args):
        out = subprocess.run(['git', '-c', 'user.name=test', '-c', 'user.email=test@example.com',
                              '-c', 'core.autocrlf=false'] + list(args),
                             cwd=cwd, capture_output=True, text=True, env=env)
        if out.returncode:
            raise RuntimeError('git %s: %s' % (' '.join(args), out.stderr.strip()))
        return out.stdout.strip()
    clone = os.path.join(TMP, 'cve-reports')
    cve = 'CVE-2026-7003'
    report = 'reports/%s_Example-Router_assisted-report.md' % cve
    write(os.path.join(clone, report), '# %s: Example Router Flaw\n\n## Executive Summary\n\n- **Exploitation '
          'Status:** Confirmed, by the vendor\n- **Zero-Day:** No\n\n## Root Cause\n\nA test report.\n' % cve)
    write(os.path.join(clone, 'README.md'),
          '| CVE | Report | Exploitation Status | Zero-Day | Report date | Last updated |\n'
          '|:---|:---|:---|:---|:---|:---|\n| %s | [Example Router Flaw](%s) | Confirmed | No | 2026-11-20 '
          '| 2026-11-20 |\n' % (cve, report))
    git(clone, 'init', '-q', '-b', published.BRANCH)
    git(clone, 'add', '-A')
    git(clone, 'commit', '-qm', 'one report')
    git(clone, 'remote', 'add', 'origin', published.REPO_URL)
    git(clone, 'update-ref', 'refs/remotes/origin/%s' % published.BRANCH, 'HEAD')
    return clone


# --- the snapshot gate ------------------------------------------------------------------------

def snapshot_folder(name, snap, pages):
    folder = os.path.join(TMP, 'snap', name)
    for p in pages:
        write(os.path.join(folder, *p.split('/')), '<html><body>%s</body></html>\n' % p)
    if snap is not None:
        write(os.path.join(folder, 'snapshot.json'), json.dumps(snap))
    return folder


def snapshot_gate():
    pc = mod('public_checks')
    sha = 'a' * 40
    days = ['2026-11-21', '2026-11-22']
    issue = mod('issue')
    pages = sorted({p for d in days for p in ('%s.html' % d, issue.left_out_name(d), issue.week_page(d))}
                   | {'weekly.html', 'index.html', pc.WORKFLOW_PAGE})
    good = {'skills_commit': sha, 'gate_commit': sha, 'from': days[0], 'to': days[-1], 'issues': days,
            'reports_commit': 'b' * 40, 'rendered': '2026-11-30'}
    found = pc.snapshot_check(snapshot_folder('good', good, pages))
    check('snapshot gate: matching commits and every page present pass', found == [], [tuple(f) for f in found])
    for label, change in (('a different gate commit', {'gate_commit': 'c' * 40}),
                          ('uncommitted changes in the gate checkout',
                           {'gate_commit': sha + ' plus uncommitted changes'}),
                          ('no gate commit (run outside a checkout)', {'gate_commit': None})):
        found = pc.snapshot_check(snapshot_folder(label.split()[1], dict(good, **change), pages))
        check('snapshot gate: %s is a commit-mismatch finding' % label, 'commit-mismatch' in rules(found),
              [tuple(f) for f in found])
    found = pc.snapshot_check(snapshot_folder('missing', good, [p for p in pages if p != '2026-11-22-left-out.html']))
    check('snapshot gate: an issue without its Left out page is a missing-page finding',
          [(f.rule, f.path) for f in found] == [('missing-page', '2026-11-22-left-out.html')],
          [tuple(f) for f in found])
    found = pc.snapshot_check(snapshot_folder('no-flow', good, [p for p in pages if p != pc.WORKFLOW_PAGE]))
    check('snapshot gate: a snapshot without the workflow page the README links is a missing-page finding',
          [(f.rule, f.path) for f in found] == [('missing-page', pc.WORKFLOW_PAGE)], [tuple(f) for f in found])
    pr = mod('public_render')
    check('the gate and the render name the same workflow page', pc.WORKFLOW_PAGE == pr.WORKFLOW_PAGE,
          (pc.WORKFLOW_PAGE, pr.WORKFLOW_PAGE))
    for label, change, rule in (
            ('a skills commit with a trailing newline', {'skills_commit': sha + '\n', 'gate_commit': sha + '\n'},
             'commit-mismatch'),
            ('a short cve-reports commit', {'reports_commit': 'b'}, 'snapshot-field'),
            ('a from date that is not a date', {'from': 'banana'}, 'snapshot-field'),
            ('an issue outside the range', {'to': '2026-11-21'}, 'snapshot-field'),
            ('an issue listed twice', {'issues': days + [days[0]]}, 'snapshot-field'),
            ('no render date', {'rendered': ''}, 'snapshot-field')):
        found = pc.snapshot_check(snapshot_folder(label.replace(' ', '-'), dict(good, **change), pages))
        check('snapshot gate: %s is a %s finding' % (label, rule), rule in rules(found), [tuple(f) for f in found])
    for label, snap in (('no snapshot.json', None), ('a snapshot.json with no issues', dict(good, issues=[])),
                        ('an issue that is not a date', dict(good, issues=['soon']))):
        try:
            pc.snapshot_check(snapshot_folder(label.replace(' ', '-').replace('.', ''), snap, pages))
            check('snapshot gate: %s cannot pass' % label, False, 'passed')
        except pc.CheckError:
            check('snapshot gate: %s cannot pass' % label, True)
    script = os.path.join(HERE, 'public_checks.py')
    res = subprocess.run([sys.executable, script, 'snapshot', snapshot_folder('cli', dict(good, gate_commit='c' * 40),
                                                                             pages)], capture_output=True, text=True)
    check('CLI snapshot: a mismatch exits 1 and names the rule', res.returncode == 1 and 'commit-mismatch'
          in res.stdout, (res.returncode, res.stdout[-300:], res.stderr[-300:]))


# --- the public test runner and requirements (F4) ---------------------------------------------

def public_runner():
    man = json.loads(read(os.path.join(HERE, 'public_manifest.json')))
    ship = set(man['ship'])
    check('F4: run_public_tests.py and requirements.txt ship',
          {'scripts/run_public_tests.py', 'scripts/requirements.txt'} <= ship,
          sorted({'scripts/run_public_tests.py', 'scripts/requirements.txt'} - ship))
    rpt = mod('run_public_tests')
    want = sorted(p.split('/', 1)[1] for p in ship if p.startswith('scripts/test_') and p.endswith('.py'))
    check('F4: the public runner runs exactly the shipped test suites', rpt.suites() == want,
          (rpt.suites(), want))
    import contextlib
    folder = os.path.join(TMP, 'runner')
    write(os.path.join(folder, 'test_ok.py'), 'import sys\nsys.exit(0)\n')
    write(os.path.join(folder, 'test_bad.py'), 'import sys\nsys.exit(1)\n')
    for label, names, want in (('all pass', ['test_ok.py'], 0), ('one fails', ['test_ok.py', 'test_bad.py'], 1),
                               ('one is missing', ['test_ok.py', 'test_gone.py'], 1), ('nothing to run', [], 1)):
        with contextlib.redirect_stdout(io.StringIO()):
            code = rpt.main(names, here=folder)
        check('F4: the public runner exits %d when %s' % (want, label), code == want, code)
    req = read(os.path.join(HERE, 'requirements.txt'))
    check('F4: requirements.txt names tzdata and marks google-genai as optional',
          'tzdata' in req and 'google-genai' in req and 'optional' in req.lower(), req)


# --- the docs (D1 to D5, F5) and the feeds (D3, L4) -------------------------------------------

def docs():
    readme = read(os.path.join(TMD, 'README.md'))
    flat_readme = ' '.join(readme.split())
    feeds = json.loads(read(os.path.join(HERE, 'feeds.json')))
    private = [f for k, v in feeds.items() if isinstance(v, list) for f in v
               if isinstance(f, dict) and f.get('showcase') is False]
    x_feeds = [f for f in feeds.get('feeds') or [] if f.get('platform') == 'X']
    check('D3, L4: no feed in feeds.json is marked private, and the X feeds are marked showcase',
          private == [] and x_feeds != [] and all(f.get('showcase') is True for f in x_feeds),
          [f.get('name') for f in private])
    showcase_doc = (read(os.path.join(HERE, 'showcase.py')).split('"""')[1]
                    if '"""' in read(os.path.join(HERE, 'showcase.py')) else '')
    how = read(os.path.join(TMD, 'docs', 'how-it-works.md'))
    old = [where for where, text in (('README', readme), ('feeds.json _comment', feeds.get('_comment', '')),
                                     ('showcase.py docstring', showcase_doc), ('how-it-works.md', how))
           if 'the Nitter feeds:' in text or 'does not exist yet' in text
           or 'stays out of the public showcase' in text or 'stay out of the public showcase' in text]
    check('D3: the README, feeds.json, showcase.py and how-it-works.md no longer say the X posts stay out '
          'of the showcase', old == [], old)
    check('D4: the README heading is Known gaps, not Known limits',
          '## Known gaps' in readme and 'Known limits' not in readme)
    check('D5: the README points grey notes to How this was sorted', 'How this was sorted' in readme)
    run_words = [w for w in ('What the run showed', 'measured run', 'This section is written when it ends',
                             'end-of-run audit')
                 if w.lower() in flat_readme.lower()]
    check('D2: the README has no run-results section or measured-run wording (dropped 2026-12-01)',
          run_words == [], run_words)
    check('D2: the README calls the tool still being built', 'still being built' in flat_readme)
    check('F5: the README has a license section with the third-party line',
          '## License' in readme and 'CC BY 4.0' in readme)
    check('D1: the README says the pages are a snapshot, Oct 31 to Nov 28',
          'snapshot' in readme.lower() and 'Oct 31' in readme and 'Nov 28' in readme)


def main():
    try:
        attempt('key shapes', key_shapes)
        attempt('never-ship names', never_ship)
        attempt('encoded values', encoded_values)
        attempt('research rules', research_rules)
        attempt('hand review', hand_review)
        attempt('CLI hand review', cli_review)
        attempt('snapshot gate', snapshot_gate)
        attempt('public runner', public_runner)
        attempt('docs', docs)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print('\n%d failure(s)' % len(failures) if failures else '\nall passed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
