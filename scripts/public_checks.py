# -*- coding: utf-8 -*-
"""The gates of the Bugatu public showcase: the leak check (with its hand-review list),
the link check and the snapshot check. Spec: the Bugatu public showcase spec, sections
3.3 (L1 to L3, L6), 3.4 (C1 to C4) and 3.7 (K1, K2), with P2 of 3.1 and R4.

The leak check runs over a folder with two sets of rules:
- page rules, for .html pages only: the private layer's marks (its LOCAL ONLY tag, the
  desk and links into it, file: links, research capture dates), and any report chip,
  report link, Recent reports row, status row, report page or report count for a CVE
  that is not in the public cve-reports README;
- file rules, for every file: home folder paths, dated backup folder names, a value
  given to one of the private folder settings, portfolio item ids, key and token
  shapes, .env files, files that never ship by their name or folder, the private values
  listed in a file kept outside the public repo (--private-values), which the check
  needs and refuses to run without, and, outside the pages, a research CVE, product or
  flaw nickname that file lists ('research-cve:' and 'research-name:' lines, both
  required) named near words about research, a capture, the desk or a report.
After the findings, the leaks command prints a hand-review list that never counts as a
finding: personal webmail addresses, and every file that is not plain text (L6). A list
it could not finish reads unknown and exits 2.

The snapshot check reads <folder>/snapshot.json: the same full commit must have rendered
the pages and run the gates, with no uncommitted changes, and every issue it lists, each
inside its range and listed once, must have its day, Left out and week pages.
The page rules' strings sit in issue.py and desk.py as code, so code files are not held
to them. Pages are also read unescaped and with their tags stripped, so a value or mark
split by an entity, a tag or a run of spaces is still found. A docs page's research
rules read what a reader sees, also with inline tags closed up, and, each on its own,
the parts that ship unseen: its style and script code and their comments, its HTML
comments, CDATA and bogus comments, and every tag holding more than its name. A name in
a tag or a comment is also read against the visible words beside it. A file that is not valid
UTF-8 or holds a NUL is a finding of its own, and is still read with every rule, so one
bad byte never blinds the check; only images, fonts and the like (and git's own
compressed objects) are held to the key and private-value rules alone.

The link check runs over a folder of pages: every relative href and src resolves to a
file in the folder, every #anchor to an id on its page, and no link or file is a day
page, Left out page or week page outside the snapshot's range, or a preview.html.

Each refuses a folder with nothing to check in it, prints one line per finding and a
count, and exits 1 when there are findings, 2 when it cannot run. Findings never print
a key, a backup folder name or a private value, so the output can go in a pull request:

    python public_checks.py leaks <folder> --private-values <file> --reports-clone <clone>
    python public_checks.py links <folder> [--from 2026-10-31 --to 2026-11-28]
    python public_checks.py snapshot <folder>

links reads the range from <folder>/snapshot.json when no range is given. No pattern
here matches its own text, so this file passes its own scan and can ship.
"""
import argparse, bisect, collections, hashlib, html, json, os, re, sys, unicodedata
from datetime import datetime, timedelta
from urllib.parse import unquote, unquote_plus

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

Finding = collections.namedtuple('Finding', 'path line rule text')


class CheckError(ValueError):
    """The check cannot run as asked, so it reports nothing rather than a clean pass."""


PAGE_EXT = ('.html', '.htm')
# every text file but code and data is prose, where the research rules also read the
# whole paragraph around a name (paragraph()); decided by exclusion, so a new kind of
# prose file (.markdown, .adoc, LICENSE) is read that way unasked (the export security
# review, 2026-12-01, LOW 4). Code and data keep the 80-character window, since a test's
# fixture paragraph names a product beside 'report' and 'frozen' in their test sense
CODE_EXT = ('.py', '.json', '.js', '.mjs', '.css', '.yml', '.yaml', '.toml', '.cfg', '.ini', '.ipynb', '.sh',
            '.ps1', '.bat', '.xml', '.csv', '.tsv', '.jsonl', '.lock')
# files read for the key and private-value rules only: binary formats, which a text rule
# would misread as noise
# the workflow diagram public_render.py copies from docs/ beside the issue pages, which the
# README links on the Pages site (public_render.WORKFLOW_PAGE; a test keeps the two equal)
WORKFLOW_PAGE = 'bugatu-workflow.html'
BINARY_EXT = ('.png', '.webp', '.jpg', '.jpeg', '.gif', '.ico', '.pdf', '.woff', '.woff2', '.ttf', '.otf',
              '.zip', '.gz')

# --- page rules (L1, C1 to C4) -------------------------------------------------------------

PAGE_RULES = [
    ('local-only', re.compile(r'LOCAL\s+ONLY')),
    ('desk-link', re.compile(r'''(?:href|src)\s*=\s*["']?\s*(?:\./)?(?:\.\./)*desk/''', re.I)),
    ('desk-text', re.compile(r'\byour\s+desk\b', re.I)),
    ('file-link', re.compile(r'''(?:href|src)\s*=\s*["']?\s*file:''', re.I)),
    ('research-capture', re.compile(r'research\s+was\s+captured|stale-banner|items?\s+since\s+the\s+capture',
                                    re.I)),
]
CVE = re.compile(r'CVE-\d{4}-\d{4,7}')
# the research rule's: any case, and between the parts a hyphen, any dash look-alike (the
# em dash and horizontal bar too) or spaces (the export security review and its recheck,
# 2026-12-01, LOW 5)
CVE_SEP = r'(?:\s*[-\u2010-\u2015\u2212]\s*|\s+)'
DASHES = re.compile(CVE_SEP)
CVE_LOOSE = re.compile(r'cve%s\d{4}%s\d{4,7}(?!\d)' % (CVE_SEP, CVE_SEP), re.I)
# a relative link only: an outlet's own page named after a CVE is not a report page
HREF_CVE = re.compile(r'''href\s*=\s*["']?(?![A-Za-z][A-Za-z0-9+.-]*:|//)[^"'\s>]*?\b(CVE-\d{4}-\d{4,7})\.html''',
                      re.I)
RID = re.compile(r'<span class="rid">\s*(CVE-\d{4}-\d{4,7})')
REP_ROW = re.compile(r'<li class="[^"]*\brep-row\b[^"]*">.*?</li>', re.S)
REP_STATUS = re.compile(r'<p class="rep-status\b[^"]*">.*?</p>', re.S)
REPORT_COUNT = re.compile(r'All published reports \((\d+)\)')
REPORT_FILE = re.compile(r'^(CVE-\d{4}-\d{4,7})\.html$')
TAG = re.compile(r'<[^>]*>')

# --- file rules (L2) -----------------------------------------------------------------------

FILE_RULES = [
    # a drive path (a letter right after a non-word character, so the s of https:// is not
    # one, and not the i of a regex's (?i: flag), a Git Bash drive folder, and Linux and
    # Mac homes; a drive path inside parentheses is still one
    ('home-path', re.compile(r'(?<![A-Za-z0-9_])(?<!\(\?)[A-Za-z]:[\\/]|/[a-z]/Users/|/home/[\w.-]+/'
                             r'|(?<![\w.-])/Users/[\w.-]+/')),
    # dated backup folder names; the general pattern the tool writes, replay-<time>, is allowed
    ('backup-name', re.compile(r'\b(?:replay|before(?:-[a-z]+)+)-\d{4}-\d{2}-\d{2}(?:-\d{6})?\b')),
    # a path given to one of the private folder settings; naming the variable is allowed
    ('env-value', re.compile(r'''\bDIGEST_(?:ANALYSIS_DIR|BACKUP_DIR|REPORTS_REPO)\b["']?\s*[=:]\s*["']?'''
                             r'''(?:[A-Za-z]:|[/\\~.])''')),
    ('portfolio-id', re.compile(r'\bI\d{4}\b')),
    # Gemini, GitHub, private key blocks, OpenAI and Anthropic, AWS, Slack tokens, Google
    # OAuth access tokens and client secrets, Slack webhook URLs, JSON web tokens
    ('key-shape', re.compile(r'AIza[0-9A-Za-z_\-]{35}|\bgh[pousr]_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{22,}'
                             r'|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-(?:ant-)?[A-Za-z0-9_\-]{20,}'
                             r'|\bAKIA[0-9A-Z]{16}\b|\bxox[abprs]-[0-9A-Za-z-]{10,}|\bya29\.[0-9A-Za-z_\-]{20,}'
                             r'|\bGOCSPX-[0-9A-Za-z_\-]{20,}'
                             r'|hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{20,}'
                             r'|hooks\.slack\.com/(?:workflows|triggers)/T[0-9A-Z]{8,}/[0-9A-Za-z/]{20,}'
                             r'|\beyJ[0-9A-Za-z_\-]{8,}\.eyJ[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{8,}')),
]
BINARY_RULES = ('key-shape',)
# files that never ship, by name or folder (spec L2, 2026-11-30): key and certificate
# files, credentials and tokens, Claude Code settings and notes, source maps, databases,
# virtual environments and caches, the run's private folders, and archives, whose
# contents no rule here can read
NEVER_SHIP = re.compile(
    r'(?:^|/)(?:venv|\.venv|env|node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.claude'
    r'|state|desk|digests|triage)/'
    r'|(?:^|/)[^/]*\.(?:pem|key|p12|pfx|p8|jks|keystore|crt|der|map|pyc|sqlite3?|db|kdbx'
    r'|zip|gz|tgz|tar|7z|rar|bz2|xz)$'
    r'|(?:^|/)(?:credentials|token|\.mcp)\.json$|(?:^|/)(?:service-account|client_secret)[^/]*\.json$'
    r'|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$|(?:^|/)\.(?:netrc|git-credentials|pypirc|npmrc)$'
    r'|(?:^|/)CLAUDE\.md$', re.I)
# personal webmail, listed for review by hand: a feed item can quote a public address
WEBMAIL = re.compile(r'(?<![\w.%+-])[A-Za-z0-9._%+-]+@((?:gmail|googlemail|yahoo|hotmail|outlook|live|aol|gmx'
                     r'|protonmail|icloud|me|zoho|fastmail|tutanota)\.com|proton\.me|pm\.me|gmx\.net|tuta\.io)\b',
                     re.I)
JSON_ESCAPE = re.compile(r'\\u([0-9a-fA-F]{4})')
# rules whose match is itself private: the finding prints a short fingerprint instead
REDACT = ('key-shape', 'backup-name')
# words that put a research CVE in the light of the analyst's research or reports.
# 'report' and its compounds count, but not 'reported', 'reporting' or 'reporter', the
# news's exploitation words, which a saved issue carries for any CVE. 'zero-day', 'assessed' and 'wording' are left out: the news uses them of any CVE
RESEARCH_WORDS = re.compile(r'research|captur|desk|--leads|report(?!ed\b|ing\b|ers?\b)|analy|sidecar'
                            r'|patch\s+availability|exploitation\s+status', re.I)
# a product or nickname appears in the news text a snapshot carries anyway ('attack
# reports on <story>', 'the <product> story'), so a name counts only beside words about
# the analyst's own work: the research file or run, a capture, the desk, a sidecar, or a
# report as a page with its own fields and gaps
# Code files are read raw, so 'research' and the word after it may sit on two lines with a
# comment mark between them: the separator takes spaces, line breaks and '#' (code review,
# 2026-12-02)
NAME_WORDS = re.compile(r"\b(?:the|its|their|this|that|no|with) research\b"
                        r"|\bresearch[\s#]+(?:file|run|update|title|grade)"
                        r"|captur|\bdesk\b|--leads|sidecar|assisted|\breport(?:'s| page| chip| tag| gap|s? (?:says|names))"
                        r"|\bReport (?:CVE|tag|chip)|patch\s+availability|exploitation\s+status"
                        # lower-case 'research on': the page's Research lane reads 'under Research on Nov 17'
                        r"|\b(?-i:research)[\s#]+(?:on|into|for|found)\b|\banaly[sz]\w* of\b"
                        r"|\bunpublished\b|\bfrozen\b|\btaken down\b"
                        # Bugatu's own outlet kind ('first research item', 'a research team',
                        # 'research-team item'): to a reader, beside a listed name, it reads as
                        # the analyst's research (export security review, 2026-12-02)
                        r"|\bresearch[\s#-]+(?:item|team)s?\b", re.I)
RESEARCH_PREFIX = 'research-cve:'
NAME_PREFIX = 'research-name:'
PRIVATE_PREFIXES = (RESEARCH_PREFIX, NAME_PREFIX)


def fingerprint(text):
    """A private match as the output shows it: its length only. No part of it and no hash,
    which would let a reader confirm a guess at a name; the path and line locate it."""
    return '(hidden, %d characters)' % len(text)


def _private_lines(path):
    if not path or not os.path.isfile(path):
        raise CheckError('the private values file %s does not exist' % (path or '(none given)'))
    try:
        # utf-8-sig: PowerShell 5.1 writes UTF-8 with a byte order mark
        with open(path, encoding='utf-8-sig') as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith('#')]
    except (UnicodeDecodeError, OSError) as err:
        raise CheckError('the private values file %s cannot be read as UTF-8 (%s); save it as UTF-8'
                         % (path, type(err).__name__))


def load_private_values(path):
    """The private values, one a line; blank lines, # comments and research-cve: lines
    are skipped. A missing or unreadable file, or one with no values, raises CheckError:
    the check never passes for want of its list."""
    values = [ln for ln in _private_lines(path) if not ln.lower().startswith(PRIVATE_PREFIXES)]
    if not values:
        raise CheckError('the private values file %s lists no values' % path)
    return values


def load_research_cves(path):
    """The CVEs the analyst has unpublished research on, from the private values file's
    'research-cve: CVE-...' lines. A file with none raises CheckError, so the research
    rule never switches itself off for want of its list."""
    out = set()
    for ln in _private_lines(path):
        if ln.lower().startswith(RESEARCH_PREFIX):
            out.update(CVE.findall(ln[len(RESEARCH_PREFIX):]))
    if not out:
        raise CheckError('the private values file %s lists no research-cve: lines' % path)
    return out


def load_research_names(path):
    """The products and flaw nicknames with unpublished research, from the private values
    file's 'research-name: <name>' lines, one name a line. A file with none raises
    CheckError."""
    out = [ln[len(NAME_PREFIX):].strip() for ln in _private_lines(path) if ln.lower().startswith(NAME_PREFIX)]
    out = [n for n in out if n]
    if not out:
        raise CheckError('the private values file %s lists no research-name: lines' % path)
    return out


def published_cves(clone):
    """The CVEs in the public cve-reports README at the clone's origin/main."""
    import published
    if not published.is_public_clone(clone):
        raise CheckError('%s is not a clone of %s' % (clone, published.REPO_URL))
    problem = published.index_problem(clone)
    if problem:
        raise CheckError(problem)
    return set(published.load(clone))


def walk(folder):
    def stop(err):
        raise CheckError('cannot read %s (%s)' % (getattr(err, 'filename', '?'), type(err).__name__))
    for root, dirs, files in os.walk(folder, onerror=stop):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            yield full, os.path.relpath(full, folder).replace(os.sep, '/')


def line_of(text, pos):
    return text.count('\n', 0, pos) + 1


def clip(text):
    text = ' '.join(text.split())
    return text if len(text) <= 120 else text[:117] + '...'


def read_text(full):
    """(text, clean): the file as UTF-8 text, or, when it holds a NUL or does not decode,
    as latin-1 with clean False."""
    try:
        with open(full, 'rb') as f:
            raw = f.read()
    except OSError as err:
        raise CheckError('cannot read %s (%s)' % (full, type(err).__name__))
    if b'\0' not in raw:
        try:
            return raw.decode('utf-8'), True
        except UnicodeDecodeError:
            pass
    return raw.decode('latin-1'), False


def flat(text, gap=' '):
    """Text as a reader sees it: tags dropped (as gap), entities unescaped, invisible
    format characters (soft hyphen, zero-width space) dropped, Unicode folded (NFKC) and
    every run of white space, the no-break space included, made one space."""
    plain = html.unescape(TAG.sub(gap, text))
    plain = ''.join(ch for ch in plain if unicodedata.category(ch) != 'Cf')
    return ' '.join(unicodedata.normalize('NFKC', plain).split())


def page_findings(rel, text, published):
    out = []
    unesc = html.unescape(text)
    # the raw page, then unescaped (same lines), then as a reader sees it (one line: 0)
    forms = [(text, True), (unesc, True), (flat(text), False)]
    for rule, pat in PAGE_RULES:
        for form, lined in forms:
            m = pat.search(form)
            if m:
                out.append(Finding(rel, line_of(form, m.start()) if lined else 0, rule, clip(m.group(0))))
                break

    def unpublished(cve, pos, src, what):
        if cve not in published:
            out.append(Finding(rel, line_of(src, pos), 'unpublished-report', what))
    seen = set()
    for src in (text, unesc):
        for m in HREF_CVE.finditer(src):
            if (m.group(1), 'link') not in seen:
                seen.add((m.group(1), 'link'))
                unpublished(m.group(1), m.start(), src, 'a link to a report page that is not public')
        for m in RID.finditer(src):
            if (m.group(1), 'chip') not in seen:
                seen.add((m.group(1), 'chip'))
                unpublished(m.group(1), m.start(), src, 'a report chip for a report that is not public')
    for pat, what in ((REP_ROW, 'a Recent reports row for a report that is not public'),
                      (REP_STATUS, 'a status row for a report that is not public')):
        for m in pat.finditer(text):
            for c in CVE.finditer(html.unescape(m.group(0))):
                unpublished(c.group(0), m.start(), text, what)
    for m in REPORT_COUNT.finditer(text):
        if int(m.group(1)) != len(published):
            out.append(Finding(rel, line_of(text, m.start()), 'unpublished-report',
                               '%s, but the public index lists %d' % (m.group(0), len(published))))
    return out


def value_pattern(v):
    """A private value matched case-insensitively, with any run of white space between its
    words, after the same NFKC folding as the text."""
    words = unicodedata.normalize('NFKC', v).split()
    return re.compile(r'\s+'.join(re.escape(w) for w in words), re.I)


# a blank line (\r too: Windows line endings put '\r\n\r\n' between paragraphs); a line
# holding only comment or list marks counts as blank
BLANK_LINE = re.compile(r'\n[ \t\r#>*-]*\n')
# the start of a Markdown list item, which has no blank line before it: used only inside a
# paragraph too long to read whole (code review, 2026-12-01: a long bullet list read as
# one paragraph), never as a break of its own, so a bullet and its child bullet, or a
# sentence wrapped at a line starting '- ', stay one paragraph (the recheck, NEW-1)
LIST_ITEM = re.compile(r'\n(?=[ \t]*(?:[-*+]|\d+\.)[ \t])')
PARAGRAPH_MAX = 1200
NEAR_CHARS = 600   # characters either side of the match read when even its list item is longer


def paragraph_breaks(text):
    """(blank-line breaks, list-item starts) of text, each [(start, end)] in order, for
    paragraph()."""
    return ([(m.start(), m.end()) for m in BLANK_LINE.finditer(text)],
            [(m.start(), m.end()) for m in LIST_ITEM.finditer(text)])


def _span(breaks, at, lo, hi):
    """The stretch between the break before at and the break after it, within lo..hi."""
    # breaks are in order and never overlap; i is the first break starting after at (at, a
    # name or id, never sits inside a break's whitespace)
    i = bisect.bisect_right(breaks, (at, float('inf')))
    start = max(lo, breaks[i - 1][1]) if i else lo
    end = min(hi, breaks[i][0]) if i < len(breaks) else hi
    return start, end


def paragraph(text, at, breaks=None):
    """The paragraph of text that holds position at: from the blank line before it to the
    one after. When that runs past PARAGRAPH_MAX characters, the list item holding at
    within it; when that too runs past, the NEAR_CHARS characters either side of at within
    it, so the read stays bounded (a page or a one-line file is never read whole) and a
    long paragraph is still read past 80 characters. The research rules read it as well
    as 80 characters either side of a name, since a sentence wrapped over lines can put
    the research wording further away (the export security review, 2026-12-01, HIGH 1: 88
    characters, past a line break). breaks: paragraph_breaks(text), computed once per
    text by a caller with many matches."""
    blanks, items = paragraph_breaks(text) if breaks is None else breaks
    start, end = _span(blanks, at, 0, len(text))
    if end - start > PARAGRAPH_MAX:
        start, end = _span(items, at, start, end)
    if end - start > PARAGRAPH_MAX:
        start, end = max(start, at - NEAR_CHARS), min(end, at + NEAR_CHARS)
    return text[start:end]


BLOCK_TAG = re.compile(r'(?i)</?(?:p|li|ul|ol|div|br|h[1-6]|tr|td|th|table|section|article|pre|blockquote|'
                       r'header|footer|nav|figure|figcaption|details|summary)\b[^>]*>')


def snapshot_page(folder, rel):
    """True for a rendered snapshot page: under a site/ or fixtures/ folder (any case), or
    under a folder, the scanned folder included, that holds snapshot.json."""
    path = rel.replace(os.sep, '/').split('/')
    parts = path[:-1]
    lower = {s.lower() for s in parts}
    if path[-1].lower() == WORKFLOW_PAGE:
        # the docs page the render copies beside the issues: prose wherever it sits, so the
        # site/ copy gets the research rules its docs/ twin gets (security review, 2026-12-02)
        return False
    if 'docs' in lower:
        # a docs page is never a snapshot page, whatever snapshot.json sits above it (the
        # code recheck, 2026-12-01: one at the scanned root exempted docs/ too)
        return False
    if lower & {'site', 'fixtures'}:
        return True
    return any(os.path.isfile(os.path.join(folder, *parts[:n], 'snapshot.json')) for n in range(len(parts) + 1))


# a browser also ends a script at '</script x>' or '</script/>' (security review, 2026-12-02)
SCRIPT_STYLE = re.compile(r'(?is)<(script|style)\b[^>]*>(.*?)</\1\b[^>]*>')
# a browser ends an HTML comment only at '-->', or at the end of the page when none follows
HTML_COMMENT = re.compile(r'(?s)<!--(.*?)(?:-->|\Z)')
# CDATA, which renders as text inside an svg, and the bogus comments '<!...>' and '<?...>'
CDATA = re.compile(r'(?s)<!\[CDATA\[(.*?)(?:\]\]>|\Z)')
BOGUS = re.compile(r'<(?:!|\?)[^>]*>')
# a comment in style or script code: a block comment, or a script line comment, read
# loosely (an address's '//' starts one too, which reads more as prose, where a false
# match would block the gate: none on the workflow page, which has no script)
CODE_COMMENT = re.compile(r'(?s)/\*(.*?)(?:\*/|\Z)')
LINE_COMMENT = re.compile(r'//([^\n]*)')
# a start or end tag, a quoted value read whole so a '>' inside it does not end the tag
# (code review, 2026-12-02, F2); a lone quote, as a browser reads an unclosed one, still
# ends at the next '>'. Possessive, so an unclosed tag is read in one pass: not
# '<[A-Za-z][^>]*=[^>]*>', whose two runs backtracked over every '=' (17 s on 12,000
# characters). page_hidden() keeps the tags that hold more than their name
ANY_TAG = re.compile(r'''</?[A-Za-z](?:[^>"']++|"[^"]*+"|'[^']*+'|["'])*+>''')
BARE_TAG = re.compile(r'</?[A-Za-z][\w:-]*\s*/?>')


def _blank(text, pat):
    """text with each match of pat turned to spaces, line breaks kept, so offsets and
    line numbers still point into the page."""
    return pat.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), text)


def flat_blocks(text, gap=' '):
    """A docs page as a reader sees it (flat()), one paragraph per block element, blank
    lines between, so paragraph() reads its paragraphs instead of one page-long line.
    Script and style code and HTML comments are left out here (page_hidden() reads them);
    an HTML comment holding a '>' would otherwise leave its tail as text. gap is what an
    inline tag leaves: '' closes up a name split by one (Acme<wbr>2Shell), as the value
    rule reads a page too."""
    text = HTML_COMMENT.sub(' ', SCRIPT_STYLE.sub(' ', text))
    parts = (flat(p, gap) for p in BLOCK_TAG.sub('\n\n', text).split('\n\n'))
    return '\n\n'.join(p for p in parts if p)


def page_visible(text):
    """text with everything page_hidden() reads blanked out, offsets and line breaks kept:
    what a reader sees, in place, to read the visible words around a hidden part."""
    for pat in (SCRIPT_STYLE, HTML_COMMENT, CDATA, BOGUS):
        text = _blank(text, pat)
    return text


def page_hidden(text):
    """[(offset, text, prose, beside)]: the parts of a docs page that ship but that
    flat_blocks() leaves out of the reader's view, each read on its own so a window never
    runs from one into the next (2026-12-02: the workflow page light theme session found
    a research name in a style comment would go unread). Comments, in style and script
    code and in the HTML, and CDATA are prose (paragraph() reads them whole); the code
    itself (a CSS content string renders), each tag holding more than its name (a title
    shows on hover, a start tag of a script or style block included) and each bogus
    comment are code, read in the 80-character window. beside: a part a reader meets in
    the page's flow (a tag, an HTML comment, CDATA, a bogus comment), whose name is also
    read against the visible words either side of it (security review, 2026-12-02, M1:
    an image's alt text beside a caption). offset is where the part starts in the page."""
    out = []
    for m in SCRIPT_STYLE.finditer(text):
        code, at = m.group(2), m.start(2)
        out.append((m.start(), text[m.start():at], False, True))
        out.append((at, code, False, False))
        out += [(at + c.start(1), c.group(1), True, False) for c in CODE_COMMENT.finditer(code)]
        if m.group(1).lower() == 'script':
            out += [(at + c.start(1), c.group(1), True, False)
                    for c in LINE_COMMENT.finditer(_blank(code, CODE_COMMENT))]
    rest = _blank(text, SCRIPT_STYLE)
    out += [(m.start(1), m.group(1), True, True) for m in HTML_COMMENT.finditer(rest)]
    rest = _blank(rest, HTML_COMMENT)
    out += [(m.start(1), m.group(1), True, True) for m in CDATA.finditer(rest)]
    rest = _blank(rest, CDATA)
    out += [(m.start(), m.group(0), False, True) for m in BOGUS.finditer(rest)]
    rest = _blank(rest, BOGUS)
    out += [(m.start(), m.group(0), False, True) for m in ANY_TAG.finditer(rest) if not BARE_TAG.fullmatch(m.group(0))]
    return sorted(out)


def json_decoded(text):
    """text with JSON's escapes undone: a backslash-u code point, and a slash escaped with a
    backslash, as some serializers write it."""
    return JSON_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text).replace('\\/', '/')


def name_pattern(name):
    """A research product or nickname as a whole word or phrase, case-insensitively, with
    any run of white space between its words."""
    words = unicodedata.normalize('NFKC', name).split()
    return re.compile(r'(?<![\w.])' + r'\s+'.join(re.escape(w) for w in words) + r'(?!\w)', re.I)


def leak_check(folder, private_values, published, research_cves=(), research_names=()):
    """[Finding] for every leak in folder. private_values: the values no shipped file may
    hold (from load_private_values); published: the CVEs with a public report;
    research_cves and research_names: CVEs, products and flaw nicknames with unpublished
    research (load_research_cves, load_research_names), each a finding outside the pages
    when named near research or report wording. Raises CheckError on an empty folder, a
    folder it cannot read, or no private values."""
    if not private_values:
        raise CheckError('no private values given; the leak check does not run without them')
    if not os.path.isdir(folder):
        raise CheckError('%s is not a folder' % folder)
    published = set(published or ())
    research = set(research_cves or ()) - published
    names = [name_pattern(n) for n in research_names or ()]
    values = [value_pattern(v) for v in private_values]
    out, scanned = [], 0
    for full, rel in walk(folder):
        scanned += 1
        name = rel.rsplit('/', 1)[-1]
        shown = rel
        if any(p.search(rel) for p in values):
            # the file name itself is private: name it by its place in the walk only
            shown = 'file %d of the walk %s' % (scanned, fingerprint(rel))
            out.append(Finding(shown, 0, 'private-value', 'in the file name'))
        if name == '.env' or name.startswith('.env.') or name.endswith('.env'):
            out.append(Finding(shown, 0, 'env-file', 'a .env file'))
        if NEVER_SHIP.search(rel) and '/.git/' not in '/' + rel:
            out.append(Finding(shown, 0, 'never-ship', 'a file of a kind that never ships'))
        m = REPORT_FILE.match(name)
        if m and m.group(1) not in published:
            # the file name is the unpublished CVE id, so the file goes by its place in the walk
            shown = 'file %d of the walk %s' % (scanned, fingerprint(rel))
            out.append(Finding(shown, 0, 'unpublished-report', 'a report page that is not public'))
        for rule, pat in FILE_RULES:
            hit = pat.search(rel)
            if hit:
                out.append(Finding(shown, 0, rule, 'in the file name' + (
                    ': ' + fingerprint(hit.group(0)) if rule in REDACT else '')))
        text, clean = read_text(full)
        in_git = '/.git/' in '/' + rel
        binary = name.lower().endswith(BINARY_EXT) or in_git
        is_page = name.lower().endswith(PAGE_EXT)
        prose = not binary and not is_page and not name.lower().endswith(CODE_EXT)
        if not clean and not binary:
            # one bad byte must not switch the rules off: say so, and read it anyway
            out.append(Finding(shown, 0, 'undecodable', 'not valid UTF-8 or holds a NUL; read as latin-1'))
        for rule, pat in FILE_RULES:
            if (clean or not binary) or rule in BINARY_RULES:
                for hit in pat.finditer(text):
                    out.append(Finding(shown, line_of(text, hit.start()), rule,
                                       fingerprint(hit.group(0)) if rule in REDACT else clip(hit.group(0))))
        forms = [text]
        if not binary:
            folded = ' '.join(unicodedata.normalize('NFKC', text).split())
            # a page also as a reader sees it, with a tag inside a word (Ze<b>bulon</b>) closed up
            forms += [f for f in ((flat(text), flat(text, '')) if is_page else ()) + (folded,) if f != text]
            # a value written URL-encoded (%20 or + for a space) or with JSON escapes (a
            # backslash-u code point, or a slash escaped with a backslash)
            forms += [f for f in (unquote_plus(text), json_decoded(text)) if f != text]
        for pat in values:
            for form in forms:
                hit = pat.search(form)
                if hit:
                    # the value itself is never printed, so the check's output can go in a pull request
                    out.append(Finding(shown, line_of(form, hit.start()) if form is text else 0, 'private-value',
                                       'a listed private value'))
                    break
        # any other page (docs/bugatu-workflow.html, a page at the root) is prose too, read
        # as a reader sees it, a paragraph per block; only the rendered snapshot pages (in a
        # site/ folder, under a folder holding snapshot.json, as a render's output folder
        # does, or as test fixtures) are held to the page rules instead, since news text
        # there names any CVE beside 'report' (the export security review and its recheck,
        # 2026-12-01, LOW 4)
        docs_page = is_page and not snapshot_page(folder, rel)
        if (research or names) and (docs_page or not is_page) and not binary:
            # (text, read as prose, where it starts in the file or None for the reader's
            # view, which has no line numbers, read beside the visible words around it): a
            # docs page's reader view, then each part of it that ships unseen
            # (page_hidden); any other file whole
            parts = ([(flat_blocks(text), True, None, False)] + [(t, p, at, b) for at, t, p, b in page_hidden(text)]
                     if docs_page else [(text, prose, 0, False)])
            visible = page_visible(text) if docs_page else None
            seen_at, alt_seen = set(), set()
            for base, as_prose, at, beside in parts:

                def research_hits(form, placed=False):
                    """placed: form is base itself, so a hit's place in the page is known
                    and a part read beside its visible words can be."""
                    hits = [(m, 'research-cve', 'a listed research CVE', RESEARCH_WORDS)
                            for m in CVE_LOOSE.finditer(form) if DASHES.sub('-', m.group(0)).upper() in research]
                    hits += [(m, 'research-name', 'a listed research product or name', NAME_WORDS) for p in names
                             for m in p.finditer(form)]
                    breaks = paragraph_breaks(form) if as_prose and hits else None

                    def around(m, words):
                        # the 80 visible characters either side of a part's hit, as a reader
                        # sees them beside it (an image's alt text and its caption)
                        start, end = at + m.start(), at + m.end()
                        left = flat(visible[max(0, start - 600):start])[-80:]
                        right = flat(visible[end:end + 600])[:80]
                        return words.search('%s %s %s' % (left, m.group(0), right))

                    def near(m, words):
                        return bool(words.search(form[max(0, m.start() - 80):m.end() + 80]) or (
                            as_prose and words.search(' '.join(paragraph(form, m.start(), breaks).split()))) or (
                            placed and beside and around(m, words)))
                    return [(m, rule, what) for m, rule, what, words in hits if near(m, words)]
                raw = research_hits(base, placed=True)
                for m, rule, what in raw:
                    if docs_page and at is not None:
                        # a hit in a comment is in its style or script block too: one finding
                        if (rule, at + m.start()) in seen_at:
                            continue
                        seen_at.add((rule, at + m.start()))
                    # neither the id nor the name is printed: the lists are private
                    out.append(Finding(shown, 0 if at is None else line_of(text, at + m.start()), rule,
                                       '%s named near research wording' % what))
                # other spellings of the same text, as the value rule reads them (LOW 5): JSON
                # escapes undone; HTML entities undone (a no-break space), NFKC-folded, with
                # format characters (a soft hyphen, any Cf) and the combining grapheme joiner
                # removed; line breaks kept for paragraph()
                plain = ''.join(ch for ch in unicodedata.normalize('NFKC', html.unescape(base))
                                if unicodedata.category(ch) != 'Cf' and ch != '\u034f')
                forms = [(json_decoded(base), 'with JSON escapes'), (plain, 'with entities or look-alike characters')]
                if docs_page and at is None:
                    # a name split by an inline tag, closed up (security review, 2026-12-02, L1)
                    forms.append((flat_blocks(text, ''), 'with a tag inside a word'))
                for form, how in forms:
                    if form == base:
                        continue
                    alt = research_hits(form)
                    for rule in sorted({r for _, r, _ in alt}):
                        if (sum(1 for _, r, _ in alt if r == rule) > sum(1 for _, r, _ in raw if r == rule)
                                and (rule, how) not in alt_seen):
                            alt_seen.add((rule, how))
                            out.append(Finding(shown, 0, rule, 'a listed research CVE or name, written %s, near '
                                                               'research wording' % how))
        if is_page:
            out.extend(page_findings(shown, text, published))
    if not scanned:
        raise CheckError('%s holds no files; nothing was checked' % folder)
    return out


# --- the link check (K1, K2, P2) -------------------------------------------------------------

DAY_PAGE = re.compile(r'^(\d{4}-\d{2}-\d{2})(?:-left-out)?\.html$')
WEEK_PAGE = re.compile(r'^week-(\d{4}-\d{2}-\d{2})\.html$')
LINK = re.compile(r'''\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))''', re.I)
ANCHOR = re.compile(r'''\b(?:id|name)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))''', re.I)
SCHEME = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:')
DRIVE = re.compile(r'^[A-Za-z]:(?:[\\/]|$)')


def day(text):
    try:
        return datetime.strptime(text, '%Y-%m-%d')
    except (TypeError, ValueError):
        raise CheckError('%s is not a date (YYYY-MM-DD)' % (text,))


def out_of_range(name, first, last):
    """Why a page of this file name falls outside the snapshot, or ''."""
    if name == 'preview.html':
        return 'preview.html never ships'
    m = DAY_PAGE.match(name)
    if m:
        d = day(m.group(1))
        return '' if first <= d <= last else 'a page for %s, outside the snapshot' % m.group(1)
    m = WEEK_PAGE.match(name)
    if m:
        start = day(m.group(1))
        if start <= last and start + timedelta(days=6) >= first:
            return ''
        return 'the week of %s holds no day of the snapshot' % m.group(1)
    return ''


def link_check(folder, first, last):
    """[Finding] for every dead relative link or anchor in folder's pages, and every link
    to, or file of, a page outside first to last (dates as YYYY-MM-DD). Raises CheckError
    on a folder with no pages."""
    first, last = day(first), day(last)
    if first > last:
        raise CheckError('the range ends before it starts')
    if not os.path.isdir(folder):
        raise CheckError('%s is not a folder' % folder)
    root = os.path.realpath(folder)
    anchors = {}

    def ids(path):
        if path not in anchors:
            text, _ = read_text(path)
            anchors[path] = {html.unescape(a or b or c) for a, b, c in ANCHOR.findall(text)}
        return anchors[path]
    out, pages = [], 0
    for full, rel in walk(folder):
        name = rel.rsplit('/', 1)[-1]
        why = out_of_range(name, first, last)
        if why:
            out.append(Finding(rel, 0, 'out-of-range', why))
        if not name.lower().endswith(PAGE_EXT):
            continue
        pages += 1
        text, _ = read_text(full)
        for m in LINK.finditer(text):
            raw = html.unescape(next(g for g in m.groups() if g is not None)).strip()
            if raw.startswith('\\\\') or DRIVE.match(raw):
                # a network share or a drive path never resolves on a published page; the
                # path is not printed, since it can name a home folder
                out.append(Finding(rel, line_of(text, m.start()), 'dead-link',
                                   'a drive path or network share %s' % fingerprint(raw)))
                continue
            if not raw or raw.startswith('//') or SCHEME.match(raw):
                continue
            path, _, frag = raw.partition('#')
            path = unquote(path.split('?', 1)[0])
            line = line_of(text, m.start())
            if path:
                target = os.path.realpath(os.path.join(os.path.dirname(full), path))
                # a link outside the range is a finding whether or not its page shipped
                why = out_of_range(os.path.basename(target), first, last)
                try:
                    inside = os.path.commonpath([root, target]) == root
                except ValueError:  # another drive or a network share
                    inside = False
                if why:
                    out.append(Finding(rel, line, 'out-of-range', '%s: %s' % (
                        raw if inside else 'a link outside the folder %s' % fingerprint(raw), why)))
                if not inside:
                    # where it leads can be a private folder, so it is not printed
                    out.append(Finding(rel, line, 'dead-link', 'a link outside the folder %s' % fingerprint(raw)))
                    continue
                if not os.path.isfile(target):
                    out.append(Finding(rel, line, 'dead-link', raw))
                    continue
            else:
                target = full
            frag = unquote(frag)
            if frag and target.lower().endswith(PAGE_EXT) and frag not in ids(target):
                out.append(Finding(rel, line, 'dead-anchor', raw))
    if not pages:
        raise CheckError('%s holds no pages; nothing was checked' % folder)
    return out


# --- the hand-review list: webmail and L6 ------------------------------------------------------

Review = collections.namedtuple('Review', 'webmail not_text complete problem')


def hand_review(folder):
    """What a person must look at before publishing, never counted as findings: personal
    webmail addresses in readable files (a feed item can quote a public one; the user's own
    address is a private value, so it fails the leak check anyway), and every file that is
    not plain text, decided by its content (L6), since no text rule can read inside it.
    git's own storage under .git/ is not a shipped file and is skipped. A walk that cannot
    finish returns complete False with the reason, so the count reads unknown, never zero."""
    webmail, not_text = [], []
    try:
        if not os.path.isdir(folder):
            raise CheckError('%s is not a folder' % folder)
        for full, rel in walk(folder):
            if '/.git/' in '/' + rel:
                continue
            text, clean = read_text(full)
            if not clean:
                not_text.append(rel)
                continue
            found = 0
            for m in WEBMAIL.finditer(text):
                found += 1
                webmail.append(Finding(rel, line_of(text, m.start()), 'webmail',
                                       'a %s address %s' % (m.group(1).lower(), fingerprint(m.group(0)))))
            # an address written as an entity (&#64;) or URL-encoded (%40) is listed once more
            # per file, by its decoded form, without a line
            decoded = html.unescape(unquote(text))
            extra = len(WEBMAIL.findall(decoded)) - found
            if extra > 0:
                webmail.append(Finding(rel, 0, 'webmail', '%d address(es) written encoded' % extra))
    except (CheckError, OSError, ValueError) as err:
        return Review(webmail, not_text, False, str(err))
    return Review(webmail, not_text, True, '')


def report_review(rev, out=print):
    out('For review by hand (not counted as findings):')
    if not rev.complete:
        out('webmail: unknown, the list could not be finished (%s)' % rev.problem)
        out('L6, files that are not plain text: unknown, the list could not be finished (%s)' % rev.problem)
        return
    out('webmail: %d address(es) to check are public' % len(rev.webmail))
    for f in rev.webmail:
        out('  %s:%s  %s' % (f.path, f.line, f.text))
    out('L6, files that are not plain text: %d to open by eye' % len(rev.not_text))
    for p in rev.not_text:
        out('  %s' % p)


# --- the snapshot gate -----------------------------------------------------------------------------

def snapshot_check(folder):
    """[Finding] for a snapshot folder whose snapshot.json does not tie it to one commit:
    the gates (filter, page list, leftover check) must have run from the same commit that
    rendered the pages, with nothing uncommitted (code review of PR 2, finding 5), and every
    issue it lists must have its day, Left out and week pages. Raises CheckError when
    snapshot.json is missing, unreadable or lists no issues."""
    import issue
    path = os.path.join(folder, 'snapshot.json')
    try:
        with open(path, encoding='utf-8') as f:
            snap = json.load(f)
    except (OSError, ValueError) as err:
        raise CheckError('%s has no readable snapshot.json (%s)' % (folder, type(err).__name__))
    if not isinstance(snap, dict) or not isinstance(snap.get('issues'), list) or not snap['issues']:
        raise CheckError('snapshot.json lists no issues; nothing ties the pages to a render')
    out = []
    skills, gate = snap.get('skills_commit'), snap.get('gate_commit')
    def full_sha(v):
        return isinstance(v, str) and re.fullmatch(r'[0-9a-f]{40}', v) is not None
    if not full_sha(skills):
        out.append(Finding('snapshot.json', 0, 'commit-mismatch', 'no full skills commit is recorded'))
    elif gate != skills:
        out.append(Finding('snapshot.json', 0, 'commit-mismatch', 'the gates ran from %s, the pages from %s; '
                           'render again from a clean checkout of the rendering commit'
                           % (clip(gate) if isinstance(gate, str) else 'no checkout', skills[:12])))
    if not full_sha(snap.get('reports_commit')):
        out.append(Finding('snapshot.json', 0, 'snapshot-field', 'no full cve-reports commit is recorded'))
    if not snap.get('rendered'):
        out.append(Finding('snapshot.json', 0, 'snapshot-field', 'no render date is recorded'))
    first = last = None
    for key in ('from', 'to'):
        try:
            if key == 'from':
                first = day(snap.get(key))
            else:
                last = day(snap.get(key))
        except CheckError:
            out.append(Finding('snapshot.json', 0, 'snapshot-field', 'no %s date is recorded' % key))
    whens = [day(d) for d in snap['issues']]   # a malformed date raises CheckError
    if len(set(whens)) != len(whens):
        out.append(Finding('snapshot.json', 0, 'snapshot-field', 'an issue is listed twice'))
    for d, when in zip(snap['issues'], whens):
        if first and last and not first <= when <= last:
            out.append(Finding('snapshot.json', 0, 'snapshot-field', 'the issue of %s is outside the range' % d))
        for page in ('%s.html' % d, issue.left_out_name(d), issue.week_page(d)):
            if not os.path.isfile(os.path.join(folder, page)):
                out.append(Finding(page, 0, 'missing-page', 'the snapshot lists %s, but this page is missing' % d))
    if not os.path.isfile(os.path.join(folder, WORKFLOW_PAGE)):
        # the README links it on the Pages site, and the link check skips absolute links
        out.append(Finding(WORKFLOW_PAGE, 0, 'missing-page', 'the workflow diagram the README links is missing'))
    return out


# --- command line ------------------------------------------------------------------------------

def report(findings, out=print):
    for f in findings:
        out('%s:%s  %s  %s' % (f.path, f.line, f.rule, f.text))
    out('%d findings' % len(findings))
    return 1 if findings else 0


def snapshot_range(folder):
    try:
        with open(os.path.join(folder, 'snapshot.json'), encoding='utf-8') as f:
            snap = json.load(f)
        return snap['from'], snap['to']
    except (OSError, ValueError, KeyError, TypeError):
        raise CheckError('give --from and --to, or check a folder with a snapshot.json')


def main(argv=None):
    ap = argparse.ArgumentParser(description='The Bugatu public showcase gates: leaks and links.')
    sub = ap.add_subparsers(dest='gate', required=True)
    lk = sub.add_parser('leaks', help='the leak check over a folder')
    lk.add_argument('folder')
    lk.add_argument('--private-values', required=True, help='the private values file, kept outside the repo')
    lk.add_argument('--reports-clone', required=True, help='a clone of the public cve-reports repo')
    ln = sub.add_parser('links', help='the link check over a folder of pages')
    ln.add_argument('folder')
    ln.add_argument('--from', dest='first', help="first day (default: the folder's snapshot.json)")
    ln.add_argument('--to', dest='last', help="last day (default: the folder's snapshot.json)")
    sn = sub.add_parser('snapshot', help="the snapshot gate: one commit rendered the pages and ran the gates")
    sn.add_argument('folder')
    args = ap.parse_args(argv)
    try:
        if args.gate == 'leaks':
            findings = leak_check(args.folder, load_private_values(args.private_values),
                                  published_cves(args.reports_clone), load_research_cves(args.private_values),
                                  load_research_names(args.private_values))
            code = report(findings)
            rev = hand_review(args.folder)
            report_review(rev)
            # a hand-review list that could not be finished is never a pass
            return code if rev.complete else 2
        elif args.gate == 'snapshot':
            findings = snapshot_check(args.folder)
        else:
            if bool(args.first) != bool(args.last):
                raise CheckError('give both --from and --to, or neither to use the snapshot.json range')
            first, last = (args.first, args.last) if args.first else snapshot_range(args.folder)
            findings = link_check(args.folder, first, last)
    except CheckError as err:
        print('cannot run: %s' % err, file=sys.stderr)
        return 2
    except Exception as err:  # noqa: BLE001  (an unexpected failure is never a findings exit)
        print('cannot run: %s: %s' % (type(err).__name__, err), file=sys.stderr)
        return 2
    return report(findings)


if __name__ == '__main__':
    sys.exit(main())
