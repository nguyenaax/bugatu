# -*- coding: utf-8 -*-
"""The analyst's published CVE reports, for the public pages.

The cve-publish-report skill copies finished reports into the cve-reports repo
(github.com/nguyenaax/cve-reports) and rebuilds its README index: one table row per
report with its CVE, title, Exploitation Status, report date and file. The analyst,
2026-11-04: a report that appears on GitHub belongs on Bugatu, treated as public, and
gets its own report page in Bugatu (the same day, after the first build linked GitHub:
"if they get published to github, they should have their own report in bugatu. my
reports are supposed to support the cards"). So the pages read that index, as GitHub
has it, and each published report is rendered from its published copy into
reports/<CVE>.html beside the issue pages (reportpages.py). The teal CVE chip on a story
card, the Exploitation Status line under the chips and the Recent reports panel link
that page, with or without the private layer.

'As GitHub has it' means the README and the report files at the local clone's
origin/main, which a push updates, never the working copy, so a report copied in but not
pushed stays off the pages, and a report edited in the analysis folder after publishing
shows as published until it is published again. Reads git and files only; fetches
nothing. A clone that is missing, or a git or parse failure, costs the published reports,
never the page.
"""
import os, re, subprocess

ENV = 'DIGEST_REPORTS_REPO'
REPO_URL = 'https://github.com/nguyenaax/cve-reports'
BRANCH = 'main'
HERE = os.path.dirname(os.path.abspath(__file__))

# | CVE-2026-111497 | [Google Brotli decoder ...](reports/CVE-..._assisted-report.md) | Suspected | 2026-10-31 | 2026-10-31 |
# CVE | Report | Exploitation Status | Zero-Day | Report date | Last updated (Zero-Day since
# 2026-11-12, when the reports gave the zero-day answer a bullet of its own)
ROW = re.compile(r'^\|\s*(CVE-\d{4}-\d{4,7})\s*\|\s*\[(.+?)\]\((reports/[^)\s]+\.md)\)\s*\|\s*([^|]*?)\s*\|'
                 r'\s*([^|]*?)\s*\|\s*(\d{4}-\d{2}-\d{2})?[^|]*\|', re.M)


def is_public_clone(repo):
    """True when repo is a git clone whose origin is the public REPO_URL, in its https or
    ssh form, with or without .git. The public showcase render reads its reports only
    from such a clone."""
    if not repo:
        return False
    try:
        out = subprocess.run(['git', '-C', repo, 'remote', 'get-url', 'origin'], capture_output=True, text=True,
                             timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    url = out.stdout.strip() if out.returncode == 0 else ''
    if url.startswith('git@github.com:'):
        url = 'https://github.com/' + url[len('git@github.com:'):]
    url = url[:-len('.git')] if url.endswith('.git') else url
    return url.rstrip('/').lower() == REPO_URL.lower()


def repo_dir(env=None, analysis=None):
    """The cve-reports clone: DIGEST_REPORTS_REPO when set, else the folder beside the
    private analysis folder (where research.py looks too), else the one beside the skills
    repo. None when none is a git clone."""
    env = os.environ if env is None else env
    if env.get(ENV):
        cands = [env[ENV]]
    else:
        cands = []
        if analysis:
            cands.append(os.path.join(analysis, '..', 'cve-reports'))
        # a cve-reports clone beside the repo that holds this tree
        cands.append(os.path.join(HERE, '..', '..', '..', 'cve-reports'))
    for c in cands:
        c = os.path.normpath(c)
        if os.path.exists(os.path.join(c, '.git')):
            return c
    return None


INDEX_HREF = 'reports/index.html'


def page_href(cve):
    """Bugatu's report page for a published report, relative to the issue pages, which all
    sit in one folder (reportpages.write puts the page there, beside INDEX_HREF's list)."""
    return 'reports/%s.html' % cve


def parse_index(text):
    """{CVE: {'title', 'status', 'zero_day', 'date', 'file', 'href', 'github'}} from the README index.
    href is the report's page in Bugatu; github is its copy on GitHub."""
    out = {}
    for cve, title, path, status, zero, date in ROW.findall(text or ''):
        out[cve] = {'title': title.strip(), 'status': status.strip(), 'zero_day': zero.strip(), 'date': date or '',
                    'file': path, 'href': page_href(cve), 'local': False,
                    'github': '%s/blob/%s/%s' % (REPO_URL, BRANCH, path)}
    return out


def _show(repo, path):
    res = subprocess.run(['git', 'show', 'origin/%s:%s' % (BRANCH, path)], cwd=repo, capture_output=True, timeout=15)
    if res.returncode:
        raise OSError(res.stderr.decode('utf-8', 'replace').strip()[:200])
    return res.stdout.decode('utf-8', 'replace')


def index_problem(repo):
    """Why the published index cannot be read from repo, or '' when it can. load() reads a
    missing clone or a git failure as nothing published, which on the pages removes every
    report page; --refresh-pages, whose only job is those pages, asks this first and
    writes nothing when the answer is not ''."""
    if not repo:
        return 'no cve-reports clone found (set %s to it)' % ENV
    try:
        _show(repo, 'README.md')
    except Exception as err:
        return 'the published index in %s cannot be read, %s: %s' % (repo, type(err).__name__, err)
    return ''


def load(repo=None, log=None):
    """The published reports as GitHub has them, or {} when that cannot be read."""
    if not repo:
        return {}
    try:
        return parse_index(_show(repo, 'README.md'))
    except Exception as err:
        if log:
            log('published reports: left off, %s: %s' % (type(err).__name__, err))
        return {}


def report_text(repo, path):
    """One published report's Markdown as GitHub has it (origin/main), never the working
    copy or the analysis folder's. Raises when git cannot give it."""
    return _show(repo, path)
