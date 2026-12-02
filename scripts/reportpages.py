# -*- coding: utf-8 -*-
"""Bugatu's own page for each report published to the cve-reports repo.

The analyst, 2026-11-04: "if they get published to github, they should have their own
report in bugatu. my reports are supposed to support the cards that show up in the
daily/weekly digests." So each report in the cve-reports README index, as origin/main has
it (published.py), is rendered from its published copy into reports/<CVE>.html beside the
issue pages, with reports/index.html listing them all. The teal CVE chip on a story card,
the Exploitation Status line under the chips and the Recent reports panel link these
pages, and each page links back to the newest card of every Bugatu story that carries
its CVE. Since 2026-11-05 the report's CVSS row sits at the top, under the title below
the report date (desk.facts: a thin line since 2026-11-10, one row per score with its
vector beside it since 2026-11-12), instead of in its Key Facts (desk.render_md), and the
label says so. The Exploitation Status joins that
line only for a report written before 2026-11-10; newer ones carry it as their Executive
Summary's first bullet.

These pages are public: they carry nothing of the private layer (no desk link, no
research capture date, no items-since aside) and no link to the GitHub repo, which is
private, so they come out the same with the layer on or off. The desk keeps its own
LOCAL ONLY report pages, rendered from the analysis folder's working copies. Reads git
and files only; fetches nothing. A report whose published copy cannot be read or
rendered loses its page and its links, never the issue pages.
"""
import hashlib, io, os

import desk
import issue
import published
import research

e = issue.e
DIR = 'reports'
INDEX = 'index.html'
# Until 2026-12-02 both labels said the reports were "for working use and not reviewed".
# That day the analyst said they had read all 7 published reports as published, matching
# the cve-reports README ("I read the reports"). The claim belongs to the text that was
# read, so REVIEWED holds the sha256 of each report's published Markdown as read that day
# (cve-reports origin/main 83bfe98), and a page says reviewed only while its copy still
# has that fingerprint. A report published later, or republished after a rewrite, falls
# back to UNREVIEWED_LABEL until the analyst reads it and its new fingerprint is added
# here; the index says reviewed only while every listed report does. The desk's LOCAL
# ONLY pages (desk.py) keep "not reviewed", since they also show the frozen reports and
# the research.
LABEL = 'Analyst report, AI-drafted from the analyst\'s research and reviewed by the analyst.'
UNREVIEWED_LABEL = 'Analyst report, AI-drafted from the analyst\'s research for working use and not reviewed.'
INDEX_LABEL = ('Analyst reports, AI-drafted from the analyst\'s research and reviewed by the analyst. Each is '
               'shown as published.')
UNREVIEWED_INDEX_LABEL = ('Analyst reports, AI-drafted from the analyst\'s research for working use and not reviewed. '
                          'Each is shown as published.')
REVIEWED = {
    'CVE-2026-111497': '8f64b197837347d0c8a69c5467a202b6816f84b164291f2d2b95ebd5197c9be3',  # Google Brotli
    'CVE-2026-114938': '55719f6f5d322fb2ed5201c28efe6501c8e2d19cc2f029abb4e84a68f02b118d',  # Oracle Java SE
    'CVE-2026-116606': '0e271cb48db25065a23cac36d4f1f6fc8770e9bf36d42c15e8f3eea955bbd09e',  # Barracuda ESG
    'CVE-2026-123158': 'cef68a2a05edec2d5dff05b1b2ec0e757c016727dab05411b319941636e73322',  # OpenBSD OpenSSH
    'CVE-2026-83844': '9ae5b0ca808155115c80f8c93dd04ad112e317e25105946c19663777a8952ed1',  # Microsoft Paint
    'CVE-2026-88779': 'c28efe73fe257c5d3a83a18aa04d55d3edeac8ece0e00a8ff5aff2ccd6ebf2f6',  # Citrix NetScaler
    'CVE-2026-90436': 'bdb2ea7a58955ded900591ac9610267bb45063283bf286bcc614d5ad8fe415d7',  # Apache Axis
}


def reviewed(cve, md):
    """True when this report's published Markdown is the copy the analyst read."""
    return REVIEWED.get(cve) == hashlib.sha256((md or '').encode('utf-8')).hexdigest()


def story_cards(cve, issues):
    """[(story id, title, date)] for each Bugatu story whose card or row carries the CVE,
    at the newest issue that shows it, newest first. The id is the card's or row's anchor
    on that issue's page. Saved issues only, so this needs no private layer."""
    found = {}
    for day in sorted(issues, reverse=True):
        for ln in (issues[day] or {}).get('lanes', []):
            for c in ln.get('cards', []):
                if cve in (c.get('ids') or []) and c.get('id'):
                    found.setdefault(c['id'], (c['id'], c.get('title') or cve, day))
            for r in ln.get('compact', []):
                if cve in (r.get('ids') or []) and r.get('story'):
                    found.setdefault(r['story'], (r['story'], r.get('name') or r.get('title') or cve, day))
    return sorted(found.values(), key=lambda s: (s[2], s[1]), reverse=True)


def _hrefs(issues):
    """(newest daily page, weekly page) from inside reports/, or (None, None) with no issue."""
    days = sorted(issues, reverse=True)
    return ('../%s.html' % days[0], '../weekly.html') if days else (None, None)


def status_of(rep, md):
    """The rating line as the published report writes it; the README index's column only
    when the report's own line cannot be read."""
    m = research.STATUS_ANY.search(md or '')
    own = m.group(1).replace('*', '').strip() if m else ''
    return own or rep.get('status') or 'not stated'


def zero_day_of(rep, md):
    """The report's Zero-Day bullet as written ('No', or 'Yes, exploited ...'); the README
    index's Zero-Day column only when the report has none."""
    m = research.ZERO_DAY_BULLET.search(md or '')
    return (m.group(1).replace('*', '').strip() if m else '') or rep.get('zero_day') or ''


def page(cve, rep, md, issues):
    """One published report's page. rep is its published.parse_index entry; md its
    published Markdown."""
    title, toc, head, body, cvss, reasons = desk.report_parts(md)
    cards = story_cards(cve, issues)
    if cards:
        aside = ('<p>The stories that carry %s, each at its newest issue.</p><ul class="srcs">%s</ul>' % (e(cve), ''.join(
            '<li><a href="../%s.html#%s">%s</a> <span class="meta">%s</span></li>'
            % (e(day), e(sid), e(t), e(issue.safe_day(day))) for sid, t, day in cards)))
    else:
        aside = '<p>No Bugatu story has carried %s yet.</p>' % e(cve)
    daily, weekly = _hrefs(issues)
    html = [
        issue.header('ANALYST REPORT', 'An AI-drafted analyst report, shown as published.', 'report', daily, weekly),
        '<div class="layout wrap">',
        '<nav class="panel toc" aria-label="In this report"><h2 class="display">In this report</h2><ol>%s</ol>'
        '<p class="meta"><a href="%s">All published reports</a></p></nav>' % (toc, INDEX),
        '<main class="rep">',
        '<p class="crumbs mono">BUGATU / <a href="%s">REPORTS</a> / %s</p>' % (INDEX, e(cve)),
        '<div class="rep-label">%s</div>' % e('%s %s' % (LABEL if reviewed(cve, md) else UNREVIEWED_LABEL,
                                                         desk.shown_as('published', cvss, body, md))),
        '<article class="panel rep-body"><h1 class="rep-title">%s</h1>' % desk.esc(title),
        desk.facts(status_of(rep, md), cvss, [('Report', issue.safe_day(rep.get('date')))], not desk.inline_status(md),
                   zero_day_of(rep, md), reasons=reasons),
        head, body, '</article></main>',
        '<aside><section class="panel"><h2 class="display">On Bugatu</h2>%s</section></aside>' % aside,
        '</div>']
    return issue.page('%s report, %s' % (cve, issue.TITLE), '\n'.join(html), css=desk.REPORT_CSS)


def index_page(pubs, issues):
    """Every published report, newest first, with its Exploitation Status, its Zero-Day in
    a column of its own (2026-11-12; Yes or No, the dates on the report page) and date."""
    rows = sorted(pubs.items(), key=lambda kv: (kv[1].get('date') or '', kv[0]), reverse=True)
    trs = ''.join('<tr><td class="mono"><a href="%s.html">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
        e(cve), e(cve), e(r.get('title') or cve), issue.status_chip(r.get('status') or 'not stated'),
        issue.zero_day(r.get('zero_day')) or '<span class="meta">not stated</span>', e(issue.safe_day(r.get('date'))))
        for cve, r in rows)
    daily, weekly = _hrefs(issues)
    html = [
        issue.header('ANALYST REPORTS', 'Every published analyst report, newest first.', 'report', daily, weekly),
        '<div class="wrap">',
        '<main class="rep">',
        '<p class="crumbs mono">BUGATU / REPORTS</p>',
        '<div class="rep-label">%s</div>' % e(INDEX_LABEL if rows and all(r.get('reviewed') for _, r in rows)
                                               else UNREVIEWED_INDEX_LABEL),
        '<article class="panel rep-body"><div class="tw"><table><thead><tr><th>CVE</th><th>Report</th>'
        '<th>Exploitation Status</th><th>Zero-Day</th><th>Report date</th></tr></thead><tbody>%s</tbody></table></div></article>' % trs,
        '</main></div>']
    return issue.page('Reports, %s' % issue.TITLE, '\n'.join(html), css=desk.REPORT_CSS)


def write(outdir, pubs, read, issues, log=print, pages_only=False):
    """Write each published report's page and the index into outdir/reports/, and remove
    the pages of reports no longer published. read(path) gives a report's published
    Markdown (published.report_text). Returns the published reports whose page was
    written; a report whose copy cannot be read or rendered is logged and left out, so no
    link points at a page that is not there.

    With pages_only, nothing is written or removed: it returns (those reports, {path:
    page text}, [paths of pages no longer published]) for digest.render_pages, which
    renders every page before the run replaces any file and then writes them all as one
    commit (since 2026-11-18)."""
    rdir = os.path.join(outdir, DIR)
    built, pages = {}, {}
    saved, issue.LOCAL = issue.LOCAL, None  # public pages: nothing of the private layer
    try:
        for cve, rep in sorted(pubs.items()):
            try:
                md = read(rep['file'])
                pages[os.path.join(rdir, '%s.html' % cve)] = page(cve, rep, md, issues)
                # the report's own rating line, zero-day answer included, so the cards, the
                # Recent reports panel and the index say what the report page and the desk
                # say, not the README index's bare grade word (2026-11-12)
                built[cve] = dict(rep, status=status_of(rep, md), zero_day=zero_day_of(rep, md),
                                  reviewed=reviewed(cve, md))
            except Exception as err:
                log('report page %s: left off, %s: %s' % (cve, type(err).__name__, err))
        if built:
            pages[os.path.join(rdir, INDEX)] = index_page(built, issues)
    finally:
        issue.LOCAL = saved
    if pages_only:
        gone = sorted(os.path.join(rdir, n) for n in os.listdir(rdir)
                      if n.endswith('.html') and os.path.join(rdir, n) not in pages) if os.path.isdir(rdir) else []
        return built, pages, gone
    if not pages and not os.path.isdir(rdir):
        return built  # nothing published and no pages to take down: no empty folder
    os.makedirs(rdir, exist_ok=True)
    for path, text in pages.items():
        with io.open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(text)
    for n in os.listdir(rdir):
        if n.endswith('.html') and os.path.join(rdir, n) not in pages:
            os.remove(os.path.join(rdir, n))
    return built
