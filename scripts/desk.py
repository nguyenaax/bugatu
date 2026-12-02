# -*- coding: utf-8 -*-
"""HTML for the private research layer (see research.py): the desk link in the masthead,
the desk page and the report pages. Reports published to GitHub reach the public
pages through published.py and get their own public report pages from reportpages.py,
which shares report_parts and REPORT_CSS with this module; this layer adds the
unpublished ones, marked LOCAL ONLY (2026-11-04). What else research says about a story
(grade, dates, items since the capture) lives on the desk.

Everything here is written only when the layer is on, and the desk and report pages go
into the analysis folder, never beside the issue pages. The desk wears its own color
(a teal masthead titled 'Bugatu / Your desk' and a tinted page) so it is never mistaken
for a page anyone else could see; the report pages keep the public look and say LOCAL ONLY.
"""
import io, itertools, os, re
from html import escape

import change_check
import issue
import research
from research import short

e = issue.e

# What a report page needs, on the desk and on Bugatu's public report pages alike
# (reportpages.py), which carry no other layer CSS.
REPORT_CSS = """
blockquote.bl{margin:8px 0 0;padding:8px 12px;border-left:3px solid var(--chip-line);background:var(--note);font-size:14px;border-radius:0 4px 4px 0}
.crumbs{margin:0;font-size:12px;color:var(--muted);letter-spacing:.04em}.crumbs a{text-decoration:none}
.rep-label{font-size:13px;color:var(--muted);display:flex;flex-wrap:wrap;align-items:center;gap:4px;text-wrap:pretty}
main.rep{gap:14px}
.rep-body{padding:24px 28px;gap:14px}
.rep-title{margin:0;font-family:Archivo,'Arial Narrow',sans-serif;font-stretch:88%;font-weight:800;font-size:30px;line-height:1.15;text-wrap:balance}
.facts{margin:0 0 4px;display:flex;flex-direction:column;gap:3px;font-size:14px}
.rep-body .facts p{margin:0;max-width:none}
.fline{display:flex;flex-wrap:wrap;align-items:baseline;row-gap:4px}
.fi{display:inline-flex;flex-wrap:wrap;align-items:baseline;gap:4px 6px;min-width:0}
.fi+.fi::before{content:'';align-self:stretch;border-left:1px solid var(--rule);margin:2px 12px 2px 0}
.fk{font-size:11px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.facts .by{color:var(--muted);font-weight:400}
.fi.fcv{flex-wrap:nowrap}
.fcv .fk{min-width:4.3em}
.cvs{display:inline-grid;grid-template-columns:max-content minmax(0,1fr);gap:5px 14px;align-items:baseline;min-width:0}
.rep-body .facts code.vec{background:none;padding:0;border-radius:0;font-size:12px;font-weight:400;color:var(--muted);overflow-wrap:normal;text-wrap:balance}
.rep-body p{margin:0 0 10px;max-width:78ch;font-size:15px;color:var(--ink)}
.rep-body .meta{color:var(--muted)}
.rsec{display:flex;flex-direction:column;gap:6px;margin-top:10px;padding-top:16px;border-top:1px solid var(--rule);scroll-margin-top:12px}
.rsec h2{margin:0 0 6px;font-stretch:85%;font-size:24px}
.tw{overflow-x:auto}
.rep-body table{border-collapse:collapse;font-size:13px;width:100%}
.rep-body th,.rep-body td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid var(--rule)}
.rep-body th{font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
tbody.kv th{width:170px;font-size:13px;letter-spacing:0;text-transform:none;color:var(--muted);font-weight:600}
#s-indicators-of-compromise td:first-child{width:50%}
#s-indicators-of-compromise td:nth-child(2){white-space:nowrap}
#s-indicators-of-compromise table.ctx td:first-child{width:34%}
#s-indicators-of-compromise table.ctx td:last-child{min-width:10em}
#s-indicators-of-compromise ul.srcs{margin-top:10px;list-style:disc}
#s-indicators-of-compromise li::marker{color:var(--muted)}
.cvs .cn,.cvs .cv{grid-column:1/-1}
.cvs .cn{color:var(--muted)}
.cvs details.why{grid-column:1/-1;margin:-2px 0 4px}
.cvs details.why>summary{font-size:12.5px;padding-top:0;width:fit-content}
.cvs details.why .wt{display:block;max-width:60ch;margin-top:4px;font-size:13.5px;line-height:1.45;color:var(--ink)}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.rep-body code{font-family:'JetBrains Mono',Consolas,monospace;font-size:12.5px;background:var(--note);padding:0 4px;border-radius:3px;overflow-wrap:anywhere}
ul.srcs,ol.srcs{margin:0;padding-left:18px;display:flex;flex-direction:column;gap:4px;font-size:14px}
.rep-body h3{margin:18px 0 4px;padding-left:10px;border-left:3px solid var(--chip-line);font-size:18px;font-weight:700;
line-height:1.3;display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 12px;scroll-margin-top:12px}
.rep-body h3 .n{font-size:12px;font-weight:600;letter-spacing:.04em;color:var(--muted)}
.rep-body p.src>a:first-of-type{font-weight:700}
#s-executive-summary>ul.srcs{margin:0;padding:12px 16px 12px 34px;gap:8px;font-size:15px;line-height:1.45;
background:var(--note);border-left:3px solid var(--chip-line);border-radius:0 4px 4px 0;max-width:78ch}
ul.srcs ul{margin:4px 0 0;padding-left:20px;display:flex;flex-direction:column;gap:4px}
#s-executive-summary ul,#s-sources ul.srcs{list-style:disc}
#s-sources li::marker{color:var(--muted)}
#s-executive-summary ul ul{list-style:circle}
#s-executive-summary li::marker{color:var(--muted)}
#s-vendor-workarounds ul{list-style:disc}#s-vendor-workarounds ul ul{list-style:circle}
#s-vendor-workarounds ul ul ul{list-style:square}#s-vendor-workarounds li::marker{color:var(--muted)}
.rep-body tr.mile td{background:var(--exploited-bg)}
.rep-body tr.mile td:first-child{box-shadow:inset 3px 0 0 var(--exploited)}
aside ol.heads li{grid-template-columns:1fr}
"""

CSS = REPORT_CSS + """
.lock{padding:1px 6px;border-radius:4px;background:var(--research-bg);color:var(--research);font-size:11px;font-weight:700;letter-spacing:.05em;margin-right:8px;white-space:nowrap}
.behind{margin:0;font-size:13px;padding:6px 10px;border-radius:4px;background:var(--probing-bg);color:var(--probing)}
.stale{display:inline-block;padding:0 6px;border-radius:4px;background:var(--probing-bg);color:var(--probing);font-size:12px;font-weight:600;white-space:nowrap}
.stale-banner{margin-bottom:12px}
.topright{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.desk-link{display:inline-flex;align-items:center;min-height:40px;padding:0 12px;border-radius:8px;border:1px solid var(--research);
text-decoration:none;font-weight:600;color:var(--ink);background:var(--panel)}
.desk-link .dn{margin-left:8px;padding:0 7px;border-radius:999px;background:var(--research-bg);color:var(--research);font-size:13px}
.dsec{display:flex;flex-direction:column;gap:12px;scroll-margin-top:12px}
.dsec h2{margin:0;font-stretch:80%;font-size:26px;border-bottom:2px solid var(--ink);padding-bottom:6px}
.lede{margin:0;font-size:14px;color:var(--muted);max-width:75ch}
.dcard{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 18px;display:flex;flex-direction:column;gap:8px;scroll-margin-top:12px}
.dhead{display:flex;flex-wrap:wrap;gap:6px 12px;align-items:baseline;justify-content:space-between}
.dhead h3{margin:0;font-family:Archivo,'Arial Narrow',sans-serif;font-stretch:88%;font-weight:700;font-size:21px}
.lane-chip{padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.dcard p.meta{margin:0}
ul.reasons{margin:0;padding-left:18px;font-size:14px;display:flex;flex-direction:column;gap:2px}
label.pick{display:inline-flex;gap:8px;align-items:center;cursor:pointer}
label.pick input{width:17px;height:17px;accent-color:var(--research)}
table.dtable{border-collapse:collapse;width:100%;font-size:13px}
table.dtable th,table.dtable td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--rule);vertical-align:top}
table.dtable thead th{font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
table.dtable td.mono,table.dtable td.nw{white-space:nowrap}
table.dtable p{margin:2px 0 0}
table.dtable p.dsub{font-size:13px}
table.dtable tr.grp th{padding:14px 8px 6px;font-size:15px;font-weight:700;color:var(--ink);border-bottom:2px solid var(--ink)}
table.dtable tr.grp .meta{font-size:13px}
table.dtable tr.grp .meta{font-weight:400;margin-left:6px}
table.dtable tr.srow td{padding-top:12px;background:var(--note);box-shadow:inset 4px 0 0 var(--probing)}
.sline{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;font-size:15px}
table.dtable p.snote{font-size:13px;max-width:110ch}
table.dtable tr.hrow td{padding:0 8px 10px;background:var(--note)}
table.dtable tr:has(+ tr.chgrow) td{border-bottom:0}
table.dtable tr.chgrow td{padding:0 8px 10px 20px}
table.dtable p.chg{margin:3px 0 0;font-size:13px;max-width:90ch;overflow-wrap:anywhere}
table.dtable p.chg-likely{font-weight:700;color:var(--ink);border-left:4px solid var(--ink);padding-left:8px}
table.dtable p.chg-why{border-left:2px solid var(--ink);padding-left:10px}
table.dtable p.chg-may{border-left:2px dashed var(--ink);padding-left:10px}
table.dtable p.chg-none{font-style:italic;color:var(--muted);padding-left:12px}
table.dtable p.chg-sub{padding-left:12px}
table.dtable tr.grp .chgcount{display:block;margin-top:4px;font-size:14px;font-weight:600}
table.dtable p.snote strong{color:var(--ink)}
table.dtable tr.hrow[hidden]{display:none}
div.picks{display:flex;flex-direction:column;gap:4px}
button.hfold{font:inherit;font-size:13px;font-weight:600;color:var(--link);background:none;border:0;padding:4px 0;cursor:pointer;text-align:left}
button.hfold::before{content:'\\25B8 ';display:inline-block;width:1em}
button.hfold[aria-expanded="true"]::before{content:'\\25BE '}
body.in-desk .layout{grid-template-columns:240px minmax(0,1fr)}
html:has(body.in-desk){scroll-padding-bottom:100px}
html:has(body.in-desk .tshow[open]){scroll-padding-bottom:340px}
body.in-desk .lane-chip{white-space:nowrap}
@media (max-width:1024px){body.in-desk .layout{grid-template-columns:minmax(0,1fr)}}
.howp{padding:14px 18px;font-size:14px}.howp p{margin:0 0 8px;max-width:90ch}.howp p:last-child{margin:0}
.empty{margin:0;font-size:14px;color:var(--muted)}
body.in-desk main{padding-bottom:90px}
.tray{position:sticky;bottom:0;background:var(--ink);color:var(--bg);z-index:3}
.tray .wrap{padding-block:10px;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;font-size:14px}
.tcopy{font:inherit;font-weight:700;padding:7px 14px;border-radius:6px;border:0;background:var(--research-bg);color:var(--research);cursor:pointer}
.tcopy[disabled]{opacity:.45;cursor:default}
.tshow{flex-basis:100%}.tshow summary{color:var(--bg);padding-top:0}
.tpre{white-space:pre-wrap;font-family:'JetBrains Mono',Consolas,monospace;font-size:12px;max-height:220px;overflow:auto;margin:6px 0 0}
:root{--desk-band:#0D615F;--desk-ink:#FFFFFF;--desk-soft:#CDEBE7;--desk-tint:#CDDCD9;--desk-line:#0D615F}
@media (prefers-color-scheme: dark){:root{--desk-band:#123B38;--desk-ink:#E6F5F3;--desk-soft:#9FD3CD;--desk-tint:#0C1C1B;--desk-line:#7FD0CB}}
body.in-desk{background:var(--desk-tint)}
body.in-desk header.top{background:var(--desk-band);color:var(--desk-ink);border-bottom:4px solid var(--desk-line)}
body.in-desk header.top .kicker,body.in-desk header.top .dek{color:var(--desk-soft)}
body.in-desk header.top h1::after{content:" / Your desk";font-stretch:80%;color:var(--desk-soft)}
body.in-desk .switch{opacity:.7}
body.in-desk .desk-link{background:var(--desk-ink);color:var(--desk-band);border-color:var(--desk-ink);box-shadow:0 0 0 3px var(--desk-soft)}
body.in-desk .desk-link .lock,body.in-desk .desk-link .dn{background:var(--desk-band);color:var(--desk-ink)}
body.in-desk .toc,body.in-desk .dcard,body.in-desk aside .panel{border-color:var(--desk-line)}
body.in-desk .dsec h2{border-bottom-color:var(--desk-line);color:var(--desk-line)}
.pbadges{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.pbadge{padding:1px 8px;border-radius:4px;border:1px solid var(--chip-line);font-size:12px;font-weight:600;white-space:nowrap}
.pbadge-i{border-color:var(--ink);font-weight:800}
.pdiff{padding:1px 8px;border-radius:4px;background:var(--probing-bg);color:var(--probing);font-size:12px;font-weight:700;white-space:nowrap}
details.prow summary{font-size:13px;color:var(--muted);cursor:pointer}
details.pitems{padding:10px 14px}details.pitems summary{cursor:pointer;font-size:14px}
"""

CVE_ONLY = research.CVE_TITLE
KIND_LABEL = {'research': 'Research team', 'agency': 'Agency', 'news': 'News'}

AI_NOTE = ('Research and reports are AI-drafted for the analyst\'s working use and not reviewed. The lane follows the '
           'outlets\' and CISA\'s wording; the research grades the primary sources. Both are shown and never '
           'reconciled.')


def plural(n, word):
    return '%d %s%s' % (n, word, '' if n == 1 else 's')


def lane_chip(ln):
    if not ln or ln.get('key') not in issue.LANE_COLORS:
        return ''
    return ('<span class="lane-chip" style="background:var(--%s-bg);color:var(--%s)">%s</span>'
            % (ln['key'], ln['key'], e(ln.get('name', ''))))


# ---------------------------------------------------------------------------- issue pages

class Overlay:
    """What issue.py asks for while the layer is on: the masthead link, the reports not
    yet published (linked on this computer) and the CSS."""

    css = CSS

    def __init__(self, layer, base, log=print):
        self.layer, self.base, self.log = layer, base, log
        self._local = None

    def desk_link(self, current):
        """The masthead link; a failure costs the link, never the page."""
        try:
            return self._desk_link(current)
        except Exception as err:
            self.log('desk link: left off, %s: %s' % (type(err).__name__, err))
            return ''

    def _desk_link(self, current):
        if current == 'desk':
            href = 'index.html'
        elif current == 'report':
            href = '../index.html'
        else:
            href = self.layer.desk_href(self.base)
        cur = ' aria-current="page"' if current == 'desk' else ''
        try:
            n = '<span class="dn">%d</span>' % self.layer.desk_count()
        except Exception as err:
            self.log('desk link: no count, %s: %s' % (type(err).__name__, err))
            n = ''
        return ('<a class="desk-link" href="%s"%s><span class="lock">LOCAL ONLY</span>Your desk %s</a>'
                % (e(href), cur, n))

    def local_reports(self):
        """{CVE: report} for every report in the analysis folder, in the shape of
        published.parse_index's, marked local: issue.reports() lays the published ones
        over these, so a CVE whose report is on GitHub links its Bugatu report page and
        only the unpublished ones link the report pages on this computer. Read once per run. A
        failure costs the local reports, never the page."""
        if self._local is None:
            try:
                self._local = {cve: {'title': r.get('product') or cve, 'status': research.status_of(r)[0],
                                     'zero_day': research.zero_day_of(r),
                                     'date': r['report'].get('date') or '', 'local': True,
                                     'href': self.layer.report_href(cve, self.base)}
                               for cve, r in self.layer.research.items() if r.get('report')}
            except Exception as err:
                self.log('local reports: left off, %s: %s' % (type(err).__name__, err))
                self._local = {}
        return self._local

    def desk_href(self):
        return self.layer.desk_href(self.base)


# ---------------------------------------------------------------------------- report markdown

TOK = re.compile(r'`([^`]+)`|\[((?:[^\]`]|`[^`]+`)+)\]\((https?://[^)\s]+)\)')
FOLD = {'Timeline of Events': 'events', 'Indicators of Compromise': 'indicators', 'Sources': 'sources'}
SUBHEAD = re.compile(r'<h3 id="([^"]+)">(.*?)</h3>')  # as render_md writes a ### subheading
ITW = 'In the Wild Reports'
# the report's key-facts header row since 2026-11-18, blank before; it mirrors KEY_HEADER in
# cve-assisted-reports/scripts/validate_report.py, so change the two together
KEY_FACTS_HEADER = ['Fact', 'Detail']
KEY_FACTS_HEADER_ROW = re.compile(r'^\|\s*Fact\s*\|\s*Detail\s*\|\s*$', re.M)
# the key-facts rows that hold each assessed score's reasoning since report skill version
# 2026-11-25.2, by the version they explain; they mirror REASONING_ROWS in validate_report.py
REASONING_ROWS = {'Assessed 3.1 reasoning': '3.1', 'Assessed 4.0 reasoning': '4.0'}
# a row with words in its cell: an empty cell's closing pipe is not words (the code review of PR B)
REASONING_ROW = re.compile(r'^\|\s*Assessed (?:3\.1|4\.0) reasoning\s*\|[ \t]*[^\s|]', re.M)
# an In the Wild paragraph that opens on its source: "On Oct. 29, 2026, [Wordfence](..." or,
# for a group member in its own paragraph, "[Contoso](...", or, for a statement the research
# dates only by an archived copy, "By Oct. 29, 2026, [Palo Alto Networks](..." (2026-11-11)
SOURCE_OPENS = re.compile(r'^(?:(?:On|By|In reporting captured on) [^\[\n]{3,40}?, )?\[')
SUMMARY = 'Executive Summary'
# the summary's rating bullet as written since 2026-11-10, its rating word chipped on the page;
# since 2026-11-12 the word stands alone, the zero-day answer in a Zero-Day bullet after it
RATING_LI = re.compile(r'<li><strong>Exploitation Status:</strong> (Confirmed|Reported|Suspected|No Known)(?=\s*<)')
# a report's provenance footer: a hidden HTML comment since 2026-11-10, which the page drops as
# GitHub does; an older report's visible "## About this report" section is left out too (the
# analyst, 2026-11-10: bookkeeping a reader shown the report should not meet; the line under
# the title already gives the report date)
COMMENT = re.compile(r'<!--.*?-->', re.S)
FOOTER = 'About this report'
VISIBLE_FOOTER = re.compile(r'^## About this report\s*$', re.M)


# the grade chip and its CSS live in issue.py since 2026-11-12, so the desk, the daily and
# weekly cards, the Recent reports panel, the report pages and the index all show it alike
grade_chip = issue.grade_chip
status_chip = issue.status_chip


def esc(s):
    return escape(s, quote=False)


def bold(s):
    return re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', s)


BOLD_LINK = re.compile(r'\*\*\[((?:[^\]`]|`[^`]+`)+)\]\((https?://[^)\s]+)\)\*\*')


def inline(s):
    # a bold link, as Vendor Workarounds opens each vendor (2026-11-17), is bolded inside the
    # link, because the bold marks would otherwise sit on either side of the link's token
    s = BOLD_LINK.sub(r'[**\1**](\2)', s)
    out, last = [], 0
    for m in TOK.finditer(s):
        out.append(bold(esc(s[last:m.start()])))
        if m.group(1) is not None:
            out.append('<code>%s</code>' % esc(m.group(1)))
        else:
            h = issue.safe_href(m.group(3))
            out.append('<a href="%s">%s</a>' % (e(h), inline(m.group(2))) if h else inline(m.group(2)))
        last = m.end()
    out.append(bold(esc(s[last:])))
    return ''.join(out)


def cells(line):
    raw = re.split(r'(?<!\\)\|', line.strip())[1:-1]
    return [c.strip().replace('\\|', '|') for c in raw]


def slug(s):
    return re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')


def list_tree(entries):
    """[(indent, text)] bullets as [(text, [children])]: a bullet indented past the bullet
    above it belongs to that bullet, at any depth; one indented no further is its sibling.
    A first bullet that is indented has no bullet above it and stays at the top."""
    root = []
    stack = [(-1, root)]
    for indent, text in entries:
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        node = (text, [])
        stack[-1][1].append(node)
        stack.append((indent, node[1]))
    return root


def list_html(nodes, attr=''):
    return '<ul%s>%s</ul>' % (attr, ''.join('<li>%s%s</li>' % (inline(t), list_html(kids) if kids else '')
                                            for t, kids in nodes))


def render_md(md):
    """The report's own Markdown subset as (title, head html, [(id, name, [html])], cvss,
    reasons). reasons is {'3.1': text, '4.0': text} from the key-facts rows that hold each
    assessed score's reasoning (report skill version 2026-11-25.2), lifted with the CVSS row
    and shown under its score (facts); {} when the report has none.
    The CVSS row of the key-facts table (a table whose header row is blank, or "Fact | Detail"
    since 2026-11-18) is taken out of the
    table and its cell returned on its own, as written (Markdown), for the page to show at
    the top, in the line under the title (the analyst, 2026-11-05; see facts). The report
    keeps its Key Facts at the foot, so this is Bugatu's layout only. The table is matched,
    not its heading, since older published reports carry it in the head with no heading.
    '' when the report has no CVSS row."""
    lines = COMMENT.sub('', md).split('\n')
    title, head, sections, cur, buf, par, cvss = '', [], [], None, [], [], ''
    reasons = {}

    def flush():
        if par:
            txt = ''
            for j, p in enumerate(par):
                txt += inline(p.rstrip()) + ('<br>' if p.endswith('  ') and j < len(par) - 1 else ' ')
            # an In the Wild paragraph that opens on its source (an entry's dated opener, or a
            # group member's link) is marked, so the page can bold the source as the thing a
            # reader scans by (2026-11-10)
            src = cur and cur[1] == ITW and SOURCE_OPENS.match(par[0])
            buf.append('<p%s>%s</p>' % (' class="src"' if src else '', txt.strip()))
            del par[:]

    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('# ') and not title:
            title = ln[2:].strip()
        elif ln.startswith('## '):
            flush()
            if cur is None:
                head = buf
            else:
                sections.append((cur[0], cur[1], buf))
            name = ln[3:].strip()
            cur, buf = ('s-' + slug(name), name), []
        elif research.STATUS_LINE.match(ln):
            flush()
        elif ln.startswith('>'):
            flush()
            q = []
            while i < len(lines) and lines[i].startswith('>'):
                q.append(lines[i][1:].strip())
                i += 1
            buf.append('<blockquote class="bl">%s</blockquote>' % inline(' '.join(q)))
            continue
        elif ln.startswith('|'):
            flush()
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                rows.append(lines[i])
                i += 1
            hdr = cells(rows[0])
            body = [cells(r) for r in rows[2:]] if len(rows) > 1 and re.match(r'^\|[\s:|-]+\|?\s*$', rows[1]) \
                else [cells(r) for r in rows[1:]]
            # the key-facts table: a blank header before 2026-11-18, "Fact | Detail" since (the
            # report skill took the Microsoft guide's rule that a header says what its column
            # holds); the page shows it header-less either way, as label and value rows
            if hdr == KEY_FACTS_HEADER:
                hdr = ['', '']
            if not any(hdr) and not cvss:
                lift = [r for r in body if len(r) == 2 and r[0] == 'CVSS' and r[1]]
                if lift:
                    cvss = lift[0][1]
                    body.remove(lift[0])
                    # each assessed score's reasoning row rides with the CVSS row, shown as a
                    # dropdown under its score (report skill version 2026-11-25.2)
                    for r in [r for r in body if len(r) == 2 and r[0] in REASONING_ROWS]:
                        body.remove(r)
                        if r[1]:
                            reasons.setdefault(REASONING_ROWS[r[0]], r[1])
                    if not body:
                        continue
            # the IoC table with the writer's Context column (report skill version 2026-11-25.2)
            # is marked, so its widths leave that column room and older tables keep theirs
            ctx = bool(cur) and cur[1] == 'Indicators of Compromise' and hdr[-1:] == ['Context']
            t = ['<div class="tw"><table%s>' % (' class="ctx"' if ctx else '')]
            if any(hdr):
                t.append('<thead><tr>%s</tr></thead><tbody>' % ''.join('<th>%s</th>' % inline(c) for c in hdr))
            else:
                t.append('<tbody class="kv">')
            for r in body:
                # a label and value table names each row in its first cell, so that cell is a
                # row header a screen reader announces with the value (UI review, 2026-11-18)
                lead = '<th scope="row">%s</th>' % inline(r[0]) if not any(hdr) and r and r[0] else ''
                t.append('<tr%s>%s%s</tr>' % (' class="mile"' if milestone_row(r) else '', lead,
                                              ''.join('<td>%s</td>' % inline(c) for c in r[1 if lead else 0:])))
            t.append('</tbody></table></div>')
            buf.append(''.join(t))
            continue
        elif re.match(r'^\s*[*-] ', ln):
            # nested by indent: a bullet indented past the one above it is a point of that
            # bullet, as the Executive Summary writes a job's further points (2026-11-10), and
            # Vendor Workarounds nests a vendor's quotes under its name and the vendor's own
            # lines under each quote, two levels down (2026-11-17)
            flush()
            entries = []
            while i < len(lines) and re.match(r'^\s*[*-] ', lines[i]):
                entries.append((len(lines[i]) - len(lines[i].lstrip()), re.sub(r'^\s*[*-] ', '', lines[i])))
                i += 1
            buf.append(list_html(list_tree(entries), ' class="srcs"'))
            continue
        elif re.match(r'^\d+\. ', ln):
            flush()
            items = []
            while i < len(lines) and re.match(r'^\d+\. ', lines[i]):
                items.append(re.sub(r'^\d+\. ', '', lines[i]))
                i += 1
            buf.append('<ol class="srcs">%s</ol>' % ''.join('<li>%s</li>' % inline(x) for x in items))
            continue
        elif ln.startswith('### '):
            flush()
            name = ln[4:].strip()
            buf.append('<h3 id="%s">%s</h3>' % (e('%s--%s' % (cur[0] if cur else 's', slug(name))), inline(name)))
        elif not ln.strip():
            flush()
        else:
            par.append(ln)
        i += 1
    flush()
    if cur is None:
        head = buf
    else:
        sections.append((cur[0], cur[1], buf))
    return title, head, sections, cvss, reasons


def count_sources(inner):
    """In the Wild's html with each subheading carrying the count of the paragraphs under it
    that open on a source (render_md marks them), so a reader sees how much sits under each
    before reading it. A subheading with none counted gets no count, and so does one that
    holds a group written as one paragraph (reports before 2026-11-10), whose members the
    paragraph count would miss: no count beats a wrong one."""
    parts = re.split(r'(?=<h3 id=")', inner)
    out = []
    for part in parts:
        n = part.count('<p class="src">')
        unsplit = re.search(r'<p>From [^<]*<a ', part)
        if part.startswith('<h3 id="') and n and not unsplit:
            part = part.replace('</h3>', '<span class="n">%d source%s</span></h3>' % (n, '' if n == 1 else 's'), 1)
        out.append(part)
    return ''.join(out)


def count_rows(chunks):
    return sum(len(re.findall(r'<tr[ >]', c)) - (1 if '<thead>' in c else 0) for c in chunks)


def milestone_row(cells):
    """A Timeline milestone row as the report skill writes it since 2026-11-10: the date
    in bold, the event opening on a bold label. The page tints it so it stands out."""
    return (len(cells) == 2 and bool(re.match(r'^\*\*[^*]+\*\*$', cells[0]))
            and bool(re.match(r'^\*\*First [^*]+\.\*\*', cells[1])))


# ---------------------------------------------------------------------------- pages

def issue_hrefs(layer, base):
    """(newest daily page, weekly page) relative to base, or (None, None) with no issue."""
    if not layer.days:
        return None, None
    return (layer.href(os.path.join(layer.outdir, '%s.html' % layer.days[0]), base),
            layer.href(os.path.join(layer.outdir, 'weekly.html'), base))


def story_link(layer, sid, base, text):
    where = layer.story_page(sid) if sid else None
    if not where:
        return e(text)
    return '<a href="%s#%s">%s</a>' % (e(layer.href(os.path.join(layer.outdir, '%s.html' % where[0]), base)),
                                       e(where[1]), e(text))


def lead_li(it, label):
    return ('<li><span class="src"><strong>%s</strong><br>%s</span><span class="head">%s<span class="note">%s</span>'
            '</span></li>' % (issue.source_html(it['source'] or 'Unknown outlet'), e(it['date']),
                              issue.link(it['title'], it['link']), e(label)))


def post_li(p):
    text = p.get('text') or ''
    return ('<li><span class="src"><strong>%s</strong><br>%s</span><span class="head">%s<span class="note">Social post'
            '</span></span></li>' % (issue.source_html(p.get('source', '')), e(p.get('date', '')),
                                               issue.link(text[:160] + ('...' if len(text) > 160 else ''), p.get('link'))))


def lead_label(it):
    if it['kind'] == 'research':
        return ('Research team. The research already cites this page; it may have been revised'
                if it['cited'] else 'Research team, a candidate source')
    if it['cited']:
        return 'The research already cites this page'
    if it['kind'] == 'agency':
        return 'Agency: a lead to the party that did the work'
    return 'News: a lead to the party that did the work, never a source'


CHANGE_NOTE = ('<p>Under each CVE behind the coverage, Bugatu reads its leads\' headlines, feed summaries and its own '
               'notes against the report and the research, by rules alone. <strong>Likely to change the report</strong> '
               'names the field and the item. <strong>May add detail</strong> is news that could add to the report '
               'without changing a rating or closing a gap it names. <strong>No sign</strong> means nothing in the '
               'headlines and feed text pointed at a change. It never reads the articles, so No sign is not a reason '
               'to skip a row. A Likely reading goes into that CVE\'s update request as the lead\'s outlet, date and '
               'link and what Bugatu\'s rules read, without the headline\'s words.</p>')


def change_id(cve):
    """The id of a CVE's reading line, which its update checkbox names in aria-describedby."""
    return 'chg-%s' % cve


def change_row(ind, cve=''):
    """The report-change check's reading under a CVE row behind the coverage: the tier in
    words on the first line (bold in the text color with a solid rule for Likely, a dashed
    rule for May add detail, muted italic for No sign: told apart by weight and shape, not
    hue), then the reasons and what the check read. Each line is classed by its own words,
    so a Likely reason keeps a thin solid rule and every May add detail line its dashed
    one, inside a Likely reading too (UI review, 2026-11-23). '' when the check is off."""
    lines = change_check.lines(ind)
    if not lines:
        return ''
    reasons = set(ind['reasons']) if ind['tier'] == change_check.LIKELY else set()

    def cls(x):
        if x in reasons:
            return 'chg-why'
        return 'chg-may' if x.startswith('May add detail') else 'chg-sub'
    return ('<tr class="chgrow"><td colspan="7"><p class="chg chg-%s"%s>%s</p>%s</td></tr>'
            % (e(ind['tier']), (' id="%s"' % e(change_id(cve))) if cve else '', e(lines[0]),
               ''.join('<p class="chg %s">%s</p>' % (cls(x), e(x)) for x in lines[1:])))


def change_summary(layer, entry, skip=()):
    """The story note's one line naming which CVEs are likely to change a report and in
    which field, or ''. skip: CVEs listed above under their first story, whose reading
    shows there (code review, 2026-11-23)."""
    groups = []
    for c in entry['cves']:
        if c['cve'] in skip:
            continue
        ind = layer.change(c['cve'])
        if ind and ind['tier'] == change_check.LIKELY:
            fields = change_check.join_and(ind['fields'])
            g = next((g for g in groups if g[1] == fields), None)
            if g:
                g[0].append(c['cve'])
            else:
                groups.append(([c['cve']], fields))
    if not groups:
        return ''
    return 'Likely to change a report: %s.' % '; '.join('%s, %s' % (change_check.join_and(cves), f) for cves, f in groups)


def report_note(r):
    rep = r['report']
    if not rep:
        return 'No report yet.'
    s = 'Report %s' % (short(rep['date']) or 'undated')
    if research.stale(r):
        s += (', older than its research, and published to the cve-reports repo, so that copy is already behind'
              if rep['published'] is True else ', older than its research')
    elif rep['published'] is True:
        s += ', published to the cve-reports repo, so an update would leave that copy behind'
    elif rep['published'] is False:
        s += ', not published'
    return s + '.'


def stale_banner(layer, base):
    """The amber line at the top of the desk naming every report older than its research,
    published ones first, each linked to its row in Research on file; '' when none is."""
    old = [(cve, r) for cve, r in layer.research.items() if research.stale(r)]
    if not old:
        return ''
    old.sort(key=lambda kv: (kv[1]['report']['published'] is not True, kv[0]))
    names = ', '.join('<a href="#f-%s">%s %s</a>%s' % (e(cve), e(r['product']), e(cve),
                                                         ' (published)' if r['report']['published'] is True else '')
                      for cve, r in old)
    return ('<p class="behind stale-banner"><strong>%s older than %s research:</strong> %s. The research was captured '
            'after the report was written, so the report may not match it. Regenerating it is your call.</p>'
            % ('1 report is' if len(old) == 1 else '%d reports are' % len(old),
               'its' if len(old) == 1 else 'their', names))


TEST_SHOWN = ('Investigate today', 'Watch for change')


def priority_rows(p):
    """The story rows the test section lists: any whose version 1 or version 2 outcome is
    Investigate or Watch, differing ones first, then by the higher outcome, then title."""
    rank = {'Investigate today': 2, 'Watch for change': 1, 'Read only': 0}
    out = []
    for r in p.get('stories') or []:
        v2 = (r.get('v2') or {}).get('outcome', r['outcome'])
        if r['outcome'] in TEST_SHOWN or v2 in TEST_SHOWN:
            out.append(r)
    out.sort(key=lambda r: (((r.get('v2') or {}).get('outcome', r['outcome'])) == r['outcome'],
                            -max(rank[r['outcome']], rank[(r.get('v2') or {}).get('outcome', r['outcome'])]),
                            r['title'].lower()))
    return out


def badge(label, outcome):
    return '<span class="pbadge%s">%s: %s</span>' % (' pbadge-i' if outcome == 'Investigate today' else '',
                                                     e(label), e(outcome))


def priority_section(layer, base):
    """(section html, count for the contents list): the newest issue's shadow priority
    marker, version 1 beside version 2 (the scorecard), for the analyst to test against
    their own judgment. It reads the saved issue only. Since 2026-11-17 the daily page
    shows version 1's Investigate today rows; Watch, Read only and version 2 show only here."""
    head = ('<section class="dsec" id="desk-priority"><h2 class="display">Priority test, shadow mode</h2>'
            '<p class="lede">The priority marker as the daily run computed it. Since Nov 17 the daily page shows '
            'version 1\'s Investigate today rows; everything else here is shown only on this desk while it is tested. '
            'Version 1 is the marker of record; version 2 adds the scorecard rows read from the CVE record and '
            'WordPress.org. Read each against what you would actually open. Nothing here changes the issue pages.</p>')
    iss = layer.issues.get(layer.days[0]) if layer.days else None
    p = (iss or {}).get('priority')
    if not p:
        return head + '<p class="empty">The newest issue has no priority marker.</p></section>', 0
    if p.get('error'):
        return head + '<p class="empty">The marker failed on this issue: %s</p></section>' % e(p['error']), 0
    sc = p.get('scorecard') or {}
    c = p.get('counts') or {}
    line = 'Version 1: %d investigate today, %d watch for change, %d read only.' % (
        c.get('Investigate today', 0), c.get('Watch for change', 0), c.get('Read only', 0))
    if sc.get('counts'):
        v = sc['counts']
        lk = sc.get('lookups') or {}
        n = sc.get('differ', 0)
        line += (' Version 2: %d investigate today, %d watch for change, %d read only; %d %s from version 1. '
                 'Lookups: %s, %s, %s.' % (
                     v.get('Investigate today', 0), v.get('Watch for change', 0), v.get('Read only', 0), n,
                     'story differs' if n == 1 else 'stories differ',
                     plural(lk.get('cves', 0), 'CVE record'), plural(lk.get('plugins', 0), 'plugin'),
                     plural(lk.get('errors', 0), 'error')))
    elif sc.get('error'):
        line += ' Version 2 failed: %s.' % sc['error']
    else:
        line += ' Version 2 was off for this issue (no lookups).'
    line += ' Profile: %s.' % p.get('profile', '')
    cards = []
    rows = priority_rows(p)
    for r in rows:
        v = r.get('v2') or {}
        o2 = v.get('outcome', r['outcome'])
        differ = bool(v) and o2 != r['outcome']
        why = v.get('reasons') if differ else r.get('reasons')
        lines = v.get('lines') or {}
        rows_html = ''.join(
            '<details class="prow"><summary><span class="mono">%s</span> scorecard rows</summary><ul class="reasons">%s'
            '</ul></details>' % (e(k), ''.join('<li>%s</li>' % e(x) for x in ls) or '<li>No rows to show.</li>')
            for k, ls in lines.items())
        cards.append(
            '<article class="dcard"><div class="dhead"><h3>%s</h3><span class="pbadges">%s%s%s</span></div>'
            '<ul class="reasons">%s</ul>%s</article>'
            % (story_link(layer, r.get('id'), base, r['title']),
               '<span class="pdiff">Versions differ</span>' if differ else '',
               badge('Version 1', r['outcome']), badge('Version 2', o2) if v else '',
               ''.join('<li>%s</li>' % e(x) for x in why or []), rows_html))
    items = [r for r in p.get('items') or [] if r['outcome'] in TEST_SHOWN]
    if items:
        cards.append('<details class="panel pitems"><summary>%s not linked to a story (version 2 reads no record for '
                     'these, so both versions agree)</summary><ul class="reasons">%s</ul></details>'
                     % (plural(len(items), 'item'),
                        ''.join('<li>%s %s: %s</li>' % (badge('Both', r['outcome']), issue.link(r['title'], r.get('link')),
                                                        e(' '.join(r.get('reasons') or []))) for r in items)))
    # the version 1 line counts unlinked items too, so the quiet line does as well
    # (shadow review, 2026-11-16: '1 investigate, 0 watch, 10 read only' sat above
    # '4 stories read only', the other six being unlinked items)
    quiet = len(p.get('stories') or []) - len(rows)
    quiet_items = len(p.get('items') or []) - len(items)
    quiet_line = '1 story' if quiet == 1 else '%d stories' % quiet
    if quiet_items:
        quiet_line += ' and %s not linked to a story' % plural(quiet_items, 'item')
    body = ('<p class="meta">%s</p>%s<p class="meta">%s read only in both versions, not listed.</p>'
            % (e(line), ''.join(cards) or '<p class="empty">No story reached Watch or Investigate in either version.</p>',
               quiet_line))
    return head + body + '</section>', len(rows)


def desk_page(layer):
    base = layer.deskdir
    daily, weekly = issue_hrefs(layer, base)
    q, cands = layer.queue(), layer.candidates()
    as_of = ('AS OF THE %s ISSUE' % layer.days[0]) if layer.days else 'NO SAVED ISSUE YET'

    folds = itertools.count(1)

    def fold(label, inner, span):
        """A button that opens a hidden full-width row under its own (a details element
        cannot span table columns), and that row."""
        fid = 'fold-%d' % next(folds)
        return ('<button type="button" class="hfold" aria-expanded="false" aria-controls="%s">%s</button>' % (fid, e(label)),
                '<tr class="hrow" id="%s" hidden><td colspan="%d"><ol class="heads">%s</ol></td></tr>' % (fid, span, inner))

    def onfile_row(cve, r, pick=''):
        """One Research on file row; pick is the update checkbox a behind row carries in its CVE cell."""
        status, where = research.status_of(r)
        rep = r['report']
        if rep:
            rep_cell = '<a href="%s">%s</a>' % (e(layer.report_href(cve, base)), e(short(rep['date']) or 'undated'))
            state_cell = {True: 'Published', False: 'Not published', None: 'On file'}[rep['published']]
            if research.stale(r):
                state_cell += ' <span class="stale">older than its research</span>'
        else:
            rep_cell = '<span class="meta">none</span>'
            state_cell = ''
        found = layer.stories_for(cve)
        st = ', '.join(story_link(layer, sid, base, s.get('title') or sid) for sid, s in found) or \
            '<span class="meta">not in Bugatu now</span>'
        grade = (status_chip(status) + issue.zero_day_pair(research.zero_day_of(r))) if status else \
            '<span class="meta">not read</span>'
        return ('<tr id="f-%s"><td class="mono">%s</td><td>%s</td><td class="nw">%s%s</td><td class="nw">%s%s</td><td>%s</td><td>%s</td>'
                '<td>%s</td></tr>' % (e(cve), pick or e(cve), e(r['product']), e(short(r['captured'])),
                                      ('<span class="meta">, %s</span>' % plural(r['sources'], 'source'))
                                      if r['sources'] else '', grade,
                                      ' <span class="meta">(research)</span>' if status and where == 'research' else '',
                                      rep_cell, state_cell, st))

    # Research behind the coverage opens the Research on file table (2026-11-18): a story row
    # with its reasons and its leads folded, then a row per CVE with the update checkbox
    behind, listed = [], set()
    for entry in q:
        rows, above = [], []
        for c in entry['cves']:
            # a CVE in two stories gets one row and one checkbox, under its first story: its request covers both
            if c['cve'] in listed:
                above.append(c['cve'])
                continue
            listed.add(c['cve'])
            reading = change_row(layer.change(c['cve']), c['cve'])
            pick = ('<label class="pick"><input type="checkbox" data-kind="update" data-text="%s"%s>'
                    '<span class="mono">%s</span></label>'
                    % (e(layer.update_request(c['cve'])),
                       (' aria-describedby="%s"' % e(change_id(c['cve']))) if reading else '', e(c['cve'])))
            rows.append(onfile_row(c['cve'], c['research'], pick))
            rows.append(reading)
        notes = [e(x) for x in entry['reasons']]
        likely = change_summary(layer, entry, above)
        if likely:
            notes.append('<strong>%s</strong>' % e(likely))
        pub = [c['cve'] for c in entry['cves'] if (c['research']['report'] or {}).get('published') is True]
        if pub:
            n = len(entry['cves'])
            if len(pub) == n:
                who = 'Its report is' if n == 1 else 'Both reports are' if n == 2 else 'The reports are'
            else:
                who = ('The report for %s is' if len(pub) == 1 else 'The reports for %s are') % ', '.join(pub)
            # as report_note words it: a published report already older than its research is behind now
            if all(research.stale(c['research']) for c in entry['cves'] if c['cve'] in pub):
                notes.append(e('%s published to the cve-reports repo and older than %s research, so that copy is '
                               'already behind.' % (who, 'its' if len(pub) == 1 else 'their')))
            else:
                notes.append(e('%s published to the cve-reports repo, so an update would leave that copy behind.' % who))
        for cve in above:
            notes.append(e('%s is listed above, under its first story; its update request covers this story too.' % cve))
        items = entry['items']
        team = [it for it in items if it['kind'] == 'research']
        rest = [it for it in items if it['kind'] != 'research']
        kinds = [plural(n, w) for n, w in ((len(team), 'research-team page'), (len(rest), 'news or agency item'),
                                           (len(entry['posts']), 'post')) if n]
        btn, leads = fold('Leads for the update: %s' % (', '.join(kinds) or 'none'),
                          ''.join(lead_li(it, lead_label(it)) for it in team + rest) +
                          ''.join(post_li(p) for p in entry['posts']), 7)
        # the CVE rows come before the leads, so opening the leads never pushes the tick boxes down
        behind.append('<tr class="srow" id="q-%s"><td colspan="7"><div class="sline"><strong>%s</strong>%s</div>'
                      '<p class="snote">%s</p>%s</td></tr>%s%s'
                      % (e(entry['story']), story_link(layer, entry['story'], base, entry['title']),
                         lane_chip(entry['lane']), ' '.join(notes), btn, ''.join(rows), leads))

    cand = []
    for g in cands:
        kev = ', '.join('%s in KEV since %s' % (k['cve'], short(k.get('date_added', ''))) for k in g['kev'])
        same = ('Research on file for a CVE of the same product: %s.' % ', '.join(g['same'])) if g['same'] else ''
        meta = ' '.join(x for x in ((kev + '.') if kev else '', same) if x)
        # a shared row links every story it stands for, not only its first
        also = [sid for sid in g.get('stories', [])[1:] if sid]
        also_html = ('<p class="meta">Also on Bugatu as %s.</p>' % ', '.join(
            story_link(layer, sid, base, (layer.stories.get(sid) or {}).get('title') or sid) for sid in also)) if also else ''
        heads = g.get('heads') or []
        # a story with no product name is titled with its CVE id: its newest headline says what it is
        bare = bool(CVE_ONLY.match(g['title']))
        what = heads[0]['title'] if bare and heads else g['title']
        sub = ('<p class="dsub">%s</p>' % issue.link(heads[0]['title'], heads[0]['link'])) if bare and heads else ''
        # a bare title names the row by its own first CVE: the story's titling CVE may have research and be gone
        name = (g['cves'][0] + (' and %d more' % (len(g['cves']) - 1) if len(g['cves']) > 1 else '')) if bare \
            else g['title']
        picks = ''.join('<label class="pick"><input type="checkbox" data-kind="triage" data-text="%s (%s)">'
                        '<span class="mono">%s</span></label>' % (e(c), e(what), e(c)) for c in g['cves'])
        count = '%s%s' % (plural(g['items'], 'item'), (' since %s' % short(g['first_seen'])) if g['first_seen'] else '')
        btn, hrow = fold('Headlines: %s' % plural(len(heads), 'item'),
                         ''.join(lead_li(it, KIND_LABEL.get(it['kind'], '')) for it in heads), 4) if heads else ('', '')
        cand.append('<tr class="crow"><td><strong>%s</strong>%s%s%s</td><td>%s</td><td class="mono"><div class="picks">%s</div></td>'
                    '<td class="nw">%s%s</td></tr>%s'
                    % (story_link(layer, g['story'], base, name), sub,
                       ('<p class="meta">%s</p>' % e(meta)) if meta else '', also_html, lane_chip(g['lane']), picks,
                       e(count), ('<br>' + btn) if btn else '', hrow))

    rest_rows = [onfile_row(cve, r) for cve, r in
                 sorted(layer.research.items(), key=lambda kv: (kv[1]['captured'], kv[0]), reverse=True)
                 if cve not in listed]

    psec, n_p = priority_section(layer, base)
    n_q = layer.behind_count()
    n_c = sum(len(g['cves']) for g in cands)
    n_likely = layer.likely_count() if behind else None
    behind_head = ('<tr class="grp"><th colspan="7" scope="rowgroup">Behind the coverage <span class="meta">%s</span>%s</th></tr>'
                   % ('Research whose story has items dated after the research was captured, oldest capture first. Tick '
                      'a CVE to add an update request to the tray.' if behind else
                      'Nothing behind the coverage: every story with research on file is quiet since its capture.',
                      '' if n_likely is None else '<span class="chgcount">%s likely to change a report, from headlines '
                      'and feed text</span>' % ('No story' if not n_likely else '1 story' if n_likely == 1 else
                                                 '%d stories' % n_likely)))
    rest_head = ('<tr class="grp"><th colspan="7" scope="rowgroup">%s <span class="meta">newest capture first</span>'
                 '</th></tr>' % ('Everything else on file' if behind else 'On file')) if rest_rows else ''
    body = [issue.header(as_of, 'Your queue: candidates for research, then everything on file, behind the coverage '
                                'first. Nothing here runs anything.', 'desk', daily, weekly),
            '<div class="layout wrap">',
            '<nav class="panel toc" aria-label="On your desk"><h2 class="display">On your desk</h2><ol>'
            '<li><a href="#desk-priority">Priority test, shadow mode <span class="n">%d</span></a></li>'
            '<li><a href="#desk-candidates">Candidates for research <span class="n">%d</span></a></li>'
            '<li><a href="#desk-onfile">Research on file <span class="n">%d</span></a></li>'
            '<li class="sub"><a href="#desk-behind">Behind the coverage <span class="n">%d</span></a></li></ol>%s</nav>'
            % (n_p, n_c, len(layer.research), n_q,
               ('<p class="meta"><a href="%s">Back to the newest issue</a></p>' % e(daily)) if daily else ''),
            '<main class="rep">',
            stale_banner(layer, base),
            '<div class="rep-label"><span class="lock">LOCAL ONLY</span> Written by the daily run into the analysis '
            'folder, which is never pushed. Bugatu\'s public pages never read it.</div>',
            psec,
            '<section class="dsec" id="desk-candidates"><h2 class="display">Candidates for research</h2>'
            '<p class="lede">CVEs on this week\'s triage lists with no research on file, in lane order, one row per story '
            '(stories holding the very same items share a row). Ticked CVEs go to cve-batch-triage, which recommends; '
            'full research stays your call.</p>%s</section>'
            % (('<div class="panel tw"><table class="dtable cands"><thead><tr><th>Story</th><th>Lane</th>'
                '<th>CVEs</th><th>In Bugatu</th></tr></thead><tbody>%s</tbody></table></div>' % ''.join(cand)) if cand
               else '<p class="empty">No CVE on this week\'s triage lists lacks research.</p>'),
            '<section class="dsec" id="desk-onfile"><h2 class="display">Research on file</h2>'
            '<p class="lede">Every CVE with research in the analysis folder: first the ones whose story has moved past '
            'the research, then the rest, newest capture first.</p>'
            '<div class="panel tw"><table class="dtable onfile"><thead><tr><th>CVE</th><th>Product</th><th>Research</th>'
            '<th>Exploitation Status</th><th>Report date</th><th>Report status</th><th>Bugatu story</th></tr></thead>'
            '<tbody id="desk-behind">%s%s</tbody><tbody class="rest">%s%s</tbody></table></div></section>'
            % (behind_head, ''.join(behind), rest_head, ''.join(rest_rows)),
            '<section class="dsec" id="desk-how"><h2 class="display">How this page works</h2><div class="panel howp">'
            '<p>Nothing here runs anything. Tick rows, copy the request, and paste it into Claude Code: the paste is '
            'the approval.</p><p>A story leaves Behind the coverage on its own once its research is captured after the '
            'items that put it there. Nothing expires and nothing needs clearing by hand.</p>%s<p>Leads are never '
            'sources: research captures each page live and labels it, and news items only point at the party that did '
            'the work.</p><p>%s</p></div></section>' % (CHANGE_NOTE if n_likely is not None else '', e(AI_NOTE)),
            '</main>',
            '</div>',
            # only the count and the copy message are announced, never the whole request on each tick
            '<div class="tray"><div class="wrap"><span class="tcount" aria-live="polite">Nothing ticked</span>'
            '<button type="button" class="tcopy" disabled>Copy the request</button><span class="tmsg" aria-live="polite"></span>'
            '<details class="tshow"><summary>Show the request</summary><pre class="tpre"></pre></details></div></div>']
    html = issue.page('Your desk, %s' % issue.TITLE, '\n'.join(body), script=TRAY_SCRIPT)
    return html.replace('<body>', '<body class="in-desk">', 1)


TRAY_SCRIPT = """(function(){
var boxes=[].slice.call(document.querySelectorAll('.pick input')),count=document.querySelector('.tcount'),
btn=document.querySelector('.tcopy'),msg=document.querySelector('.tmsg'),pre=document.querySelector('.tpre');
function request(){var up=[],tri=[];boxes.forEach(function(b){if(!b.checked)return;
if(b.getAttribute('data-kind')==='update')up.push(b.getAttribute('data-text'));else tri.push(b.getAttribute('data-text'));});
if(tri.length)up.push('Triage these CVEs with cve-batch-triage, one agent per CVE: '+tri.join(', ')+'. Recommendations only; I decide what gets full research.');
return {n:boxes.filter(function(b){return b.checked;}).length,text:up.join('\\n\\n')};}
function refresh(){var r=request();count.textContent=r.n?(r.n+' ticked'):'Nothing ticked';btn.disabled=!r.n;pre.textContent=r.text;msg.textContent='';}
boxes.forEach(function(b){b.addEventListener('change',refresh);});
[].forEach.call(document.querySelectorAll('button.hfold'),function(b){b.addEventListener('click',function(){
var row=document.getElementById(b.getAttribute('aria-controls'));if(!row)return;
var open=b.getAttribute('aria-expanded')!=='true';b.setAttribute('aria-expanded',open?'true':'false');row.hidden=!open;
var tray=document.querySelector('.tray');if(open&&tray){var t=tray.getBoundingClientRect().top;
if(row.getBoundingClientRect().top>t-60)b.scrollIntoView({block:'start'});}});});
btn.addEventListener('click',function(){var t=request().text;
function blocked(){msg.textContent='Copy was blocked here. Open Show the request and select the text.';}
try{navigator.clipboard.writeText(t).then(function(){msg.textContent='Copied. Paste it into Claude Code.';},blocked);}
catch(err){blocked();}});
refresh();})();"""


# One entry of a report's CVSS cell, in the report skill's shape: score, severity word as
# the record gives it, the vector in code, the provider in parentheses ('assessed' for the
# research's own 4.0 score). Entries are joined by '; ', the CNA's first.
CVSS_ENTRY = re.compile(r'^(\d+(?:\.\d+)?) ([A-Za-z]+), `(CVSS:[^`]+)` \(([^()]+)\)$')


# a CNA that published no score, the cell's first entry then (the report skill's shape)
CVSS_NONE = re.compile(r'^none published \(([^()]+)\)$')


def cvss_entries(cell):
    """[(score, severity, vector, provider)] for each entry of a CVSS cell, or None when
    any entry is in another shape (the page then shows the cell as written). A first entry
    "none published (<CNA>)" comes back as (None, None, None, '<CNA>') when assessed entries
    follow it."""
    out = []
    for i, part in enumerate(cell.split('; ')):
        m = CVSS_ENTRY.match(part.strip())
        n = CVSS_NONE.match(part.strip()) if i == 0 and not m else None
        if n:
            out.append((None, None, None, n.group(1)))
            continue
        if not m:
            return None
        out.append(m.groups())
    return out if any(x[0] for x in out) else None


def reason_html(s):
    """An assessed score's reasoning as escaped text, its backtick spans as code: no link, image
    or tag in it reaches the page (it is copied from the research, and the page is public)."""
    return ''.join('<code>%s</code>' % esc(p) if i % 2 else esc(p) for i, p in enumerate(re.split(r'`([^`\n]*)`', s)))


def reason_for(vec, by, reasons):
    """(version, reasoning) for an entry, assessed entries only, matched by the vector's
    version; (None, None) when there is none."""
    if by != 'assessed' or not reasons:
        return None, None
    m = re.match(r'CVSS:(\d)\.(\d)/', vec or '')
    if not m:
        return None, None
    ver = '3.1' if m.group(1) == '3' else '%s.%s' % m.groups()
    return (ver, reasons[ver]) if ver in reasons else (None, None)


def facts(status, cvss, dates, show_status=True, zero='', reasons=None):
    """The thin line under a report page's title (2026-11-10, the analyst: the tiles that
    replaced the first CVSS line on 2026-11-05 took a lot of space, the report date's
    most of all). One line of label and value pairs, the dates, [(label, text)], each when
    the text is there, then on a line of its own the CVSS lifted from the key facts
    (render_md): one row per score, its score and severity bold, its provider beside them
    once, and its vector to the right in small muted type, wrapping only after a slash
    (2026-11-12, the analyst: the vectors on their own line below repeated each provider,
    "is 2 places really necessary? these can be combined"). A cell not in the report
    skill's shape shows on that line as written. The Exploitation Status leads the line
    only when show_status is set: a report written since 2026-11-10 carries it as its
    Executive Summary's first bullet, so the line leaves it there, and an older report,
    whose rating line sat under the title and is dropped from the body, keeps it here.
    zero, the report's Zero-Day answer, follows it as an item of its own, a Yes with its
    dates (2026-11-12). reasons, from render_md, puts each assessed score's reasoning under
    its vector as a closed native dropdown, "Why assessed" (report skill version 2026-11-25.2);
    the line is then a div, since a dropdown cannot sit in a paragraph."""
    def fact(label, value, cls='fi'):
        return '<span class="%s"><span class="fk">%s</span> %s</span>' % (cls, esc(label), value)

    def line(items, tag='p'):
        return '<%s class="fline">%s</%s>' % (tag, ''.join(items), tag) if items else ''
    parts = [fact('Exploitation Status', status_chip(status))] if show_status else []
    if show_status and issue.zero_day(zero):
        parts.append(fact('Zero-Day', issue.zero_day(zero, full=True)))
    parts += [fact(label, e(text)) for label, text in dates if text]
    cvss_line = ''
    if cvss:
        # A line of its own under the dates: a vector never fits beside them, and wrapped
        # there it would open its line on the divider. Spans only, since a block element
        # would close the <p> early; the spaces keep copied text and screen readers from
        # running a provider into its vector.
        # A dropdown (report skill version 2026-11-25.2) makes the line a div instead.
        entries = cvss_entries(cvss)
        used = []

        def dropdown(text, ver, label='Why assessed'):
            # the hidden words tell two dropdowns apart in a screen reader's list of controls
            return (' <details class="why"><summary>%s<span class="vh">, CVSS %s score</span></summary>'
                    '<span class="wt">%s</span></details>' % (esc(label), esc(ver), reason_html(text)))

        def entry(s, sev, vec, by):
            if s is None:
                return '<span class="cn">none published (%s)</span>' % esc(by)
            out = ('<span class="cs"><strong>%s %s</strong> <span class="by">(%s)</span></span> <code class="vec">%s'
                   '</code>' % (esc(s), esc(sev), esc(by), '/<wbr>'.join(esc(x) for x in vec.split('/'))))
            ver, text = reason_for(vec, by, reasons)
            if text and ver not in used:
                used.append(ver)
                out += dropdown(text, ver)
            return out
        value = (' '.join(entry(*x) for x in entries) if entries else '<span class="cv">%s</span>' % inline(cvss))
        # a reasoning no entry carries (a cell in another shape) still shows, never dropped, in
        # the same grid so it sits under the cell as the others do
        left = ''.join(dropdown(t, k, 'Why assessed, CVSS %s' % k) for k, t in sorted((reasons or {}).items())
                       if k not in used)
        if entries or left:
            value = '<span class="cvs">%s%s</span>' % (value, left)
        cvss_line = line([fact('CVSS', value, 'fi fcv')], 'div' if reasons else 'p')
    return '<div class="facts">%s%s</div>' % (line(parts), cvss_line)


def inline_status(md):
    """True when the report carries its rating as the Executive Summary's first bullet
    (written since 2026-11-10), so the line under the title leaves it out."""
    return bool(research.RATING_BULLET.search(md or ''))


def shown_as(how, cvss, body='', md=''):
    """The report label's last sentence; how is 'written' (the desk's working copy) or
    'published' (the cve-reports copy). It names what Bugatu moves, adds or leaves out: the
    CVSS row it moves to the top, the source counts it adds beside the In the Wild
    subheadings (2026-11-10), when body, the rendered sections, carries any, and an older
    report's visible provenance footer, when md, the report's Markdown, has one. A footer
    written as a hidden comment is hidden by the report itself, so it goes unmentioned. The
    "Fact | Detail" header row a report carries over its key facts since 2026-11-18 is left
    out too, since the page shows those rows as labels and values (UI review, 2026-11-18)."""
    done = (['its CVSS row moved to the top'] if cvss else []) + \
        (['its assessed-score reasoning moved under each assessed score'] if cvss and REASONING_ROW.search(md or '') else []) + \
        (['a source count added beside each In the Wild subheading'] if '<span class="n">' in body else []) + \
        (['its Key Facts header row left out'] if KEY_FACTS_HEADER_ROW.search(md or '') else []) + \
        (['its provenance footer left out'] if VISIBLE_FOOTER.search(md or '') else [])
    if done:
        # commas and one final "and", no serial comma (AP): "a and b and c" let "left out" read
        # as attaching to the source counts Bugatu adds (UI review, 2026-11-19)
        said = done[0] if len(done) == 1 else '%s and %s' % (', '.join(done[:-1]), done[-1])
        return 'Shown as %s, with %s; Bugatu changes nothing else in it.' % (how, said)
    return 'Shown as %s; Bugatu changes nothing in it.' % how


def report_parts(md):
    """A report's Markdown as (title, contents list items, header, sections, CVSS cell),
    the long reference tables folded and the CVSS row lifted out of the key facts for the
    block under the title (facts): the same on the desk's report pages and on Bugatu's
    public ones (reportpages.py). A section's ### subheadings, which only In the Wild
    Reports carries, follow it in the contents list, indented (the analyst, 2026-11-10);
    a folded section's would point into a closed fold, so they stay out. Since 2026-11-10
    each In the Wild subheading also says how many sources sit under it, counted by the
    paragraphs that open on a source, and the Executive Summary's rating word is chipped
    as the Exploitation Status always was."""
    title, head, sections, cvss, reasons = render_md(md)
    toc, body = [], []
    for sid, name, chunks in sections:
        if name == FOOTER:
            continue
        toc.append('<li><a href="#%s">%s</a></li>' % (e(sid), esc(name)))
        inner = ''.join(chunks)
        if name not in FOLD:
            toc.extend('<li class="sub"><a href="#%s">%s</a></li>' % (hid, re.sub(r'<[^>]+>', '', label))
                       for hid, label in SUBHEAD.findall(inner))
        if name == ITW:
            inner = count_sources(inner)
        if name == SUMMARY:
            # the rating word chipped, as everywhere else the status shows (2026-11-12)
            inner = RATING_LI.sub(lambda m: '<li><strong>Exploitation Status:</strong> %s' % grade_chip(m.group(1)),
                                  inner, 1)
        if name in FOLD:
            n = inner.count('<li>') if name == 'Sources' else count_rows(chunks)
            miles = inner.count('<tr class="mile">')
            note = ' (%d milestone%s marked)' % (miles, '' if miles == 1 else 's') if miles else ''
            what = '%d %s' % (n, FOLD[name])
            # since report skill version 2026-11-25.2 the published lists sit under the IoC
            # table as list lines, named apart from the indicators the table counts
            lists = inner.count('<li>') if name == 'Indicators of Compromise' else 0
            if lists:
                some = '%d published list%s' % (lists, '' if lists == 1 else 's')
                what = '%s and %s' % (what, some) if n else some
            # "Show all 1 published list" reads as a slip (the ui review of PR B)
            show = 'Show' if lists == 1 and not n else 'Show all'
            inner = '<details><summary>%s %s%s</summary>%s</details>' % (show, what, note, inner)
        body.append('<section class="rsec" id="%s"><h2 class="display">%s</h2>%s</section>' % (e(sid), esc(name), inner))
    return title, ''.join(toc), ''.join(head), ''.join(body), cvss, reasons


def report_page(layer, cve):
    r = layer.research[cve]
    rep = r['report']
    base = os.path.join(layer.deskdir, 'reports')
    title, toc, head, body, cvss, reasons = report_parts(rep['text'])
    status, _ = research.status_of(r)
    since, posts, sids = [], [], []
    found = layer.leads(cve)
    if found:
        _, sids, since, posts = found
    since_html = ''.join(lead_li(it, lead_label(it)) for it in since)
    stories = ', '.join(story_link(layer, sid, base, (layer.stories.get(sid) or {}).get('title') or sid) for sid in sids)
    aside = ['<section class="panel"><h2 class="display">Since this research</h2>']
    if not sids:
        aside.append('<p>No Bugatu story carries this CVE now.</p>')
    elif since:
        anchor = layer.queue_anchor(cve)
        aside.append('<p>%s in %s in Bugatu dated after the research was captured (%s). Headlines are the '
                     'outlets\' own; the report has not read them.</p><ol class="heads">%s</ol>'
                     '<p class="meta">Updating the research is your call; nothing runs on its own. <a href="../index.html%s">'
                     'On your desk</a></p>' % (plural(len(since), 'item'), stories, e(short(r['captured'])),
                                                since_html, e('#' + anchor) if anchor else ''))
    else:
        aside.append('<p>Nothing in %s in Bugatu is dated after the research was captured (%s).</p>'
                     % (stories, e(short(r['captured']))))
    aside.append('</section>')
    daily, weekly = issue_hrefs(layer, base)
    page_body = [
        issue.header('ANALYST REPORT', 'An AI-drafted report from your research, shown as written.', 'report', daily,
                     weekly),
        '<div class="layout wrap">',
        '<nav class="panel toc" aria-label="In this report"><h2 class="display">In this report</h2><ol>%s</ol>'
        '<p class="meta"><a href="../index.html">Back to your desk</a></p></nav>' % toc,
        '<main class="rep">',
        '<p class="crumbs mono">BUGATU / <a href="../index.html">YOUR DESK</a> / %s</p>' % e(cve),
        '<div class="rep-label"><span class="lock">LOCAL ONLY</span> Analyst report, AI-drafted from the analyst\'s '
        'research for working use and not reviewed. %s</div>' % shown_as('written', cvss, body, rep['text']),
        '<article class="panel rep-body"><h1 class="rep-title">%s</h1>' % esc(title),
        facts(status or 'not read', cvss, [('Report', short(rep['date']) or 'undated'),
                                           ('Research captured', short(r['captured']))],
              not inline_status(rep['text']), rep.get('zero_day'), reasons=reasons),
        head, body, '</article></main>',
        '<aside>%s</aside>' % ''.join(aside),
        '</div>']
    return issue.page('%s report, %s' % (cve, issue.TITLE), '\n'.join(page_body))


def write(layer):
    """Write the desk and every report page into the analysis folder's desk/ folder, which
    ignores itself in git. Report pages for reports that no longer exist are removed."""
    rdir = os.path.join(layer.deskdir, 'reports')
    os.makedirs(rdir, exist_ok=True)
    with io.open(os.path.join(layer.deskdir, '.gitignore'), 'w', encoding='utf-8', newline='') as f:
        f.write('# written by the Bugatu daily run; never versioned\n*\n')
    pages = {}
    saved, issue.LOCAL = issue.LOCAL, Overlay(layer, layer.deskdir)
    try:
        for cve, r in sorted(layer.research.items()):
            if r['report']:
                pages[os.path.join(rdir, '%s.html' % cve)] = report_page(layer, cve)
        pages[os.path.join(layer.deskdir, 'index.html')] = desk_page(layer)
    finally:
        issue.LOCAL = saved
    for path, text in pages.items():
        with io.open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(text)
    for n in os.listdir(rdir):
        if n.endswith('.html') and os.path.join(rdir, n) not in pages:
            os.remove(os.path.join(rdir, n))
    return os.path.join(layer.deskdir, 'index.html')
