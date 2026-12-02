# -*- coding: utf-8 -*-
"""The private research layer: what the analyst's own CVE research says about Bugatu's stories.

Reads the folder the CVE skills write (cve-assisted-research and cve-assisted-reports) and
joins it to the digest's saved stories. It never fetches, never calls a model and never
writes into the research. It adds three things, all on this computer only:

- a LOCAL ONLY link to the desk, with a count, in the masthead of every page, and the
  reports not yet published added to the teal report chips, Exploitation Status lines
  and Recent reports panel that published reports get on every page (published.py;
  the research box came off the cards 2026-11-02, a Report chip came back 2026-11-03
  and became the id chip itself 2026-11-04);
- the desk, a page written into <analysis folder>/desk/ that lists research behind the
  coverage (with its leads), candidates for research, and every CVE with research on file;
- each report rendered as a page in Bugatu's look, in the same private folder.

The layer is on only when the DIGEST_ANALYSIS_DIR environment variable names an existing
folder. A fresh clone and the public showcase have no such folder, so their pages render
exactly as before. The path never lives in keys.json or feeds.json, which ship publicly.

Digest items are leads, never sources: a research-team page is a candidate for the
update's new-source pass, a news item points at the party that did the work, and a social
post is unverified. Nothing here runs research; the desk builds a request for the analyst
to paste into Claude Code, and the paste is the approval.
"""
import io, json, os, re, sys
from datetime import date
from pathlib import Path

import change_check

ENV = 'DIGEST_ANALYSIS_DIR'
RESEARCH_DIR = 'cve-assisted-research'
REPORTS_DIR = 'cve-assisted-reports'
DESK_DIR = 'desk'
# the cve-reports repo that displays published reports (public since 2026-11-29), beside the
# analysis folder when it exists
PUBLISHED_DIR = os.path.join('..', 'cve-reports', 'reports')

RESEARCH_NAME = re.compile(r'^(CVE-\d{4}-\d{4,7})_(.+?)_assisted-research(?:_v(\d+))?\.md$')
REPORT_NAME = re.compile(r'^(CVE-\d{4}-\d{4,7})_(.+?)_assisted-report(?:_v(\d+))?\.md$')
DATE_LINE = re.compile(r'^\*\*(?:Analysis|Research) date:\*\*(.*)$', re.M)
# a report's rating line: under the title in reports written before 2026-11-10 (STATUS_LINE,
# which the report page drops from the body), the Executive Summary's first bullet since
# (RATING_BULLET, which stays in it); STATUS_ANY reads either, for reports only
STATUS_LINE = re.compile(r'^\*\*Exploitation Status:\*\*(.*)$', re.M)
RATING_BULLET = re.compile(r'^[-*] \*\*Exploitation Status:\*\*(.*)$', re.M)
STATUS_ANY = re.compile(r'^(?:[-*] )?\*\*Exploitation Status:\*\*(.*)$', re.M)
# the Executive Summary's Zero-Day bullet, right after the rating line (since 2026-11-12), and
# since report skill version 2026-11-19.2 the first sub-bullet under the rating line
ZERO_DAY_BULLET = re.compile(r'^ {0,4}[-*] \*\*Zero-Day:\*\*(.*)$', re.M)
REPORT_DATE = re.compile(r'^\*\*Report date:\*\*(.*)$', re.M)
REPORT_RESEARCH = re.compile(r'^\*\*Research:\*\*[^,\n]*,\s*sources captured\s*(.+?)\s*$', re.M)
URL = re.compile(r'https?://[^\s)\]>"\'`|<]+')
ISO = re.compile(r'\b(\d{4})-(\d{2})-(\d{2})\b')
LONG_DATE = re.compile(r'\b(January|February|March|April|May|June|July|August|September|October|November|December)'
                       r' (\d{1,2}), (\d{4})\b')
MONTHS = 'January February March April May June July August September October November December'.split()

# a story with no product name is titled with its bare CVE id
CVE_TITLE = re.compile(r'CVE-\d{4}-\d+$', re.I)
LEAD_KINDS = {'research': 'Research team', 'agency': 'Agency', 'news': 'News', 'social': 'Social post'}


def analysis_dir(env=None):
    """The analysis folder, or None when the layer is off: the variable unset or empty, or
    naming a folder that does not exist or holds no research folder."""
    p = (os.environ if env is None else env).get(ENV, '').strip()
    if not p:
        return None
    p = os.path.abspath(os.path.expanduser(p))
    return p if os.path.isdir(os.path.join(p, RESEARCH_DIR)) else None


# ---------------------------------------------------------------------------- reading

def dates_in(text):
    """Every date in text as YYYY-MM-DD, ISO or 'October 21, 2026' form."""
    out = []
    for y, m, d in ISO.findall(text or ''):
        try:
            out.append(date(int(y), int(m), int(d)).isoformat())
        except ValueError:
            pass
    for mon, d, y in LONG_DATE.findall(text or ''):
        try:
            out.append(date(int(y), MONTHS.index(mon) + 1, int(d)).isoformat())
        except ValueError:
            pass
    return out


def norm(u):
    """A URL for comparison: no scheme, no www., no fragment, no trailing slash, lower case."""
    u = re.sub(r'^https?://(www\.)?', '', (u or '').strip(), flags=re.I).split('#')[0].rstrip('/')
    return u.lower()


def short(iso):
    """'2026-10-27' as 'Oct 27'."""
    if not iso:
        return ''
    y, m, d = iso[:10].split('-')
    return '%s %d' % (MONTHS[int(m) - 1][:3], int(d))


def read(path):
    with io.open(path, encoding='utf-8') as f:
        return f.read()


def newest_files(folder, pattern):
    """{CVE: (product, filename)}, the highest _vN of each CVE, from the folder's top level
    only (an _archive folder is skipped)."""
    best = {}
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return {}
    for n in names:
        m = pattern.match(n)
        if not m or not os.path.isfile(os.path.join(folder, n)):
            continue
        v = int(m.group(3) or 1)
        if m.group(1) not in best or v > best[m.group(1)][0]:
            best[m.group(1)] = (v, m.group(2), n)
    return {cve: (prod, n) for cve, (v, prod, n) in best.items()}


def read_sidecar(path):
    try:
        with io.open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def research_record(adir, cve, product, name):
    """One CVE's research as the layer needs it: the latest capture date, the grade, the
    source count, every URL the file holds, and its report if one exists."""
    rdir = os.path.join(adir, RESEARCH_DIR)
    text = read(os.path.join(rdir, name))
    # only the dates before any parenthesis: '2026-09-26 (hand-corrected 2026-10-05: ...)' was captured on the 26th
    dates = [x for line in DATE_LINE.findall(text) for x in dates_in(line.split('(')[0])]
    side = read_sidecar(os.path.join(rdir, name[:-3] + '.sidecar.json'))
    grade, nsources = '', None
    urls = {norm(u.rstrip('.,;:')) for u in URL.findall(text)}
    # what the report-change check reads (2026-11-23): the title's flaw name, the code labels and the bypass fact
    h1 = re.search(r'^# (.+)$', text, re.M)
    title, labels, bypass = (h1.group(1).strip() if h1 else ''), None, None
    if side:
        if isinstance(side.get('title'), str) and side['title'].strip():
            title = side['title'].strip()
        # None, not [], for a code field that is missing or not a list: 'no public code' would
        # then be a claim the sidecar never made (code review, 2026-11-23)
        code = side.get('code')
        labels = [c['label'] for c in code if isinstance(c, dict) and isinstance(c.get('label'), str)] \
            if isinstance(code, list) else None
        claim = (side.get('fix_facts') or {}).get('bypass_or_incomplete_fix_claim') \
            if isinstance(side.get('fix_facts'), dict) else None
        if isinstance(claim, dict) and isinstance(claim.get('found'), bool):
            bypass = claim['found']
    if side:
        grade = ((side.get('exploitation') or {}).get('aggregate') or '').strip()
        srcs = side.get('sources') or []
        nsources = len(srcs)
        for s in srcs:
            iso = ((s.get('dates') or {}).get('Captured') or {}).get('iso')
            dates += dates_in(iso if isinstance(iso, str) else '')
            for u in (s.get('urls') or []) + (s.get('captured_from') or []):
                urls.add(norm(u))
    return {'cve': cve, 'product': product.replace('-', ' '), 'file': name, 'captured': max(dates) if dates else '',
            'grade': grade, 'sources': nsources, 'urls': urls - {''}, 'report': None,
            'title': title, 'code_labels': labels, 'bypass_found': bypass, 'sidecar': bool(side)}


def report_record(adir, name, published_dir):
    text = read(os.path.join(adir, REPORTS_DIR, name))
    status = STATUS_ANY.search(text)
    zero = ZERO_DAY_BULLET.search(text)
    rdate = REPORT_DATE.search(text)
    rcap = REPORT_RESEARCH.search(text)
    rdates = dates_in(rdate.group(1)) if rdate else []
    pub = None
    if published_dir and os.path.isdir(published_dir):
        pub = os.path.exists(os.path.join(published_dir, name))
    return {'file': name, 'status': status.group(1).replace('*', '').strip() if status else '',
            'zero_day': zero.group(1).replace('*', '').strip() if zero else '',
            'date': rdates[0] if rdates else '', 'captured': max(dates_in(rcap.group(1))) if rcap and
            dates_in(rcap.group(1)) else '', 'published': pub, 'text': text}


def scan(adir, log=None):
    """{CVE: research record} for every CVE with research in the analysis folder. A file
    that cannot be read costs its own CVE, never the others."""
    out = {}
    for cve, (prod, name) in newest_files(os.path.join(adir, RESEARCH_DIR), RESEARCH_NAME).items():
        try:
            out[cve] = research_record(adir, cve, prod, name)
        except Exception as e:
            if log:
                log('research layer: %s left out, %s: %s' % (name, type(e).__name__, e))
            continue
    published = os.path.normpath(os.path.join(adir, PUBLISHED_DIR))
    for cve, (prod, name) in newest_files(os.path.join(adir, REPORTS_DIR), REPORT_NAME).items():
        if cve in out:
            try:
                out[cve]['report'] = report_record(adir, name, published)
            except Exception as e:
                if log:
                    log('research layer: report %s left out, %s: %s' % (name, type(e).__name__, e))
    return out


def status_of(r):
    """(the Exploitation Status to show, where it comes from): the report's header line when
    a report exists, which copies the research's aggregate, else the research's own."""
    if r['report'] and r['report']['status']:
        return r['report']['status'], 'report'
    return r['grade'], 'research'


def zero_day_of(r):
    """The report's Zero-Day answer ('No', or 'Yes, exploited ...'), or '' with no report
    or none in it; the research's own Zero-Day Status is not read here."""
    return (r.get('report') or {}).get('zero_day') or ''


def stale(r):
    """True when the CVE's report is older than its research: the research was captured
    after the report's date, so the report may no longer say what the research says.

    The report's own date is the yardstick, not its 'sources captured' line: research
    dates its file on the research day, which can be a day after its source captures
    (research on the 21st from sources captured on the 20th, and a report dated the 21st),
    so the capture line would flag a report written from the newest research. Same-day research and report count as current."""
    rep = r.get('report')
    return bool(rep and rep.get('date') and r.get('captured') and r['captured'] > rep['date'])


# ---------------------------------------------------------------------------- the layer

class Layer:
    """The research folder joined to the digest's saved stories and issues.

    stories is the saved story state ({story id: story}); issues is {date: saved issue};
    kinds maps a feed name to its kind (research, agency, news, social); outdir is where
    the issue pages are written."""

    def __init__(self, adir, stories, issues, kinds, outdir, log=None):
        self.adir = adir
        self.log = log
        # the report-change check on each CVE behind the coverage (change_check.py, 2026-11-23)
        self.check_changes = True
        self._change = {}
        self._lane_reader = None
        self.deskdir = os.path.join(adir, DESK_DIR)
        self.research = scan(adir, log)
        self.stories = stories or {}
        self.issues = issues or {}
        self.kinds = kinds or {}
        self.outdir = outdir
        self.days = sorted(self.issues, reverse=True)
        self._rows, self._posts, self._where = {}, {}, {}
        for day in self.days:  # newest first, so the newest copy of a row wins
            iss = self.issues[day]
            for ln in iss.get('lanes', []):
                for c in ln.get('cards', []):
                    self._where.setdefault(c.get('id'), (day, ln))
                    for r in c.get('items', []):
                        self._rows.setdefault(norm(r.get('link')), r)
                    for p in c.get('social') or []:
                        self._posts.setdefault(c.get('id'), {}).setdefault(norm(p.get('link')), p)
                for r in ln.get('compact', []):
                    self._rows.setdefault(norm(r.get('link')), r)
                    if r.get('story'):
                        self._where.setdefault(r['story'], (day, ln))
        self._queue = None

    # --- joins

    def stories_for(self, cve):
        return [(sid, s) for sid, s in sorted(self.stories.items()) if cve in (s.get('keys') or [])]

    def since(self, sid, captured, urls=frozenset()):
        """The story's items dated after the capture day, newest first, each with its feed
        kind and whether the research file already holds its URL.

        The day is the one stories.json keeps for the item: its publication date, or the run
        day when the feed gave none. An item dated after the capture is one the research
        could not have read. Captures have only a day, so an item dated on the capture day
        is left out: it may have been read. The link is the feed's own, as the saved issue
        shows it; stories.json keeps a lower-cased key, which a case-sensitive server or
        update_plan.py --known would not recognize."""
        if not captured:
            return []
        return [it for it in self._items(sid, urls) if it['day'] > captured]

    def headlines(self, sid):
        """Every item the story holds, newest first, in the same shape as since(): what a
        candidate's story is about when its title is only a CVE id."""
        return self._items(sid)

    def _items(self, sid, urls=frozenset()):
        s = self.stories.get(sid) or {}
        out = []
        for u, day in (s.get('seen') or {}).items():
            r = self._rows.get(norm(u)) or {}
            # summary and notes feed the report-change check; unread is a lead whose saved issue is missing
            out.append({'link': r.get('link') or u, 'day': day[:10], 'source': r.get('source', ''), 'date': r.get('date') or short(day),
                        'title': r.get('title') or u, 'kind': self.kinds.get(r.get('source', ''), ''),
                        'cited': norm(u) in urls, 'summary': r.get('summary') or '',
                        'notes': [n for n in r.get('notes') or [] if isinstance(n, str)], 'unread': not r,
                        # the flags under which lane_detail reads no lane (relay, X mirror); a saved
                        # row's 'kev' is the story's KEV chip ('KEV, added Nov 10'), not a KEV row,
                        # so it is not carried: change_check knows a KEV row by its source
                        'relay': bool(r.get('relay')), 'mirror': bool(r.get('mirror'))})
        out.sort(key=lambda x: (x['day'], x['title']), reverse=True)
        return out

    def posts_since(self, sid, captured):
        ps = [p for p in (self._posts.get(sid) or {}).values() if captured and (p.get('published') or '')[:10] > captured]
        return sorted(ps, key=lambda p: p.get('published') or '', reverse=True)

    def kev_since(self, sid, cve, captured):
        s = self.stories.get(sid) or {}
        return [k for k in s.get('kev') or [] if k.get('cve') == cve and captured and (k.get('date_added') or '') > captured]

    def lane_of(self, sid):
        w = self._where.get(sid)
        return w[1] if w else None

    def story_page(self, sid):
        """The newest issue page that carries the story's card or row, as (date, anchor)."""
        w = self._where.get(sid)
        return (w[0], sid) if w else None

    # --- the queue

    def queue(self):
        """Behind the coverage (the first rows of the desk's Research on file table since
        2026-11-18): one entry per story whose research CVEs took items
        after their capture, oldest capture first. An entry leaves on its own once the
        research is captured after the items that put it there."""
        if self._queue is not None:
            return self._queue
        entries = {}
        for cve, r in sorted(self.research.items()):
            for sid, s in self.stories_for(cve):
                items = self.since(sid, r['captured'], r['urls'])
                if not items:
                    continue
                e = entries.setdefault(sid, {'story': sid, 'title': s.get('title') or sid, 'cves': []})
                e['cves'].append({'cve': cve, 'research': r, 'items': items,
                                  'posts': self.posts_since(sid, r['captured']),
                                  'kev': self.kev_since(sid, cve, r['captured'])})
        out = []
        for e in entries.values():
            e['captured'] = min(c['research']['captured'] for c in e['cves'])
            first = min(e['cves'], key=lambda c: c['research']['captured'])
            e['items'], e['posts'] = first['items'], first['posts']
            e['lane'] = self.lane_of(e['story'])
            e['reasons'] = self.reasons(e)
            out.append(e)
        out.sort(key=lambda e: (e['captured'], e['title']))
        self._queue = out
        return out

    def reasons(self, e):
        items = e['items']
        by_day = {}
        for it in items:
            by_day[it['day']] = by_day.get(it['day'], 0) + 1
        days = ', '.join('%d on %s' % (n, short(d)) for d, n in sorted(by_day.items()))
        out = ['%d item%s dated after the research was captured on %s (%s).'
               % (len(items), '' if len(items) == 1 else 's', short(e['captured']), days)]
        cited = [it for it in items if it['cited']]
        if cited:
            out.append('%s the research already cites came up in the coverage again after the capture, so it '
                       'may have been revised: %s.' % ('A page' if len(cited) == 1 else '%d pages' % len(cited),
                                                       ', '.join(sorted({it['source'] or it['link'] for it in cited}))))
        team = [it for it in items if it['kind'] == 'research' and not it['cited']]
        if team:
            out.append('%d research-team page%s since: %s.' % (len(team), '' if len(team) == 1 else 's',
                                                             ', '.join(sorted({it['source'] for it in team}))))
        for c in e['cves']:
            for k in c['kev']:
                out.append('CISA added %s to KEV on %s, after the research was captured.' % (c['cve'],
                                                                                           short(k['date_added'])))
        if e['posts']:
            out.append('%d social post%s since.' % (len(e['posts']), '' if len(e['posts']) == 1 else 's'))
        return out

    def leads(self, cve):
        """(research record, story ids, items since, posts since) for one CVE, or None when
        it has no research on file."""
        r = self.research.get(cve)
        if not r:
            return None
        items, posts, seen, sids = [], [], set(), []
        for sid, s in self.stories_for(cve):
            sids.append(sid)
            for it in self.since(sid, r['captured'], r['urls']):
                if norm(it['link']) not in seen:
                    seen.add(norm(it['link']))
                    items.append(it)
            for p in self.posts_since(sid, r['captured']):
                if norm(p.get('link')) not in seen:
                    seen.add(norm(p.get('link')))
                    posts.append(p)
        items.sort(key=lambda x: (x['day'], x['title']), reverse=True)
        return r, sids, items, posts

    def change(self, cve):
        """The report-change check's reading for one research CVE (change_check.indicate),
        from the same leads its update request carries and its KEV entries since the
        capture; None when the check is off, the CVE has no research, or the check fails
        (the desk then shows the row as it did before the check, and the log says why)."""
        if not self.check_changes:
            return None
        if cve not in self._change:
            got = None
            try:
                found = self.leads(cve)
                if found:
                    r, sids, items, posts = found
                    kev, seen = [], set()
                    for sid in sids:
                        for k in self.kev_since(sid, cve, r['captured']):
                            if k.get('date_added') not in seen:
                                seen.add(k.get('date_added'))
                                kev.append(k)
                    got = change_check.indicate(r, items, kev, posts, reader=self.lane_reader())
            except Exception as ex:
                if self.log:
                    self.log('research layer: the report-change check left %s out, %s: %s' % (cve, type(ex).__name__, ex))
            self._change[cve] = got
        return self._change[cve]

    def lane_reader(self):
        """Bugatu's own lane word rules (digest.lane_detail) as a reader for the report-change
        check: ('attack' or 'probe', the words) for an item, or None. The saved issues keep
        a lane note on only some of a card's items (none before Nov 2), so the notes alone
        missed attacks the notes did not mark. None when the rules cannot load."""
        if self._lane_reader is None:
            self._lane_reader = False
            try:
                # the running digest when the desk is built by 'python digest.py', so the
                # module is not loaded a second time; imported here, not at the top, since
                # digest imports this module
                main = sys.modules.get('__main__')
                if main is not None and callable(getattr(main, 'lane_detail', None)):
                    digest = main
                else:
                    import digest
                here = os.path.dirname(os.path.abspath(__file__))
                with io.open(os.path.join(here, 'keys.json'), encoding='utf-8') as f:
                    keys = json.load(f)
                try:
                    with io.open(os.path.join(here, 'feeds.json'), encoding='utf-8') as f:
                        fj = json.load(f)
                        # live or retired: a retired sensor's saved posts still read as sightings
                        sensors = {x['name'] for x in fj['feeds'] + (fj.get('retired_feeds') or [])
                                   if isinstance(x, dict) and x.get('telemetry')}
                except (OSError, ValueError, KeyError, TypeError):
                    sensors = set()

                def read(it):
                    hits = digest.lane_detail({'title': it.get('title') or '', 'summary': it.get('summary') or '',
                                               'source': it.get('source') or '',
                                               'telemetry': (it.get('source') or '') in sensors,
                                               'relay': bool(it.get('relay')), 'mirror': bool(it.get('mirror'))},
                                              keys)
                    if 'exploited' in hits:
                        return 'attack', hits['exploited'][0]
                    if 'probing' in hits:
                        return 'probe', hits['probing'][0]
                    return None
                self._lane_reader = read
            except Exception as ex:
                if self.log:
                    self.log('research layer: the lane word rules did not load for the report-change check, %s: %s'
                             % (type(ex).__name__, ex))
        return self._lane_reader or None

    def likely_count(self):
        """Stories behind the coverage with at least one CVE likely to change its report, or
        None when the check is off or failed on any of them, so the desk never says 'No
        story' for a check that did not run. A CVE in two stories counts once, under its first
        story, where the desk lists it (code review, 2026-11-23); its reading covers the
        leads of both, as its update request does."""
        seen, reads = set(), []
        for e in self.queue():
            reads.append([self.change(c['cve']) for c in e['cves'] if c['cve'] not in seen])
            seen.update(c['cve'] for c in e['cves'])
        if any(r is None for rs in reads for r in rs):
            return None
        return sum(1 for rs in reads if any(r['tier'] == change_check.LIKELY for r in rs))

    def queue_anchor(self, cve):
        """The desk entry that carries this CVE's checkbox, or None."""
        for e in self.queue():
            if any(c['cve'] == cve for c in e['cves']):
                return 'q-' + e['story']
        return None

    def update_request(self, cve):
        r, sids, items, posts = self.leads(cve)
        lines = ['Update the research on %s %s with cve-assisted-research update mode. Leads from Bugatu since the '
                 'research was captured on %s. None is a source until it is captured and labeled:'
                 % (r['product'], cve, short(r['captured']))]
        # the check's Likely reasons first, flagged by Bugatu's rules with no headline words; the leads
        # below stay leads. Every link is a plain web address or left out (change_check.safe_link)
        lines += change_check.request_lines(self.change(cve))
        link = change_check.safe_link
        for it in items:
            if it['kind'] == 'research':
                lines.append('- Research-team page%s: %s' % (' the research already cites, may be revised'
                                                             if it['cited'] else '', link(it['link'])))
        for it in items:
            if it['kind'] != 'research':
                lines.append('- %s, trace to the party that did the work (%s, %s): %s'
                             % ('Agency' if it['kind'] == 'agency' else 'News', it['source'] or 'unknown outlet',
                                it['date'], link(it['link'])))
        for p in posts:
            lines.append('- Social post, unverified (%s, %s): %s' % (p.get('source', ''), p.get('date', ''),
                                                                    link(p.get('link', ''))))
        return '\n'.join(lines)

    # --- candidates

    def candidates(self):
        """CVEs on the newest week's triage lists with no research, grouped by story in lane
        order: [{'story', 'stories', 'title', 'lane', 'cves', 'kev', 'items', 'first_seen', 'same',
        'heads'}], heads being the story's items newest first (see headlines()).

        Stories titled with their bare CVE id that hold the very same items are one group
        (2026-11-18): a post naming several CVEs and no product opens a bare-id story per
        CVE, and the desk showed one identical card for each (one Rapid7 ONLYOFFICE post,
        five cards). A story named for a product, a story with no items, or a CVE with no
        story stays its own group."""
        if not self.days:
            return []
        week = [d for d in self.days if d in set(_week(self.days[0]))]
        order, seen = [], set()
        for d in week:
            for cve in self.issues[d].get('triage') or []:
                if cve not in seen and cve not in self.research:
                    seen.add(cve)
                    order.append(cve)
        groups = {}
        for cve in order:
            found = self.stories_for(cve)
            sid, s = found[0] if found else (None, {})
            g = groups.setdefault(sid or cve, {'story': sid, 'stories': [sid] if sid else [], 'title': s.get('title') or cve,
                                               'cves': [], 'items': len(s.get('seen') or {}),
                                               'first_seen': s.get('first_seen', ''),
                                               'lane': self.lane_of(sid) if sid else None, 'kev': [], 'same': [],
                                               'heads': self.headlines(sid) if sid else []})
            g['cves'].append(cve)
            g['kev'] += [k for k in s.get('kev') or [] if k.get('cve') == cve]
        lane_rank = {}
        for d in self.days:
            for i, ln in enumerate(self.issues[d].get('lanes', [])):
                lane_rank.setdefault(ln.get('key'), i)

        def rank(g):
            return lane_rank.get((g['lane'] or {}).get('key'), 99)

        merged, by_items = [], {}
        for g in groups.values():  # in triage order, so the first story of a set leads it
            # only stories titled with their bare CVE id merge: a story named for a product
            # keeps its own row, so a triage request never labels a CVE with another
            # product's name (an article naming two products opens a story for each)
            bare = g['story'] and CVE_TITLE.match(g['title'])
            links = frozenset(norm(u) for u in (self.stories.get(g['story']) or {}).get('seen') or {}) \
                if bare else frozenset()
            first = by_items.get(links) if links else None
            if first is None:
                if links:
                    by_items[links] = g
                merged.append(g)
                continue
            first['stories'] += g['stories']
            first['cves'] += g['cves']
            first['kev'] += g['kev']
            first['first_seen'] = min([x for x in (first['first_seen'], g['first_seen']) if x], default='')
            if rank(g) < rank(first):
                first['lane'] = g['lane']
        for g in merged:
            words = []
            for sid in g['stories'] or [None]:
                s = self.stories.get(sid) or {}
                # only listings whose CVE the saved story holds: one parked by the orphan
                # hand-back (digest.held_kev) would print another vendor's CVE as 'same
                # product' research on a story (code recheck, 2026-11-29)
                have = {k.upper() for k in s.get('keys') or []}
                words += [s.get('title') or ''] + list(s.get('terms') or []) + [
                    '%s %s' % (k.get('vendor', ''), k.get('product', '')) for k in s.get('kev') or []
                    if k.get('cve', '').upper() in have]
            words = ' '.join([g['title']] + words).lower()
            g['same'] = sorted(c for c, r in self.research.items()
                               if re.search(r'(?<![a-z0-9])%s(?![a-z0-9])' % re.escape(r['product'].lower()), words))
        return sorted(merged, key=lambda g: (rank(g), g['title']))

    def behind_count(self):
        """CVEs behind the coverage, each once: a CVE in two queued stories has one desk row."""
        return len({c['cve'] for e in self.queue() for c in e['cves']})

    def desk_count(self):
        return self.behind_count() + sum(len(g['cves']) for g in self.candidates())

    # --- links

    def href(self, target, base):
        """target relative to the folder base, with forward slashes; a file: URI when the
        two are on different drives."""
        try:
            return os.path.relpath(target, base).replace(os.sep, '/')
        except ValueError:
            return Path(target).resolve().as_uri()

    def desk_href(self, base):
        return self.href(os.path.join(self.deskdir, 'index.html'), base)

    def report_href(self, cve, base):
        return self.href(os.path.join(self.deskdir, 'reports', '%s.html' % cve), base)


def _week(end):
    import issue  # the pages' own week, so 'this week' on the desk is the weekly page's
    return issue.week_dates(end)


def feed_kinds(feeds_path):
    try:
        with io.open(feeds_path, encoding='utf-8') as f:
            fj = json.load(f)
        # live or retired: a retired feed's saved items keep their kind
        return {x['name']: x.get('kind', '') for x in fj['feeds'] + (fj.get('retired_feeds') or [])
                if isinstance(x, dict)}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def load_layer(outdir, issues_dir, stories, feeds_path, env=None, log=None, issue=None):
    """The layer, or None when it is off. Reads every saved issue in issues_dir.

    issue, an issue a run has built but not yet saved, stands in for its date's saved
    issue, read as it will read back from disk: the digest renders every page before it
    writes any file (digest.render_pages), so the masthead's desk count and the desk
    must see the run's issue before it is on disk (since 2026-11-18)."""
    adir = analysis_dir(env)
    if not adir:
        return None
    issues = {}
    if os.path.isdir(issues_dir):
        for n in sorted(os.listdir(issues_dir)):
            if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.json', n):
                try:
                    with io.open(os.path.join(issues_dir, n), encoding='utf-8') as f:
                        issues[n[:-5]] = json.load(f)
                except (OSError, ValueError):
                    continue
    if issue is not None:
        issues[issue['date']] = json.loads(json.dumps(issue, ensure_ascii=False))
    return Layer(adir, stories, issues, feed_kinds(feeds_path), outdir, log)
